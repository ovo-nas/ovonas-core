//! `/api/v1/storage/*`：设备、计划、存储池与任务提交（§4 / ADR-0013）。
//!
//! 权限：
//! * 设备列表、池列表/详情、计划：`StorageView`（所有角色可读）；
//! * 创建 / 导入 / 销毁 / 清空 / 删除记录：`StorageDestructive`（仅 Administrator）；
//! * 挂载 / 卸载 / scrub：`MountControl`（Administrator + Operator）。
//!
//! 授权：
//! * 所有写操作都必须携带 `POST /auth/reauth` 签发的一次性票据；
//! * 票据**优先取请求体**（`ticket` 字段），没有时回退到 `X-Ovonas-Ticket` 头；
//!   每个请求只会把它转发给 Helper 一次，绝不"体、头各消费一次"；
//! * 摘要由 `ovonas_common::rpc` 的助手函数计算，Helper 会独立重算并比对。

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use ovonas_common::audit::{AuditEvent, AuditOutcome, AuditSource};
use ovonas_common::auth::Permission;
use ovonas_common::error::{Problem, codes};
use ovonas_common::ids::{PoolId, UserId};
use ovonas_common::rpc::{
    ConsumeTicketParams, OperationKind, Request, RpcRequest, RpcResult, StorageDeviceId,
    StorageDeviceInfo, StorageListDevicesParams, TicketToken, storage_btrfs_device_add_digest,
    storage_btrfs_device_add_plan, storage_wipe_digest,
};
use ovonas_common::secret::SecretString;
use ovonas_common::task::Task;
use ovonas_storage::filesystem::WipeLevel;
use ovonas_storage::pool::PoolStatus;
use serde::Deserialize;
use serde_json::json;

use crate::api::auth::AuthUser;
use crate::api::dto::{
    PoolCapacityView, PoolDetailView, PoolList, PoolMemberDeviceView, PoolProfilesView, PoolView,
    StorageCreateRequest, StorageDeviceList, StorageDeviceView, StorageExpandRequest,
    StorageImportRequest, StorageImportSuggestion, StoragePlanRequest, StoragePlanResponse,
    StorageWipeRequest, TaskAccepted,
};
use crate::app::AppState;
use crate::error::ApiError;
use crate::storage::{
    self as pools, CreateTaskPayload, ParsedSpec, PlanMode, PlanSpec, PoolRecord, PoolTaskPayload,
    TaskAuthorization, TaskPlanSpec, WipeTaskPayload, create_digest_for_import, kind, parse_spec,
    plan_only,
};

/// 一次性票据的兼容请求头（CLI 会用；Core 只读取，不重复消费）。
pub const TICKET_HEADER: &str = "x-ovonas-ticket";

// ---------------------------------------------------------------------------
// 公共工具
// ---------------------------------------------------------------------------

/// 设备列表查询参数。
#[derive(Debug, Deserialize)]
pub struct DeviceQuery {
    /// 是否读取 SMART，默认 `true`。
    pub smart: Option<bool>,
}

fn parse_pool_id(raw: &str) -> Result<PoolId, ApiError> {
    raw.trim().parse::<PoolId>().map_err(|_| {
        ApiError::from_problem(
            Problem::new(codes::STORAGE_POOL_NOT_FOUND, "存储池记录不存在")
                .with_detail(format!("{raw} 不是合法 UUID")),
        )
    })
}

pub(crate) async fn load_pool(state: &AppState, raw: &str) -> Result<PoolRecord, ApiError> {
    let id = parse_pool_id(raw)?;
    state.storage.get(id).await
}

/// 票据解析：**请求体优先**，其次 `X-Ovonas-Ticket` 头。
///
/// 命令行会把票据同时放进体和头；这里只返回一份，调用方只转发一次，
/// 因此 Helper 不会因为"第二次消费"返回 `rpc.ticket_consumed`。
fn resolve_ticket(body: Option<&SecretString>, headers: &HeaderMap) -> Option<String> {
    body.map(|ticket| ticket.expose().trim().to_owned())
        .filter(|value| !value.is_empty())
        .or_else(|| {
            headers
                .get(TICKET_HEADER)
                .and_then(|value| value.to_str().ok())
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
        })
}

fn require_ticket(
    body: Option<&SecretString>,
    headers: &HeaderMap,
    op: OperationKind,
) -> Result<String, ApiError> {
    resolve_ticket(body, headers).ok_or_else(|| {
        ApiError::from_problem(
            Problem::new(codes::REAUTH_REQUIRED, "缺少二次认证票据").with_detail(format!(
                "先调用 POST /api/v1/auth/reauth（op={}）",
                op.as_str()
            )),
        )
    })
}

/// 客户端自算的摘要必须与 Core 一致（防止"授权 A 提交 B"）。
fn verify_declared_digest(
    declared: Option<&str>,
    expected: &str,
    target: &str,
) -> Result<(), ApiError> {
    let Some(declared) = declared.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(());
    };
    if declared == expected {
        return Ok(());
    }
    Err(ApiError::from_problem(
        Problem::new(
            codes::RPC_TARGET_MISMATCH,
            "operation_digest 与当前计划不一致",
        )
        .with_detail(format!("目标 {target}")),
    ))
}

async fn helper_devices(
    state: &AppState,
    include_smart: bool,
) -> Result<Vec<StorageDeviceInfo>, ApiError> {
    let request = Request::new(RpcRequest::StorageListDevices(StorageListDevicesParams {
        include_smart: Some(include_smart),
    }));
    match state.helper.call(&request).await? {
        RpcResult::StorageDevices(list) => Ok(list.items),
        RpcResult::Denied(problem) => Err(ApiError::from_problem(problem)),
        other => {
            tracing::error!(
                got = %crate::api::rpc_result_kind(&other),
                "Helper 对 StorageListDevices 返回了意外载荷"
            );
            Err(ApiError::internal("Helper 返回了意外的响应类型"))
        }
    }
}

/// 挂载点的容量（statvfs，只读）。读不到时返回 `None`（视图里显示 0）。
fn capacity_of(mount_path: &str) -> Option<PoolCapacityView> {
    let stat = nix::sys::statvfs::statvfs(std::path::Path::new(mount_path)).ok()?;
    let block = stat.fragment_size() as u64;
    let total = (stat.blocks() as u64).checked_mul(block)?;
    let free = (stat.blocks_available() as u64).checked_mul(block)?;
    let used = total.saturating_sub((stat.blocks_free() as u64).checked_mul(block)?);
    Some(PoolCapacityView {
        total_bytes: total,
        used_bytes: used,
        free_bytes: free,
    })
}

fn pool_view(record: &PoolRecord) -> PoolView {
    let mounted = record.status == PoolStatus::Online;
    // 只有真正挂载时才读容量：对未挂载的空目录调用 statvfs 会返回宿主文件系统的数字，
    // 那会误导用户（看起来"池里有几十 GB"）。
    let capacity = if mounted {
        capacity_of(&record.mount_path).unwrap_or_default()
    } else {
        PoolCapacityView::default()
    };
    PoolView {
        id: record.id.to_string(),
        name: record.name.clone(),
        fs_uuid: record.fs_uuid.clone(),
        mount_path: record.mount_path.clone(),
        filesystem: record.filesystem.as_str().to_owned(),
        status: record.status.as_str().to_owned(),
        members: record.member_paths(),
        profiles: PoolProfilesView {
            data: record.data_profile.clone(),
            metadata: record.metadata_profile.clone(),
        },
        capacity: capacity.clone(),
        created_at: record.created_at,
        updated_at: record.updated_at,
        devices: record.member_paths(),
        size_bytes: capacity.total_bytes,
        used_bytes: capacity.used_bytes,
        available_bytes: capacity.free_bytes,
        data_profile: record.data_profile.clone(),
        metadata_profile: record.metadata_profile.clone(),
        mounted,
        missing_devices: Vec::new(),
    }
}

async fn audit_storage(
    state: &AppState,
    auth: &AuthUser,
    action: &str,
    target: &str,
    outcome: AuditOutcome,
    detail: serde_json::Value,
) {
    state
        .audit
        .record_lossy(
            &AuditEvent::new(AuditSource::Core, auth.actor(), action)
                .with_target(target)
                .with_outcome(outcome)
                .with_detail(detail),
        )
        .await;
}

// ---------------------------------------------------------------------------
// 设备
// ---------------------------------------------------------------------------

/// `GET /api/v1/storage/devices`
#[utoipa::path(
    get,
    path = "/api/v1/storage/devices",
    tag = "storage",
    params(("smart" = Option<bool>, Query, description = "是否读取 SMART，默认 true")),
    responses(
        (status = 200, description = "块设备、SMART 与安全判定（只读）", body = StorageDeviceList),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 503, description = "Helper 不可用", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn list_devices(
    auth: AuthUser,
    State(state): State<AppState>,
    Query(query): Query<DeviceQuery>,
) -> Result<Json<StorageDeviceList>, ApiError> {
    auth.require(Permission::StorageView)?;
    let mut devices = helper_devices(&state, query.smart.unwrap_or(true)).await?;
    // Helper 只看宿主机挂载/内核视图；Btrfs 多设备池只有主设备出现在挂载表里，
    // 其余成员盘可能看起来“未挂载”。在 Core 层用池成员记录补齐占用关系，
    // 避免把已属于存储池的磁盘错误显示为可用磁盘。
    let pools = state.storage.list().await?;
    for device in &mut devices {
        let Some(stable_id) = device.stable_id.as_deref() else {
            continue;
        };
        if let Some(pool) = pools.iter().find(|pool| {
            pool.members
                .iter()
                .any(|member| member.stable_id == stable_id)
        }) {
            device.in_use_by = Some(pool.name.clone());
        }
    }
    Ok(Json(StorageDeviceList {
        items: devices.into_iter().map(StorageDeviceView::from).collect(),
    }))
}

// ---------------------------------------------------------------------------
// 计划
// ---------------------------------------------------------------------------

fn plan_response(
    plan: pools::BuiltPlan,
    suggestion: Option<StorageImportSuggestion>,
    helper_error: Option<String>,
) -> StoragePlanResponse {
    let mut blockers = plan.blockers.clone();
    if let Some(error) = helper_error {
        blockers.push(error);
    }
    StoragePlanResponse {
        plan: plan.plan_json.clone(),
        target: plan.target.clone(),
        operation_digest: plan.digest.clone(),
        warnings: plan.warnings.clone(),
        blockers,
        filesystem: plan.filesystem.as_str().to_owned(),
        devices: plan.devices.iter().map(StorageDeviceId::as_path).collect(),
        fs_uuid: plan.fs_uuid.clone(),
        import: suggestion,
    }
}

/// `POST /api/v1/storage/pools/plan`
///
/// 只读：生成计划与操作摘要，不执行任何变更。设备快照来自 Helper；
/// Helper 不可用时仍然返回计划，但 `blockers` 里会说明无法完成安全判定。
#[utoipa::path(
    post,
    path = "/api/v1/storage/pools/plan",
    tag = "storage",
    request_body = StoragePlanRequest,
    responses(
        (status = 200, description = "计划、授权目标与摘要（blockers 非空时不可执行）", body = StoragePlanResponse),
        (status = 400, description = "参数不成立", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn plan_pool(
    auth: AuthUser,
    State(state): State<AppState>,
    payload: Result<Json<StoragePlanRequest>, JsonRejection>,
) -> Result<Json<StoragePlanResponse>, ApiError> {
    auth.require(Permission::StorageView)?;
    let Json(payload) =
        payload.map_err(|rejection| ApiError::validation("请求体不合法", rejection.body_text()))?;

    let spec = parse_spec(&PlanSpec {
        name: payload.name,
        filesystem: payload.filesystem,
        devices: payload.devices,
        mount_path: payload.mount_path,
        data_profile: payload.data_profile,
        metadata_profile: payload.metadata_profile,
        fs_uuid: payload.fs_uuid,
        mode: payload.mode,
    })?;

    let existing = state.storage.list().await?;
    let (devices, helper_error) = match helper_devices(&state, false).await {
        Ok(devices) => (devices, None),
        Err(error) => (
            Vec::new(),
            Some(format!(
                "无法读取设备列表，安全判定未完成：{}",
                error.problem().message
            )),
        ),
    };

    let plan = pools::build_plan(&spec, &devices, &existing)?;

    // 创建模式下，如果设备上已有文件系统，额外给出"显式导入"的计划（另行授权）。
    let suggestion = match spec.mode {
        PlanMode::Create => plan.fs_uuid.clone().and_then(|fs_uuid| {
            let import_spec = ParsedSpec {
                mode: PlanMode::Import,
                fs_uuid: Some(fs_uuid.clone()),
                ..spec.clone()
            };
            pools::plan_only(&import_spec)
                .ok()
                .map(|import| StorageImportSuggestion {
                    plan: import.plan_json.clone(),
                    target: import.target.clone(),
                    operation_digest: import.digest.clone(),
                    fs_uuid,
                })
        }),
        PlanMode::Import => None,
    };

    let response = plan_response(plan, suggestion, helper_error);
    audit_storage(
        &state,
        &auth,
        "storage.pool.plan",
        &response.target,
        AuditOutcome::Success,
        json!({
            "name": spec.name,
            "filesystem": spec.filesystem.as_str(),
            "devices": response.devices,
            "blockers": response.blockers.len(),
            "digest": response.operation_digest,
        }),
    )
    .await;
    Ok(Json(response))
}

// ---------------------------------------------------------------------------
// 创建 / 导入
// ---------------------------------------------------------------------------

async fn enqueue_task(
    state: &AppState,
    auth: &AuthUser,
    task: Task,
    ticket: String,
    action: &str,
    detail: serde_json::Value,
) -> Result<(StatusCode, Json<TaskAccepted>), ApiError> {
    let created = state
        .tasks
        .enqueue(&task, Some(TicketToken::new(ticket)))
        .await?;
    audit_storage(
        state,
        auth,
        action,
        task.target.as_deref().unwrap_or_default(),
        AuditOutcome::Success,
        detail,
    )
    .await;
    Ok((
        StatusCode::ACCEPTED,
        Json(TaskAccepted {
            task_id: created.id.to_string(),
            status: created.status.as_str().to_owned(),
        }),
    ))
}

async fn ensure_name_and_mount_free(
    state: &AppState,
    spec: &ParsedSpec,
    exclude: Option<PoolId>,
) -> Result<(), ApiError> {
    if let Some(existing) = state.storage.find_by_name(&spec.name).await? {
        if exclude != Some(existing.id) {
            return Err(ApiError::conflict(
                "名称已被现有存储池占用",
                format!("{} 属于池 {}", spec.name, existing.id),
            ));
        }
    }
    if let Some(existing) = state.storage.find_by_mount_path(&spec.mount_path).await? {
        if exclude != Some(existing.id) {
            return Err(ApiError::conflict(
                "挂载点已被现有存储池占用",
                format!("{} 属于池 {}", spec.mount_path, existing.id),
            ));
        }
    }
    Ok(())
}

async fn ensure_devices_not_in_pools(state: &AppState, spec: &ParsedSpec) -> Result<(), ApiError> {
    let pools = state.storage.list().await?;
    for device in &spec.devices {
        let path = device.as_path();
        if let Some(pool) = pools
            .iter()
            .find(|pool| pool.members.iter().any(|member| member.stable_id == path))
        {
            return Err(ApiError::conflict(
                "设备已被现有存储池占用",
                format!("{path} 是存储池 {}（{}）的成员", pool.name, pool.id),
            ));
        }
    }
    Ok(())
}

/// `POST /api/v1/storage/pools`
#[utoipa::path(
    post,
    path = "/api/v1/storage/pools",
    tag = "storage",
    request_body = StorageCreateRequest,
    responses(
        (status = 202, description = "任务已入队", body = TaskAccepted),
        (status = 400, description = "参数不成立或缺少票据", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "需要 Administrator / 票据无效", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "名称/挂载点冲突或任务互斥", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn create_pool(
    auth: AuthUser,
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<StorageCreateRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<TaskAccepted>), ApiError> {
    auth.require(Permission::StorageDestructive)?;
    let Json(payload) =
        payload.map_err(|rejection| ApiError::validation("请求体不合法", rejection.body_text()))?;

    let spec = parse_spec(&PlanSpec {
        name: payload.name,
        filesystem: payload.filesystem,
        devices: payload.devices,
        mount_path: payload.mount_path,
        data_profile: payload.data_profile,
        metadata_profile: payload.metadata_profile,
        fs_uuid: None,
        mode: Some("create".to_owned()),
    })?;
    let plan = plan_only(&spec)?;
    let ticket = require_ticket(
        payload.ticket.as_ref(),
        &headers,
        OperationKind::StoragePoolCreate,
    )?;
    verify_declared_digest(
        payload.operation_digest.as_deref(),
        &plan.digest,
        &plan.target,
    )?;
    ensure_name_and_mount_free(&state, &spec, None).await?;
    ensure_devices_not_in_pools(&state, &spec).await?;

    let pool_id = PoolId::new();
    let task_payload = CreateTaskPayload {
        spec: TaskPlanSpec::from_parsed(&spec),
        pool_id,
        authorization: TaskAuthorization {
            op: OperationKind::StoragePoolCreate,
            target: plan.target.clone(),
            operation_digest: plan.digest.clone(),
        },
    };
    let task = Task::new(kind::POOL_CREATE, json!(task_payload))
        .with_target(plan.target.clone())
        .with_owner(UserId::new(auth.session.user.id));

    enqueue_task(
        &state,
        &auth,
        task,
        ticket,
        "storage.pool.create",
        json!({
            "pool_id": pool_id.to_string(),
            "name": spec.name,
            "filesystem": spec.filesystem.as_str(),
            "devices": spec.devices.iter().map(StorageDeviceId::as_path).collect::<Vec<_>>(),
            "mount_path": spec.mount_path,
            "digest": plan.digest,
        }),
    )
    .await
}

/// `POST /api/v1/storage/pools/import`
///
/// 显式导入已有 ext4 / Btrfs（绝不自动接管）。授权接受两种摘要：
/// * 真实契约：`storage.pool.import` + 导入计划摘要；
/// * 兼容路径：`storage.pool.create` + `/storage/pools/plan` 返回的创建计划摘要
///   （CLI 当前就是这么提交的，Helper 同样接受）。
#[utoipa::path(
    post,
    path = "/api/v1/storage/pools/import",
    tag = "storage",
    request_body = StorageImportRequest,
    responses(
        (status = 202, description = "任务已入队", body = TaskAccepted),
        (status = 400, description = "参数不成立、缺少 fs_uuid 或票据", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "需要 Administrator / 票据无效", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "名称/挂载点冲突或任务互斥", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn import_pool(
    auth: AuthUser,
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<StorageImportRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<TaskAccepted>), ApiError> {
    auth.require(Permission::StorageDestructive)?;
    let Json(payload) =
        payload.map_err(|rejection| ApiError::validation("请求体不合法", rejection.body_text()))?;

    let mut spec = parse_spec(&PlanSpec {
        name: payload.name,
        filesystem: payload.filesystem,
        devices: payload.devices,
        mount_path: payload.mount_path,
        data_profile: payload.data_profile,
        metadata_profile: payload.metadata_profile,
        fs_uuid: payload.fs_uuid,
        mode: Some("import".to_owned()),
    })?;

    // 没有给出 fs_uuid 时从设备快照推断（只读；不信任客户端）。
    if spec.fs_uuid.is_none() {
        let devices = helper_devices(&state, false).await?;
        spec.fs_uuid = spec.devices.iter().find_map(|device| {
            let path = device.as_path();
            devices
                .iter()
                .find(|info| info.stable_id.as_deref() == Some(path.as_str()))
                .and_then(|info| info.filesystem_uuid.clone())
        });
    }
    if spec.fs_uuid.is_none() {
        return Err(ApiError::validation(
            "导入需要 fs_uuid",
            "设备上没有找到可识别的 ext4/Btrfs 文件系统，请显式给出 fs_uuid",
        ));
    }

    let plan = plan_only(&spec)?;
    let create_digest = create_digest_for_import(&spec);
    let declared = payload.operation_digest.as_deref().map(str::trim);
    let (op, digest) = match declared {
        Some(value) if value == plan.digest => {
            (OperationKind::StoragePoolImport, plan.digest.clone())
        }
        Some(value) if create_digest.as_deref() == Some(value) => {
            (OperationKind::StoragePoolCreate, value.to_owned())
        }
        Some(_) => {
            return Err(ApiError::from_problem(
                Problem::new(
                    codes::RPC_TARGET_MISMATCH,
                    "operation_digest 与导入计划不一致",
                )
                .with_detail(format!("目标 {}", plan.target)),
            ));
        }
        None => (OperationKind::StoragePoolImport, plan.digest.clone()),
    };

    let ticket = require_ticket(payload.ticket.as_ref(), &headers, op)?;
    ensure_name_and_mount_free(&state, &spec, None).await?;
    ensure_devices_not_in_pools(&state, &spec).await?;

    let pool_id = PoolId::new();
    let task_payload = CreateTaskPayload {
        spec: TaskPlanSpec::from_parsed(&spec),
        pool_id,
        authorization: TaskAuthorization {
            op,
            target: plan.target.clone(),
            operation_digest: digest.clone(),
        },
    };
    let task = Task::new(kind::POOL_IMPORT, json!(task_payload))
        .with_target(plan.target.clone())
        .with_owner(UserId::new(auth.session.user.id));

    enqueue_task(
        &state,
        &auth,
        task,
        ticket,
        "storage.pool.import",
        json!({
            "pool_id": pool_id.to_string(),
            "name": spec.name,
            "fs_uuid": spec.fs_uuid,
            "devices": spec.devices.iter().map(StorageDeviceId::as_path).collect::<Vec<_>>(),
            "mount_path": spec.mount_path,
            "digest": digest,
        }),
    )
    .await
}

// ---------------------------------------------------------------------------
// 查询
// ---------------------------------------------------------------------------

/// `GET /api/v1/storage/pools`
#[utoipa::path(
    get,
    path = "/api/v1/storage/pools",
    tag = "storage",
    responses(
        (status = 200, description = "存储池列表", body = PoolList),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn list_pools(
    auth: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<PoolList>, ApiError> {
    auth.require(Permission::StorageView)?;
    let records = state.storage.list().await?;
    Ok(Json(PoolList {
        items: records.iter().map(pool_view).collect(),
    }))
}

/// `GET /api/v1/storage/pools/{id}`
#[utoipa::path(
    get,
    path = "/api/v1/storage/pools/{id}",
    tag = "storage",
    params(("id" = String, Path, description = "存储池 UUID")),
    responses(
        (status = 200, description = "存储池详情（含成员设备状态）", body = PoolDetailView),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "存储池不存在", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn get_pool(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<PoolDetailView>, ApiError> {
    auth.require(Permission::StorageView)?;
    let record = load_pool(&state, &id).await?;
    let mut view = pool_view(&record);

    // 设备状态：Helper 可用时用真实快照；不可用时标记 unknown（不掩盖记录）。
    let devices = helper_devices(&state, false).await.unwrap_or_default();
    let mut member_devices = Vec::with_capacity(record.members.len());
    let mut missing = Vec::new();
    for member in &record.members {
        let info = devices
            .iter()
            .find(|info| info.stable_id.as_deref() == Some(member.stable_id.as_str()));
        let state_label = match info {
            Some(info) if info.mounted => "mounted",
            Some(_) => "present",
            None if devices.is_empty() => "unknown",
            None => {
                missing.push(member.stable_id.clone());
                "missing"
            }
        };
        member_devices.push(PoolMemberDeviceView {
            stable_id: member.stable_id.clone(),
            path: info.map(|info| info.path.clone()),
            model: info.and_then(|info| info.model.clone()),
            serial: info.and_then(|info| info.serial.clone()),
            size_bytes: info.map(|info| info.size_bytes),
            state: state_label.to_owned(),
        });
    }
    view.missing_devices = missing;
    Ok(Json(PoolDetailView {
        pool: view,
        member_devices,
    }))
}

// ---------------------------------------------------------------------------
// 池级动作（挂载 / 卸载 / scrub / 销毁 / 删除记录）
// ---------------------------------------------------------------------------

/// 由池记录 + 动作构造任务载荷。
fn pool_action_payload(
    record: &PoolRecord,
    op: OperationKind,
    target: String,
    digest: String,
) -> serde_json::Value {
    json!(PoolTaskPayload {
        pool_id: record.id,
        pool_name: record.name.clone(),
        filesystem: record.filesystem.as_str().to_owned(),
        fs_uuid: record.fs_uuid.clone(),
        mount_path: record.mount_path.clone(),
        devices: record.member_paths(),
        device: None,
        authorization: TaskAuthorization {
            op,
            target,
            operation_digest: digest,
        },
    })
}

async fn submit_pool_action(
    auth: &AuthUser,
    state: &AppState,
    pool_id: &str,
    action: PoolActionRequest<'_>,
) -> Result<(StatusCode, Json<TaskAccepted>), ApiError> {
    let record = load_pool(state, pool_id).await?;
    let target = ovonas_common::rpc::storage_pool_id_target(&record.id.to_string());
    let digest = match action.op {
        OperationKind::Mount | OperationKind::Unmount | OperationKind::FilesystemCheck => {
            ovonas_common::rpc::storage_pool_action_digest(action.op, &target)
        }
        OperationKind::StoragePoolDestroy => {
            ovonas_common::rpc::storage_pool_destroy_digest(&target, &record.name)
        }
        _ => {
            return Err(ApiError::internal("不支持的池级动作"));
        }
    };
    verify_declared_digest(action.declared_digest, &digest, &target)?;
    let ticket = require_ticket(action.ticket, action.headers, action.op)?;

    let task = Task::new(
        action.task_kind,
        pool_action_payload(&record, action.op, target.clone(), digest.clone()),
    )
    .with_target(target.clone())
    .with_owner(UserId::new(auth.session.user.id));
    enqueue_task(
        state,
        auth,
        task,
        ticket,
        action.audit_action,
        json!({
            "pool_id": record.id.to_string(),
            "name": record.name,
            "mount_path": record.mount_path,
            "fs_uuid": record.fs_uuid,
            "digest": digest,
        }),
    )
    .await
}

/// 一次池级动作的上下文（把 5 个 handler 的公共部分收拢）。
struct PoolActionRequest<'a> {
    op: OperationKind,
    task_kind: &'static str,
    audit_action: &'static str,
    ticket: Option<&'a SecretString>,
    declared_digest: Option<&'a str>,
    headers: &'a HeaderMap,
}

/// `POST /api/v1/storage/pools/{id}/mount`
#[utoipa::path(
    post,
    path = "/api/v1/storage/pools/{id}/mount",
    tag = "storage",
    params(("id" = String, Path, description = "存储池 UUID")),
    request_body = crate::api::dto::StorageActionRequest,
    responses(
        (status = 202, description = "任务已入队", body = TaskAccepted),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "需要 MountControl / 票据无效", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "存储池不存在", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn mount_pool(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Option<Json<crate::api::dto::StorageActionRequest>>,
) -> Result<(StatusCode, Json<TaskAccepted>), ApiError> {
    auth.require(Permission::MountControl)?;
    let body = payload.map(|Json(payload)| payload).unwrap_or_default();
    submit_pool_action(
        &auth,
        &state,
        &id,
        PoolActionRequest {
            op: OperationKind::Mount,
            task_kind: kind::MOUNT,
            audit_action: "storage.mount",
            ticket: body.ticket.as_ref(),
            declared_digest: body.operation_digest.as_deref(),
            headers: &headers,
        },
    )
    .await
}

/// `POST /api/v1/storage/pools/{id}/unmount`
#[utoipa::path(
    post,
    path = "/api/v1/storage/pools/{id}/unmount",
    tag = "storage",
    params(("id" = String, Path, description = "存储池 UUID")),
    request_body = crate::api::dto::StorageActionRequest,
    responses(
        (status = 202, description = "任务已入队", body = TaskAccepted),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "需要 MountControl / 票据无效", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "存储池不存在", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn unmount_pool(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Option<Json<crate::api::dto::StorageActionRequest>>,
) -> Result<(StatusCode, Json<TaskAccepted>), ApiError> {
    auth.require(Permission::MountControl)?;
    let body = payload.map(|Json(payload)| payload).unwrap_or_default();
    submit_pool_action(
        &auth,
        &state,
        &id,
        PoolActionRequest {
            op: OperationKind::Unmount,
            task_kind: kind::UNMOUNT,
            audit_action: "storage.unmount",
            ticket: body.ticket.as_ref(),
            declared_digest: body.operation_digest.as_deref(),
            headers: &headers,
        },
    )
    .await
}

/// `POST /api/v1/storage/pools/{id}/scrub`
#[utoipa::path(
    post,
    path = "/api/v1/storage/pools/{id}/scrub",
    tag = "storage",
    params(("id" = String, Path, description = "存储池 UUID")),
    request_body = crate::api::dto::StorageActionRequest,
    responses(
        (status = 202, description = "任务已入队（Btrfs scrub 前台执行）", body = TaskAccepted),
        (status = 400, description = "不是 Btrfs 存储池", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "需要 MountControl / 票据无效", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "存储池不存在", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn scrub_pool(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Option<Json<crate::api::dto::StorageActionRequest>>,
) -> Result<(StatusCode, Json<TaskAccepted>), ApiError> {
    auth.require(Permission::MountControl)?;
    let body = payload.map(|Json(payload)| payload).unwrap_or_default();
    let record = load_pool(&state, &id).await?;
    if record.filesystem != ovonas_storage::filesystem::FilesystemKind::Btrfs {
        return Err(ApiError::validation(
            "scrub 只支持 Btrfs 存储池",
            record.filesystem.as_str(),
        ));
    }
    submit_pool_action(
        &auth,
        &state,
        &id,
        PoolActionRequest {
            op: OperationKind::FilesystemCheck,
            task_kind: kind::SCRUB,
            audit_action: "storage.filesystem.check",
            ticket: body.ticket.as_ref(),
            declared_digest: body.operation_digest.as_deref(),
            headers: &headers,
        },
    )
    .await
}

/// `POST /api/v1/storage/pools/{id}/expand`
///
/// 在线扩容已挂载的 Btrfs 存储池：向文件系统添加一块干净的空闲整盘。
/// 需要 `StorageDestructive` 权限与 `storage.btrfs.device_add` 一次性票据。
#[utoipa::path(
    post,
    path = "/api/v1/storage/pools/{id}/expand",
    tag = "storage",
    params(("id" = String, Path, description = "存储池 UUID")),
    request_body = StorageExpandRequest,
    responses(
        (status = 202, description = "扩容任务已入队", body = TaskAccepted),
        (status = 400, description = "设备标识或池状态不合法", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "需要 Administrator / 票据无效", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "存储池不存在", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "设备已被占用或池未挂载", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn expand_pool(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Option<Json<StorageExpandRequest>>,
) -> Result<(StatusCode, Json<TaskAccepted>), ApiError> {
    auth.require(Permission::StorageDestructive)?;
    let body = payload
        .map(|Json(body)| body)
        .ok_or_else(|| ApiError::validation("缺少请求体", "device"))?;
    let record = load_pool(&state, &id).await?;
    if record.filesystem.as_str() != "btrfs" {
        return Err(ApiError::validation(
            "只有 Btrfs 存储池支持在线扩容",
            "filesystem",
        ));
    }
    if record.status != PoolStatus::Online {
        return Err(ApiError::conflict(
            "存储池未挂载或状态异常",
            "在线扩容需要存储池处于已挂载的在线状态",
        ));
    }
    let device = StorageDeviceId::from_path(body.device.trim()).ok_or_else(|| {
        ApiError::validation(
            "device 必须是 /dev/disk/by-id/... 稳定标识",
            body.device.trim(),
        )
    })?;
    let device_path = device.as_path();
    if record
        .members
        .iter()
        .any(|member| member.stable_id == device_path)
    {
        return Err(ApiError::conflict("设备已经是该存储池的成员", device_path));
    }
    let all_pools = state.storage.list().await?;
    for other in &all_pools {
        if other.id != record.id
            && other
                .members
                .iter()
                .any(|member| member.stable_id == device_path)
        {
            return Err(ApiError::conflict(
                "设备已被其他存储池使用",
                format!("{} 属于存储池 {}", device_path, other.name),
            ));
        }
    }

    // Core 预检当前挂载状态与空盘状态；Helper 执行前还会独立重扫复检。
    let devices = helper_devices(&state, false).await?;
    let mounted = record.members.iter().any(|member| {
        devices.iter().any(|item| {
            item.mounted
                && (item.id == member.stable_id
                    || item.stable_id.as_deref() == Some(member.stable_id.as_str()))
        })
    });
    if !mounted {
        let _ = state
            .storage
            .update_status(record.id, PoolStatus::Unmounted)
            .await;
        return Err(ApiError::conflict(
            "存储池当前未挂载",
            "在线扩容需要先挂载 Btrfs 存储池",
        ));
    }
    let info = devices
        .iter()
        .find(|item| {
            item.id == device_path || item.stable_id.as_deref() == Some(device_path.as_str())
        })
        .ok_or_else(|| {
            ApiError::from_problem(
                Problem::new(codes::STORAGE_DEVICE_UNKNOWN, "设备不存在或稳定标识已失效")
                    .with_detail(device_path.clone()),
            )
        })?;
    if !matches!(info.kind.as_str(), "disk" | "virtual") {
        return Err(ApiError::validation(
            "只能向 Btrfs 池添加整块空闲磁盘",
            &info.kind,
        ));
    }
    if info.system_disk || info.locked {
        return Err(ApiError::from_problem(
            Problem::new(
                codes::STORAGE_DEVICE_PROTECTED,
                "目标设备被系统盘保护策略锁定",
            )
            .with_detail(device_path),
        ));
    }
    if info.mounted || info.in_use_by.is_some() {
        return Err(ApiError::from_problem(
            Problem::new(codes::STORAGE_DEVICE_BUSY, "目标设备正在被使用或已挂载")
                .with_detail(device_path),
        ));
    }
    if info.filesystem_uuid.is_some() {
        return Err(ApiError::conflict(
            "目标设备上已有文件系统签名",
            format!("{device_path} 请先擦除签名后再用于扩容"),
        ));
    }

    let target = ovonas_common::rpc::storage_pool_id_target(&record.id.to_string());
    let plan = storage_btrfs_device_add_plan(&record.id.to_string(), &device_path);
    let digest = storage_btrfs_device_add_digest(&record.id.to_string(), &device_path);
    verify_declared_digest(body.operation_digest.as_deref(), &digest, &target)?;
    let ticket = require_ticket(
        body.ticket.as_ref(),
        &headers,
        OperationKind::BtrfsDeviceAdd,
    )?;

    let payload = PoolTaskPayload {
        pool_id: record.id,
        pool_name: record.name.clone(),
        filesystem: record.filesystem.as_str().to_owned(),
        fs_uuid: record.fs_uuid.clone(),
        mount_path: record.mount_path.clone(),
        devices: record.member_paths(),
        device: Some(device_path.clone()),
        authorization: TaskAuthorization {
            op: OperationKind::BtrfsDeviceAdd,
            target: target.clone(),
            operation_digest: digest.clone(),
        },
    };
    let task = Task::new(kind::BTRFS_DEVICE_ADD, json!(payload))
        .with_target(target.clone())
        .with_owner(UserId::new(auth.session.user.id));
    enqueue_task(
        &state,
        &auth,
        task,
        ticket,
        "storage.btrfs.device_add",
        json!({
            "pool_id": record.id.to_string(),
            "name": record.name,
            "device": device_path,
            "mount_path": record.mount_path,
            "granted_plan": plan,
            "digest": digest,
        }),
    )
    .await
}

/// `POST /api/v1/storage/pools/{id}/destroy`
#[utoipa::path(
    post,
    path = "/api/v1/storage/pools/{id}/destroy",
    tag = "storage",
    params(("id" = String, Path, description = "存储池 UUID")),
    request_body = crate::api::dto::StorageActionRequest,
    responses(
        (status = 202, description = "任务已入队（卸载 + wipefs，销毁文件系统）", body = TaskAccepted),
        (status = 400, description = "确认名称不一致", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "需要 Administrator / 票据无效", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "存储池不存在", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn destroy_pool(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Option<Json<crate::api::dto::StorageActionRequest>>,
) -> Result<(StatusCode, Json<TaskAccepted>), ApiError> {
    auth.require(Permission::StorageDestructive)?;
    let body = payload.map(|Json(payload)| payload).unwrap_or_default();
    submit_pool_action(
        &auth,
        &state,
        &id,
        PoolActionRequest {
            op: OperationKind::StoragePoolDestroy,
            task_kind: kind::POOL_DESTROY,
            audit_action: "storage.pool.destroy",
            ticket: body.ticket.as_ref(),
            declared_digest: body.operation_digest.as_deref(),
            headers: &headers,
        },
    )
    .await
}

/// `DELETE /api/v1/storage/pools/{id}`：**只删除管理记录**，不动磁盘。
///
/// 票据由 Core 直接向 Helper 消费（没有对应的磁盘操作），校验通过后才删记录。
#[utoipa::path(
    delete,
    path = "/api/v1/storage/pools/{id}",
    tag = "storage",
    params(("id" = String, Path, description = "存储池 UUID")),
    request_body = crate::api::dto::StorageActionRequest,
    responses(
        (status = 204, description = "管理记录已删除（磁盘数据未改动）"),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "需要 Administrator / 票据无效", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "存储池不存在", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn delete_pool(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Option<Json<crate::api::dto::StorageActionRequest>>,
) -> Result<StatusCode, ApiError> {
    auth.require(Permission::StorageDestructive)?;
    let body = payload.map(|Json(payload)| payload).unwrap_or_default();
    let record = load_pool(&state, &id).await?;
    let target = ovonas_common::rpc::storage_pool_id_target(&record.id.to_string());
    let digest =
        ovonas_common::rpc::storage_pool_action_digest(OperationKind::StoragePoolDelete, &target);
    verify_declared_digest(body.operation_digest.as_deref(), &digest, &target)?;
    let ticket = require_ticket(
        body.ticket.as_ref(),
        &headers,
        OperationKind::StoragePoolDelete,
    )?;

    let params = ConsumeTicketParams {
        token: TicketToken::new(ticket),
        op: OperationKind::StoragePoolDelete,
        target: target.clone(),
        operation_digest: digest.clone(),
    };
    match state
        .helper
        .call(&Request::new(RpcRequest::ConsumeTicket(params)))
        .await?
    {
        RpcResult::TicketAccepted(_) => {}
        RpcResult::Denied(problem) => {
            audit_storage(
                &state,
                &auth,
                "storage.pool.delete",
                &target,
                AuditOutcome::Denied,
                json!({ "code": problem.code }),
            )
            .await;
            return Err(ApiError::from_problem(problem));
        }
        other => {
            tracing::error!(
                got = %crate::api::rpc_result_kind(&other),
                "Helper 对 ConsumeTicket 返回了意外载荷"
            );
            return Err(ApiError::internal("Helper 返回了意外的响应类型"));
        }
    }

    state.storage.delete(record.id).await?;
    audit_storage(
        &state,
        &auth,
        "storage.pool.delete",
        &target,
        AuditOutcome::Success,
        json!({ "name": record.name, "digest": digest }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// 磁盘清空
// ---------------------------------------------------------------------------

/// `POST /api/v1/storage/devices/{stable_id}/wipe`
///
/// `stable_id` 是 URL 编码后的完整稳定路径（`/dev/disk/by-id/...`）。
/// 返回任务 id；Helper 会重新扫描设备、重做系统盘判定并校验票据。
#[utoipa::path(
    post,
    path = "/api/v1/storage/devices/{stable_id}/wipe",
    tag = "storage",
    params(("stable_id" = String, Path, description = "URL 编码的设备稳定标识")),
    request_body = StorageWipeRequest,
    responses(
        (status = 202, description = "任务已入队（wipefs 擦除签名）", body = TaskAccepted),
        (status = 400, description = "设备标识或级别不合法", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "需要 Administrator / 票据无效", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "设备属于现有存储池", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn wipe_device(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(stable_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<StorageWipeRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<TaskAccepted>), ApiError> {
    auth.require(Permission::StorageDestructive)?;
    let Json(payload) =
        payload.map_err(|rejection| ApiError::validation("请求体不合法", rejection.body_text()))?;

    let device = StorageDeviceId::from_path(&stable_id).ok_or_else(|| {
        ApiError::validation(
            "设备必须是稳定标识（/dev/disk/by-id/...），禁止 /dev/sdX",
            stable_id.clone(),
        )
    })?;
    let _level = WipeLevel::from_arg(&payload.level)
        .map_err(|error| ApiError::from_problem(Problem::new(error.code(), error.to_string())))?;
    let target = device.as_path();
    let digest = storage_wipe_digest(&target, &payload.level);
    verify_declared_digest(payload.operation_digest.as_deref(), &digest, &target)?;
    let ticket = require_ticket(payload.ticket.as_ref(), &headers, OperationKind::DiskWipe)?;

    // Core 层提示：先确认设备不属于任何已登记的池（Helper 仍会独立判定）。
    for pool in state.storage.list().await? {
        if pool.members.iter().any(|member| member.stable_id == target) {
            return Err(ApiError::conflict(
                "设备属于现有存储池",
                format!("{target} 是池 {}（{}）的成员", pool.name, pool.id),
            ));
        }
    }

    let task_payload = WipeTaskPayload {
        device: target.clone(),
        level: payload.level.clone(),
        authorization: TaskAuthorization {
            op: OperationKind::DiskWipe,
            target: target.clone(),
            operation_digest: digest.clone(),
        },
    };
    let task = Task::new(kind::DISK_WIPE, json!(task_payload))
        .with_target(target.clone())
        .with_owner(UserId::new(auth.session.user.id));
    enqueue_task(
        &state,
        &auth,
        task,
        ticket,
        "storage.disk.wipe",
        json!({ "device": target, "level": payload.level, "digest": digest }),
    )
    .await
}

/// `POST /api/v1/storage/devices/{stable_id}/partition`
///
/// 从零创建 GPT 分区表与单个 Linux 数据分区（整盘操作，高危）。
#[utoipa::path(
    post,
    path = "/api/v1/storage/devices/{stable_id}/partition",
    tag = "storage",
    params(("stable_id" = String, Path, description = "URL 编码的设备稳定标识")),
    request_body = crate::api::dto::StoragePartitionRequest,
    responses(
        (status = 202, description = "分区任务已入队", body = TaskAccepted),
        (status = 400, description = "设备标识不合法", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "需要 Administrator / 票据无效", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "设备属于现有存储池", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn partition_device(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(stable_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<crate::api::dto::StoragePartitionRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<TaskAccepted>), ApiError> {
    auth.require(Permission::StorageDestructive)?;
    let Json(payload) =
        payload.map_err(|rejection| ApiError::validation("请求体不合法", rejection.body_text()))?;
    let device = StorageDeviceId::from_path(&stable_id).ok_or_else(|| {
        ApiError::validation(
            "设备必须是稳定标识（/dev/disk/by-id/...），禁止 /dev/sdX",
            stable_id.clone(),
        )
    })?;

    let target = device.as_path();
    let digest = ovonas_common::rpc::storage_partition_digest(&target);
    verify_declared_digest(payload.operation_digest.as_deref(), &digest, &target)?;
    let ticket = require_ticket(
        payload.ticket.as_ref(),
        &headers,
        OperationKind::StorageDiskPartition,
    )?;
    for pool in state.storage.list().await? {
        if pool.members.iter().any(|member| {
            member.stable_id == target || member.stable_id.starts_with(&format!("{target}-part"))
        }) {
            return Err(ApiError::conflict(
                "设备属于现有存储池",
                format!("{target} 是池 {}（{}）的成员", pool.name, pool.id),
            ));
        }
    }

    let task_payload = crate::storage::PartitionTaskPayload {
        device: target.clone(),
        authorization: TaskAuthorization {
            op: OperationKind::StorageDiskPartition,
            target: target.clone(),
            operation_digest: digest.clone(),
        },
    };
    let task = Task::new(kind::DISK_PARTITION, json!(task_payload))
        .with_target(target.clone())
        .with_owner(UserId::new(auth.session.user.id));
    enqueue_task(
        &state,
        &auth,
        task,
        ticket,
        "storage.disk.partition",
        json!({ "device": target, "digest": digest }),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn headers_with_ticket(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(TICKET_HEADER, HeaderValue::from_str(value).expect("header"));
        headers
    }

    #[test]
    fn ticket_prefers_the_request_body_and_falls_back_to_the_header() {
        // 体里有：只取体（CLI 会把同一个票据同时放进体和头，不能消费两次）。
        let body = SecretString::new("body-ticket");
        let headers = headers_with_ticket("header-ticket");
        assert_eq!(
            resolve_ticket(Some(&body), &headers).as_deref(),
            Some("body-ticket")
        );

        // 体里没有：回退到请求头（CLI 的 mount/unmount/destroy 用空体）。
        assert_eq!(
            resolve_ticket(None, &headers).as_deref(),
            Some("header-ticket")
        );

        // 体里是空字符串：仍然回退到头。
        let empty = SecretString::new("   ");
        assert_eq!(
            resolve_ticket(Some(&empty), &headers).as_deref(),
            Some("header-ticket")
        );

        // 两者都没有。
        assert!(resolve_ticket(None, &HeaderMap::new()).is_none());
    }

    #[test]
    fn missing_ticket_maps_to_reauth_required() {
        let error = require_ticket(None, &HeaderMap::new(), OperationKind::Mount)
            .expect_err("必须要求票据");
        assert_eq!(error.problem().code, codes::REAUTH_REQUIRED);
        assert_eq!(error.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn declared_digest_must_match() {
        assert!(verify_declared_digest(None, "abc", "pool/x").is_ok());
        assert!(verify_declared_digest(Some("  "), "abc", "pool/x").is_ok());
        assert!(verify_declared_digest(Some("abc"), "abc", "pool/x").is_ok());
        let error = verify_declared_digest(Some("zzz"), "abc", "pool/x").expect_err("不一致");
        assert_eq!(error.problem().code, codes::RPC_TARGET_MISMATCH);
    }

    #[test]
    fn capacity_is_only_reported_for_mounted_pools() {
        // 未挂载：即使路径存在（例如宿主上的空目录）也不能读 statvfs。
        let mut record = crate::storage::PoolRecord {
            id: PoolId::new(),
            name: "tank".to_owned(),
            filesystem: ovonas_storage::filesystem::FilesystemKind::Ext4,
            fs_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
            mount_path: "/".to_owned(),
            data_profile: None,
            metadata_profile: None,
            status: PoolStatus::Unmounted,
            origin: ovonas_storage::pool::PoolOrigin::Created,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            members: vec![crate::storage::PoolMember {
                stable_id: "/dev/disk/by-id/ata-A".to_owned(),
                stable_id_kind: "by_id".to_owned(),
                role: "data".to_owned(),
            }],
        };
        let view = pool_view(&record);
        assert_eq!(view.capacity.total_bytes, 0);
        assert!(!view.mounted);

        // 已挂载且路径可读时才填容量（这里只断言不会 panic / 不会少于 0）。
        record.status = PoolStatus::Online;
        record.mount_path = "/".to_owned();
        let view = pool_view(&record);
        assert!(view.mounted);
        assert!(view.capacity.free_bytes <= view.capacity.total_bytes);
    }
}
