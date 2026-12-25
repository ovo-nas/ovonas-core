//! `/api/v1/audit/archive/*`：审计归档策略、历史与手动触发。
//!
//! 修改策略与手动触发都需要 `ConfigEdit`（当前角色模型下仅 Administrator）
//! 和 `audit.archive` 二次认证票据；归档文件固定在 Core 自己的数据库备份目录下，
//! 避免任意宿主机路径输入。

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use ovonas_common::audit::{AuditEvent, AuditOutcome, AuditSource};
use ovonas_common::auth::Permission;
use ovonas_common::error::{Problem, codes};
use ovonas_common::rpc::{
    ConsumeTicketParams, OperationKind, Request, RpcRequest, RpcResult, TicketToken,
    audit_archive_policy_digest, audit_archive_run_digest, audit_archive_target,
};
use ovonas_common::task::Task;
use serde::Deserialize;
use serde_json::json;

use crate::api::auth::AuthUser;
use crate::api::dto::TaskAccepted;
use crate::app::AppState;
use crate::audit_archive::{
    ArchiveList, ArchivePolicy, ArchivePolicyView, ArchiveTaskPayload, TASK_KIND, TASK_TARGET,
    archive_dir_from_backup, last_archive, list_archives as list_archive_records, policy_view,
    save_policy, validate_policy,
};
use crate::error::ApiError;

const TICKET_HEADER: &str = "x-ovonas-ticket";
const DIGEST_HEADER: &str = "x-ovonas-digest";

#[derive(Debug, Deserialize)]
pub struct UpdatesQuery {
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

/// `GET /api/v1/audit/archive/policy`
pub async fn get_policy(
    auth: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<ArchivePolicyView>, ApiError> {
    auth.require(Permission::AuditView)?;
    let dir = archive_dir_from_backup(&state.config.database.backup_dir);
    let view = policy_view(&state.db, &dir).await.map_err(ApiError::from)?;
    Ok(Json(view))
}

/// `GET /api/v1/audit/archive/archives`
pub async fn list_archives(
    auth: AuthUser,
    State(state): State<AppState>,
    Query(query): Query<UpdatesQuery>,
) -> Result<Json<ArchiveList>, ApiError> {
    auth.require(Permission::AuditView)?;
    let limit = query.limit.unwrap_or(50);
    let offset = query.offset.unwrap_or(0);
    if !(1..=200).contains(&limit) {
        return Err(ApiError::validation(
            "limit 超出范围",
            "允许 1–200；未提供时默认 50",
        ));
    }
    if offset < 0 {
        return Err(ApiError::validation(
            "offset 不能为负数",
            offset.to_string(),
        ));
    }
    let list = list_archive_records(&state.db, limit, offset)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(list))
}

fn default_size_threshold_mb() -> i64 {
    100
}

fn default_age_threshold_days() -> i64 {
    30
}

fn default_keep_archives() -> i64 {
    7
}

#[derive(Debug, Deserialize)]
pub struct UpdatePolicyBody {
    /// 全量替换：三个开关必须显式提供，避免漏字段静默关闭/开启策略。
    pub enabled: bool,
    pub by_size: bool,
    #[serde(default = "default_size_threshold_mb")]
    pub size_threshold_mb: i64,
    pub by_age: bool,
    #[serde(default = "default_age_threshold_days")]
    pub age_threshold_days: i64,
    #[serde(default = "default_keep_archives")]
    pub keep_archives: i64,
    #[serde(default)]
    pub ticket: Option<String>,
    #[serde(default)]
    pub operation_digest: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct RunArchiveBody {
    #[serde(default)]
    pub ticket: Option<String>,
    #[serde(default)]
    pub operation_digest: Option<String>,
}

fn declared_digest(body: Option<&str>, headers: &HeaderMap) -> Option<String> {
    body.map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            headers
                .get(DIGEST_HEADER)
                .and_then(|value| value.to_str().ok())
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
        })
}

fn resolve_ticket(body: Option<&str>, headers: &HeaderMap) -> Option<String> {
    body.map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            headers
                .get(TICKET_HEADER)
                .and_then(|value| value.to_str().ok())
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
        })
}

async fn authorize(
    state: &AppState,
    headers: &HeaderMap,
    body_ticket: Option<&str>,
    body_digest: Option<&str>,
    expected_digest: &str,
) -> Result<(), ApiError> {
    let target = audit_archive_target();
    if let Some(declared) = declared_digest(body_digest, headers)
        && declared != expected_digest
    {
        return Err(ApiError::from_problem(
            Problem::new(
                codes::RPC_TARGET_MISMATCH,
                "operation_digest 与当前操作不一致",
            )
            .with_detail(target),
        ));
    }
    let ticket = resolve_ticket(body_ticket, headers).ok_or_else(|| {
        ApiError::from_problem(
            Problem::new(codes::REAUTH_REQUIRED, "缺少二次认证票据").with_detail(format!(
                "先调用 POST /api/v1/auth/reauth（op={}）",
                OperationKind::AuditArchive.as_str()
            )),
        )
    })?;
    let params = ConsumeTicketParams {
        token: TicketToken::new(ticket),
        op: OperationKind::AuditArchive,
        target,
        operation_digest: expected_digest.to_owned(),
    };
    match state
        .helper
        .call(&Request::new(RpcRequest::ConsumeTicket(params)))
        .await?
    {
        RpcResult::TicketAccepted(_) => Ok(()),
        RpcResult::Denied(problem) => Err(ApiError::from_problem(problem)),
        other => {
            tracing::error!(
                got = %crate::api::rpc_result_kind(&other),
                "Helper 对 ConsumeTicket 返回了意外载荷"
            );
            Err(ApiError::internal("Helper 返回了意外的响应类型"))
        }
    }
}

/// `PUT /api/v1/audit/archive/policy`
pub async fn update_policy(
    auth: AuthUser,
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<UpdatePolicyBody>, JsonRejection>,
) -> Result<Json<ArchivePolicyView>, ApiError> {
    auth.require(Permission::ConfigEdit)?;
    let Json(body) =
        payload.map_err(|rejection| ApiError::validation("请求体不合法", rejection.body_text()))?;
    let policy = ArchivePolicy {
        enabled: body.enabled,
        by_size: body.by_size,
        size_threshold_mb: body.size_threshold_mb,
        by_age: body.by_age,
        age_threshold_days: body.age_threshold_days,
        keep_archives: body.keep_archives,
        updated_at: None,
    };
    validate_policy(&policy).map_err(ApiError::from)?;
    authorize(
        &state,
        &headers,
        body.ticket.as_deref(),
        body.operation_digest.as_deref(),
        &audit_archive_policy_digest(),
    )
    .await?;

    let saved = save_policy(&state.db, &policy)
        .await
        .map_err(ApiError::from)?;
    state
        .audit
        .record_lossy(
            &AuditEvent::new(AuditSource::Core, auth.actor(), "audit.archive.policy")
                .with_target(audit_archive_target())
                .with_outcome(AuditOutcome::Success)
                .with_detail(json!({
                    "enabled": saved.enabled,
                    "by_size": saved.by_size,
                    "size_threshold_mb": saved.size_threshold_mb,
                    "by_age": saved.by_age,
                    "age_threshold_days": saved.age_threshold_days,
                    "keep_archives": saved.keep_archives,
                })),
        )
        .await;
    let dir = archive_dir_from_backup(&state.config.database.backup_dir);
    let view = ArchivePolicyView {
        policy: saved,
        archive_dir: dir.display().to_string(),
        last_archive: last_archive(&state.db).await.map_err(ApiError::from)?,
    };
    Ok(Json(view))
}

/// `POST /api/v1/audit/archive/run`
pub async fn run_archive(
    auth: AuthUser,
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Option<Json<RunArchiveBody>>,
) -> Result<(StatusCode, Json<TaskAccepted>), ApiError> {
    auth.require(Permission::ConfigEdit)?;
    let body = payload.map(|Json(value)| value).unwrap_or_default();
    // 先检查同目标活跃任务，避免消费票据后才返回 target 冲突。
    if state
        .tasks
        .active_task_for_target(TASK_TARGET)
        .await?
        .is_some()
    {
        return Err(ApiError::conflict(
            "已有归档任务进行中",
            "等待当前归档任务结束后再重试；本次未消费重新认证票据",
        ));
    }
    authorize(
        &state,
        &headers,
        body.ticket.as_deref(),
        body.operation_digest.as_deref(),
        &audit_archive_run_digest(),
    )
    .await?;

    let payload = ArchiveTaskPayload::manual(chrono::Utc::now().to_rfc3339(), auth.actor());
    let task = Task::new(
        TASK_KIND,
        serde_json::to_value(payload)
            .map_err(|error| ApiError::internal(format!("归档任务序列化失败：{error}")))?,
    )
    .with_target(TASK_TARGET)
    .with_owner(ovonas_common::ids::UserId::new(auth.session.user.id));
    let created = state.tasks.enqueue(&task, None).await?;
    state
        .audit
        .record_lossy(
            &AuditEvent::new(AuditSource::Core, auth.actor(), "audit.archive.request")
                .with_target(audit_archive_target())
                .with_outcome(AuditOutcome::Success)
                .with_detail(json!({ "task_id": created.id.to_string() })),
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
