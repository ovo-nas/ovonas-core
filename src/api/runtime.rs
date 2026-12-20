//! `/api/v1/runtime`：用户态 Podman 容器运行时与容器管理（§7.2 / §7.3）。
//!
//! Core 不直接调用 Podman：只读探测与生命周期操作全部经 Helper，并以当前登录
//! 用户映射的宿主机 Linux 账号执行（rootless）。变更操作需要 `AppManage` 权限与
//! 绑定容器 ID/动作的一次性票据（`X-Ovonas-Ticket`）。

use std::time::Duration;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use ovonas_common::auth::Permission;
use ovonas_common::error::{Problem, codes};
use ovonas_common::rpc::{
    ComposeAction, ComposeOutcome, ComposeProjectList, ContainerAction, ContainerList,
    ContainerLogs, GetRuntimeStatusParams, ImagePullOutcome, ImageRemoveOutcome, NetworkAction,
    NetworkOutcome, OperationKind, ProxySettingsInput, Request, RpcRequest, RpcResult,
    RuntimeActionOutcome, RuntimeComposeActionParams, RuntimeComposeListParams,
    RuntimeContainerActionParams, RuntimeContainerCreateParams, RuntimeContainerCreated,
    RuntimeContainerLogsParams, RuntimeImageList, RuntimeImagePullParams, RuntimeImageRemoveParams,
    RuntimeListContainersParams, RuntimeListImagesParams, RuntimeNetworkActionParams,
    RuntimeNetworkList, RuntimeNetworkListParams, RuntimePreferences, RuntimePreferencesGetParams,
    RuntimePreferencesSetMirrorsParams, RuntimePreferencesSetProxyParams,
    RuntimePreferencesSetServiceParams, RuntimePreferencesSetStorageParams, RuntimeStatus,
    TicketToken, TicketUse, compose_action_digest, container_action_digest,
    container_action_target, container_create_digest, image_pull_digest, image_remove_digest,
    image_remove_target, is_valid_container_id, is_valid_image_id, network_action_digest,
    runtime_settings_digest, runtime_storage_digest,
};
use ovonas_storage::pool::PoolStatus;
use serde::Deserialize;

use crate::api::auth::AuthUser;
use crate::app::AppState;
use crate::error::ApiError;

/// `GET /api/v1/runtime`
pub async fn get_runtime(
    auth: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<RuntimeStatus>, ApiError> {
    auth.require(Permission::SystemView)?;
    match state
        .helper
        .call(&Request::new(RpcRequest::GetRuntimeStatus(
            GetRuntimeStatusParams {
                user_id: auth.session.user.id,
            },
        )))
        .await
    {
        Ok(RpcResult::RuntimeStatus(status)) => Ok(Json(status)),
        Ok(other) => Err(ApiError::internal(format!(
            "Helper 返回了非运行时结果：{other:?}"
        ))),
        Err(ovonas_rpc::ClientError::Denied(problem)) => Err(ApiError::from_problem(problem)),
        Err(error) => Err(ApiError::unavailable(error.to_string())),
    }
}

/// `GET /api/v1/runtime/containers`
pub async fn list_containers(
    auth: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<ContainerList>, ApiError> {
    auth.require(Permission::SystemView)?;
    match state
        .helper
        .call(&Request::new(RpcRequest::RuntimeListContainers(
            RuntimeListContainersParams {
                user_id: auth.session.user.id,
            },
        )))
        .await
    {
        Ok(RpcResult::RuntimeContainers(list)) => Ok(Json(list)),
        Ok(other) => Err(ApiError::internal(format!(
            "Helper 返回了非容器列表结果：{other:?}"
        ))),
        Err(ovonas_rpc::ClientError::Denied(problem)) => Err(ApiError::from_problem(problem)),
        Err(error) => Err(ApiError::unavailable(error.to_string())),
    }
}

/// `GET /api/v1/runtime/containers/{id}/logs`
pub async fn container_logs(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<ContainerLogs>, ApiError> {
    auth.require(Permission::AppManage)?;
    validate_container_id(&id)?;
    match state
        .helper
        .call(&Request::new(RpcRequest::RuntimeContainerLogs(
            RuntimeContainerLogsParams {
                user_id: auth.session.user.id,
                container_id: id,
            },
        )))
        .await
    {
        Ok(RpcResult::RuntimeLogs(logs)) => Ok(Json(logs)),
        Ok(other) => Err(ApiError::internal(format!(
            "Helper 返回了非日志结果：{other:?}"
        ))),
        Err(ovonas_rpc::ClientError::Denied(problem)) => Err(ApiError::from_problem(problem)),
        Err(error) => Err(ApiError::unavailable(error.to_string())),
    }
}

/// `POST /api/v1/runtime/containers/{id}/start`
pub async fn start_container(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<RuntimeActionOutcome>, ApiError> {
    container_action(auth, state, id, headers, ContainerAction::Start).await
}

/// `POST /api/v1/runtime/containers/{id}/stop`
pub async fn stop_container(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<RuntimeActionOutcome>, ApiError> {
    container_action(auth, state, id, headers, ContainerAction::Stop).await
}

/// `POST /api/v1/runtime/containers/{id}/restart`
pub async fn restart_container(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<RuntimeActionOutcome>, ApiError> {
    container_action(auth, state, id, headers, ContainerAction::Restart).await
}

/// `POST /api/v1/runtime/containers/{id}/remove`
pub async fn remove_container(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<RuntimeActionOutcome>, ApiError> {
    container_action(auth, state, id, headers, ContainerAction::Remove).await
}

async fn container_action(
    auth: AuthUser,
    state: AppState,
    id: String,
    headers: HeaderMap,
    action: ContainerAction,
) -> Result<Json<RuntimeActionOutcome>, ApiError> {
    auth.require(Permission::AppManage)?;
    validate_container_id(&id)?;
    let raw = headers
        .get("x-ovonas-ticket")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            ApiError::from_problem(
                Problem::new(codes::REAUTH_REQUIRED, "缺少二次认证票据").with_detail(format!(
                    "先调用 POST /api/v1/auth/reauth（op={}）",
                    action.operation_kind().as_str()
                )),
            )
        })?;
    let target = container_action_target(&id);
    let digest = container_action_digest(action, &id);
    let ticket = TicketUse {
        token: TicketToken::new(raw.to_owned()),
        op: action.operation_kind(),
        target,
        operation_digest: digest,
    };
    // 停止/重启容器有 10 秒优雅退出时间，必须覆盖 Helper 默认 10 秒 RPC 超时。
    let action_timeout = Duration::from_secs(75);
    match state
        .helper
        .call_with_timeout(
            &Request::new(RpcRequest::RuntimeContainerAction(
                RuntimeContainerActionParams {
                    user_id: auth.session.user.id,
                    container_id: id,
                    action,
                    ticket,
                },
            )),
            action_timeout,
        )
        .await
    {
        Ok(RpcResult::RuntimeAction(outcome)) => Ok(Json(outcome)),
        Ok(other) => Err(ApiError::internal(format!(
            "Helper 返回了非容器操作结果：{other:?}"
        ))),
        Err(ovonas_rpc::ClientError::Denied(problem)) => Err(ApiError::from_problem(problem)),
        Err(error) => Err(ApiError::unavailable(error.to_string())),
    }
}

fn validate_container_id(id: &str) -> Result<(), ApiError> {
    if is_valid_container_id(id) {
        Ok(())
    } else {
        Err(ApiError::validation(
            "容器 ID 必须是完整的 64 位十六进制",
            id,
        ))
    }
}

/// `GET /api/v1/runtime/images`
pub async fn list_images(
    auth: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<RuntimeImageList>, ApiError> {
    auth.require(Permission::SystemView)?;
    match state
        .helper
        .call(&Request::new(RpcRequest::RuntimeListImages(
            RuntimeListImagesParams {
                user_id: auth.session.user.id,
            },
        )))
        .await
    {
        Ok(RpcResult::RuntimeImages(list)) => Ok(Json(list)),
        Ok(other) => Err(ApiError::internal(format!(
            "Helper 返回了非镜像列表结果：{other:?}"
        ))),
        Err(ovonas_rpc::ClientError::Denied(problem)) => Err(ApiError::from_problem(problem)),
        Err(error) => Err(ApiError::unavailable(error.to_string())),
    }
}

/// `POST /api/v1/runtime/images/{id}/remove`
pub async fn remove_image(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<ImageRemoveOutcome>, ApiError> {
    auth.require(Permission::AppManage)?;
    if !is_valid_image_id(&id) {
        return Err(ApiError::validation(
            "镜像 ID 必须是完整的 64 位十六进制",
            id,
        ));
    }
    let raw = headers
        .get("x-ovonas-ticket")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            ApiError::from_problem(
                Problem::new(codes::REAUTH_REQUIRED, "缺少二次认证票据").with_detail(format!(
                    "先调用 POST /api/v1/auth/reauth（op={}）",
                    OperationKind::ImageRemove.as_str()
                )),
            )
        })?;
    let ticket = TicketUse {
        token: TicketToken::new(raw.to_owned()),
        op: OperationKind::ImageRemove,
        target: image_remove_target(&id),
        operation_digest: image_remove_digest(&id),
    };
    match state
        .helper
        .call_with_timeout(
            &Request::new(RpcRequest::RuntimeImageRemove(RuntimeImageRemoveParams {
                user_id: auth.session.user.id,
                image_id: id,
                ticket,
            })),
            Duration::from_secs(75),
        )
        .await
    {
        Ok(RpcResult::RuntimeImageAction(outcome)) => Ok(Json(outcome)),
        Ok(other) => Err(ApiError::internal(format!(
            "Helper 返回了非镜像操作结果：{other:?}"
        ))),
        Err(ovonas_rpc::ClientError::Denied(problem)) => Err(ApiError::from_problem(problem)),
        Err(error) => Err(ApiError::unavailable(error.to_string())),
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateContainerBody {
    pub name: String,
    pub image: String,
    #[serde(default)]
    pub ports: Vec<String>,
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default)]
    pub volumes: Vec<String>,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default = "default_restart")]
    pub restart: String,
    #[serde(default)]
    pub autostart: bool,
}

fn default_restart() -> String {
    "no".to_owned()
}

#[derive(Debug, Deserialize)]
pub struct PullImageBody {
    pub image: String,
}

#[derive(Debug, Deserialize, Default)]
pub struct ComposeBody {
    #[serde(default)]
    pub compose: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct NetworkBody {
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct MirrorsBody {
    #[serde(default)]
    pub mirrors: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct ProxyBody {
    pub proxy: ProxySettingsInput,
}

#[derive(Debug, Deserialize)]
pub struct ServiceBody {
    pub service_enabled: bool,
    #[serde(default)]
    pub auto_start: bool,
}

#[derive(Debug, Deserialize, Default)]
pub struct RegistryQuery {
    #[serde(default)]
    pub q: String,
    #[serde(default)]
    pub page: Option<u32>,
    #[serde(default)]
    pub page_size: Option<u32>,
}

fn header_ticket(
    headers: &HeaderMap,
    op: OperationKind,
    target: &str,
    digest: String,
) -> Result<TicketUse, ApiError> {
    let raw = headers
        .get("x-ovonas-ticket")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            ApiError::from_problem(
                Problem::new(codes::REAUTH_REQUIRED, "缺少二次认证票据").with_detail(format!(
                    "先调用 POST /api/v1/auth/reauth（op={}）",
                    op.as_str()
                )),
            )
        })?;
    Ok(TicketUse {
        token: TicketToken::new(raw.to_owned()),
        op,
        target: target.to_owned(),
        operation_digest: digest,
    })
}

fn map_rpc<T>(
    result: Result<RpcResult, ovonas_rpc::ClientError>,
    expected: impl FnOnce(RpcResult) -> Option<T>,
    kind: &str,
) -> Result<T, ApiError> {
    match result {
        Ok(value) => expected(value)
            .ok_or_else(|| ApiError::internal(format!("Helper 返回了非 {kind} 结果"))),
        Err(ovonas_rpc::ClientError::Denied(problem)) => Err(ApiError::from_problem(problem)),
        Err(error) => Err(ApiError::unavailable(error.to_string())),
    }
}

/// `POST /api/v1/runtime/containers`：创建并启动容器。
pub async fn create_container(
    auth: AuthUser,
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CreateContainerBody>,
) -> Result<Json<RuntimeContainerCreated>, ApiError> {
    auth.require(Permission::AppManage)?;
    let digest = container_create_digest(
        &body.name,
        &body.image,
        &body.ports,
        &body.env,
        &body.volumes,
        &body.command,
        &body.restart,
        body.autostart,
    );
    let ticket = header_ticket(&headers, OperationKind::ContainerCreate, &body.name, digest)?;
    let result = state
        .helper
        .call_with_timeout(
            &Request::new(RpcRequest::RuntimeContainerCreate(
                RuntimeContainerCreateParams {
                    user_id: auth.session.user.id,
                    ticket,
                    name: body.name,
                    image: body.image,
                    ports: body.ports,
                    env: body.env,
                    volumes: body.volumes,
                    command: body.command,
                    restart: body.restart,
                    autostart: body.autostart,
                },
            )),
            Duration::from_secs(900),
        )
        .await;
    map_rpc(
        result,
        |value| match value {
            RpcResult::RuntimeContainerCreated(created) => Some(created),
            _ => None,
        },
        "容器创建",
    )
    .map(Json)
}

/// `POST /api/v1/runtime/images/pull`：拉取镜像。
pub async fn pull_image(
    auth: AuthUser,
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<PullImageBody>,
) -> Result<Json<ImagePullOutcome>, ApiError> {
    auth.require(Permission::AppManage)?;
    let ticket = header_ticket(
        &headers,
        OperationKind::ImagePull,
        &body.image,
        image_pull_digest(&body.image),
    )?;
    let result = state
        .helper
        .call_with_timeout(
            &Request::new(RpcRequest::RuntimeImagePull(RuntimeImagePullParams {
                user_id: auth.session.user.id,
                ticket,
                image: body.image,
            })),
            Duration::from_secs(900),
        )
        .await;
    map_rpc(
        result,
        |value| match value {
            RpcResult::RuntimeImagePulled(outcome) => Some(outcome),
            _ => None,
        },
        "镜像拉取",
    )
    .map(Json)
}

/// `GET /api/v1/runtime/compose`：Compose 项目列表。
pub async fn list_compose(
    auth: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<ComposeProjectList>, ApiError> {
    auth.require(Permission::SystemView)?;
    let result = state
        .helper
        .call_with_timeout(
            &Request::new(RpcRequest::RuntimeComposeList(RuntimeComposeListParams {
                user_id: auth.session.user.id,
            })),
            Duration::from_secs(60),
        )
        .await;
    map_rpc(
        result,
        |value| match value {
            RpcResult::RuntimeComposeProjects(list) => Some(list),
            _ => None,
        },
        "Compose 项目",
    )
    .map(Json)
}

/// `POST /api/v1/runtime/compose/{project}/{action}`
pub async fn compose_action(
    auth: AuthUser,
    State(state): State<AppState>,
    Path((project, action)): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<ComposeBody>,
) -> Result<Json<ComposeOutcome>, ApiError> {
    auth.require(Permission::AppManage)?;
    let action = ComposeAction::parse(&action).ok_or_else(|| {
        ApiError::validation("不支持的 Compose 动作", "up/start/stop/restart/down/remove")
    })?;
    let digest = compose_action_digest(action, &project);
    let ticket = header_ticket(&headers, OperationKind::ComposeManage, &project, digest)?;
    let result = state
        .helper
        .call_with_timeout(
            &Request::new(RpcRequest::RuntimeComposeAction(
                RuntimeComposeActionParams {
                    user_id: auth.session.user.id,
                    project,
                    action,
                    compose: body.compose,
                    ticket,
                },
            )),
            Duration::from_secs(900),
        )
        .await;
    map_rpc(
        result,
        |value| match value {
            RpcResult::RuntimeComposeAction(outcome) => Some(outcome),
            _ => None,
        },
        "Compose 操作",
    )
    .map(Json)
}

/// `GET /api/v1/runtime/networks`
pub async fn list_networks(
    auth: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<RuntimeNetworkList>, ApiError> {
    auth.require(Permission::SystemView)?;
    let result = state
        .helper
        .call(&Request::new(RpcRequest::RuntimeNetworkList(
            RuntimeNetworkListParams {
                user_id: auth.session.user.id,
            },
        )))
        .await;
    map_rpc(
        result,
        |value| match value {
            RpcResult::RuntimeNetworks(list) => Some(list),
            _ => None,
        },
        "网络列表",
    )
    .map(Json)
}

/// `POST /api/v1/runtime/networks`
pub async fn create_network(
    auth: AuthUser,
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<NetworkBody>,
) -> Result<Json<NetworkOutcome>, ApiError> {
    auth.require(Permission::AppManage)?;
    let digest = network_action_digest(NetworkAction::Create, &body.name);
    let ticket = header_ticket(&headers, OperationKind::NetworkManage, &body.name, digest)?;
    let result = state
        .helper
        .call(&Request::new(RpcRequest::RuntimeNetworkAction(
            RuntimeNetworkActionParams {
                user_id: auth.session.user.id,
                action: NetworkAction::Create,
                name: body.name,
                ticket,
            },
        )))
        .await;
    map_rpc(
        result,
        |value| match value {
            RpcResult::RuntimeNetworkAction(outcome) => Some(outcome),
            _ => None,
        },
        "网络创建",
    )
    .map(Json)
}

/// `DELETE /api/v1/runtime/networks/{name}`
pub async fn remove_network(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Result<Json<NetworkOutcome>, ApiError> {
    auth.require(Permission::AppManage)?;
    let digest = network_action_digest(NetworkAction::Remove, &name);
    let ticket = header_ticket(&headers, OperationKind::NetworkManage, &name, digest)?;
    let result = state
        .helper
        .call(&Request::new(RpcRequest::RuntimeNetworkAction(
            RuntimeNetworkActionParams {
                user_id: auth.session.user.id,
                action: NetworkAction::Remove,
                name,
                ticket,
            },
        )))
        .await;
    map_rpc(
        result,
        |value| match value {
            RpcResult::RuntimeNetworkAction(outcome) => Some(outcome),
            _ => None,
        },
        "网络删除",
    )
    .map(Json)
}

/// `GET /api/v1/runtime/preferences`
pub async fn get_preferences(
    auth: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<RuntimePreferences>, ApiError> {
    auth.require(Permission::SystemView)?;
    let result = state
        .helper
        .call(&Request::new(RpcRequest::RuntimePreferencesGet(
            RuntimePreferencesGetParams {
                user_id: auth.session.user.id,
            },
        )))
        .await;
    map_rpc(
        result,
        |value| match value {
            RpcResult::RuntimePreferences(prefs) => Some(prefs),
            _ => None,
        },
        "运行时偏好",
    )
    .map(Json)
}

/// `PUT /api/v1/runtime/preferences/mirrors`
pub async fn set_mirrors(
    auth: AuthUser,
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<MirrorsBody>,
) -> Result<Json<RuntimePreferences>, ApiError> {
    auth.require(Permission::AppManage)?;
    let ticket = header_ticket(
        &headers,
        OperationKind::RuntimeSettings,
        "runtime/preferences",
        runtime_settings_digest("mirrors"),
    )?;
    let result = state
        .helper
        .call(&Request::new(RpcRequest::RuntimePreferencesSetMirrors(
            RuntimePreferencesSetMirrorsParams {
                user_id: auth.session.user.id,
                mirrors: body.mirrors,
                ticket,
            },
        )))
        .await;
    map_rpc(
        result,
        |value| match value {
            RpcResult::RuntimePreferences(prefs) => Some(prefs),
            _ => None,
        },
        "加速源设置",
    )
    .map(Json)
}

/// `PUT /api/v1/runtime/preferences/proxy`
pub async fn set_proxy(
    auth: AuthUser,
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ProxyBody>,
) -> Result<Json<RuntimePreferences>, ApiError> {
    auth.require(Permission::AppManage)?;
    let ticket = header_ticket(
        &headers,
        OperationKind::RuntimeSettings,
        "runtime/preferences",
        runtime_settings_digest("proxy"),
    )?;
    let result = state
        .helper
        .call(&Request::new(RpcRequest::RuntimePreferencesSetProxy(
            RuntimePreferencesSetProxyParams {
                user_id: auth.session.user.id,
                proxy: body.proxy,
                ticket,
            },
        )))
        .await;
    map_rpc(
        result,
        |value| match value {
            RpcResult::RuntimePreferences(prefs) => Some(prefs),
            _ => None,
        },
        "代理设置",
    )
    .map(Json)
}

/// `PUT /api/v1/runtime/preferences/service`
pub async fn set_service(
    auth: AuthUser,
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ServiceBody>,
) -> Result<Json<RuntimePreferences>, ApiError> {
    auth.require(Permission::AppManage)?;
    let ticket = header_ticket(
        &headers,
        OperationKind::RuntimeSettings,
        "runtime/preferences",
        runtime_settings_digest("service"),
    )?;
    let result = state
        .helper
        .call_with_timeout(
            &Request::new(RpcRequest::RuntimePreferencesSetService(
                RuntimePreferencesSetServiceParams {
                    user_id: auth.session.user.id,
                    service_enabled: body.service_enabled,
                    auto_start: body.auto_start,
                    ticket,
                },
            )),
            Duration::from_secs(90),
        )
        .await;
    map_rpc(
        result,
        |value| match value {
            RpcResult::RuntimePreferences(prefs) => Some(prefs),
            _ => None,
        },
        "服务设置",
    )
    .map(Json)
}

#[derive(Debug, Deserialize)]
pub struct StorageBody {
    /// 目标存储池 UUID；`null` / 省略表示切回系统默认位置。
    #[serde(default)]
    storage_pool_id: Option<String>,
}

/// `PUT /api/v1/runtime/preferences/storage`
pub async fn set_storage(
    auth: AuthUser,
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<StorageBody>,
) -> Result<Json<RuntimePreferences>, ApiError> {
    auth.require(Permission::AppManage)?;
    let requested = body
        .storage_pool_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    let (pool_id, mount_path) = match requested {
        Some(raw) => {
            let pool = crate::api::storage::load_pool(&state, &raw).await?;
            if pool.status != PoolStatus::Online {
                return Err(ApiError::from_problem(
                    Problem::new(codes::CONFLICT, "存储池当前未挂载，无法作为运行时存储位置")
                        .with_detail(format!(
                            "{}（{}，状态 {}）",
                            pool.name,
                            pool.mount_path,
                            pool.status.as_str()
                        )),
                ));
            }
            (Some(pool.id.to_string()), Some(pool.mount_path))
        }
        None => (None, None),
    };
    let digest = runtime_storage_digest(pool_id.as_deref());
    let ticket = header_ticket(
        &headers,
        OperationKind::RuntimeSettings,
        "runtime/preferences",
        digest,
    )?;
    let result = state
        .helper
        .call_with_timeout(
            &Request::new(RpcRequest::RuntimePreferencesSetStorage(
                RuntimePreferencesSetStorageParams {
                    user_id: auth.session.user.id,
                    storage_pool_id: pool_id,
                    mount_path,
                    ticket,
                },
            )),
            Duration::from_secs(900),
        )
        .await;
    map_rpc(
        result,
        |value| match value {
            RpcResult::RuntimePreferences(prefs) => Some(prefs),
            _ => None,
        },
        "存储位置设置",
    )
    .map(Json)
}

/// `GET /api/v1/runtime/registry/search`
pub async fn registry_search(
    auth: AuthUser,
    State(state): State<AppState>,
    Query(query): Query<RegistryQuery>,
) -> Result<Json<crate::registry::RegistrySearchResult>, ApiError> {
    auth.require(Permission::SystemView)?;
    let page = query.page.unwrap_or(1);
    let page_size = query.page_size.unwrap_or(20);
    // 读取当前用户加速源以决定搜索提供方：1ms 加速源优先使用其公开搜索接口。
    let mirrors = match state
        .helper
        .call_with_timeout(
            &Request::new(RpcRequest::RuntimePreferencesGet(
                RuntimePreferencesGetParams {
                    user_id: auth.session.user.id,
                },
            )),
            Duration::from_secs(5),
        )
        .await
    {
        Ok(RpcResult::RuntimePreferences(prefs)) => prefs.mirrors,
        _ => Vec::new(),
    };
    if crate::registry::mirrors_prefer_1ms(&mirrors) {
        match crate::registry::search_1ms(&query.q, page, page_size).await {
            Ok(result) => return Ok(Json(result)),
            Err(problem) => tracing::warn!(
                code = %problem.code,
                detail = ?problem.detail,
                "1ms 镜像搜索失败，回退到 Docker Hub 搜索"
            ),
        }
    }
    match crate::registry::search(&query.q, page, page_size).await {
        Ok(result) => Ok(Json(result)),
        Err(primary) => {
            if !crate::registry::mirrors_prefer_1ms(&mirrors) {
                if let Ok(result) = crate::registry::search_1ms(&query.q, page, page_size).await {
                    return Ok(Json(result));
                }
            }
            Err(ApiError::from_problem(primary))
        }
    }
}

/// `POST /api/v1/runtime/install`
///
/// 本版本不自动安装宿主机软件包：只提示使用发行版包管理器安装 Podman。
pub async fn install_runtime(auth: AuthUser) -> Result<axum::http::StatusCode, ApiError> {
    auth.require(Permission::AppManage)?;
    Err(ApiError::from_problem(
        Problem::new(
            codes::RUNTIME_UNSUPPORTED,
            "当前版本不支持自动安装容器运行时",
        )
        .with_detail("请用发行版包管理器安装 podman、uidmap、crun 与 podman-compose，然后重试"),
    ))
}
