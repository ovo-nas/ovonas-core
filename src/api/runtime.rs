//! `/api/v1/runtime`：用户态 Podman 容器运行时与容器管理（§7.2 / §7.3）。
//!
//! Core 不直接调用 Podman：只读探测与生命周期操作全部经 Helper，并以当前登录
//! 用户映射的宿主机 Linux 账号执行（rootless）。变更操作需要 `AppManage` 权限与
//! 绑定容器 ID/动作的一次性票据（`X-Ovonas-Ticket`）。

use std::time::Duration;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use ovonas_common::auth::Permission;
use ovonas_common::error::{Problem, codes};
use ovonas_common::rpc::{
    ContainerAction, ContainerList, ContainerLogs, GetRuntimeStatusParams, ImageRemoveOutcome,
    OperationKind, Request, RpcRequest, RpcResult, RuntimeActionOutcome,
    RuntimeContainerActionParams, RuntimeContainerLogsParams, RuntimeImageList,
    RuntimeImageRemoveParams, RuntimeListContainersParams, RuntimeListImagesParams, RuntimeStatus,
    TicketToken, TicketUse, container_action_digest, container_action_target, image_remove_digest,
    image_remove_target, is_valid_container_id, is_valid_image_id,
};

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
