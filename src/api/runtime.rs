//! `/api/v1/runtime`：容器运行时探测与容器列表（§7.2 / §7.3）。
//!
//! Core 不直接调用 Docker；只读探测由 Helper 执行，Core 负责权限与返回。

use axum::Json;
use axum::extract::State;
use ovonas_common::auth::Permission;
use ovonas_common::error::{Problem, codes};
use ovonas_common::rpc::{
    ContainerList, GetRuntimeStatusParams, Request, RpcRequest, RpcResult,
    RuntimeListContainersParams, RuntimeStatus,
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
            GetRuntimeStatusParams {},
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
            RuntimeListContainersParams {},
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

/// `POST /api/v1/runtime/install`
///
/// P4 的安装需要按发行版调用包管理器，当前版本明确拒绝，避免 Core 偷偷接管宿主机。
pub async fn install_runtime(auth: AuthUser) -> Result<StatusCode, ApiError> {
    auth.require(Permission::AppManage)?;
    Err(ApiError::from_problem(
        Problem::new(
            codes::RUNTIME_UNSUPPORTED,
            "当前版本不支持自动安装容器运行时",
        )
        .with_detail("请用发行版包管理器安装 Docker Engine 与 Compose Plugin，然后重启 Core"),
    ))
}

use axum::http::StatusCode;
