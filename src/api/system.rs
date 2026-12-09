//! `GET /api/v1/system/info`：经 Helper 读取宿主机信息。
//!
//! Core 自己不以任何特权身份读 `/proc`，所有系统信息都来自 Helper（§16 依赖规则）。

use axum::Json;
use axum::extract::State;
use ovonas_common::auth::Permission;
use ovonas_common::rpc::{GetSystemInfoParams, Request, RpcRequest, RpcResult};

use crate::api::auth::AuthUser;
use crate::api::dto::SystemInfoView;
use crate::app::AppState;
use crate::error::ApiError;

/// `GET /api/v1/system/info`
#[utoipa::path(
    get,
    path = "/api/v1/system/info",
    tag = "system",
    responses(
        (status = 200, description = "系统信息", body = SystemInfoView),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 503, description = "Helper 不可用", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn system_info(
    auth: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<SystemInfoView>, ApiError> {
    auth.require(Permission::SystemView)?;

    let request = Request::new(RpcRequest::GetSystemInfo(GetSystemInfoParams {}));
    match state.helper.call(&request).await? {
        RpcResult::SystemInfo(info) => Ok(Json(SystemInfoView::from(info))),
        RpcResult::Denied(problem) => Err(ApiError::from_problem(problem)),
        other => {
            tracing::error!(
                got = %crate::api::rpc_result_kind(&other),
                "Helper 对 GetSystemInfo 返回了意外载荷"
            );
            Err(ApiError::internal("Helper 返回了意外的响应类型"))
        }
    }
}

// ---------------------------------------------------------------------------
// P1：监控 / 网络 / 服务 / 依赖（全部经 Helper 只读采集）
// ---------------------------------------------------------------------------

fn unexpected(method: &str, result: &RpcResult) -> ApiError {
    tracing::error!(
        method,
        got = %crate::api::rpc_result_kind(result),
        "Helper 返回了意外载荷"
    );
    ApiError::internal("Helper 返回了意外的响应类型")
}

/// `GET /api/v1/system/metrics`
#[utoipa::path(
    get,
    path = "/api/v1/system/metrics",
    tag = "system",
    responses(
        (status = 200, description = "CPU / 内存 / Swap / 网络 / 磁盘指标快照", body = crate::api::dto::SystemMetricsView),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 503, description = "Helper 不可用", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn metrics(
    auth: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<crate::api::dto::SystemMetricsView>, ApiError> {
    auth.require(Permission::SystemView)?;

    let request = Request::new(RpcRequest::GetSystemMetrics(
        ovonas_common::rpc::GetSystemMetricsParams {
            sample_millis: None,
        },
    ));
    match state.helper.call(&request).await? {
        RpcResult::SystemMetrics(metrics) => Ok(Json(metrics.into())),
        RpcResult::Denied(problem) => Err(ApiError::from_problem(problem)),
        other => Err(unexpected("get_system_metrics", &other)),
    }
}

/// `GET /api/v1/network`
#[utoipa::path(
    get,
    path = "/api/v1/network",
    tag = "system",
    responses(
        (status = 200, description = "接口、地址、默认网关与 DNS（只读）", body = crate::api::dto::NetworkInfoView),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 503, description = "Helper 不可用", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn network(
    auth: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<crate::api::dto::NetworkInfoView>, ApiError> {
    auth.require(Permission::SystemView)?;

    let request = Request::new(RpcRequest::GetNetworkInfo(
        ovonas_common::rpc::GetNetworkInfoParams {},
    ));
    match state.helper.call(&request).await? {
        RpcResult::NetworkInfo(info) => Ok(Json(info.into())),
        RpcResult::Denied(problem) => Err(ApiError::from_problem(problem)),
        other => Err(unexpected("get_network_info", &other)),
    }
}

/// `GET /api/v1/services`
#[utoipa::path(
    get,
    path = "/api/v1/services",
    tag = "system",
    responses(
        (status = 200, description = "白名单内 systemd 单元状态（只读）", body = crate::api::dto::ServiceStatusListView),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 503, description = "Helper 不可用", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn services(
    auth: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<crate::api::dto::ServiceStatusListView>, ApiError> {
    auth.require(Permission::SystemView)?;

    let request = Request::new(RpcRequest::GetServiceStatus(
        ovonas_common::rpc::GetServiceStatusParams { units: None },
    ));
    match state.helper.call(&request).await? {
        RpcResult::ServiceStatus(list) => Ok(Json(list.into())),
        RpcResult::Denied(problem) => Err(ApiError::from_problem(problem)),
        other => Err(unexpected("get_service_status", &other)),
    }
}

/// `GET /api/v1/dependencies`
#[utoipa::path(
    get,
    path = "/api/v1/dependencies",
    tag = "system",
    responses(
        (status = 200, description = "能力探测结果、缺失项与发行版安装提示（不执行安装）", body = crate::api::dto::DependencyReportView),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 503, description = "Helper 不可用", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn dependencies(
    auth: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<crate::api::dto::DependencyReportView>, ApiError> {
    auth.require(Permission::SystemView)?;

    let request = Request::new(RpcRequest::CheckDependencies(
        ovonas_common::rpc::CheckDependenciesParams {},
    ));
    match state.helper.call(&request).await? {
        RpcResult::Dependencies(report) => Ok(Json(report.into())),
        RpcResult::Denied(problem) => Err(ApiError::from_problem(problem)),
        other => Err(unexpected("check_dependencies", &other)),
    }
}
