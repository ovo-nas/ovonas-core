//! `/api/v1/network`：网络信息读取与 commit-confirm 配置。
//!
//! 读取需要 `SystemView`；写入/确认/回滚需要 `NetworkManage`（仅 Administrator）
//! 和绑定完整配置摘要的 `network.manage` 一次性票据。Helper 负责生成
//! systemd-networkd/resolved/sysctl 配置并在 120 秒未确认时自动回滚。

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::HeaderMap;
use ovonas_common::audit::{AuditEvent, AuditOutcome, AuditSource};
use ovonas_common::auth::Permission;
use ovonas_common::error::{Problem, codes};
use ovonas_common::rpc::{
    GetNetworkInfoParams, NETWORK_CONFIG_TARGET, NetworkConfig, NetworkConfigureParams,
    NetworkConfirmParams, NetworkRollbackParams, OperationKind, Request, RpcRequest, RpcResult,
    TicketToken, TicketUse, network_config_digest,
};
use serde::Deserialize;
use utoipa::ToSchema;

use crate::api::auth::AuthUser;
use crate::api::dto::{
    NetworkConfigView, NetworkConfigureResultView, NetworkConfirmResultView, NetworkInfoView,
    NetworkRollbackResultView,
};
use crate::app::AppState;
use crate::error::ApiError;

/// `GET /api/v1/network`
#[utoipa::path(
    get,
    path = "/api/v1/network",
    tag = "system",
    responses(
        (status = 200, description = "接口状态/速率/MTU、地址、网关、DNS、加密与可编辑配置", body = NetworkInfoView),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 503, description = "Helper 不可用", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn get_network(
    auth: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<NetworkInfoView>, ApiError> {
    auth.require(Permission::SystemView)?;
    let request = Request::new(RpcRequest::GetNetworkInfo(GetNetworkInfoParams {}));
    match state.helper.call(&request).await? {
        RpcResult::NetworkInfo(info) => Ok(Json((*info).into())),
        RpcResult::Denied(problem) => Err(ApiError::from_problem(problem)),
        other => Err(ApiError::internal(format!(
            "Helper 返回了非网络信息结果：{:?}",
            crate::api::rpc_result_kind(&other)
        ))),
    }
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

/// `PUT /api/v1/network/config`
#[utoipa::path(
    put,
    path = "/api/v1/network/config",
    tag = "system",
    request_body = NetworkConfigView,
    responses(
        (status = 200, description = "已应用，需在 expires_at 前确认，否则自动回滚", body = NetworkConfigureResultView),
        (status = 400, description = "配置校验失败", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 401, description = "缺少或无效的二次认证票据", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "需要 Administrator/NetworkManage", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "已有待确认的网络变更", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 500, description = "应用失败（已自动回滚）", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn configure_network(
    auth: AuthUser,
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<NetworkConfigView>, JsonRejection>,
) -> Result<Json<NetworkConfigureResultView>, ApiError> {
    auth.require(Permission::NetworkManage)?;
    let Json(view) =
        payload.map_err(|rejection| ApiError::validation("请求体不合法", rejection.body_text()))?;
    let config: NetworkConfig = view.into();
    let digest = network_config_digest(&config);
    let ticket = header_ticket(
        &headers,
        OperationKind::NetworkManage,
        NETWORK_CONFIG_TARGET,
        digest,
    )?;
    let result = state
        .helper
        .call(&Request::new(RpcRequest::NetworkConfigure(
            NetworkConfigureParams { config, ticket },
        )))
        .await;
    match result {
        Ok(RpcResult::NetworkConfigured(result)) => {
            state
                .audit
                .record_lossy(
                    &AuditEvent::new(AuditSource::Core, auth.actor(), "network.configure")
                        .with_target(NETWORK_CONFIG_TARGET)
                        .with_outcome(AuditOutcome::Success)
                        .with_detail(serde_json::json!({
                            "change_id": result.change_id,
                            "expires_at": result.expires_at,
                            "changed_interfaces": result.changed_interfaces,
                        })),
                )
                .await;
            Ok(Json(result.into()))
        }
        Ok(RpcResult::Denied(problem)) => {
            audit_denied(&state, &auth, "network.configure", &problem).await;
            Err(ApiError::from_problem(problem))
        }
        Ok(other) => Err(ApiError::internal(format!(
            "Helper 返回了非网络配置结果：{:?}",
            crate::api::rpc_result_kind(&other)
        ))),
        Err(ovonas_rpc::ClientError::Denied(problem)) => {
            audit_denied(&state, &auth, "network.configure", &problem).await;
            Err(ApiError::from_problem(problem))
        }
        Err(error) => Err(ApiError::unavailable(error.to_string())),
    }
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct ConfirmBody {
    pub change_id: String,
}

#[derive(Debug, Default, Deserialize, ToSchema)]
pub struct RollbackBody {
    #[serde(default)]
    pub change_id: Option<String>,
}

/// `POST /api/v1/network/confirm`
#[utoipa::path(
    post,
    path = "/api/v1/network/confirm",
    tag = "system",
    request_body = ConfirmBody,
    responses(
        (status = 200, description = "已确认并保留新配置", body = NetworkConfirmResultView),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "需要 Administrator", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "变更已超时回滚或不存在", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn confirm_network(
    auth: AuthUser,
    State(state): State<AppState>,
    payload: Result<Json<ConfirmBody>, JsonRejection>,
) -> Result<Json<NetworkConfirmResultView>, ApiError> {
    auth.require(Permission::NetworkManage)?;
    let Json(body) =
        payload.map_err(|rejection| ApiError::validation("请求体不合法", rejection.body_text()))?;
    let result = state
        .helper
        .call(&Request::new(RpcRequest::NetworkConfirm(
            NetworkConfirmParams {
                change_id: body.change_id,
            },
        )))
        .await;
    match result {
        Ok(RpcResult::NetworkConfirmed(result)) => {
            state
                .audit
                .record_lossy(
                    &AuditEvent::new(AuditSource::Core, auth.actor(), "network.confirm")
                        .with_target(NETWORK_CONFIG_TARGET)
                        .with_outcome(AuditOutcome::Success)
                        .with_detail(serde_json::json!({ "change_id": result.change_id })),
                )
                .await;
            Ok(Json(NetworkConfirmResultView {
                change_id: result.change_id,
                confirmed: result.confirmed,
            }))
        }
        Ok(RpcResult::Denied(problem)) => {
            audit_denied(&state, &auth, "network.confirm", &problem).await;
            Err(ApiError::from_problem(problem))
        }
        Ok(other) => Err(ApiError::internal(format!(
            "Helper 返回了非网络确认结果：{:?}",
            crate::api::rpc_result_kind(&other)
        ))),
        Err(ovonas_rpc::ClientError::Denied(problem)) => {
            audit_denied(&state, &auth, "network.confirm", &problem).await;
            Err(ApiError::from_problem(problem))
        }
        Err(error) => Err(ApiError::unavailable(error.to_string())),
    }
}

/// `POST /api/v1/network/rollback`
#[utoipa::path(
    post,
    path = "/api/v1/network/rollback",
    tag = "system",
    request_body = RollbackBody,
    responses(
        (status = 200, description = "已回滚（rolled_back=false 表示没有待确认变更）", body = NetworkRollbackResultView),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "需要 Administrator", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn rollback_network(
    auth: AuthUser,
    State(state): State<AppState>,
    payload: Option<Json<RollbackBody>>,
) -> Result<Json<NetworkRollbackResultView>, ApiError> {
    auth.require(Permission::NetworkManage)?;
    let body = payload.map(|Json(body)| body).unwrap_or_default();
    let result = state
        .helper
        .call(&Request::new(RpcRequest::NetworkRollback(
            NetworkRollbackParams {
                change_id: body.change_id,
            },
        )))
        .await;
    match result {
        Ok(RpcResult::NetworkRolledBack(result)) => {
            state
                .audit
                .record_lossy(
                    &AuditEvent::new(AuditSource::Core, auth.actor(), "network.rollback")
                        .with_target(NETWORK_CONFIG_TARGET)
                        .with_outcome(AuditOutcome::Success)
                        .with_detail(serde_json::json!({
                            "change_id": result.change_id,
                            "rolled_back": result.rolled_back,
                        })),
                )
                .await;
            Ok(Json(NetworkRollbackResultView {
                change_id: result.change_id,
                rolled_back: result.rolled_back,
            }))
        }
        Ok(RpcResult::Denied(problem)) => {
            audit_denied(&state, &auth, "network.rollback", &problem).await;
            Err(ApiError::from_problem(problem))
        }
        Ok(other) => Err(ApiError::internal(format!(
            "Helper 返回了非网络回滚结果：{:?}",
            crate::api::rpc_result_kind(&other)
        ))),
        Err(ovonas_rpc::ClientError::Denied(problem)) => {
            audit_denied(&state, &auth, "network.rollback", &problem).await;
            Err(ApiError::from_problem(problem))
        }
        Err(error) => Err(ApiError::unavailable(error.to_string())),
    }
}

async fn audit_denied(state: &AppState, auth: &AuthUser, action: &str, problem: &Problem) {
    state
        .audit
        .record_lossy(
            &AuditEvent::new(AuditSource::Core, auth.actor(), action)
                .with_target(NETWORK_CONFIG_TARGET)
                .with_outcome(AuditOutcome::Denied)
                .with_detail(serde_json::json!({ "code": problem.code })),
        )
        .await;
}
