//! `/api/v1` 路由表。
//!
//! 约定：
//! * 所有业务路由都通过 [`auth::AuthUser`] 提取器完成认证 + CSRF + RBAC；
//! * 只有 `/health` 与 `/openapi.json` 允许匿名访问；
//! * 未知路径返回 problem+json 而不是 axum 默认的空 404。

pub mod audit;
pub mod auth;
pub mod dto;
pub mod health;
pub mod openapi;
pub mod system;
pub mod tasks;

use axum::Router;
use axum::routing::{get, post};

use crate::app::AppState;
use crate::error::ApiError;

/// 构造 `/api/v1` 下的全部路由（尚未挂载状态）。
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/health", get(health::health))
        .route("/openapi.json", get(openapi::openapi_json))
        .route("/auth/login", post(auth::login))
        .route("/auth/logout", post(auth::logout))
        .route("/auth/session", get(auth::session))
        .route("/auth/reauth", post(auth::reauth))
        .route("/system/info", get(system::system_info))
        .route("/tasks", get(tasks::list_tasks))
        .route("/tasks/{id}", get(tasks::get_task))
        .route("/tasks/{id}/events", get(tasks::task_events))
        .route("/audit/events", get(audit::list_events))
        .fallback(unknown_route)
}

/// RPC 结果类型的稳定名字，仅用于日志与错误提示（不含任何载荷）。
pub(crate) fn rpc_result_kind(result: &ovonas_common::rpc::RpcResult) -> &'static str {
    use ovonas_common::rpc::RpcResult;
    match result {
        RpcResult::Pong(_) => "pong",
        RpcResult::SystemInfo(_) => "system_info",
        RpcResult::Reauth(_) => "reauth",
        RpcResult::TicketAccepted(_) => "ticket_accepted",
        RpcResult::Denied(_) => "denied",
    }
}

async fn unknown_route() -> ApiError {
    ApiError::not_found("未知 API 路径")
}
