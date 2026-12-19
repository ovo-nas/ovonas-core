//! 审计日志查询与清空。
//!
//! 查询需要 `AuditView`；清空需要 `ConfigEdit`（仅 Administrator），并且必须
//! 携带绑定 `audit.clear` + 固定目标的二次认证票据，由 Helper 消费。

use axum::Json;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use chrono::Utc;
use ovonas_common::audit::{AuditEvent, AuditOutcome, AuditSource};
use ovonas_common::auth::Permission;
use ovonas_common::error::{Problem, codes};
use ovonas_common::rpc::{
    ConsumeTicketParams, OperationKind, Request, RpcRequest, RpcResult, TicketToken,
    audit_clear_digest, audit_clear_target,
};
use serde::Deserialize;
use serde_json::json;

use crate::api::auth::AuthUser;
use crate::api::dto::{AuditEventList, AuditEventView};
use crate::app::AppState;
use crate::error::ApiError;

const TICKET_HEADER: &str = "x-ovonas-ticket";
const DIGEST_HEADER: &str = "x-ovonas-digest";

/// 查询参数。
#[derive(Debug, Deserialize)]
pub struct ListQuery {
    /// 返回条数，默认 100，最大 500。
    pub limit: Option<i64>,
    /// 偏移量。
    pub offset: Option<i64>,
    /// 精确匹配动作名，例如 `auth.login`。
    pub action: Option<String>,
    /// `success` / `failure` / `denied`。
    pub outcome: Option<String>,
    /// 固定模块：`auth` / `storage` / `file` / `share` / `user` / `app` / `system`。
    pub module: Option<String>,
}

/// `GET /api/v1/audit`（别名 `GET /api/v1/audit/events`）
#[utoipa::path(
    get,
    path = "/api/v1/audit",
    tag = "audit",
    params(
        ("limit" = Option<i64>, Query, description = "返回条数，默认 100，最大 500"),
        ("offset" = Option<i64>, Query, description = "偏移量"),
        ("action" = Option<String>, Query, description = "精确匹配动作名，例如 auth.login"),
        ("outcome" = Option<String>, Query, description = "success / failure / denied"),
        ("module" = Option<String>, Query, description = "auth / storage / file / share / user / app / system"),
    ),
    responses(
        (status = 200, description = "审计事件列表（按时间倒序，带总数）", body = AuditEventList),
        (status = 400, description = "过滤参数不合法", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "缺少 AuditView 权限", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn list_events(
    auth: AuthUser,
    State(state): State<AppState>,
    Query(query): Query<ListQuery>,
) -> Result<Json<AuditEventList>, ApiError> {
    auth.require(Permission::AuditView)?;

    let action = match query.action {
        Some(value) if !value.trim().is_empty() => {
            let value = value.trim().to_owned();
            if value.chars().count() > 64 {
                return Err(ApiError::validation("action 过长", "最多 64 个字符"));
            }
            Some(value)
        }
        _ => None,
    };

    let outcome = match query.outcome.as_deref().map(str::trim) {
        None | Some("") => None,
        Some("success") => Some(AuditOutcome::Success),
        Some("failure") => Some(AuditOutcome::Failure),
        Some("denied") => Some(AuditOutcome::Denied),
        Some(other) => {
            return Err(ApiError::validation(
                "outcome 不合法",
                format!("收到 {other}，允许 success / failure / denied"),
            ));
        }
    };

    let module = match query.module.as_deref().map(str::trim) {
        None | Some("") | Some("all") => None,
        Some(value) if crate::audit::is_valid_audit_module(value) => Some(value.to_owned()),
        Some(other) => {
            return Err(ApiError::validation(
                "module 不合法",
                format!("收到 {other}，允许 auth / storage / file / share / user / app / system"),
            ));
        }
    };

    let filter = crate::audit::AuditFilter {
        limit: query.limit,
        offset: query.offset,
        action,
        outcome,
        source: None,
        module,
    };

    let events = state.audit.query(&filter).await.map_err(ApiError::from)?;
    let total = state.audit.count(&filter).await.map_err(ApiError::from)?;
    Ok(Json(AuditEventList {
        items: events.iter().map(AuditEventView::from).collect(),
        total,
    }))
}

#[derive(Debug, Default, Deserialize)]
pub struct ClearAuditRequest {
    #[serde(default)]
    pub ticket: Option<String>,
    #[serde(default)]
    pub operation_digest: Option<String>,
}

/// `POST /api/v1/audit/clear`：清空可查询审计表（需票据；JSONL 追加日志保留）。
pub async fn clear_events(
    auth: AuthUser,
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Option<Json<ClearAuditRequest>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    auth.require(Permission::ConfigEdit)?;
    let body = payload.map(|Json(value)| value).unwrap_or_default();
    let target = audit_clear_target();
    let digest = audit_clear_digest();

    let declared = body
        .operation_digest
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .or_else(|| {
            headers
                .get(DIGEST_HEADER)
                .and_then(|value| value.to_str().ok())
                .map(str::trim)
                .filter(|value| !value.is_empty())
        });
    if let Some(declared) = declared {
        if declared != digest {
            return Err(ApiError::from_problem(
                Problem::new(
                    codes::RPC_TARGET_MISMATCH,
                    "operation_digest 与当前操作不一致",
                )
                .with_detail(target),
            ));
        }
    }

    let ticket = body
        .ticket
        .as_deref()
        .map(str::trim)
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
        .ok_or_else(|| {
            ApiError::from_problem(
                Problem::new(codes::REAUTH_REQUIRED, "缺少二次认证票据").with_detail(format!(
                    "先调用 POST /api/v1/auth/reauth（op={}）",
                    OperationKind::AuditClear.as_str()
                )),
            )
        })?;

    let params = ConsumeTicketParams {
        token: TicketToken::new(ticket),
        op: OperationKind::AuditClear,
        target: target.clone(),
        operation_digest: digest.clone(),
    };
    match state
        .helper
        .call(&Request::new(RpcRequest::ConsumeTicket(params)))
        .await?
    {
        RpcResult::TicketAccepted(_) => {}
        RpcResult::Denied(problem) => return Err(ApiError::from_problem(problem)),
        other => {
            tracing::error!(
                got = %crate::api::rpc_result_kind(&other),
                "Helper 对 ConsumeTicket 返回了意外载荷"
            );
            return Err(ApiError::internal("Helper 返回了意外的响应类型"));
        }
    }

    let removed = state.audit.clear().await.map_err(ApiError::from)?;
    state
        .audit
        .record_lossy(
            &AuditEvent::new(AuditSource::Core, auth.actor(), "audit.clear")
                .with_target(target)
                .with_outcome(AuditOutcome::Success)
                .with_detail(json!({ "removed": removed, "at": Utc::now().to_rfc3339() })),
        )
        .await;
    Ok(Json(json!({ "removed": removed })))
}
