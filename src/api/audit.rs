//! `GET /api/v1/audit`（别名 `/api/v1/audit/events`）：审计查询（P1）。
//!
//! 需要 `AuditView` 权限（Administrator / Operator，只读）。ReadOnly 与 User 会被
//! 拒绝——这也是验证权限矩阵的入口。P1 的过滤是简单的等值匹配 + limit/offset，
//! `limit` 上限 500，避免一次拉爆整个审计表。

use axum::Json;
use axum::extract::{Query, State};
use ovonas_common::audit::AuditOutcome;
use ovonas_common::auth::Permission;
use serde::Deserialize;

use crate::api::auth::AuthUser;
use crate::api::dto::{AuditEventList, AuditEventView};
use crate::app::AppState;
use crate::error::ApiError;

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
    ),
    responses(
        (status = 200, description = "审计事件列表（按时间倒序）", body = AuditEventList),
        (status = 400, description = "outcome 不合法", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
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

    let outcome = match query.outcome.as_deref() {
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

    let filter = crate::audit::AuditFilter {
        limit: query.limit,
        offset: query.offset,
        action,
        outcome,
        source: None,
    };

    let events = state.audit.query(&filter).await.map_err(ApiError::from)?;
    Ok(Json(AuditEventList {
        items: events.iter().map(AuditEventView::from).collect(),
    }))
}
