//! `GET /api/v1/audit/events`：最近审计事件。
//!
//! 需要 `AuditView` 权限（Administrator / Operator）。ReadOnly 与 User 会被
//! RBAC 中间件以 `auth.forbidden` 拒绝——这也是 P0 里验证权限矩阵的入口。

use axum::Json;
use axum::extract::{Query, State};
use ovonas_common::auth::Permission;
use serde::Deserialize;

use crate::api::auth::AuthUser;
use crate::api::dto::{AuditEventList, AuditEventView};
use crate::app::AppState;
use crate::error::ApiError;

/// 查询参数。
#[derive(Debug, Deserialize)]
pub struct ListQuery {
    pub limit: Option<i64>,
}

/// `GET /api/v1/audit/events`
#[utoipa::path(
    get,
    path = "/api/v1/audit/events",
    tag = "audit",
    params(("limit" = Option<i64>, Query, description = "返回条数，默认 100，最大 500")),
    responses(
        (status = 200, description = "审计事件列表（按时间倒序）", body = AuditEventList),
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

    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    let events = state.audit.recent(limit).await.map_err(ApiError::from)?;
    Ok(Json(AuditEventList {
        items: events.iter().map(AuditEventView::from).collect(),
    }))
}
