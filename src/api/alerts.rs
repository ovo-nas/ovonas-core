//! 存储池离线告警（主页展示与手动关闭）。

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use chrono::Utc;
use ovonas_common::auth::Permission;
use serde::Serialize;
use serde_json::json;
use sqlx::Row;

use crate::api::auth::AuthUser;
use crate::app::AppState;
use crate::error::ApiError;

#[derive(Debug, Serialize)]
pub struct StorageAlertView {
    pub id: String,
    pub pool_id: String,
    pub device: String,
    pub message: String,
    pub created_at: String,
}

/// `GET /api/v1/storage/alerts`：当前未关闭的存储池离线告警。
pub async fn list_storage_alerts(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<Json<serde_json::Value>, ApiError> {
    auth.require(Permission::StorageView)?;
    let rows = sqlx::query(
        "SELECT id, pool_id, device, message, created_at FROM storage_alerts \
         WHERE dismissed_at IS NULL ORDER BY created_at DESC",
    )
    .fetch_all(&state.db)
    .await
    .map_err(ApiError::from)?;
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        items.push(StorageAlertView {
            id: row.try_get("id").map_err(ApiError::from)?,
            pool_id: row.try_get("pool_id").map_err(ApiError::from)?,
            device: row.try_get("device").map_err(ApiError::from)?,
            message: row.try_get("message").map_err(ApiError::from)?,
            created_at: row.try_get("created_at").map_err(ApiError::from)?,
        });
    }
    Ok(Json(json!({ "items": items })))
}

/// `POST /api/v1/storage/alerts/{id}/dismiss`：手动关闭提示。
pub async fn dismiss_storage_alert(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    auth.require(Permission::StorageView)?;
    sqlx::query(
        "UPDATE storage_alerts SET dismissed_at = ?1 \
         WHERE id = ?2 AND dismissed_at IS NULL",
    )
    .bind(Utc::now().to_rfc3339())
    .bind(id)
    .execute(&state.db)
    .await
    .map_err(ApiError::from)?;
    Ok(StatusCode::NO_CONTENT)
}
