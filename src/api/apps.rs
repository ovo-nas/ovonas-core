//! `/api/v1/apps`：本地 Compose Catalog 的浏览与安装入口（§8）。
//!
//! v1 只读取本地 Catalog 目录并展示 Compose/README/风险；
//! 真正通过用户态 Podman + Compose 安全子集部署需要后续的 Runtime Provider 与 Task 执行器（ADR-0022）。

use axum::Json;
use axum::extract::{Path, State};
use ovonas_common::auth::Permission;
use ovonas_common::error::{Problem, codes};
use serde::Serialize;

use crate::api::auth::AuthUser;
use crate::app::AppState;
use crate::catalog::{self, AppDetail, CatalogApp};
use crate::error::ApiError;

#[derive(Debug, Serialize)]
pub struct AppList {
    pub items: Vec<CatalogApp>,
}

/// `GET /api/v1/apps`
pub async fn list_apps(
    auth: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<AppList>, ApiError> {
    auth.require(Permission::SystemView)?;
    Ok(Json(AppList {
        items: catalog::list(&state),
    }))
}

/// `GET /api/v1/apps/{id}`
pub async fn get_app(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<AppDetail>, ApiError> {
    auth.require(Permission::SystemView)?;
    Ok(Json(catalog::get(&state, &id)?))
}

/// `POST /api/v1/apps/{id}/install`
pub async fn install_app(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    auth.require(Permission::AppManage)?;
    // 先确认应用存在，避免把“目录里没有”误报成“未实现”。
    let _ = catalog::get(&state, &id)?;
    Err(ApiError::from_problem(
        Problem::new(
            codes::APP_INSTALL_UNSUPPORTED,
            "应用部署尚未启用：需要 Runtime Provider 与 Task 执行器",
        )
        .with_detail("当前版本只支持浏览 Catalog、查看 Compose 与风险；安装接口将在下一版开放"),
    ))
}

use axum::http::StatusCode;
