//! `/api/v1/apps`：本地 Compose Catalog 浏览与安全部署（安装/更新/卸载）。
//!
//! 商店安装只接受本地管理员预置目录，且 Compose 必须通过 `ovonas_common::app`
//! 的阻断式安全子集校验；部署票据绑定应用元数据与 Compose SHA-256，由 Helper
//! 独立复算并消费。任务在后台执行，Core 成功后在 `installed_apps` 记录状态。

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use ovonas_common::app::{
    app_action_target, app_install_digest, app_project_name, app_uninstall_digest,
    app_update_digest, sha256_hex, validate_compose_subset,
};
use ovonas_common::audit::{AuditEvent, AuditOutcome, AuditSource};
use ovonas_common::auth::Permission;
use ovonas_common::error::{Problem, codes};
use ovonas_common::ids::UserId;
use ovonas_common::rpc::{OperationKind, TicketToken};
use ovonas_common::task::Task;
use serde::Serialize;
use serde_json::json;

use crate::api::auth::AuthUser;
use crate::api::dto::TaskAccepted;
use crate::app::AppState;
use crate::catalog::{self, AppDetail, CatalogApp};
use crate::error::ApiError;
use crate::installed_apps::{
    AppDeployTaskPayload, AppUninstallTaskPayload, InstalledApp, get as get_installed, kind,
    list_for_user,
};

#[derive(Debug, Serialize)]
pub struct AppList {
    pub items: Vec<CatalogApp>,
}

fn header_ticket(
    headers: &HeaderMap,
    op: OperationKind,
    target: &str,
    digest: &str,
) -> Result<String, ApiError> {
    headers
        .get("x-ovonas-ticket")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| {
            ApiError::from_problem(
                Problem::new(codes::REAUTH_REQUIRED, "缺少二次认证票据").with_detail(format!(
                    "先调用 POST /api/v1/auth/reauth（op={}，target={target}，digest={digest}）",
                    op.as_str()
                )),
            )
        })
}

/// `GET /api/v1/apps`
pub async fn list_apps(
    auth: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<AppList>, ApiError> {
    auth.require(Permission::SystemView)?;
    let installed = list_for_user(&state.db, auth.session.user.id)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(AppList {
        items: catalog::list(&state, &installed),
    }))
}

/// `GET /api/v1/apps/{id}`
pub async fn get_app(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<AppDetail>, ApiError> {
    auth.require(Permission::SystemView)?;
    let installed = get_installed(&state.db, auth.session.user.id, &id)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(catalog::get(&state, &id, installed.as_ref())?))
}

struct PreparedDeploy {
    detail: AppDetail,
    compose: String,
    project: String,
    compose_sha256: String,
}

fn prepare_deploy(
    state: &AppState,
    id: &str,
    installed: Option<&InstalledApp>,
) -> Result<PreparedDeploy, ApiError> {
    let detail = catalog::get(state, id, installed)?;
    let compose = detail
        .compose
        .clone()
        .ok_or_else(|| ApiError::validation("应用缺少 Compose 文件", id))?;
    validate_compose_subset(&compose).map_err(ApiError::from)?;
    let project = app_project_name(id).ok_or_else(|| ApiError::validation("应用 ID 不合法", id))?;
    let compose_sha256 = sha256_hex(&compose);
    Ok(PreparedDeploy {
        detail,
        compose,
        project,
        compose_sha256,
    })
}

async fn enqueue(
    state: &AppState,
    auth: &AuthUser,
    task: Task,
    ticket: String,
    action: &str,
    detail: serde_json::Value,
) -> Result<(StatusCode, Json<TaskAccepted>), ApiError> {
    let created = state
        .tasks
        .enqueue(&task, Some(TicketToken::new(ticket)))
        .await?;
    state
        .audit
        .record_lossy(
            &AuditEvent::new(AuditSource::Core, auth.actor(), format!("{action}.request"))
                .with_target(app_action_target(
                    detail["app_id"].as_str().unwrap_or_default(),
                ))
                .with_outcome(AuditOutcome::Success)
                .with_detail(detail),
        )
        .await;
    Ok((
        StatusCode::ACCEPTED,
        Json(TaskAccepted {
            task_id: created.id.to_string(),
            status: created.status.as_str().to_owned(),
        }),
    ))
}

/// `POST /api/v1/apps/{id}/install`
pub async fn install_app(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<TaskAccepted>), ApiError> {
    auth.require(Permission::AppManage)?;
    let user_id = auth.session.user.id;
    if get_installed(&state.db, user_id, &id)
        .await
        .map_err(ApiError::from)?
        .is_some()
    {
        return Err(ApiError::from_problem(
            Problem::new(codes::APP_ALREADY_INSTALLED, "应用已经安装").with_detail(id),
        ));
    }
    let prepared = prepare_deploy(&state, &id, None)?;
    let version = prepared.detail.app.version.clone();
    let repository = prepared.detail.app.repository.clone();
    let commit = prepared.detail.app.commit.clone();
    let target = app_action_target(&id);
    let digest = app_install_digest(
        &id,
        version.as_deref(),
        repository.as_deref(),
        commit.as_deref(),
        &prepared.compose_sha256,
    );
    let ticket = header_ticket(&headers, OperationKind::AppInstall, &target, &digest)?;
    let payload = AppDeployTaskPayload {
        user_id,
        app_id: id.clone(),
        project: prepared.project.clone(),
        version,
        repository,
        commit,
        compose: prepared.compose,
        compose_sha256: prepared.compose_sha256.clone(),
    };
    let task = Task::new(
        kind::INSTALL,
        serde_json::to_value(&payload)
            .map_err(|error| ApiError::internal(format!("应用任务序列化失败：{error}")))?,
    )
    .with_target(format!("app:{user_id}:{id}"))
    .with_owner(UserId::new(user_id));
    enqueue(
        &state,
        &auth,
        task,
        ticket,
        "app.install",
        json!({ "app_id": id, "version": payload.version, "compose_sha256": payload.compose_sha256 }),
    )
    .await
}

/// `POST /api/v1/apps/{id}/update`
pub async fn update_app(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<TaskAccepted>), ApiError> {
    auth.require(Permission::AppManage)?;
    let user_id = auth.session.user.id;
    let installed = get_installed(&state.db, user_id, &id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| {
            ApiError::from_problem(
                Problem::new(codes::APP_NOT_INSTALLED, "应用尚未安装").with_detail(id.clone()),
            )
        })?;
    let prepared = prepare_deploy(&state, &id, Some(&installed))?;
    if prepared.project != installed.project {
        return Err(ApiError::conflict(
            "已安装记录的项目名与当前映射不一致",
            installed.project,
        ));
    }
    let version = prepared.detail.app.version.clone();
    let repository = prepared.detail.app.repository.clone();
    let commit = prepared.detail.app.commit.clone();
    let target = app_action_target(&id);
    let digest = app_update_digest(
        &id,
        version.as_deref(),
        repository.as_deref(),
        commit.as_deref(),
        &prepared.compose_sha256,
    );
    let ticket = header_ticket(&headers, OperationKind::AppUpdate, &target, &digest)?;
    let payload = AppDeployTaskPayload {
        user_id,
        app_id: id.clone(),
        project: prepared.project.clone(),
        version,
        repository,
        commit,
        compose: prepared.compose,
        compose_sha256: prepared.compose_sha256.clone(),
    };
    let task = Task::new(
        kind::UPDATE,
        serde_json::to_value(&payload)
            .map_err(|error| ApiError::internal(format!("应用任务序列化失败：{error}")))?,
    )
    .with_target(format!("app:{user_id}:{id}"))
    .with_owner(UserId::new(user_id));
    enqueue(
        &state,
        &auth,
        task,
        ticket,
        "app.update",
        json!({ "app_id": id, "version": payload.version, "compose_sha256": payload.compose_sha256 }),
    )
    .await
}

/// `POST /api/v1/apps/{id}/uninstall`
pub async fn uninstall_app(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<TaskAccepted>), ApiError> {
    auth.require(Permission::AppManage)?;
    let user_id = auth.session.user.id;
    let installed = get_installed(&state.db, user_id, &id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| {
            ApiError::from_problem(
                Problem::new(codes::APP_NOT_INSTALLED, "应用尚未安装").with_detail(id.clone()),
            )
        })?;
    let target = app_action_target(&id);
    let digest = app_uninstall_digest(&id, &installed.project);
    let ticket = header_ticket(&headers, OperationKind::AppUninstall, &target, &digest)?;
    let payload = AppUninstallTaskPayload {
        user_id,
        app_id: id.clone(),
        project: installed.project.clone(),
    };
    let task = Task::new(
        kind::UNINSTALL,
        serde_json::to_value(&payload)
            .map_err(|error| ApiError::internal(format!("应用任务序列化失败：{error}")))?,
    )
    .with_target(format!("app:{user_id}:{id}"))
    .with_owner(UserId::new(user_id));
    enqueue(
        &state,
        &auth,
        task,
        ticket,
        "app.uninstall",
        json!({ "app_id": id, "project": installed.project }),
    )
    .await
}
