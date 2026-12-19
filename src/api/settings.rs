//! `/api/v1/settings`：公开配置子集与白名单写回（P1）。
//!
//! GET 需要 `ConfigView`（Administrator / Operator），PATCH 需要 `ConfigEdit`
//! （仅 Administrator，见 ADR-0005）。写回失败不会留下半成品配置。

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::StatusCode;
use ovonas_common::audit::{AuditEvent, AuditOutcome, AuditSource};
use ovonas_common::auth::Permission;
use ovonas_common::error::{Problem, codes};
use ovonas_common::rpc::{ConfigPatchParams, Request, RpcRequest, RpcResult};
use serde_json::Value;

use crate::api::auth::AuthUser;
use crate::api::dto::SettingsView;
use crate::app::AppState;
use crate::error::ApiError;

/// `GET /api/v1/settings`
#[utoipa::path(
    get,
    path = "/api/v1/settings",
    tag = "settings",
    responses(
        (status = 200, description = "公开的安全配置子集（不含密钥）", body = SettingsView),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "缺少 ConfigView 权限", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn get_settings(
    auth: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<SettingsView>, ApiError> {
    auth.require(Permission::ConfigView)?;
    Ok(Json(crate::settings::view(&state.config, false)))
}

/// `PATCH /api/v1/settings`
#[utoipa::path(
    patch,
    path = "/api/v1/settings",
    tag = "settings",
    request_body = crate::api::dto::UpdateSettingsRequest,
    responses(
        (status = 200, description = "写入后的设置；restart_required=true 表示需重启 Core", body = SettingsView),
        (status = 400, description = "白名单之外的键或非法值", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "需要 Administrator", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 500, description = "写回失败（已回滚）", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 501, description = "当前进程未携带配置文件路径，写回不可用", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn update_settings(
    auth: AuthUser,
    State(state): State<AppState>,
    payload: Result<Json<Value>, JsonRejection>,
) -> Result<Json<SettingsView>, ApiError> {
    auth.require(Permission::ConfigEdit)?;
    let Json(patch) =
        payload.map_err(|rejection| ApiError::validation("请求体不合法", rejection.body_text()))?;

    let Some(config_path) = state.config_path.clone() else {
        // 嵌入式/测试场景没有配置文件路径；明确返回 501，而不是假装成功。
        return Err(ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            Problem::new(codes::UNAVAILABLE, "设置写回未启用")
                .with_detail("Core 启动时未提供配置文件路径"),
        ));
    };

    // 生产环境 Core 的 systemd 沙箱对 /etc 只读：写回由 Helper 以 root 执行并
    // 重新校验白名单。测试/开发没有 Helper 时回退到本地等价实现（同一套校验）。
    let view = match state
        .helper
        .call(&Request::new(RpcRequest::ConfigPatch(ConfigPatchParams {
            patch: patch.clone(),
        })))
        .await
    {
        Ok(RpcResult::Config(result)) => {
            crate::settings::view(&result.config, result.restart_required)
        }
        Ok(RpcResult::Denied(problem))
            if problem.code == codes::UNAVAILABLE
                && state.config.web.allow_local_settings_fallback =>
        {
            crate::settings::apply(&config_path, &state.config, &patch)?
        }
        Ok(RpcResult::Denied(problem)) => return Err(ApiError::from_problem(problem)),
        Ok(other) => {
            return Err(ApiError::internal(format!(
                "Helper 返回了非配置结果：{other:?}"
            )));
        }
        Err(ovonas_rpc::ClientError::Denied(problem))
            if problem.code == codes::UNAVAILABLE
                && state.config.web.allow_local_settings_fallback =>
        {
            crate::settings::apply(&config_path, &state.config, &patch)?
        }
        Err(ovonas_rpc::ClientError::Denied(problem)) => {
            return Err(ApiError::from_problem(problem));
        }
        Err(error) if state.config.web.allow_local_settings_fallback => {
            let _ = error;
            crate::settings::apply(&config_path, &state.config, &patch)?
        }
        Err(error) => return Err(ApiError::from(error)),
    };

    state
        .audit
        .record_lossy(
            &AuditEvent::new(AuditSource::Core, auth.actor(), "config.update")
                .with_target(config_path.display().to_string())
                .with_outcome(AuditOutcome::Success)
                .with_detail(serde_json::json!({
                    "keys": patch.as_object().map(|object| object.keys().cloned().collect::<Vec<_>>()),
                    "restart_required": view.restart_required,
                })),
        )
        .await;

    Ok(Json(view))
}
