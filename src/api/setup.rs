//! 首次安装引导：创建第一个管理员（§3 / §17）。
//!
//! 只在 `users` 表为空时可用；一旦存在任何账号，状态/创建接口都会拒绝或返回
//! 已完成，避免公开接口被用来追加管理员。创建成功后直接建立会话，前端进入主页。

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use ovonas_common::audit::{Actor, AuditEvent, AuditOutcome, AuditSource};
use ovonas_common::auth::Role;
use ovonas_common::error::{Problem, codes};
use ovonas_common::secret::SecretString;
use serde::{Deserialize, Serialize};

use crate::api::dto::{LoginResponse, UserView};
use crate::app::AppState;
use crate::error::ApiError;
use crate::session::SessionUser;
use crate::session::cookie;
use crate::users::{self, NewUser};

/// `GET /api/v1/setup/status`
#[derive(Debug, Serialize, Deserialize)]
pub struct SetupStatus {
    pub needs_setup: bool,
    pub version: String,
}

#[derive(Debug, Deserialize)]
pub struct SetupAdminRequest {
    pub username: String,
    pub display_name: Option<String>,
    pub password: SecretString,
    #[serde(default)]
    pub host_uid: Option<u32>,
    #[serde(default)]
    pub host_gid: Option<u32>,
}

/// 是否还没有任何 ovoNAS 用户。公开接口只返回布尔值，不泄露账号列表。
pub async fn status(State(state): State<AppState>) -> Result<Json<SetupStatus>, ApiError> {
    let count = users::list(&state.db, 1, 0).await.map_err(ApiError::from)?;
    Ok(Json(SetupStatus {
        needs_setup: count.is_empty(),
        version: ovonas_common::VERSION.to_owned(),
    }))
}

/// `POST /api/v1/setup/admin`
pub async fn create_admin(
    State(state): State<AppState>,
    payload: Result<Json<SetupAdminRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<Response, ApiError> {
    let Json(payload) =
        payload.map_err(|rejection| ApiError::validation("请求体不合法", rejection.body_text()))?;

    // 同一进程内串行化首次创建；之后在锁内重新检查是否已有用户。
    let _guard = state.setup_lock.lock().await;
    let existing = users::list(&state.db, 1, 0).await.map_err(ApiError::from)?;
    if !existing.is_empty() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            Problem::new(codes::CONFLICT, "ovoNAS 已完成初始化，请直接登录")
                .with_detail("已存在账号，不能再次通过公开初始化接口创建管理员"),
        ));
    }

    users::validate_password(&payload.password)?;
    let smb_password = payload.password.clone();
    let linux_password = payload.password;
    let new_user = NewUser {
        username: payload.username.trim().to_owned(),
        display_name: payload
            .display_name
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty()),
        role: Role::Administrator,
        // 未指定时由用户仓储自动分配新的宿主机 UID/GID，并同步创建 Linux 账号。
        host_uid: payload.host_uid,
        host_gid: payload.host_gid,
        disabled: false,
        is_super_admin: true,
    };
    let created = users::create(&state.db, new_user).await?;
    let linux_created = match crate::identity_sync::ensure_linux_user(&state, &created).await {
        Ok(changed) => changed,
        Err(error) => {
            tracing::warn!(user_id = created.id, %error, "初始化创建 Linux 账号失败，回滚");
            let _ = users::delete_record(&state.db, created.id).await;
            return Err(error);
        }
    };
    if let Err(error) = crate::identity_sync::sync_user(&state, &created).await {
        crate::identity_sync::warn_sync(&created, &error);
        if linux_created {
            let _ = crate::identity_sync::delete_linux_user(&state, &created).await;
        }
        let _ = users::delete_record(&state.db, created.id).await;
        return Err(error);
    }
    if let Err(error) =
        crate::identity_sync::set_linux_password(&state, &created, &linux_password).await
    {
        tracing::warn!(user_id = created.id, %error, "初始化设置 Linux 账号密码失败，回滚");
        let _ = crate::identity_sync::remove_user(&state, created.id).await;
        if linux_created {
            let _ = crate::identity_sync::delete_linux_user(&state, &created).await;
        }
        let _ = users::delete_record(&state.db, created.id).await;
        return Err(error);
    }
    if state.config.shares.smb_enabled
        && let Err(error) = crate::smb::set_password(&state, created.id, smb_password).await
    {
        tracing::warn!(user_id = created.id, %error, "同步 Samba 密码失败");
    }

    state
        .audit
        .record_lossy(
            &AuditEvent::new(AuditSource::Core, Actor::system(), "setup.admin.create")
                .with_target(&created.username)
                .with_outcome(AuditOutcome::Success)
                .with_detail(serde_json::json!({
                    "user_id": created.id,
                    "host_uid": created.host_uid,
                    "host_gid": created.host_gid,
                })),
        )
        .await;

    let session_user = SessionUser {
        id: created.id,
        username: created.username.clone(),
        role: created.role,
        host_uid: created.host_uid,
    };
    let (token, session) = state.sessions.create(session_user).await;
    let now = state.clock.now();
    let max_age = session.remaining_secs(now);
    let body = LoginResponse {
        user: UserView {
            id: created.id,
            username: created.username.clone(),
            role: created.role.as_str().to_owned(),
            host_uid: created.host_uid,
        },
        csrf_token: session.csrf_token.clone(),
        expires_at: session.absolute_expires_at,
    };
    let mut response = (StatusCode::CREATED, Json(body)).into_response();
    let cookie_value = HeaderValue::from_str(&cookie::session_cookie(&token, max_age))
        .map_err(|error| ApiError::internal(format!("Set-Cookie 不合法：{error}")))?;
    response
        .headers_mut()
        .append(header::SET_COOKIE, cookie_value);
    Ok(response)
}
