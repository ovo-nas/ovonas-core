//! 认证、会话与二次认证（§21.1 / 审查 §2.5）。
//!
//! * 登录：`admin_users` + Argon2id；连续失败按配置锁定；
//! * 会话：HttpOnly + Secure + SameSite=Lax Cookie，服务端会话表；
//! * CSRF：登录成功时返回 token，前端放进 `X-CSRF-Token`；所有非安全方法
//!   （POST/PUT/PATCH/DELETE）在提取器里强制校验；
//! * 二次认证：密码放进 `VerifyPasswordParams` 经 [`HelperClient`] 转发给 Helper，
//!   Core 不保存、不写日志，只把 Helper 签发的 [`TicketGrant`] 原样返回。

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{FromRequestParts, State};
use axum::http::request::Parts;
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use ovonas_common::audit::{Actor, AuditEvent, AuditOutcome, AuditSource};
use ovonas_common::auth::{Permission, Role, Scope, allows};
use ovonas_common::error::{Problem, codes};
use ovonas_common::rpc::{OperationKind, Request, RpcRequest, RpcResult, VerifyPasswordParams};

use crate::api::dto::{
    LoginRequest, LoginResponse, ReauthRequest, ReauthResponse, SessionResponse, UserView,
};
use crate::app::AppState;
use crate::error::ApiError;
use crate::session::admin;
use crate::session::cookie::{self, CSRF_HEADER, SESSION_COOKIE};
use crate::session::login::locked_after_failure;
use crate::session::{Session, SessionUser};

/// 已认证的请求主体。放进 handler 参数即表示"必须登录"。
#[derive(Debug, Clone)]
pub struct AuthUser {
    /// 明文会话令牌（只存在于内存，用于登出）。
    pub token: String,
    pub session: Session,
}

impl AuthUser {
    /// 取权限判定结果（`Allow` / `Scoped` / `Deny`），供需要区分作用域的 handler 使用。
    #[must_use]
    pub fn scope(&self, permission: Permission) -> Scope {
        allows(self.session.user.role, permission)
    }

    /// 权限检查。构造函数用 [`allows`] 的矩阵，不在 handler 里散落角色判断。
    pub fn require(&self, permission: Permission) -> Result<(), ApiError> {
        if allows(self.session.user.role, permission).is_allowed() {
            Ok(())
        } else {
            Err(ApiError::forbidden(
                &format!("{permission:?}"),
                self.session.user.role.as_str(),
            ))
        }
    }

    /// 审计主体。
    #[must_use]
    pub fn actor(&self) -> Actor {
        let name = self.session.user.username.clone();
        match self.session.user.role {
            Role::Administrator => Actor::administrator(name, self.session.user.host_uid),
            _ => Actor::user(name, self.session.user.host_uid),
        }
    }

    #[must_use]
    pub fn user_view(&self) -> UserView {
        UserView {
            id: self.session.user.id,
            username: self.session.user.username.clone(),
            role: self.session.user.role.as_str().to_owned(),
            host_uid: self.session.user.host_uid,
        }
    }
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = parts
            .headers
            .get(header::COOKIE)
            .and_then(|value| value.to_str().ok())
            .and_then(|raw| cookie::parse_cookie(raw, SESSION_COOKIE))
            .ok_or_else(|| ApiError::unauthenticated("缺少会话 Cookie"))?;

        let session = state.sessions.authenticate(&token).await?;

        if requires_csrf(&parts.method) {
            let provided = parts
                .headers
                .get(CSRF_HEADER)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default();
            if !constant_time_eq(provided, &session.csrf_token) {
                return Err(ApiError::csrf("缺少或错误的 X-CSRF-Token"));
            }
        }

        Ok(Self { token, session })
    }
}

/// 非安全方法需要 CSRF 保护（GET/HEAD/OPTIONS 只读，不改变状态）。
fn requires_csrf(method: &Method) -> bool {
    !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// 定长、常数时间比较，避免通过响应时间逐字节猜 CSRF token。
fn constant_time_eq(a: &str, b: &str) -> bool {
    let a = a.as_bytes();
    let b = b.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// `POST /api/v1/auth/login`
#[utoipa::path(
    post,
    path = "/api/v1/auth/login",
    tag = "auth",
    request_body = LoginRequest,
    responses(
        (status = 200, description = "登录成功，返回用户、CSRF token 与过期时间", body = LoginResponse),
        (status = 400, description = "请求体不合法", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 401, description = "用户名或密码错误", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 423, description = "账号被临时锁定", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn login(
    State(state): State<AppState>,
    payload: Result<Json<LoginRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    let Json(payload) =
        payload.map_err(|rejection| ApiError::validation("请求体不合法", rejection.body_text()))?;

    let username = payload.username.trim().to_owned();
    if username.is_empty() {
        return Err(ApiError::validation("用户名不能为空", "username"));
    }

    // 先查锁定，再校验密码：锁定期内即使密码正确也拒绝。
    state.throttle.check(&username)?;

    let found = admin::find_by_username(&state.db, &username).await?;

    let Some(user) = found else {
        let _ = crate::linux_auth::authenticate(&state, &username, &payload.password).await;
        record_login_failure(&state, &username, "用户不存在").await;
        // 不存在的用户名不进入按账号的失败计数表，避免用随机用户名挤占/冲掉真实账号计数。
        return Err(invalid_credentials_untracked());
    };

    match crate::linux_auth::authenticate(&state, &username, &payload.password).await {
        Ok(()) => {}
        Err(crate::linux_auth::LinuxAuthError::Rejected) => {
            record_login_failure(&state, &username, "密码错误").await;
            return Err(invalid_credentials(&state, &username));
        }
        Err(crate::linux_auth::LinuxAuthError::Unavailable(error)) => {
            tracing::warn!(username = %username, "Linux PAM 登录校验不可用");
            return Err(error);
        }
    }

    if user.disabled {
        // 密码已校验通过才提示"已停用"，不额外泄露账号是否存在。
        record_login_failure(&state, &username, "账号已停用").await;
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            Problem::new(codes::USER_DISABLED, "账号已被停用"),
        ));
    }

    state.throttle.record_success(&username);

    let session_user = SessionUser {
        id: user.id,
        username: user.username.clone(),
        role: user.role,
        host_uid: user.host_uid,
    };
    let (token, session) = state.sessions.create(session_user).await;

    state
        .audit
        .record_lossy(
            &AuditEvent::new(
                AuditSource::Core,
                Actor::administrator(&user.username, user.host_uid),
                "auth.login",
            )
            .with_outcome(AuditOutcome::Success)
            .with_detail(serde_json::json!({
                "user_id": user.id,
                "role": user.role.as_str(),
            })),
        )
        .await;

    let now = state.clock.now();
    let max_age = session.remaining_secs(now);
    let body = LoginResponse {
        user: UserView {
            id: user.id,
            username: user.username.clone(),
            role: user.role.as_str().to_owned(),
            host_uid: user.host_uid,
        },
        csrf_token: session.csrf_token.clone(),
        expires_at: session.absolute_expires_at,
    };

    let mut response = Json(body).into_response();
    let cookie_value = HeaderValue::from_str(&cookie::session_cookie(&token, max_age))
        .map_err(|error| ApiError::internal(format!("Set-Cookie 不合法：{error}")))?;
    response
        .headers_mut()
        .append(header::SET_COOKIE, cookie_value);
    Ok(response)
}

/// `POST /api/v1/auth/logout`
#[utoipa::path(
    post,
    path = "/api/v1/auth/logout",
    tag = "auth",
    responses(
        (status = 204, description = "已登出"),
        (status = 401, description = "未登录", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "CSRF 校验失败", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn logout(auth: AuthUser, State(state): State<AppState>) -> Result<Response, ApiError> {
    state.sessions.remove(&auth.token).await;

    state
        .audit
        .record_lossy(
            &AuditEvent::new(AuditSource::Core, auth.actor(), "auth.logout")
                .with_outcome(AuditOutcome::Success),
        )
        .await;

    let mut response = StatusCode::NO_CONTENT.into_response();
    let cookie_value = HeaderValue::from_str(&cookie::clear_session_cookie())
        .map_err(|error| ApiError::internal(format!("Set-Cookie 不合法：{error}")))?;
    response
        .headers_mut()
        .append(header::SET_COOKIE, cookie_value);
    Ok(response)
}

/// `GET /api/v1/auth/session`
#[utoipa::path(
    get,
    path = "/api/v1/auth/session",
    tag = "auth",
    responses(
        (status = 200, description = "当前会话", body = SessionResponse),
        (status = 401, description = "未登录或会话过期", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn session(auth: AuthUser) -> Json<SessionResponse> {
    let session = &auth.session;
    Json(SessionResponse {
        user: auth.user_view(),
        csrf_token: session.csrf_token.clone(),
        created_at: session.created_at,
        last_seen_at: session.last_seen_at,
        idle_expires_at: session.idle_expires_at,
        absolute_expires_at: session.absolute_expires_at,
    })
}

/// `POST /api/v1/auth/reauth`
///
/// 密码只经过本函数一次：塞进 [`VerifyPasswordParams`] 后交给 Helper，
/// 不写日志、不进审计、不缓存。
#[utoipa::path(
    post,
    path = "/api/v1/auth/reauth",
    tag = "auth",
    request_body = ReauthRequest,
    responses(
        (status = 200, description = "一次性授权", body = ReauthResponse),
        (status = 400, description = "请求体不合法", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 401, description = "二次认证失败", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 503, description = "Helper 不可用", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn reauth(
    auth: AuthUser,
    State(state): State<AppState>,
    payload: Result<Json<ReauthRequest>, JsonRejection>,
) -> Result<Json<ReauthResponse>, ApiError> {
    let Json(payload) =
        payload.map_err(|rejection| ApiError::validation("请求体不合法", rejection.body_text()))?;

    let Some(op) = parse_operation_kind(&payload.op) else {
        return Err(ApiError::validation(
            "未知的高危操作类型",
            format!("op={}", payload.op),
        ));
    };
    if payload.target.trim().is_empty() {
        return Err(ApiError::validation("target 不能为空", "target"));
    }
    if payload.operation_digest.trim().is_empty() {
        return Err(ApiError::validation(
            "operation_digest 不能为空",
            "operation_digest",
        ));
    }

    // 二次认证只能针对当前登录用户映射的 Linux 账号；忽略请求体中的
    // admin_user，避免已登录用户指定任意宿主机用户名进行 PAM 爆破。
    let admin_user = auth.session.user.username.clone();

    let params = VerifyPasswordParams {
        admin_user: admin_user.clone(),
        password: payload.password,
        op,
        target: payload.target.clone(),
        operation_digest: payload.operation_digest.clone(),
    };
    let request = Request::new(RpcRequest::VerifyPassword(params));

    let outcome = state.helper.call(&request).await;

    let grant = match outcome {
        Ok(RpcResult::Reauth(grant)) => grant,
        Ok(RpcResult::Denied(problem)) => {
            audit_reauth(
                &state,
                &auth,
                &admin_user,
                op,
                &payload.target,
                AuditOutcome::Denied,
            )
            .await;
            return Err(ApiError::from_problem(problem));
        }
        Ok(other) => {
            tracing::error!(
                method = %request.body.method(),
                got = %crate::api::rpc_result_kind(&other),
                "Helper 对 VerifyPassword 返回了意外载荷"
            );
            return Err(ApiError::internal("Helper 返回了意外的响应类型"));
        }
        Err(error) => {
            audit_reauth(
                &state,
                &auth,
                &admin_user,
                op,
                &payload.target,
                AuditOutcome::Failure,
            )
            .await;
            return Err(ApiError::from(error));
        }
    };

    audit_reauth(
        &state,
        &auth,
        &admin_user,
        op,
        &payload.target,
        AuditOutcome::Success,
    )
    .await;

    Ok(Json(ReauthResponse {
        token: grant.token.as_str().to_owned(),
        op: grant.op.as_str().to_owned(),
        target: grant.target,
        expires_at: grant.expires_at,
    }))
}

async fn audit_reauth(
    state: &AppState,
    auth: &AuthUser,
    admin_user: &str,
    op: OperationKind,
    target: &str,
    outcome: AuditOutcome,
) {
    state
        .audit
        .record_lossy(
            &AuditEvent::new(AuditSource::Core, auth.actor(), "auth.reauth")
                .with_target(target)
                .with_outcome(outcome)
                .with_detail(serde_json::json!({
                    "op": op.as_str(),
                    "host_user": admin_user,
                })),
        )
        .await;
}

/// 失败响应：触发锁定时返回 423，否则 401。
fn invalid_credentials_untracked() -> ApiError {
    ApiError::from_problem(Problem::new(codes::UNAUTHENTICATED, "用户名或密码错误"))
}

fn invalid_credentials(state: &AppState, username: &str) -> ApiError {
    let outcome = state.throttle.record_failure(username);
    if let Some(until) = outcome.locked_until {
        let now = state.clock.now();
        return locked_after_failure(until, now);
    }
    ApiError::from_problem(
        Problem::new(codes::UNAUTHENTICATED, "用户名或密码错误")
            .with_detail(format!("还可以尝试 {} 次", outcome.remaining)),
    )
}

async fn record_login_failure(state: &AppState, username: &str, reason: &str) {
    state
        .audit
        .record_lossy(
            &AuditEvent::new(
                AuditSource::Core,
                Actor::administrator(username, None),
                "auth.login",
            )
            .with_outcome(AuditOutcome::Denied)
            .with_detail(serde_json::json!({ "reason": reason })),
        )
        .await;
}

/// `OperationKind` 只实现了 serde 的 snake_case，这里接受 `as_str()` 形式的稳定字符串。
fn parse_operation_kind(value: &str) -> Option<OperationKind> {
    use OperationKind as Op;
    Some(match value {
        "storage.pool.create" => Op::StoragePoolCreate,
        "storage.pool.import" => Op::StoragePoolImport,
        "storage.pool.delete" => Op::StoragePoolDelete,
        "storage.pool.destroy" => Op::StoragePoolDestroy,
        "storage.pool.unmount" => Op::StoragePoolUnmount,
        "storage.disk.wipe" => Op::DiskWipe,
        "storage.disk.partition" => Op::StorageDiskPartition,
        "storage.filesystem.check" => Op::FilesystemCheck,
        "storage.btrfs.device_add" => Op::BtrfsDeviceAdd,
        "storage.btrfs.device_remove" => Op::BtrfsDeviceRemove,
        "storage.mount" => Op::Mount,
        "storage.unmount" => Op::Unmount,
        "app.install" => Op::AppInstall,
        "app.update" => Op::AppUpdate,
        "app.uninstall" => Op::AppUninstall,
        "config.restore" => Op::ConfigRestore,
        "file.delete" => Op::FileDelete,
        "file.purge" => Op::FilePurge,
        "user.create" => Op::UserCreate,
        "user.update" => Op::UserUpdate,
        "user.delete" => Op::UserDelete,
        "group.create" => Op::GroupCreate,
        "group.delete" => Op::GroupDelete,
        "runtime.install" => Op::RuntimeInstall,
        "container.start" => Op::ContainerStart,
        "container.stop" => Op::ContainerStop,
        "container.restart" => Op::ContainerRestart,
        "container.remove" => Op::ContainerRemove,
        "image.remove" => Op::ImageRemove,
        "container.create" => Op::ContainerCreate,
        "image.pull" => Op::ImagePull,
        "compose.manage" => Op::ComposeManage,
        "network.manage" => Op::NetworkManage,
        "runtime.settings" => Op::RuntimeSettings,
        "audit.clear" => Op::AuditClear,
        "audit.archive" => Op::AuditArchive,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csrf_is_required_only_for_unsafe_methods() {
        assert!(requires_csrf(&Method::POST));
        assert!(requires_csrf(&Method::DELETE));
        assert!(!requires_csrf(&Method::GET));
        assert!(!requires_csrf(&Method::HEAD));
    }

    #[test]
    fn constant_time_eq_works() {
        assert!(constant_time_eq("abc", "abc"));
        assert!(!constant_time_eq("abc", "abd"));
        assert!(!constant_time_eq("abc", "abcd"));
    }

    #[test]
    fn operation_kinds_round_trip() {
        for value in [
            "storage.pool.create",
            "storage.pool.import",
            "storage.disk.wipe",
            "storage.btrfs.device_add",
            "app.install",
            "file.purge",
            "audit.archive",
        ] {
            let op = parse_operation_kind(value).expect("应识别");
            assert_eq!(op.as_str(), value);
        }
        assert!(parse_operation_kind("shell.exec").is_none());
    }
}
