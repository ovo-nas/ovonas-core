//! `/api/v1/users`：用户管理（P1）。
//!
//! 权限（ADR-0005）：
//! * Administrator：全部操作；删除必须携带 `POST /auth/reauth` 签发的一次性票据；
//! * Operator：`UserManage` 为 `Scoped`，v1 实现为**只读**（列表/详情），不能改角色；
//! * User / ReadOnly：只能读自己的资料（`/users/{id}` 且 id 等于会话用户，或 `/users/me`）。

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use ovonas_common::audit::{AuditEvent, AuditOutcome, AuditSource};
use ovonas_common::auth::{Permission, Role, Scope};
use ovonas_common::error::{Problem, codes};
use ovonas_common::rpc::{
    ConsumeTicketParams, OperationKind, Request, RpcRequest, RpcResult, TicketToken, TicketUse,
    user_delete_digest, user_delete_target, user_identity_digest,
};
use serde::Deserialize;

use crate::api::auth::AuthUser;
use crate::api::dto::{
    CreateUserRequest, DeleteUserRequest, HostIdsView, ManagedUserView, UpdateUserRequest, UserList,
};
use crate::app::AppState;
use crate::error::ApiError;
use crate::identity_sync;
use crate::users::{self, NewUser, UserPatch};

/// 列表分页。
#[derive(Debug, Deserialize)]
pub struct ListQuery {
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

/// 只有 `Allow` 才允许写操作；`Scoped` 与 `Deny` 都拒绝。
fn require_allow(auth: &AuthUser, permission: Permission) -> Result<(), ApiError> {
    if auth.scope(permission) == Scope::Allow {
        Ok(())
    } else {
        Err(ApiError::forbidden(
            &format!("{permission:?}"),
            auth.session.user.role.as_str(),
        ))
    }
}

/// 从请求头读取重新认证票据原文（客户端 `client.ts` 自动附带 `X-Ovonas-Ticket`）。
fn raw_ticket(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-ovonas-ticket")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

/// 为身份映射变更构造与 entry 字段绑定的票据声明。
fn identity_ticket(
    raw: Option<&str>,
    op: OperationKind,
    username: &str,
    uid: u32,
    gid: u32,
) -> Option<TicketUse> {
    raw.map(|token| TicketUse {
        token: TicketToken::new(token.to_owned()),
        op,
        target: username.to_owned(),
        operation_digest: user_identity_digest(op, username, uid, gid),
    })
}

fn parse_role(value: &str) -> Result<Role, ApiError> {
    value
        .parse::<Role>()
        .map_err(|_| ApiError::validation("role 不合法", value))
}

/// `GET /api/v1/users`
#[utoipa::path(
    get,
    path = "/api/v1/users",
    tag = "users",
    params(
        ("limit" = Option<i64>, Query, description = "返回条数，默认 100，最大 500"),
        ("offset" = Option<i64>, Query, description = "偏移量"),
    ),
    responses(
        (status = 200, description = "用户列表", body = UserList),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "缺少 UserManage 权限", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn list_users(
    auth: AuthUser,
    State(state): State<AppState>,
    Query(query): Query<ListQuery>,
) -> Result<Json<UserList>, ApiError> {
    if !auth.scope(Permission::UserManage).is_allowed() {
        return Err(ApiError::forbidden(
            "UserManage",
            auth.session.user.role.as_str(),
        ));
    }

    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    let offset = query.offset.unwrap_or(0).max(0);
    let records = users::list(&state.db, limit, offset).await?;
    Ok(Json(UserList {
        items: records
            .iter()
            .map(|record| ManagedUserView::from_record(record, false))
            .collect(),
    }))
}

/// `GET /api/v1/users/next-host-ids`：自动分配下一个可用的宿主机 Linux UID/GID。
pub async fn next_host_ids(
    auth: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<HostIdsView>, ApiError> {
    require_allow(&auth, Permission::UserManage)?;
    let mut start = 10_000u32;
    for _ in 0..256 {
        let (uid, gid) = identity_sync::next_linux_ids(&state, start).await?;
        let used: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE host_uid = ?1 OR host_gid = ?2")
                .bind(i64::from(uid))
                .bind(i64::from(gid))
                .fetch_one(&state.db)
                .await
                .map_err(ApiError::from)?;
        if used == 0 {
            return Ok(Json(HostIdsView {
                host_uid: uid,
                host_gid: gid,
            }));
        }
        if uid >= 60_000 {
            break;
        }
        start = uid + 1;
    }
    Err(ApiError::conflict(
        "没有可用的宿主机 UID/GID",
        "10000..=60000 范围内未找到空闲组合",
    ))
}

/// `POST /api/v1/users`
#[utoipa::path(
    post,
    path = "/api/v1/users",
    tag = "users",
    request_body = CreateUserRequest,
    responses(
        (status = 201, description = "用户已创建", body = ManagedUserView),
        (status = 400, description = "输入不合法", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "需要 Administrator", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "用户名或宿主机 UID 冲突", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn create_user(
    auth: AuthUser,
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreateUserRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<ManagedUserView>), ApiError> {
    require_allow(&auth, Permission::UserManage)?;
    let Json(payload) =
        payload.map_err(|rejection| ApiError::validation("请求体不合法", rejection.body_text()))?;
    let raw_ticket = raw_ticket(&headers);

    let role = match payload.role.as_deref() {
        Some(value) => parse_role(value)?,
        None => Role::User,
    };

    users::validate_password(&payload.password)?;
    let smb_password = payload.password.clone();
    let linux_password = payload.password;
    let new = NewUser {
        username: payload.username.trim().to_owned(),
        display_name: payload
            .display_name
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty()),
        role,
        host_uid: payload.host_uid,
        host_gid: payload.host_gid,
        disabled: payload.disabled.unwrap_or(false),
        is_super_admin: false,
    };

    let created = users::create(&state.db, new).await?;
    let linux_created = match identity_sync::ensure_linux_user(&state, &created).await {
        Ok(changed) => changed,
        Err(error) => {
            tracing::warn!(user_id = created.id, %error, "创建 Linux 账号失败，回滚用户创建");
            let _ = users::delete_record(&state.db, created.id).await;
            return Err(error);
        }
    };
    let ticket = created
        .host_uid
        .zip(created.host_gid)
        .and_then(|(uid, gid)| {
            identity_ticket(
                raw_ticket.as_deref(),
                OperationKind::UserCreate,
                &created.username,
                uid,
                gid,
            )
        });
    if let Err(error) = identity_sync::sync_user_with_ticket(&state, &created, ticket).await {
        identity_sync::warn_sync(&created, &error);
        if linux_created {
            let _ = identity_sync::delete_linux_user(&state, &created).await;
        }
        let _ = users::delete_record(&state.db, created.id).await;
        return Err(error);
    }
    if let Err(error) = identity_sync::set_linux_password(&state, &created, &linux_password).await {
        tracing::warn!(user_id = created.id, %error, "设置 Linux 账号密码失败，回滚用户创建");
        let _ = identity_sync::remove_user(&state, created.id).await;
        if linux_created {
            let _ = identity_sync::delete_linux_user(&state, &created).await;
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
            &AuditEvent::new(AuditSource::Core, auth.actor(), "user.create")
                .with_target(&created.username)
                .with_outcome(AuditOutcome::Success)
                .with_detail(serde_json::json!({
                    "user_id": created.id,
                    "role": created.role.as_str(),
                    "host_uid": created.host_uid,
                })),
        )
        .await;

    Ok((
        StatusCode::CREATED,
        Json(ManagedUserView::from_record(&created, false)),
    ))
}

/// `GET /api/v1/users/{id}`；`id` 可以是数字或 `me`。
#[utoipa::path(
    get,
    path = "/api/v1/users/{id}",
    tag = "users",
    params(("id" = String, Path, description = "用户 id 或 me")),
    responses(
        (status = 200, description = "用户详情（含删除票据参数）", body = ManagedUserView),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "无权查看其他用户", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "用户不存在", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn get_user(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<ManagedUserView>, ApiError> {
    let target_id = resolve_id(&id, auth.session.user.id)?;
    let is_self = target_id == auth.session.user.id;
    let can_manage = auth.scope(Permission::UserManage).is_allowed();

    if !is_self && !can_manage {
        return Err(ApiError::forbidden(
            "UserManage",
            auth.session.user.role.as_str(),
        ));
    }

    let record = users::get(&state.db, target_id).await?;
    let with_hint = auth.scope(Permission::UserManage) == Scope::Allow;
    Ok(Json(ManagedUserView::from_record(&record, with_hint)))
}

/// `PATCH /api/v1/users/{id}`
#[utoipa::path(
    patch,
    path = "/api/v1/users/{id}",
    tag = "users",
    request_body = UpdateUserRequest,
    params(("id" = i64, Path, description = "用户 id")),
    responses(
        (status = 200, description = "更新后的用户", body = ManagedUserView),
        (status = 400, description = "输入不合法", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "需要 Administrator", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "用户不存在", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "不能降级最后一个管理员", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn update_user(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<UpdateUserRequest>, JsonRejection>,
) -> Result<Json<ManagedUserView>, ApiError> {
    require_allow(&auth, Permission::UserManage)?;
    let Json(payload) =
        payload.map_err(|rejection| ApiError::validation("请求体不合法", rejection.body_text()))?;

    let id = parse_user_id(&id)?;
    let raw_ticket = raw_ticket(&headers);
    let current = users::get(&state.db, id).await?;
    let username = payload
        .username
        .map(|value| value.trim().to_owned())
        .filter(|value| value != &current.username);
    let username_changed = username.is_some();
    let identity_changed = username_changed
        || payload
            .host_uid
            .is_some_and(|value| Some(value) != current.host_uid)
        || payload
            .host_gid
            .is_some_and(|value| Some(value) != current.host_gid);
    if identity_changed && raw_ticket.is_none() {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            Problem::new(
                codes::REAUTH_REQUIRED,
                "修改用户名或宿主机 UID/GID 需要重新认证票据（op=user.update）",
            ),
        ));
    }
    let role = payload.role.as_deref().map(parse_role).transpose()?;
    let smb_password = payload.password.clone();
    let linux_password = payload.password.clone();
    if let Some(password) = &linux_password {
        users::validate_password(password)?;
    }
    let password_changed = payload.password.is_some();
    let role_changed = payload.role.is_some();
    let disabled_changed = payload
        .disabled
        .is_some_and(|value| value != current.disabled);
    let patch = UserPatch {
        username,
        display_name: payload.display_name,
        role,
        host_uid: payload.host_uid,
        host_gid: payload.host_gid,
        disabled: payload.disabled,
    };

    let updated = users::update(&state.db, id, patch).await?;
    if identity_changed {
        if let Err(error) = identity_sync::sync_linux_user(&state, &current, &updated).await {
            tracing::warn!(user_id = updated.id, %error, "同步 Linux 账号改名/ID 失败，回滚用户更新");
            if let Err(rollback_error) = users::restore(&state.db, &current).await {
                tracing::error!(user_id = updated.id, %rollback_error, "回滚用户记录失败");
            }
            return Err(error);
        }
    }
    let ticket = updated
        .host_uid
        .zip(updated.host_gid)
        .and_then(|(uid, gid)| {
            identity_ticket(
                raw_ticket.as_deref(),
                OperationKind::UserUpdate,
                &updated.username,
                uid,
                gid,
            )
        });
    if let Err(error) = identity_sync::sync_user_with_ticket(&state, &updated, ticket).await {
        identity_sync::warn_sync(&updated, &error);
        if identity_changed {
            match users::restore(&state.db, &current).await {
                Ok(()) => tracing::warn!(user_id = current.id, "身份映射同步失败，已回滚用户更新"),
                Err(rollback_error) => tracing::error!(
                    user_id = current.id,
                    %rollback_error,
                    "身份映射同步失败且回滚用户更新失败"
                ),
            }
            let _ = identity_sync::sync_linux_user(&state, &updated, &current).await;
            return Err(error);
        }
    }
    if let Some(password) = &linux_password
        && let Err(error) = identity_sync::set_linux_password(&state, &updated, password).await
    {
        tracing::warn!(user_id = updated.id, %error, "修改 Linux 账号密码失败，回滚用户更新");
        if let Err(rollback_error) = users::restore(&state.db, &current).await {
            tracing::error!(
                user_id = updated.id,
                %rollback_error,
                "Linux 改密失败且回滚用户记录失败"
            );
        }
        if identity_changed {
            let _ = identity_sync::sync_linux_user(&state, &updated, &current).await;
        }
        return Err(error);
    }
    if password_changed || role_changed || disabled_changed || username_changed {
        let revoked = state.sessions.revoke_user(updated.id).await;
        tracing::info!(
            user_id = updated.id,
            revoked,
            "用户安全属性变更，已吊销旧会话"
        );
    }
    if state.config.shares.smb_enabled
        && let Some(password) = smb_password
        && let Err(error) = crate::smb::set_password(&state, updated.id, password).await
    {
        tracing::warn!(user_id = updated.id, %error, "同步 Samba 密码失败");
    }

    state
        .audit
        .record_lossy(
            &AuditEvent::new(AuditSource::Core, auth.actor(), "user.update")
                .with_target(&updated.username)
                .with_outcome(AuditOutcome::Success)
                .with_detail(serde_json::json!({
                    "user_id": updated.id,
                    "role": updated.role.as_str(),
                    "disabled": updated.disabled,
                })),
        )
        .await;

    Ok(Json(ManagedUserView::from_record(&updated, true)))
}

/// `DELETE /api/v1/users/{id}`
///
/// 请求体必须携带票据；Core 先向 Helper 消费票据，校验通过后才删除数据库记录。
/// 删除成功后立即吊销该用户的全部会话。
#[utoipa::path(
    delete,
    path = "/api/v1/users/{id}",
    tag = "users",
    request_body = DeleteUserRequest,
    params(("id" = i64, Path, description = "用户 id")),
    responses(
        (status = 204, description = "已删除"),
        (status = 400, description = "确认用户名不匹配或缺少票据", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "需要 Administrator 且票据无效", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "用户不存在", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "不能删除最后一个管理员", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 503, description = "Helper 不可用", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn delete_user(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
    payload: Result<Json<DeleteUserRequest>, JsonRejection>,
) -> Result<StatusCode, ApiError> {
    require_allow(&auth, Permission::UserManage)?;
    let Json(payload) =
        payload.map_err(|rejection| ApiError::validation("请求体不合法", rejection.body_text()))?;

    if payload.ticket.trim().is_empty() {
        return Err(ApiError::validation(
            "缺少二次认证票据",
            "先调用 POST /api/v1/auth/reauth（op=user.delete）",
        ));
    }

    let id = parse_user_id(&id)?;
    let user = users::get(&state.db, id).await?;
    if payload.confirm_username != user.username {
        return Err(ApiError::validation(
            "确认用户名不匹配",
            format!("需要 confirm_username={}", user.username),
        ));
    }

    let target = user_delete_target(user.id);
    let digest = user_delete_digest(user.id, &user.username);
    let params = ConsumeTicketParams {
        token: TicketToken::new(payload.ticket),
        op: OperationKind::UserDelete,
        target: target.clone(),
        operation_digest: digest.clone(),
    };

    match state
        .helper
        .call(&Request::new(RpcRequest::ConsumeTicket(params)))
        .await?
    {
        RpcResult::TicketAccepted(_) => {}
        RpcResult::Denied(problem) => {
            audit_delete(
                &state,
                &auth,
                &user.username,
                AuditOutcome::Denied,
                Some(&problem.code),
            )
            .await;
            return Err(ApiError::from_problem(problem));
        }
        other => {
            tracing::error!(
                got = %crate::api::rpc_result_kind(&other),
                "Helper 对 ConsumeTicket 返回了意外载荷"
            );
            return Err(ApiError::internal("Helper 返回了意外的响应类型"));
        }
    }

    let deletable = users::validate_delete(&state.db, user.id).await?;
    identity_sync::delete_linux_user(&state, &deletable).await?;
    users::delete(&state.db, user.id).await?;
    if let Err(error) = identity_sync::remove_user(&state, user.id).await {
        identity_sync::warn_sync(&user, &error);
    }
    let revoked = state.sessions.revoke_user(user.id).await;
    audit_delete(&state, &auth, &user.username, AuditOutcome::Success, None).await;

    tracing::info!(user_id = user.id, revoked, "用户已删除并吊销会话");
    Ok(StatusCode::NO_CONTENT)
}

async fn audit_delete(
    state: &AppState,
    auth: &AuthUser,
    username: &str,
    outcome: AuditOutcome,
    code: Option<&str>,
) {
    let mut event = AuditEvent::new(AuditSource::Core, auth.actor(), "user.delete")
        .with_target(username)
        .with_outcome(outcome);
    if let Some(code) = code {
        event = event.with_detail(serde_json::json!({ "code": code }));
    }
    state.audit.record_lossy(&event).await;
}

fn resolve_id(raw: &str, self_id: i64) -> Result<i64, ApiError> {
    if raw.trim().eq_ignore_ascii_case("me") {
        return Ok(self_id);
    }
    parse_user_id(raw)
}

fn parse_user_id(raw: &str) -> Result<i64, ApiError> {
    raw.parse::<i64>().map_err(|_| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            ovonas_common::error::Problem::new(codes::USER_NOT_FOUND, "用户不存在")
                .with_detail(format!("user id={raw}")),
        )
    })
}
