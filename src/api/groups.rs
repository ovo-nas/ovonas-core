//! `/api/v1/groups`：用户组管理（P1）。
//!
//! 与用户管理共用 `UserManage` 权限：Administrator 可写，Operator 只读。

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use ovonas_common::audit::{AuditEvent, AuditOutcome, AuditSource};
use ovonas_common::auth::{Permission, Scope};
use ovonas_common::error::{Problem, codes};

use crate::api::auth::AuthUser;
use crate::api::dto::{CreateGroupRequest, GroupList, GroupView};
use crate::app::AppState;
use crate::error::ApiError;
use crate::users;

fn require_read(auth: &AuthUser) -> Result<(), ApiError> {
    if auth.scope(Permission::UserManage).is_allowed() {
        Ok(())
    } else {
        Err(ApiError::forbidden(
            "UserManage",
            auth.session.user.role.as_str(),
        ))
    }
}

fn require_write(auth: &AuthUser) -> Result<(), ApiError> {
    if auth.scope(Permission::UserManage) == Scope::Allow {
        Ok(())
    } else {
        Err(ApiError::forbidden(
            "UserManage",
            auth.session.user.role.as_str(),
        ))
    }
}

/// `GET /api/v1/groups`
#[utoipa::path(
    get,
    path = "/api/v1/groups",
    tag = "users",
    responses(
        (status = 200, description = "组列表（含成员）", body = GroupList),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "缺少 UserManage 权限", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn list_groups(
    auth: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<GroupList>, ApiError> {
    require_read(&auth)?;
    let groups = users::list_groups(&state.db).await?;
    Ok(Json(GroupList {
        items: groups.iter().map(GroupView::from).collect(),
    }))
}

/// `POST /api/v1/groups`
#[utoipa::path(
    post,
    path = "/api/v1/groups",
    tag = "users",
    request_body = CreateGroupRequest,
    responses(
        (status = 201, description = "组已创建", body = GroupView),
        (status = 400, description = "输入不合法", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "需要 Administrator", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "组名或 GID 冲突", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn create_group(
    auth: AuthUser,
    State(state): State<AppState>,
    payload: Result<Json<CreateGroupRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<GroupView>), ApiError> {
    require_write(&auth)?;
    let Json(payload) =
        payload.map_err(|rejection| ApiError::validation("请求体不合法", rejection.body_text()))?;

    let created = users::create_group(&state.db, payload.name.trim(), payload.gid).await?;
    state
        .audit
        .record_lossy(
            &AuditEvent::new(AuditSource::Core, auth.actor(), "group.create")
                .with_target(&created.name)
                .with_outcome(AuditOutcome::Success)
                .with_detail(serde_json::json!({ "group_id": created.id, "gid": created.gid })),
        )
        .await;

    Ok((
        StatusCode::CREATED,
        Json(GroupView {
            id: created.id,
            name: created.name,
            gid: created.gid,
            created_at: created.created_at,
            members: Vec::new(),
        }),
    ))
}

/// `POST /api/v1/groups/{id}/members/{user_id}`
#[utoipa::path(
    post,
    path = "/api/v1/groups/{id}/members/{user_id}",
    tag = "users",
    params(
        ("id" = i64, Path, description = "组 id"),
        ("user_id" = i64, Path, description = "用户 id"),
    ),
    responses(
        (status = 204, description = "已加入组"),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "需要 Administrator", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "组或用户不存在", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "用户已在组中", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn add_member(
    auth: AuthUser,
    State(state): State<AppState>,
    Path((group_id, user_id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    require_write(&auth)?;
    let group_id = parse_id(&group_id, "group")?;
    let user_id = parse_id(&user_id, "user")?;
    users::add_member(&state.db, group_id, user_id).await?;
    state
        .audit
        .record_lossy(
            &AuditEvent::new(AuditSource::Core, auth.actor(), "group.member.add")
                .with_target(format!("group:{group_id}/user:{user_id}"))
                .with_outcome(AuditOutcome::Success),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /api/v1/groups/{id}/members/{user_id}`
#[utoipa::path(
    delete,
    path = "/api/v1/groups/{id}/members/{user_id}",
    tag = "users",
    params(
        ("id" = i64, Path, description = "组 id"),
        ("user_id" = i64, Path, description = "用户 id"),
    ),
    responses(
        (status = 204, description = "已移出组"),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "需要 Administrator", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "组不存在或用户不在组中", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn remove_member(
    auth: AuthUser,
    State(state): State<AppState>,
    Path((group_id, user_id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    require_write(&auth)?;
    let group_id = parse_id(&group_id, "group")?;
    let user_id = parse_id(&user_id, "user")?;
    users::remove_member(&state.db, group_id, user_id).await?;
    state
        .audit
        .record_lossy(
            &AuditEvent::new(AuditSource::Core, auth.actor(), "group.member.remove")
                .with_target(format!("group:{group_id}/user:{user_id}"))
                .with_outcome(AuditOutcome::Success),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}

fn parse_id(raw: &str, kind: &str) -> Result<i64, ApiError> {
    raw.parse::<i64>().map_err(|_| {
        let code = if kind == "group" {
            codes::GROUP_NOT_FOUND
        } else {
            codes::USER_NOT_FOUND
        };
        ApiError::new(
            StatusCode::NOT_FOUND,
            Problem::new(code, format!("{kind} 不存在")).with_detail(format!("id={raw}")),
        )
    })
}
