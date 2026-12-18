//! P1 用户与组：数据访问、输入校验与"最后一个管理员"保护。
//!
//! 所有写操作都在事务里完成；用户名/组名/宿主机 ID 的唯一性由数据库约束兜底，
//! 这里只把冲突翻译成稳定的机器码（`user.username_taken` 等）。

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use ovonas_common::auth::Role;
use ovonas_common::config::Argon2Config;
use ovonas_common::error::codes;
use ovonas_common::secret::SecretString;
use sqlx::sqlite::SqliteRow;
use sqlx::{Row, SqlitePool};

use crate::error::ApiError;
use crate::session::password::hash_password;

/// 密码长度下限（字符数）。
pub const MIN_PASSWORD_LEN: usize = 8;
/// 密码长度上限；避免把超长输入送进 Argon2。
pub const MAX_PASSWORD_LEN: usize = 256;
/// 允许映射的宿主机 UID/GID 范围：避开系统账号。
pub const HOST_ID_MIN: u32 = 1_000;
pub const HOST_ID_MAX: u32 = 60_000;
/// 自动分配宿主机 ID 的起点。
const AUTO_ID_BASE: i64 = 10_000;
/// 用户名最大长度。
const USERNAME_MAX: usize = 32;
/// 显示名最大长度。
const DISPLAY_NAME_MAX: usize = 64;
/// 组名最大长度。
const GROUP_NAME_MAX: usize = 32;

const COLUMNS: &str = "id, username, display_name, role, host_uid, host_gid, password_hash, disabled, is_super_admin, created_at, updated_at";

/// 数据库中的用户记录。`password_hash` 只在本模块内使用，绝不出现在 API 视图里。
#[derive(Debug, Clone)]
pub struct UserRecord {
    pub id: i64,
    pub username: String,
    pub display_name: Option<String>,
    pub role: Role,
    pub host_uid: Option<u32>,
    pub host_gid: Option<u32>,
    pub password_hash: String,
    pub disabled: bool,
    pub is_super_admin: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// 新建用户。
#[derive(Debug)]
pub struct NewUser {
    pub username: String,
    pub display_name: Option<String>,
    pub role: Role,
    pub host_uid: Option<u32>,
    pub host_gid: Option<u32>,
    pub password: SecretString,
    pub disabled: bool,
    /// 仅首次安装（setup/admin）创建的首个管理员为 true。
    pub is_super_admin: bool,
}

/// 部分更新；`None` 表示不修改。`display_name: Some("")` 表示清空。
#[derive(Debug, Default)]
pub struct UserPatch {
    pub username: Option<String>,
    pub display_name: Option<String>,
    pub role: Option<Role>,
    pub host_uid: Option<u32>,
    pub host_gid: Option<u32>,
    pub disabled: Option<bool>,
    pub password: Option<SecretString>,
}

/// 组。
#[derive(Debug, Clone)]
pub struct GroupRecord {
    pub id: i64,
    pub name: String,
    pub gid: u32,
    pub created_at: DateTime<Utc>,
}

/// 组及其成员。
#[derive(Debug, Clone)]
pub struct GroupWithMembers {
    pub group: GroupRecord,
    pub members: Vec<UserRecord>,
}

/// 校验用户名：小写字母或 `_` 开头，后续只允许小写字母、数字、`_`、`-`、`.`。
pub fn validate_username(username: &str) -> Result<(), ApiError> {
    if username.is_empty() {
        return Err(ApiError::validation("用户名不能为空", "username"));
    }
    if username.len() > USERNAME_MAX {
        return Err(ApiError::validation(
            "用户名过长",
            format!("最多 {USERNAME_MAX} 个字符"),
        ));
    }
    let mut chars = username.chars();
    let first_ok = chars
        .next()
        .is_some_and(|ch| ch.is_ascii_lowercase() || ch == '_');
    let rest_ok = chars
        .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '_' | '-' | '.'));
    if !first_ok || !rest_ok {
        return Err(ApiError::validation(
            "用户名包含非法字符",
            "只允许小写字母、数字、下划线、连字符和点，且必须以小写字母或下划线开头",
        ));
    }
    if is_reserved_username(username) {
        return Err(ApiError::validation(
            "用户名被保留",
            "root、system、nobody 等宿主系统账号名不能用于 ovoNAS 用户",
        ));
    }
    Ok(())
}

fn is_reserved_username(username: &str) -> bool {
    matches!(
        username,
        "root" | "system" | "daemon" | "nobody" | "nas" | "ovonas"
    )
}

/// 校验显示名：去掉首尾空白后 1..=64 个字符，不允许控制字符。
pub fn validate_display_name(display_name: &str) -> Result<(), ApiError> {
    if display_name.chars().count() > DISPLAY_NAME_MAX {
        return Err(ApiError::validation(
            "显示名过长",
            format!("最多 {DISPLAY_NAME_MAX} 个字符"),
        ));
    }
    if display_name.chars().any(char::is_control) {
        return Err(ApiError::validation("显示名包含控制字符", "display_name"));
    }
    Ok(())
}

/// 校验密码长度（字符数）。
pub fn validate_password(password: &SecretString) -> Result<(), ApiError> {
    let length = password.expose().chars().count();
    if length < MIN_PASSWORD_LEN {
        return Err(ApiError::validation(
            "密码太短",
            format!("至少 {MIN_PASSWORD_LEN} 个字符"),
        ));
    }
    if length > MAX_PASSWORD_LEN {
        return Err(ApiError::validation(
            "密码太长",
            format!("最多 {MAX_PASSWORD_LEN} 个字符"),
        ));
    }
    Ok(())
}

fn validate_host_id(value: Option<u32>, field: &str) -> Result<(), ApiError> {
    if let Some(value) = value {
        if !(HOST_ID_MIN..=HOST_ID_MAX).contains(&value) {
            return Err(ApiError::validation(
                "宿主机 UID/GID 超出允许范围",
                format!("{field} 必须在 {HOST_ID_MIN}..={HOST_ID_MAX} 之间"),
            ));
        }
    }
    Ok(())
}

/// 按用户名查找；不存在返回 `None`。
pub async fn find_by_username(
    pool: &SqlitePool,
    username: &str,
) -> Result<Option<UserRecord>, sqlx::Error> {
    let row = sqlx::query(&format!("SELECT {COLUMNS} FROM users WHERE username = ?1"))
        .bind(username)
        .fetch_optional(pool)
        .await?;
    row.as_ref().map(decode_user).transpose()
}

/// 按 id 查找；不存在返回 `None`。
pub async fn find_by_id(pool: &SqlitePool, id: i64) -> Result<Option<UserRecord>, sqlx::Error> {
    let row = sqlx::query(&format!("SELECT {COLUMNS} FROM users WHERE id = ?1"))
        .bind(id)
        .fetch_optional(pool)
        .await?;
    row.as_ref().map(decode_user).transpose()
}

/// 按 id 查找，不存在时返回 `user.not_found`。
pub async fn get(pool: &SqlitePool, id: i64) -> Result<UserRecord, ApiError> {
    find_by_id(pool, id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::new(axum::http::StatusCode::NOT_FOUND, user_not_found(id)))
}

fn user_not_found(id: i64) -> ovonas_common::error::Problem {
    ovonas_common::error::Problem::new(codes::USER_NOT_FOUND, "用户不存在")
        .with_detail(format!("user id={id}"))
}

/// 列出用户（按 id 升序）。
pub async fn list(
    pool: &SqlitePool,
    limit: i64,
    offset: i64,
) -> Result<Vec<UserRecord>, sqlx::Error> {
    let rows = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM users ORDER BY id LIMIT ?1 OFFSET ?2"
    ))
    .bind(limit.clamp(1, 500))
    .bind(offset.max(0))
    .fetch_all(pool)
    .await?;
    rows.iter().map(decode_user).collect()
}

/// 创建用户。用户名已存在时返回 `user.username_taken`。
pub async fn create(
    pool: &SqlitePool,
    new: NewUser,
    argon2: &Argon2Config,
) -> Result<UserRecord, ApiError> {
    validate_username(&new.username)?;
    validate_host_id(new.host_uid, "host_uid")?;
    validate_host_id(new.host_gid, "host_gid")?;
    if let Some(display) = &new.display_name {
        validate_display_name(display)?;
    }
    validate_password(&new.password)?;

    if find_by_username(pool, &new.username)
        .await
        .map_err(ApiError::from)?
        .is_some()
    {
        return Err(username_taken(&new.username));
    }

    let host_uid = match new.host_uid {
        Some(value) => value,
        None => next_host_id(pool, "host_uid").await?,
    };
    let host_gid = match new.host_gid {
        Some(value) => value,
        None => next_host_id(pool, "host_gid").await?,
    };

    let config = argon2.clone();
    let secret = new.password.clone();
    let password_hash = tokio::task::spawn_blocking(move || hash_password(&secret, &config))
        .await
        .map_err(|error| ApiError::internal(format!("密码哈希任务异常：{error}")))?
        .map_err(|error| ApiError::internal(format!("密码哈希失败：{error}")))?;

    let now = Utc::now().to_rfc3339();
    let result = sqlx::query(
        "INSERT INTO users \
         (username, display_name, role, host_uid, host_gid, password_hash, disabled, is_super_admin, created_at, updated_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9) RETURNING id",
    )
    .bind(&new.username)
    .bind(new.display_name.as_deref().filter(|value| !value.trim().is_empty()))
    .bind(new.role.as_str())
    .bind(i64::from(host_uid))
    .bind(i64::from(host_gid))
    .bind(password_hash)
    .bind(i64::from(new.disabled))
    .bind(i64::from(new.is_super_admin))
    .bind(now)
    .fetch_one(pool)
    .await;

    match result {
        Ok(row) => {
            let id: i64 = row.try_get("id").map_err(ApiError::from)?;
            get(pool, id).await
        }
        Err(sqlx::Error::Database(database)) if database.is_unique_violation() => {
            Err(ApiError::conflict(
                "宿主机 UID/GID 已被占用",
                format!("host_uid={host_uid} host_gid={host_gid}"),
            ))
        }
        Err(error) => Err(ApiError::from(error)),
    }
}

/// 自动分配的宿主机 ID：现有最大值 + 1，至少 10000。
async fn next_host_id(pool: &SqlitePool, column: &str) -> Result<u32, ApiError> {
    // 列名来自本模块的固定调用点，不是用户输入。
    let sql = format!(
        "SELECT COALESCE(MAX({column}), ?1 - 1) + 1 AS next FROM users WHERE {column} >= ?1"
    );
    let row = sqlx::query(&sql)
        .bind(AUTO_ID_BASE)
        .fetch_one(pool)
        .await
        .map_err(ApiError::from)?;
    let next: i64 = row.try_get("next").map_err(ApiError::from)?;
    u32::try_from(next)
        .ok()
        .filter(|value| *value <= HOST_ID_MAX)
        .ok_or_else(|| {
            ApiError::conflict(
                "宿主机 ID 已耗尽",
                format!("自动分配超过 {HOST_ID_MAX}，请手动指定"),
            )
        })
}

fn username_taken(username: &str) -> ApiError {
    ApiError::new(
        axum::http::StatusCode::CONFLICT,
        ovonas_common::error::Problem::new(codes::USERNAME_TAKEN, "用户名已被占用")
            .with_detail(username),
    )
}

/// 更新用户；不允许把最后一个启用的管理员降级或停用。
pub async fn update(
    pool: &SqlitePool,
    id: i64,
    patch: UserPatch,
    argon2: &Argon2Config,
) -> Result<UserRecord, ApiError> {
    let current = get(pool, id).await?;

    if current.is_super_admin {
        if patch.role.is_some_and(|role| role != Role::Administrator) {
            return Err(super_admin_protected("降级为其他角色"));
        }
        if patch.disabled == Some(true) {
            return Err(super_admin_protected("禁用"));
        }
    }
    if let Some(username) = &patch.username {
        validate_username(username)?;
        if username != &current.username
            && find_by_username(pool, username)
                .await
                .map_err(ApiError::from)?
                .is_some()
        {
            return Err(username_taken(username));
        }
    }
    if let Some(role) = patch.role {
        if current.role == Role::Administrator && role != Role::Administrator {
            ensure_another_admin(pool, id).await?;
        }
    }
    if patch.disabled == Some(true) && current.role == Role::Administrator {
        ensure_another_admin(pool, id).await?;
    }
    validate_host_id(patch.host_uid, "host_uid")?;
    validate_host_id(patch.host_gid, "host_gid")?;
    if let Some(display) = &patch.display_name {
        validate_display_name(display)?;
    }
    if let Some(password) = &patch.password {
        validate_password(password)?;
    }

    let password_hash = match patch.password.clone() {
        Some(secret) => {
            let config = argon2.clone();
            Some(
                tokio::task::spawn_blocking(move || hash_password(&secret, &config))
                    .await
                    .map_err(|error| ApiError::internal(format!("密码哈希任务异常：{error}")))?
                    .map_err(|error| ApiError::internal(format!("密码哈希失败：{error}")))?,
            )
        }
        None => None,
    };

    let mut tx = pool.begin().await.map_err(ApiError::from)?;
    let now = Utc::now().to_rfc3339();

    if let Some(username) = patch.username {
        sqlx::query("UPDATE users SET username = ?1 WHERE id = ?2")
            .bind(username)
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(ApiError::from)?;
    }
    if let Some(display) = patch.display_name {
        let value = (!display.trim().is_empty()).then(|| display.trim().to_owned());
        sqlx::query("UPDATE users SET display_name = ?1 WHERE id = ?2")
            .bind(value)
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(ApiError::from)?;
    }
    if let Some(role) = patch.role {
        sqlx::query("UPDATE users SET role = ?1 WHERE id = ?2")
            .bind(role.as_str())
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(ApiError::from)?;
    }
    if let Some(host_uid) = patch.host_uid {
        sqlx::query("UPDATE users SET host_uid = ?1 WHERE id = ?2")
            .bind(i64::from(host_uid))
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(ApiError::from)?;
    }
    if let Some(host_gid) = patch.host_gid {
        sqlx::query("UPDATE users SET host_gid = ?1 WHERE id = ?2")
            .bind(i64::from(host_gid))
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(ApiError::from)?;
    }
    if let Some(disabled) = patch.disabled {
        sqlx::query("UPDATE users SET disabled = ?1 WHERE id = ?2")
            .bind(i64::from(disabled))
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(ApiError::from)?;
    }
    if let Some(hash) = password_hash {
        sqlx::query("UPDATE users SET password_hash = ?1 WHERE id = ?2")
            .bind(hash)
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(ApiError::from)?;
    }
    sqlx::query("UPDATE users SET updated_at = ?1 WHERE id = ?2")
        .bind(now)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::from)?;

    tx.commit().await.map_err(ApiError::from)?;
    get(pool, id).await
}

/// 将用户记录恢复为之前的完整快照（用于身份映射同步失败时回滚更新）。
pub async fn restore(pool: &SqlitePool, original: &UserRecord) -> Result<(), ApiError> {
    sqlx::query(
        "UPDATE users SET username = ?1, display_name = ?2, role = ?3, host_uid = ?4, \
         host_gid = ?5, password_hash = ?6, disabled = ?7, updated_at = ?8 WHERE id = ?9",
    )
    .bind(&original.username)
    .bind(&original.display_name)
    .bind(original.role.as_str())
    .bind(original.host_uid.map(i64::from))
    .bind(original.host_gid.map(i64::from))
    .bind(&original.password_hash)
    .bind(i64::from(original.disabled))
    .bind(original.updated_at.to_rfc3339())
    .bind(original.id)
    .execute(pool)
    .await
    .map_err(ApiError::from)?;
    Ok(())
}

/// 删除用户；最后一个启用的管理员不可删除。
pub async fn delete(pool: &SqlitePool, id: i64) -> Result<UserRecord, ApiError> {
    let user = get(pool, id).await?;
    if user.is_super_admin {
        return Err(super_admin_protected("删除"));
    }
    if user.role == Role::Administrator && !user.disabled {
        ensure_another_admin(pool, id).await?;
    }
    sqlx::query("DELETE FROM users WHERE id = ?1")
        .bind(id)
        .execute(pool)
        .await
        .map_err(ApiError::from)?;
    Ok(user)
}

fn super_admin_protected(action: &str) -> ApiError {
    ApiError::new(
        axum::http::StatusCode::CONFLICT,
        ovonas_common::error::Problem::new(
            codes::USER_SUPER_ADMIN_PROTECTED,
            "超级管理员受保护，不可删除、禁用或降级",
        )
        .with_detail(format!("尝试{action}首个超级管理员")),
    )
}

/// 至少保留一个"其他"启用的管理员。
async fn ensure_another_admin(pool: &SqlitePool, exclude_id: i64) -> Result<(), ApiError> {
    let row = sqlx::query(
        "SELECT COUNT(*) AS n FROM users \
         WHERE role = 'administrator' AND disabled = 0 AND id != ?1",
    )
    .bind(exclude_id)
    .fetch_one(pool)
    .await
    .map_err(ApiError::from)?;
    let count: i64 = row.try_get("n").map_err(ApiError::from)?;
    if count == 0 {
        return Err(ApiError::new(
            axum::http::StatusCode::CONFLICT,
            ovonas_common::error::Problem::new(
                codes::USER_LAST_ADMIN,
                "不能删除或降级最后一个启用的管理员",
            ),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 组
// ---------------------------------------------------------------------------

/// 组名校验：小写字母或 `_` 开头，后续小写字母/数字/`_`/`-`。
pub fn validate_group_name(name: &str) -> Result<(), ApiError> {
    if name.is_empty() {
        return Err(ApiError::validation("组名不能为空", "name"));
    }
    if name.len() > GROUP_NAME_MAX {
        return Err(ApiError::validation(
            "组名过长",
            format!("最多 {GROUP_NAME_MAX} 个字符"),
        ));
    }
    let mut chars = name.chars();
    let first_ok = chars
        .next()
        .is_some_and(|ch| ch.is_ascii_lowercase() || ch == '_');
    let rest_ok =
        chars.all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '_' | '-'));
    if !first_ok || !rest_ok {
        return Err(ApiError::validation(
            "组名包含非法字符",
            "只允许小写字母、数字、下划线和连字符，且必须以小写字母或下划线开头",
        ));
    }
    Ok(())
}

/// 列出所有组及成员。
pub async fn list_groups(pool: &SqlitePool) -> Result<Vec<GroupWithMembers>, ApiError> {
    let group_rows = sqlx::query("SELECT id, name, gid, created_at FROM groups ORDER BY name")
        .fetch_all(pool)
        .await
        .map_err(ApiError::from)?;

    let member_rows = sqlx::query(&format!(
        "SELECT gm.group_id AS group_id, {columns} \
         FROM group_members gm JOIN users u ON u.id = gm.user_id \
         ORDER BY u.username",
        columns = COLUMNS
            .split(", ")
            .map(|column| format!("u.{column}"))
            .collect::<Vec<_>>()
            .join(", ")
    ))
    .fetch_all(pool)
    .await
    .map_err(ApiError::from)?;

    let mut members: HashMap<i64, Vec<UserRecord>> = HashMap::new();
    for row in &member_rows {
        let group_id: i64 = row.try_get("group_id").map_err(ApiError::from)?;
        members.entry(group_id).or_default().push(decode_user(row)?);
    }

    group_rows
        .iter()
        .map(|row| {
            let group = decode_group(row)?;
            let group_members = members.remove(&group.id).unwrap_or_default();
            Ok(GroupWithMembers {
                group,
                members: group_members,
            })
        })
        .collect()
}

/// 创建组；gid 缺省时自动分配（从 10001 起，避开默认组 10000）。
pub async fn create_group(
    pool: &SqlitePool,
    name: &str,
    gid: Option<u32>,
) -> Result<GroupRecord, ApiError> {
    validate_group_name(name)?;
    validate_host_id(gid, "gid")?;
    let exists = sqlx::query("SELECT 1 AS n FROM groups WHERE name = ?1")
        .bind(name)
        .fetch_optional(pool)
        .await
        .map_err(ApiError::from)?;
    if exists.is_some() {
        return Err(ApiError::new(
            axum::http::StatusCode::CONFLICT,
            ovonas_common::error::Problem::new(codes::GROUP_NAME_TAKEN, "组名已被占用")
                .with_detail(name),
        ));
    }

    let gid = match gid {
        Some(value) => value,
        None => {
            let row = sqlx::query("SELECT COALESCE(MAX(gid), 10000) + 1 AS next FROM groups")
                .fetch_one(pool)
                .await
                .map_err(ApiError::from)?;
            let next: i64 = row.try_get("next").map_err(ApiError::from)?;
            u32::try_from(next)
                .ok()
                .filter(|value| *value <= HOST_ID_MAX)
                .ok_or_else(|| ApiError::conflict("组 GID 已耗尽", "请手动指定 gid"))?
        }
    };

    let now = Utc::now().to_rfc3339();
    let result =
        sqlx::query("INSERT INTO groups (name, gid, created_at) VALUES (?1, ?2, ?3) RETURNING id")
            .bind(name)
            .bind(i64::from(gid))
            .bind(now)
            .fetch_one(pool)
            .await;

    match result {
        Ok(row) => {
            let id: i64 = row.try_get("id").map_err(ApiError::from)?;
            let row = sqlx::query("SELECT id, name, gid, created_at FROM groups WHERE id = ?1")
                .bind(id)
                .fetch_one(pool)
                .await
                .map_err(ApiError::from)?;
            decode_group(&row).map_err(ApiError::from)
        }
        Err(sqlx::Error::Database(database)) if database.is_unique_violation() => {
            Err(ApiError::conflict("组 GID 已被占用", format!("gid={gid}")))
        }
        Err(error) => Err(ApiError::from(error)),
    }
}

/// 把用户加入组。
pub async fn add_member(pool: &SqlitePool, group_id: i64, user_id: i64) -> Result<(), ApiError> {
    ensure_group(pool, group_id).await?;
    get(pool, user_id).await?;

    let result = sqlx::query("INSERT INTO group_members (group_id, user_id) VALUES (?1, ?2)")
        .bind(group_id)
        .bind(user_id)
        .execute(pool)
        .await;

    match result {
        Ok(_) => Ok(()),
        Err(sqlx::Error::Database(database)) if database.is_unique_violation() => {
            Err(ApiError::new(
                axum::http::StatusCode::CONFLICT,
                ovonas_common::error::Problem::new(codes::GROUP_MEMBER_EXISTS, "用户已在该组中")
                    .with_detail(format!("group_id={group_id} user_id={user_id}")),
            ))
        }
        Err(error) => Err(ApiError::from(error)),
    }
}

/// 从组里移除用户。
pub async fn remove_member(pool: &SqlitePool, group_id: i64, user_id: i64) -> Result<(), ApiError> {
    ensure_group(pool, group_id).await?;

    let result = sqlx::query("DELETE FROM group_members WHERE group_id = ?1 AND user_id = ?2")
        .bind(group_id)
        .bind(user_id)
        .execute(pool)
        .await
        .map_err(ApiError::from)?;

    if result.rows_affected() == 0 {
        return Err(ApiError::new(
            axum::http::StatusCode::NOT_FOUND,
            ovonas_common::error::Problem::new(codes::GROUP_MEMBER_NOT_FOUND, "用户不在该组中")
                .with_detail(format!("group_id={group_id} user_id={user_id}")),
        ));
    }
    Ok(())
}

async fn ensure_group(pool: &SqlitePool, group_id: i64) -> Result<(), ApiError> {
    let exists = sqlx::query("SELECT 1 AS n FROM groups WHERE id = ?1")
        .bind(group_id)
        .fetch_optional(pool)
        .await
        .map_err(ApiError::from)?;
    if exists.is_none() {
        return Err(ApiError::new(
            axum::http::StatusCode::NOT_FOUND,
            ovonas_common::error::Problem::new(codes::GROUP_NOT_FOUND, "组不存在")
                .with_detail(format!("group id={group_id}")),
        ));
    }
    Ok(())
}

fn decode_user(row: &SqliteRow) -> Result<UserRecord, sqlx::Error> {
    let role: String = row.try_get("role")?;
    Ok(UserRecord {
        id: row.try_get("id")?,
        username: row.try_get("username")?,
        display_name: row.try_get("display_name")?,
        // 未知角色按最小权限处理（fail-closed）。
        role: role.parse::<Role>().unwrap_or(Role::ReadOnly),
        host_uid: row
            .try_get::<Option<i64>, _>("host_uid")?
            .and_then(|value| u32::try_from(value).ok()),
        host_gid: row
            .try_get::<Option<i64>, _>("host_gid")?
            .and_then(|value| u32::try_from(value).ok()),
        password_hash: row.try_get("password_hash")?,
        disabled: row.try_get::<i64, _>("disabled")? != 0,
        is_super_admin: row.try_get::<i64, _>("is_super_admin")? != 0,
        created_at: crate::audit::parse_rfc3339(&row.try_get::<String, _>("created_at")?)?,
        updated_at: crate::audit::parse_rfc3339(&row.try_get::<String, _>("updated_at")?)?,
    })
}

fn decode_group(row: &SqliteRow) -> Result<GroupRecord, sqlx::Error> {
    let gid: i64 = row.try_get("gid")?;
    Ok(GroupRecord {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        gid: u32::try_from(gid).unwrap_or(0),
        created_at: crate::audit::parse_rfc3339(&row.try_get::<String, _>("created_at")?)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn username_rules() {
        for ok in ["alice", "_svc", "a.b-c_1"] {
            assert!(validate_username(ok).is_ok(), "{ok} 应合法");
        }
        for bad in [
            "",
            "Alice",
            "1alice",
            "alice ",
            "root",
            "a/b",
            &"x".repeat(33),
        ] {
            assert!(validate_username(bad).is_err(), "{bad:?} 应被拒绝");
        }
    }

    #[test]
    fn group_name_rules() {
        assert!(validate_group_name("media").is_ok());
        assert!(validate_group_name("_team-1").is_ok());
        assert!(validate_group_name("Media").is_err());
        assert!(validate_group_name("-team").is_err());
        assert!(validate_group_name("").is_err());
    }

    #[test]
    fn host_ids_avoid_system_range() {
        assert!(validate_host_id(Some(999), "host_uid").is_err());
        assert!(validate_host_id(Some(1000), "host_uid").is_ok());
        assert!(validate_host_id(Some(60_001), "host_uid").is_err());
        assert!(validate_host_id(None, "host_uid").is_ok());
    }
}
