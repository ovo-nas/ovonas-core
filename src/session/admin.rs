//! 管理员账号读写。
//!
//! `users` 是唯一的身份来源（P1 起由 `0002_users.sql` 接管，P0 的 `admin_users`
//! 在迁移时已复制过来）：Core 用 Argon2id 校验密码，Helper 只在校验通过后签发票据。
//! 初始管理员的创建属于安装流程（安装脚本 / `ovocli`），运行期 Core 不会凭空生成账号；
//! `bootstrap_from_env` 只是调试入口。

use ovonas_common::auth::Role;
use ovonas_common::config::Argon2Config;
use ovonas_common::secret::SecretString;
use sqlx::{Row, SqlitePool};

use crate::error::ApiError;
use crate::session::password::hash_password;

/// 数据库中的管理员记录。
#[derive(Debug, Clone)]
pub struct AdminUser {
    pub id: i64,
    pub username: String,
    pub password_hash: String,
    pub role: Role,
    /// 同一人的宿主机 sudo 用户 uid（二次认证时用于审计）。
    pub host_uid: Option<u32>,
    /// 被停用的账号不能登录（密码校验通过后才提示，避免枚举用户名）。
    pub disabled: bool,
}

/// 按用户名查找；不存在返回 `Ok(None)`。
pub async fn find_by_username(
    pool: &SqlitePool,
    username: &str,
) -> Result<Option<AdminUser>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT id, username, password_hash, role, host_uid, disabled FROM users WHERE username = ?1",
    )
    .bind(username)
    .fetch_optional(pool)
    .await?;

    let Some(row) = row else {
        return Ok(None);
    };

    let role: String = row.try_get("role")?;
    Ok(Some(AdminUser {
        id: row.try_get("id")?,
        username: row.try_get("username")?,
        password_hash: row.try_get("password_hash")?,
        // 未知角色按最小权限处理（fail-closed）。
        role: role.parse::<Role>().unwrap_or(Role::ReadOnly),
        host_uid: row
            .try_get::<Option<i64>, _>("host_uid")?
            .and_then(|value| u32::try_from(value).ok()),
        disabled: row.try_get::<i64, _>("disabled")? != 0,
    }))
}

/// 创建（或覆盖）一个账号；返回数据库 id。
pub async fn upsert_user(
    pool: &SqlitePool,
    username: &str,
    password: &SecretString,
    role: Role,
    host_uid: Option<u32>,
    host_gid: Option<u32>,
    argon2: &Argon2Config,
) -> Result<i64, ApiError> {
    let username = username.trim();
    if username.is_empty() {
        return Err(ApiError::validation("用户名不能为空", "username"));
    }

    let password_hash = hash_password(password, argon2)
        .map_err(|error| ApiError::internal(format!("密码哈希失败：{error}")))?;
    let now = chrono::Utc::now().to_rfc3339();

    sqlx::query(
        "INSERT INTO users (username, password_hash, role, host_uid, host_gid, created_at, updated_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6) \
         ON CONFLICT (username) DO UPDATE SET \
            password_hash = excluded.password_hash, \
            role = excluded.role, \
            host_uid = COALESCE(excluded.host_uid, users.host_uid), \
            host_gid = COALESCE(excluded.host_gid, users.host_gid), \
            disabled = 0, \
            updated_at = excluded.updated_at",
    )
    .bind(username)
    .bind(password_hash)
    .bind(role.as_str())
    .bind(host_uid.map(i64::from))
    .bind(host_gid.map(i64::from))
    .bind(now)
    .execute(pool)
    .await
    .map_err(ApiError::from)?;

    let row = sqlx::query("SELECT id FROM users WHERE username = ?1")
        .bind(username)
        .fetch_one(pool)
        .await
        .map_err(ApiError::from)?;
    row.try_get("id").map_err(ApiError::from)
}

/// 账号数量。
pub async fn count(pool: &SqlitePool) -> Result<i64, sqlx::Error> {
    let row = sqlx::query("SELECT COUNT(*) AS n FROM users")
        .fetch_one(pool)
        .await?;
    row.try_get("n")
}

/// 调试入口：`users` 为空且设置了环境变量时，创建一个管理员。
///
/// * `OVONAS_BOOTSTRAP_ADMIN_USER`（默认 `admin`）
/// * `OVONAS_BOOTSTRAP_ADMIN_PASSWORD`（必须显式设置）
///
/// 这不是正式安装流程——安装脚本 / `ovocli` 才是；密码只读环境变量、不落日志，
/// 创建后建议立刻用 CLI 重新设置。返回新建的用户名。
pub async fn bootstrap_from_env(
    pool: &SqlitePool,
    argon2: &Argon2Config,
) -> Result<Option<String>, ApiError> {
    // 开发者体验：允许显式映射宿主机 UID/GID，文件浏览器才能以真实身份执行。
    let host_uid = std::env::var("OVONAS_BOOTSTRAP_ADMIN_UID")
        .ok()
        .and_then(|raw| raw.trim().parse::<u32>().ok());
    let host_gid = std::env::var("OVONAS_BOOTSTRAP_ADMIN_GID")
        .ok()
        .and_then(|raw| raw.trim().parse::<u32>().ok());

    if count(pool).await.map_err(ApiError::from)? > 0 {
        // 已有数据库：只在账号尚未映射时补齐，避免覆盖用户在界面里改过的值。
        if let (Some(uid), Some(gid)) = (host_uid, host_gid) {
            let username =
                std::env::var("OVONAS_BOOTSTRAP_ADMIN_USER").unwrap_or_else(|_| "admin".to_owned());
            sqlx::query(
                "UPDATE users SET host_uid = ?1, host_gid = ?2, updated_at = ?3 \
                 WHERE username = ?4 AND host_uid IS NULL AND host_gid IS NULL",
            )
            .bind(i64::from(uid))
            .bind(i64::from(gid))
            .bind(chrono::Utc::now().to_rfc3339())
            .bind(&username)
            .execute(pool)
            .await
            .map_err(ApiError::from)?;
        }
        return Ok(None);
    }
    let Ok(password) = std::env::var("OVONAS_BOOTSTRAP_ADMIN_PASSWORD") else {
        return Ok(None);
    };
    if password.is_empty() {
        return Ok(None);
    }
    let username =
        std::env::var("OVONAS_BOOTSTRAP_ADMIN_USER").unwrap_or_else(|_| "admin".to_owned());
    let secret = SecretString::new(password);
    upsert_user(
        pool,
        &username,
        &secret,
        Role::Administrator,
        host_uid,
        host_gid,
        argon2,
    )
    .await?;
    // 调试/首次环境变量引导创建的管理员同样作为受保护的超级管理员。
    sqlx::query(
        "UPDATE users SET is_super_admin = 1 \
         WHERE username = ?1 AND NOT EXISTS (SELECT 1 FROM users WHERE is_super_admin = 1)",
    )
    .bind(&username)
    .execute(pool)
    .await
    .map_err(ApiError::from)?;
    Ok(Some(username))
}
