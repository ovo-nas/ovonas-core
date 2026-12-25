//! 文件共享记录（§6）：SMB / WebDAV / FTP 的共享定义。
//!
//! 共享只描述“哪个池的哪个目录以什么协议暴露”，不复制文件、不改权限。
//! 真正的鉴权与文件访问由各协议层完成：
//! * SMB：Samba 的 `smb.conf` 片段；
//! * WebDAV / FTP：Core 内置服务，所有文件 I/O 经 Helper。

use chrono::{DateTime, Utc};
use ovonas_common::error::{Problem, codes};
use ovonas_common::ids::PoolId;
use serde::{Deserialize, Serialize};
use sqlx::sqlite::SqliteRow;
use sqlx::{Row, SqlitePool};

use crate::error::ApiError;

/// 共享协议。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShareProtocol {
    Smb,
    Webdav,
    Ftp,
    Nfs,
}

impl ShareProtocol {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Smb => "smb",
            Self::Webdav => "webdav",
            Self::Ftp => "ftp",
            Self::Nfs => "nfs",
        }
    }

    pub fn parse(value: &str) -> Result<Self, ApiError> {
        match value.trim().to_ascii_lowercase().as_str() {
            "smb" | "cifs" => Ok(Self::Smb),
            "webdav" => Ok(Self::Webdav),
            "ftp" => Ok(Self::Ftp),
            "nfs" => Ok(Self::Nfs),
            other => Err(ApiError::validation(
                "不支持的共享协议",
                format!("{other}（只支持 smb / webdav / ftp / nfs）"),
            )),
        }
    }
}

impl std::str::FromStr for ShareProtocol {
    type Err = ApiError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// 共享记录。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareRecord {
    pub id: String,
    pub name: String,
    pub protocol: ShareProtocol,
    pub pool_id: PoolId,
    /// 相对池根的目录；空字符串表示池根。
    pub path: String,
    pub read_only: bool,
    pub guest_ok: bool,
    pub enabled: bool,
    pub comment: Option<String>,
    /// 允许访问的 ovoNAS 用户 id；空数组表示所有已映射用户。
    pub allowed_users: Vec<i64>,
    /// 允许访问的 ovoNAS 组 id；与 allowed_users 取并集。
    pub allowed_groups: Vec<i64>,
    /// NFS 客户端列表（空格分隔的客户端/CIDR）；仅 NFS 共享使用。
    pub nfs_clients: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// 新建共享。
#[derive(Debug, Clone)]
pub struct NewShare {
    pub name: String,
    pub protocol: ShareProtocol,
    pub pool_id: PoolId,
    pub path: String,
    pub read_only: bool,
    pub guest_ok: bool,
    pub enabled: bool,
    pub comment: Option<String>,
    pub allowed_users: Vec<i64>,
    pub allowed_groups: Vec<i64>,
    pub nfs_clients: String,
}

/// 部分更新；`None` 表示不修改。
#[derive(Debug, Default, Clone)]
pub struct SharePatch {
    pub name: Option<String>,
    pub path: Option<String>,
    pub read_only: Option<bool>,
    pub guest_ok: Option<bool>,
    pub enabled: Option<bool>,
    pub comment: Option<String>,
    pub allowed_users: Option<Vec<i64>>,
    pub allowed_groups: Option<Vec<i64>>,
    pub nfs_clients: Option<String>,
}

const COLUMNS: &str = "id, name, protocol, pool_id, path, read_only, guest_ok, enabled, comment, allowed_users, allowed_groups, nfs_clients, created_at, updated_at";

fn decode(row: &SqliteRow) -> Result<ShareRecord, ApiError> {
    let protocol: String = row.try_get("protocol").map_err(ApiError::from)?;
    let pool_id: String = row.try_get("pool_id").map_err(ApiError::from)?;
    Ok(ShareRecord {
        id: row.try_get("id").map_err(ApiError::from)?,
        name: row.try_get("name").map_err(ApiError::from)?,
        protocol: ShareProtocol::parse(&protocol)?,
        pool_id: pool_id
            .parse::<PoolId>()
            .map_err(|_| ApiError::internal(format!("共享 {pool_id} 的 pool_id 不是合法 UUID")))?,
        path: row.try_get("path").map_err(ApiError::from)?,
        read_only: row.try_get::<i64, _>("read_only").map_err(ApiError::from)? != 0,
        guest_ok: row.try_get::<i64, _>("guest_ok").map_err(ApiError::from)? != 0,
        enabled: row.try_get::<i64, _>("enabled").map_err(ApiError::from)? != 0,
        comment: row.try_get("comment").map_err(ApiError::from)?,
        allowed_users: parse_ids(row, "allowed_users")?,
        allowed_groups: parse_ids(row, "allowed_groups")?,
        nfs_clients: row.try_get("nfs_clients").map_err(ApiError::from)?,
        created_at: row.try_get("created_at").map_err(ApiError::from)?,
        updated_at: row.try_get("updated_at").map_err(ApiError::from)?,
    })
}

fn parse_ids(row: &SqliteRow, column: &str) -> Result<Vec<i64>, ApiError> {
    let raw: String = row.try_get(column).map_err(ApiError::from)?;
    serde_json::from_str(&raw)
        .map_err(|error| ApiError::internal(format!("{column} 不是合法 JSON：{error}")))
}

fn encode_ids(ids: &[i64]) -> Result<String, ApiError> {
    serde_json::to_string(ids)
        .map_err(|error| ApiError::internal(format!("序列化允许列表失败：{error}")))
}

/// 共享名：小写字母/数字开头，2..=32 个字符，允许 `_` 与 `-`。
pub fn validate_name(name: &str) -> Result<String, ApiError> {
    let name = name.trim();
    if name.len() < 2 || name.len() > 32 {
        return Err(ApiError::validation(
            "共享名长度不合法",
            "需要 2..=32 个字符",
        ));
    }
    let mut chars = name.chars();
    let first = chars.next().unwrap_or_default();
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return Err(ApiError::validation("共享名必须以小写字母或数字开头", name));
    }
    if !chars.all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '_' | '-')) {
        return Err(ApiError::validation(
            "共享名只允许小写字母、数字、下划线和连字符",
            name,
        ));
    }
    Ok(name.to_owned())
}

/// 共享路径：相对池根，不能包含 `..`、绝对路径或 NUL。
pub fn validate_path(path: &str) -> Result<String, ApiError> {
    let path = path.trim().trim_matches('/');
    // 空字符串表示共享整个池根，是合法值。
    if path.is_empty() {
        return Ok(String::new());
    }
    if path.contains('\0') || path.starts_with('/') {
        return Err(ApiError::validation("共享路径不合法", path));
    }
    if path
        .split('/')
        .any(|part| part.is_empty() || part == ".." || part == ".")
    {
        return Err(ApiError::validation(
            "共享路径不能包含空组件、. 或 ..",
            path,
        ));
    }
    Ok(path.to_owned())
}

/// NFS 客户端列表：空格分隔的单个客户端/CIDR；禁止括号与换行，避免注入 exports 选项。
pub fn validate_nfs_clients(clients: &str) -> Result<String, ApiError> {
    let clients = clients.trim();
    if clients.is_empty() {
        return Err(ApiError::validation(
            "NFS 客户端列表不能为空",
            "nfs_clients",
        ));
    }
    if clients.chars().any(char::is_control) {
        return Err(ApiError::validation(
            "NFS 客户端列表不能包含控制字符",
            "nfs_clients",
        ));
    }
    let mut out = Vec::new();
    for token in clients.split_whitespace() {
        if token.len() > 64
            || token.contains(['(', ')', '\n', '\r', '\0', ',', '*'])
            || !token
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | ':' | '/' | '-' | '_'))
        {
            return Err(ApiError::validation(
                "NFS 客户端格式不合法（禁止通配符 *）",
                token,
            ));
        }
        out.push(token);
    }
    Ok(out.join(" "))
}

/// NFS（AUTH_SYS）无法按 ovoNAS 用户/组做内核级过滤：要求显式客户端列表，
/// 并且不允许同时设置 allowed_users/allowed_groups，避免误以为已按用户收敛。
fn validate_nfs_policy(
    protocol: ShareProtocol,
    allowed_users: &[i64],
    allowed_groups: &[i64],
    nfs_clients: &str,
) -> Result<(), ApiError> {
    if protocol == ShareProtocol::Nfs {
        validate_nfs_clients(nfs_clients)?;
        if !allowed_users.is_empty() || !allowed_groups.is_empty() {
            return Err(ApiError::validation(
                "NFS AUTH_SYS 不支持按用户/组过滤，请清空允许用户和用户组，使用客户端限制与目录权限",
                "allowed_users/allowed_groups",
            ));
        }
    }
    Ok(())
}

/// WebDAV / FTP / SMB 的 ACL 策略：未选择用户/组时，只有 SMB 明确允许 guest
/// 才可创建；其余协议要求至少一个允许用户或组，避免“空 ACL 被误当作全员可访问”。
fn validate_acl_policy(
    protocol: ShareProtocol,
    guest_ok: bool,
    allowed_users: &[i64],
    allowed_groups: &[i64],
) -> Result<(), ApiError> {
    if allowed_users.is_empty() && allowed_groups.is_empty() {
        match protocol {
            ShareProtocol::Nfs => {}
            ShareProtocol::Smb if guest_ok => {}
            ShareProtocol::Smb | ShareProtocol::Webdav | ShareProtocol::Ftp => {
                return Err(ApiError::validation(
                    "请选择允许的用户或用户组（仅 SMB 可改为明确允许 guest）",
                    "allowed_users/allowed_groups",
                ));
            }
        }
    }
    Ok(())
}

/// 列出共享；`protocol` 可选过滤。
pub async fn list(
    pool: &SqlitePool,
    protocol: Option<ShareProtocol>,
) -> Result<Vec<ShareRecord>, ApiError> {
    let rows = if let Some(protocol) = protocol {
        sqlx::query(&format!(
            "SELECT {COLUMNS} FROM shares WHERE protocol = ?1 ORDER BY name"
        ))
        .bind(protocol.as_str())
        .fetch_all(pool)
        .await
    } else {
        sqlx::query(&format!("SELECT {COLUMNS} FROM shares ORDER BY name"))
            .fetch_all(pool)
            .await
    }
    .map_err(ApiError::from)?;
    rows.iter().map(decode).collect()
}

/// 按 id 查共享。
pub async fn get(pool: &SqlitePool, id: &str) -> Result<ShareRecord, ApiError> {
    let row = sqlx::query(&format!("SELECT {COLUMNS} FROM shares WHERE id = ?1"))
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| {
            ApiError::from_problem(
                Problem::new(codes::NOT_FOUND, "共享不存在").with_detail(id.to_owned()),
            )
        })?;
    decode(&row)
}

/// 创建共享。
pub async fn create(pool: &SqlitePool, new: NewShare) -> Result<ShareRecord, ApiError> {
    let name = validate_name(&new.name)?;
    let path = validate_path(&new.path)?;
    validate_nfs_policy(
        new.protocol,
        &new.allowed_users,
        &new.allowed_groups,
        &new.nfs_clients,
    )?;
    validate_acl_policy(
        new.protocol,
        new.guest_ok,
        &new.allowed_users,
        &new.allowed_groups,
    )?;
    let stored_nfs_clients = if new.protocol == ShareProtocol::Nfs {
        validate_nfs_clients(&new.nfs_clients)?
    } else {
        String::new()
    };
    let now = Utc::now().to_rfc3339();
    let id = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO shares \
         (id, name, protocol, pool_id, path, read_only, guest_ok, enabled, comment, \
          allowed_users, allowed_groups, nfs_clients, created_at, updated_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?13)",
    )
    .bind(&id)
    .bind(&name)
    .bind(new.protocol.as_str())
    .bind(new.pool_id.to_string())
    .bind(&path)
    .bind(i64::from(new.read_only))
    .bind(i64::from(new.guest_ok))
    .bind(i64::from(new.enabled))
    .bind(
        new.comment
            .as_deref()
            .filter(|value| !value.trim().is_empty()),
    )
    .bind(encode_ids(&new.allowed_users)?)
    .bind(encode_ids(&new.allowed_groups)?)
    .bind(stored_nfs_clients)
    .bind(now)
    .execute(pool)
    .await
    .map_err(map_write_error)?;
    get(pool, &id).await
}

/// 更新共享。
pub async fn update(
    pool: &SqlitePool,
    id: &str,
    patch: SharePatch,
) -> Result<ShareRecord, ApiError> {
    let current = get(pool, id).await?;
    let effective_users = patch
        .allowed_users
        .as_deref()
        .unwrap_or(&current.allowed_users);
    let effective_groups = patch
        .allowed_groups
        .as_deref()
        .unwrap_or(&current.allowed_groups);
    let effective_clients = patch.nfs_clients.as_deref().unwrap_or(&current.nfs_clients);
    let effective_guest = patch.guest_ok.unwrap_or(current.guest_ok);
    validate_nfs_policy(
        current.protocol,
        effective_users,
        effective_groups,
        effective_clients,
    )?;
    validate_acl_policy(
        current.protocol,
        effective_guest,
        effective_users,
        effective_groups,
    )?;
    let mut tx = pool.begin().await.map_err(ApiError::from)?;
    let now = Utc::now().to_rfc3339();

    if let Some(name) = patch.name {
        sqlx::query("UPDATE shares SET name = ?1 WHERE id = ?2")
            .bind(validate_name(&name)?)
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(map_write_error)?;
    }
    if let Some(path) = patch.path {
        sqlx::query("UPDATE shares SET path = ?1 WHERE id = ?2")
            .bind(validate_path(&path)?)
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(ApiError::from)?;
    }
    for (column, value) in [
        ("read_only", patch.read_only),
        ("guest_ok", patch.guest_ok),
        ("enabled", patch.enabled),
    ] {
        if let Some(value) = value {
            // 列名来自固定数组，不是用户输入。
            sqlx::query(&format!("UPDATE shares SET {column} = ?1 WHERE id = ?2"))
                .bind(i64::from(value))
                .bind(id)
                .execute(&mut *tx)
                .await
                .map_err(ApiError::from)?;
        }
    }
    if let Some(comment) = patch.comment {
        sqlx::query("UPDATE shares SET comment = ?1 WHERE id = ?2")
            .bind((!comment.trim().is_empty()).then(|| comment.trim().to_owned()))
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(ApiError::from)?;
    }
    if let Some(users) = patch.allowed_users {
        sqlx::query("UPDATE shares SET allowed_users = ?1 WHERE id = ?2")
            .bind(encode_ids(&users)?)
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(ApiError::from)?;
    }
    if let Some(groups) = patch.allowed_groups {
        sqlx::query("UPDATE shares SET allowed_groups = ?1 WHERE id = ?2")
            .bind(encode_ids(&groups)?)
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(ApiError::from)?;
    }
    if let Some(clients) = patch.nfs_clients {
        let stored = if current.protocol == ShareProtocol::Nfs {
            validate_nfs_clients(&clients)?
        } else {
            String::new()
        };
        sqlx::query("UPDATE shares SET nfs_clients = ?1 WHERE id = ?2")
            .bind(stored)
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(ApiError::from)?;
    }
    sqlx::query("UPDATE shares SET updated_at = ?1 WHERE id = ?2")
        .bind(now)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::from)?;
    tx.commit().await.map_err(ApiError::from)?;
    get(pool, id).await
}

/// 删除共享。
pub async fn delete(pool: &SqlitePool, id: &str) -> Result<(), ApiError> {
    let result = sqlx::query("DELETE FROM shares WHERE id = ?1")
        .bind(id)
        .execute(pool)
        .await
        .map_err(ApiError::from)?;
    if result.rows_affected() == 0 {
        return Err(ApiError::from_problem(
            Problem::new(codes::NOT_FOUND, "共享不存在").with_detail(id.to_owned()),
        ));
    }
    Ok(())
}

fn map_write_error(error: sqlx::Error) -> ApiError {
    if let sqlx::Error::Database(database) = &error {
        if database.is_unique_violation() {
            return ApiError::conflict("共享名已被占用", database.message().to_owned());
        }
        if database.is_foreign_key_violation() {
            return ApiError::validation("存储池不存在", database.message().to_owned());
        }
    }
    ApiError::from(error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_names_and_paths() {
        assert!(validate_name("media").is_ok());
        assert!(validate_name("Media").is_err());
        assert!(validate_name("a b").is_err());
        assert_eq!(validate_path("/docs/").expect("path"), "docs");
        assert!(validate_path("../etc").is_err());
        assert!(validate_path("a//b").is_err());
    }

    #[test]
    fn protocol_parses_aliases() {
        assert_eq!(
            ShareProtocol::parse("SMB").expect("smb"),
            ShareProtocol::Smb
        );
        assert_eq!(
            ShareProtocol::parse("cifs").expect("cifs"),
            ShareProtocol::Smb
        );
        assert_eq!(
            ShareProtocol::parse("nfs").expect("nfs"),
            ShareProtocol::Nfs
        );
    }
}

#[cfg(test)]
mod path_tests {
    use super::*;

    #[test]
    fn path_allows_pool_root_and_relative_children() {
        assert_eq!(validate_path("").expect("root"), "");
        assert_eq!(validate_path("/").expect("root slash"), "");
        assert_eq!(
            validate_path(" media/movies ").expect("relative"),
            "media/movies"
        );
        assert!(validate_path("../etc").is_err());
        assert!(validate_path("a//b").is_err());
        assert!(validate_path("a/./b").is_err());
    }

    #[test]
    fn nfs_clients_rejects_option_injection() {
        assert!(validate_nfs_clients("192.168.1.0/24").is_ok());
        assert!(validate_nfs_clients("*").is_err());
        assert!(validate_nfs_clients("10.0.0.0/8(rw)").is_err());
        assert!(validate_nfs_clients("host\nno_root_squash").is_err());
    }
}
