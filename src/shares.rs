//! 文件共享协议开关（SMB / WebDAV / FTP / NFS）。
//!
//! 不再逐条创建共享记录：每个协议一个开关，启用后自动把**所有在线存储池**
//! 暴露给已认证用户；访问范围由系统权限与个人 UUID 目录隔离。
//! 协议开关与 NFS 客户端列表持久化在 `share_protocols` 表。

use sqlx::{Row, SqlitePool};

use crate::app::AppState;
use crate::error::ApiError;
use ovonas_storage::pool::PoolStatus;

/// 共享协议。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShareProtocol {
    Smb,
    Webdav,
    Ftp,
    Nfs,
}

impl ShareProtocol {
    /// 固定顺序：SMB / WebDAV / FTP / NFS。
    pub const ALL: [Self; 4] = [Self::Smb, Self::Webdav, Self::Ftp, Self::Nfs];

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

/// 协议开关记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolRecord {
    pub protocol: ShareProtocol,
    pub enabled: bool,
    /// NFS 客户端列表（仅 NFS 使用）。
    pub nfs_clients: String,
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

fn decode(row: &sqlx::sqlite::SqliteRow) -> Result<ProtocolRecord, ApiError> {
    let protocol: String = row.try_get("protocol").map_err(ApiError::from)?;
    Ok(ProtocolRecord {
        protocol: ShareProtocol::parse(&protocol)?,
        enabled: row.try_get::<i64, _>("enabled").map_err(ApiError::from)? != 0,
        nfs_clients: row.try_get("nfs_clients").map_err(ApiError::from)?,
    })
}

/// 列出 4 个协议开关（固定 SMB / WebDAV / FTP / NFS 顺序）。
pub async fn list_protocols(pool: &SqlitePool) -> Result<Vec<ProtocolRecord>, ApiError> {
    let rows = sqlx::query(
        "SELECT protocol, enabled, nfs_clients FROM share_protocols \
         ORDER BY CASE protocol WHEN 'smb' THEN 1 WHEN 'webdav' THEN 2 \
                                WHEN 'ftp' THEN 3 WHEN 'nfs' THEN 4 ELSE 5 END",
    )
    .fetch_all(pool)
    .await
    .map_err(ApiError::from)?;
    let records = rows.iter().map(decode).collect::<Result<Vec<_>, _>>()?;
    if records.len() != ShareProtocol::ALL.len() {
        return Err(ApiError::internal(
            "share_protocols 表缺少协议记录（数据库迁移不完整）",
        ));
    }
    Ok(records)
}

/// 读取单个协议开关。
pub async fn get_protocol(
    pool: &SqlitePool,
    protocol: ShareProtocol,
) -> Result<ProtocolRecord, ApiError> {
    let row = sqlx::query(
        "SELECT protocol, enabled, nfs_clients FROM share_protocols WHERE protocol = ?1",
    )
    .bind(protocol.as_str())
    .fetch_optional(pool)
    .await
    .map_err(ApiError::from)?
    .ok_or_else(|| ApiError::internal(format!("缺少协议记录：{}", protocol.as_str())))?;
    decode(&row)
}

/// 写入协议开关与 NFS 客户端列表（调用方完成校验）。
pub async fn save_protocol(
    pool: &SqlitePool,
    protocol: ShareProtocol,
    enabled: bool,
    nfs_clients: &str,
) -> Result<ProtocolRecord, ApiError> {
    let stored_clients = if protocol == ShareProtocol::Nfs {
        nfs_clients.trim().to_owned()
    } else {
        String::new()
    };
    sqlx::query("UPDATE share_protocols SET enabled = ?1, nfs_clients = ?2 WHERE protocol = ?3")
        .bind(i64::from(enabled))
        .bind(stored_clients)
        .bind(protocol.as_str())
        .execute(pool)
        .await
        .map_err(ApiError::from)?;
    get_protocol(pool, protocol).await
}

/// 首次启动时从部署配置 `config.toml` 导入协议开关初值；之后以数据库为准。
pub async fn seed_protocols(state: &AppState) -> Result<(), ApiError> {
    let seeded: Option<i64> = sqlx::query_scalar("SELECT seeded FROM share_meta WHERE id = 1")
        .fetch_optional(&state.db)
        .await
        .map_err(ApiError::from)?;
    if seeded.unwrap_or(1) != 0 {
        return Ok(());
    }
    let mut tx = state.db.begin().await.map_err(ApiError::from)?;
    for (protocol, enabled) in [
        (ShareProtocol::Smb, state.config.shares.smb_enabled),
        (ShareProtocol::Webdav, state.config.shares.webdav_enabled),
        (ShareProtocol::Ftp, state.config.shares.ftp_enabled),
        (ShareProtocol::Nfs, state.config.shares.nfs_enabled),
    ] {
        sqlx::query("UPDATE share_protocols SET enabled = ?1 WHERE protocol = ?2")
            .bind(i64::from(enabled))
            .bind(protocol.as_str())
            .execute(&mut *tx)
            .await
            .map_err(ApiError::from)?;
    }
    sqlx::query("UPDATE share_meta SET seeded = 1 WHERE id = 1")
        .execute(&mut *tx)
        .await
        .map_err(ApiError::from)?;
    tx.commit().await.map_err(ApiError::from)?;
    Ok(())
}

/// 把数据库中的协议开关同步到运行时状态（启动时调用）。
pub async fn sync_runtime(state: &AppState) -> Result<(), ApiError> {
    let records = list_protocols(&state.db).await?;
    let mut flags = crate::share_runtime::ShareFlags::default();
    for record in records {
        flags.set(record.protocol, record.enabled);
    }
    state.share_runtime.set_flags(flags);
    Ok(())
}

/// 当前可共享的存储池：只暴露已挂载且在线的池。
pub async fn shared_pools(state: &AppState) -> Result<Vec<crate::storage::PoolRecord>, ApiError> {
    let mut pools = state.storage.list().await?;
    pools.retain(|pool| pool.status == PoolStatus::Online);
    Ok(pools)
}

#[cfg(test)]
mod tests {
    use super::*;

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
            ShareProtocol::parse("webdav").expect("webdav"),
            ShareProtocol::Webdav
        );
        assert_eq!(
            ShareProtocol::parse("ftp").expect("ftp"),
            ShareProtocol::Ftp
        );
        assert_eq!(
            ShareProtocol::parse("nfs").expect("nfs"),
            ShareProtocol::Nfs
        );
        assert!(ShareProtocol::parse("afp").is_err());
        assert_eq!(
            ShareProtocol::ALL.map(ShareProtocol::as_str),
            ["smb", "webdav", "ftp", "nfs"]
        );
    }

    #[test]
    fn nfs_clients_rejects_option_injection() {
        assert!(validate_nfs_clients("192.168.1.0/24 10.0.0.5").is_ok());
        assert!(validate_nfs_clients("127.0.0.1/32 ::1/128").is_ok());
        assert!(validate_nfs_clients("").is_err());
        assert!(validate_nfs_clients("*").is_err());
        assert!(validate_nfs_clients("10.0.0.0/8(rw)").is_err());
        assert!(validate_nfs_clients("host\nno_root_squash").is_err());
    }
}
