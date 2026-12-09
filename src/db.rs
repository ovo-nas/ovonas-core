//! SQLite 连接、迁移与升级前备份（§19-1 / §21.4）。
//!
//! 迁移文件内置于二进制（`sqlx::migrate!`），不需要运行期读取磁盘上的 SQL 文件。

use std::path::{Path, PathBuf};
use std::time::Duration;

use ovonas_common::config::DatabaseConfig;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{SqlitePool, migrate::MigrateError};

/// 数据库初始化错误。启动阶段致命，直接终止进程。
#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("无法创建数据库目录 {path}：{source}")]
    Directory {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("无法连接 SQLite：{0}")]
    Connect(#[source] sqlx::Error),
    #[error("数据库迁移失败：{0}")]
    Migrate(#[source] MigrateError),
    #[error("升级前备份失败：{0}")]
    Backup(#[source] sqlx::Error),
    #[error("查询迁移状态失败：{0}")]
    Query(#[source] sqlx::Error),
}

/// 打开（必要时创建）数据库连接池。
pub async fn connect(config: &DatabaseConfig) -> Result<SqlitePool, DbError> {
    if let Some(parent) = config.path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|source| DbError::Directory {
                path: parent.to_path_buf(),
                source,
            })?;
        }
    }

    let options = SqliteConnectOptions::new()
        .filename(&config.path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        // 并发写时宁可短暂等待，也不立即返回 SQLITE_BUSY。
        .busy_timeout(Duration::from_secs(5))
        .foreign_keys(true);

    SqlitePoolOptions::new()
        .max_connections(config.max_connections.max(1))
        .connect_with(options)
        .await
        .map_err(DbError::Connect)
}

/// 执行内置迁移。迁移是幂等的，已应用的版本会跳过。
pub async fn migrate(pool: &SqlitePool) -> Result<(), DbError> {
    sqlx::migrate!("./migrations")
        .run(pool)
        .await
        .map_err(DbError::Migrate)
}

/// 是否存在尚未应用的迁移。
///
/// 只在"确实要升级"时备份：避免每次重启都产生一份无意义的数据库快照。
/// `_sqlx_migrations` 不存在视为首次迁移（需要备份保护已有数据文件）。
pub async fn has_pending_migrations(pool: &SqlitePool) -> Result<bool, DbError> {
    let migrator = sqlx::migrate!("./migrations");
    let known: std::collections::HashSet<i64> = migrator.iter().map(|m| m.version).collect();

    let applied: Vec<i64> =
        match sqlx::query_scalar::<_, i64>("SELECT version FROM _sqlx_migrations")
            .fetch_all(pool)
            .await
        {
            Ok(rows) => rows,
            Err(sqlx::Error::Database(error)) if error.message().contains("no such table") => {
                return Ok(true);
            }
            Err(error) => return Err(DbError::Query(error)),
        };

    let applied: std::collections::HashSet<i64> = applied.into_iter().collect();
    Ok(!known.is_subset(&applied))
}

/// 判断数据库文件是否存在且非空（用于决定是否需要升级前备份）。
#[must_use]
pub fn has_existing_database(config: &DatabaseConfig) -> bool {
    std::fs::metadata(&config.path)
        .map(|meta| meta.len() > 0)
        .unwrap_or(false)
}

/// 升级前备份：用 `VACUUM INTO` 生成一致快照（WAL 下直接 `cp` 会丢页）。
///
/// 返回生成的备份路径；数据库为空或首次创建时返回 `None`。
pub async fn backup_database(
    pool: &SqlitePool,
    config: &DatabaseConfig,
) -> Result<Option<PathBuf>, DbError> {
    if !has_existing_database(config) {
        return Ok(None);
    }

    std::fs::create_dir_all(&config.backup_dir).map_err(|source| DbError::Directory {
        path: config.backup_dir.clone(),
        source,
    })?;

    let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%SZ");
    let target = config.backup_dir.join(format!("ovonas-{stamp}.db"));
    if target.exists() {
        // 同一秒内重复启动：覆盖上一次的备份没有意义，直接跳过。
        return Ok(Some(target));
    }

    let target_sql = target.to_string_lossy().into_owned();
    sqlx::query("VACUUM INTO ?1")
        .bind(target_sql)
        .execute(pool)
        .await
        .map_err(DbError::Backup)?;

    prune_backups(&config.backup_dir, 7);
    Ok(Some(target))
}

/// 只保留最近 `keep` 份备份；清理失败不影响启动。
fn prune_backups(dir: &Path, keep: usize) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut backups: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("ovonas-") && name.ends_with(".db"))
        })
        .collect();
    if backups.len() <= keep {
        return;
    }
    backups.sort();
    let remove_count = backups.len() - keep;
    for path in backups.into_iter().take(remove_count) {
        if let Err(error) = std::fs::remove_file(&path) {
            tracing::warn!(path = %path.display(), %error, "清理旧数据库备份失败");
        }
    }
}
