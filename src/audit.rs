//! 审计事件写入与查询（§2.1 / ADR-0004）。
//!
//! 审计表只追加：这里只提供 `record` 与 `recent`，不提供更新与删除。
//! 写入失败不会让业务请求失败，但一定会留下 `tracing` 错误日志——
//! 审计丢失是严重问题，不能静默吞掉。

use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use ovonas_common::audit::{Actor, AuditEvent, AuditOutcome, AuditSource};
use ovonas_common::ids::AuditId;
use sqlx::{Row, SqlitePool};

/// 审计事件仓库。
///
/// 双写：SQLite（可查询、随管理状态备份）与 JSON Lines 文件（与 Helper 同格式，
/// 便于集中收集，进程崩溃或数据库损坏时仍可追溯）。文件写失败只记日志。
#[derive(Debug, Clone)]
pub struct AuditLog {
    pool: SqlitePool,
    file: Option<Arc<Mutex<Option<std::fs::File>>>>,
    file_path: Option<PathBuf>,
}

impl AuditLog {
    /// 只写数据库（测试与嵌入式场景）。
    #[must_use]
    pub fn new(pool: SqlitePool) -> Self {
        Self {
            pool,
            file: None,
            file_path: None,
        }
    }

    /// 数据库 + JSON Lines 文件双写。
    #[must_use]
    pub fn with_file(pool: SqlitePool, path: impl Into<PathBuf>) -> Self {
        Self {
            pool,
            file: Some(Arc::new(Mutex::new(None))),
            file_path: Some(path.into()),
        }
    }

    /// 追加一条审计事件。
    pub async fn record(&self, event: &AuditEvent) -> Result<(), sqlx::Error> {
        let detail = match &event.detail {
            Some(value) => Some(
                serde_json::to_string(value)
                    .map_err(|error| sqlx::Error::Encode(Box::new(error)))?,
            ),
            None => None,
        };

        sqlx::query(
            "INSERT INTO audit_events \
             (id, at, source, actor_kind, actor_name, actor_uid, action, target, outcome, request_id, detail) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        )
        .bind(event.id.to_string())
        .bind(event.at.to_rfc3339())
        .bind(event.source.as_str())
        .bind(&event.actor.kind)
        .bind(&event.actor.name)
        .bind(event.actor.uid.map(i64::from))
        .bind(&event.action)
        .bind(&event.target)
        .bind(event.outcome.as_str())
        .bind(&event.request_id)
        .bind(detail)
        .execute(&self.pool)
        .await?;

        self.append_file(event);
        Ok(())
    }

    /// 与 Helper 相同格式的 JSON Lines 追加；失败只告警。
    fn append_file(&self, event: &AuditEvent) {
        let (Some(file), Some(path)) = (&self.file, &self.file_path) else {
            return;
        };

        let line = match serde_json::to_string(event) {
            Ok(line) => line,
            Err(error) => {
                tracing::error!(error = %error, "审计事件序列化失败");
                return;
            }
        };

        let mut guard = match file.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };

        if guard.is_none() {
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let mut options = std::fs::OpenOptions::new();
            options.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                // O_NOFOLLOW：拒绝符号链接，避免被替换到任意文件。
                options.mode(0o660).custom_flags(0o400000);
            }
            match options.open(path) {
                Ok(handle) => *guard = Some(handle),
                Err(error) => {
                    tracing::error!(path = %path.display(), error = %error, "审计日志文件不可写");
                    return;
                }
            }
        }

        if let Some(handle) = guard.as_mut() {
            let mut record = line;
            record.push('\n');
            if let Err(error) = handle
                .write_all(record.as_bytes())
                .and_then(|()| handle.flush())
            {
                tracing::error!(path = %path.display(), error = %error, "审计日志文件写入失败");
                *guard = None;
            }
        }
    }

    /// 便捷写入：失败只记日志。
    pub async fn record_lossy(&self, event: &AuditEvent) {
        if let Err(error) = self.record(event).await {
            tracing::error!(error = %error, action = %event.action, "审计事件写入失败");
        }
    }

    /// 最近的审计事件，按时间倒序。
    pub async fn recent(&self, limit: i64) -> Result<Vec<AuditEvent>, sqlx::Error> {
        self.query(&AuditFilter {
            limit: Some(limit),
            ..AuditFilter::default()
        })
        .await
    }

    /// 清空 SQLite 审计表并截断 JSONL 审计文件（清空动作本身由调用方重新记录）。
    pub async fn clear(&self) -> Result<u64, sqlx::Error> {
        let affected = sqlx::query("DELETE FROM audit_events")
            .execute(&self.pool)
            .await?
            .rows_affected();
        if let (Some(file), Some(path)) = (&self.file, &self.file_path) {
            let mut guard = match file.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            *guard = None;
            if let Ok(handle) = std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(path)
            {
                let _ = handle.sync_all();
            }
        }
        Ok(affected)
    }

    /// 带过滤的查询（`GET /api/v1/audit`）。
    ///
    /// 只做参数化等值过滤 + 固定模块前缀条件，不拼接用户输入；`limit` 强制夹到 1..=500。
    pub async fn query(&self, filter: &AuditFilter) -> Result<Vec<AuditEvent>, sqlx::Error> {
        let where_clause = filter_where_clause(filter);
        let sql = format!(
            "SELECT id, at, source, actor_kind, actor_name, actor_uid, action, target, outcome, request_id, detail \
             FROM audit_events {where_clause} ORDER BY at DESC LIMIT ? OFFSET ?"
        );
        let mut query = sqlx::query(&sql);
        if let Some(action) = &filter.action {
            query = query.bind(action);
        }
        if let Some(outcome) = filter.outcome {
            query = query.bind(outcome.as_str());
        }
        if let Some(source) = filter.source {
            query = query.bind(source.as_str());
        }
        query = query
            .bind(filter.limit.unwrap_or(100).clamp(1, 500))
            .bind(filter.offset.unwrap_or(0).max(0));

        let rows = query.fetch_all(&self.pool).await?;
        rows.iter().map(decode_event).collect()
    }

    /// 与 [`Self::query`] 使用相同过滤条件的总数。
    pub async fn count(&self, filter: &AuditFilter) -> Result<i64, sqlx::Error> {
        let where_clause = filter_where_clause(filter);
        let sql = format!("SELECT COUNT(*) FROM audit_events {where_clause}");
        let mut query = sqlx::query_scalar::<_, i64>(&sql);
        if let Some(action) = &filter.action {
            query = query.bind(action);
        }
        if let Some(outcome) = filter.outcome {
            query = query.bind(outcome.as_str());
        }
        if let Some(source) = filter.source {
            query = query.bind(source.as_str());
        }
        query.fetch_one(&self.pool).await
    }
}

/// 审计模块固定映射：只用于固定的 SQL 前缀条件，不接受任意用户 SQL。
pub fn is_valid_audit_module(module: &str) -> bool {
    matches!(
        module,
        "auth" | "storage" | "file" | "share" | "user" | "app" | "system"
    )
}

fn audit_module_condition(module: &str) -> Option<&'static str> {
    match module {
        "auth" => Some("action LIKE 'auth.%'"),
        "storage" => Some("(action LIKE 'storage.%' OR action LIKE 'rpc.storage_%')"),
        "file" => Some("(action LIKE 'file.%' OR action LIKE 'rpc.file_%')"),
        "share" => Some(
            "(action LIKE 'share.%' OR action LIKE 'rpc.smb_%' OR action LIKE 'rpc.nfs_%' \
              OR action LIKE 'rpc.shares_%')",
        ),
        "user" => {
            Some("(action LIKE 'user.%' OR action LIKE 'group.%' OR action LIKE 'rpc.identity_%')")
        }
        "app" => {
            Some("(action LIKE 'app.%' OR action LIKE 'runtime.%' OR action LIKE 'rpc.runtime_%')")
        }
        "system" => Some(
            "NOT (action LIKE 'auth.%' OR action LIKE 'storage.%' OR action LIKE 'rpc.storage_%' \
              OR action LIKE 'file.%' OR action LIKE 'rpc.file_%' \
              OR action LIKE 'share.%' OR action LIKE 'rpc.smb_%' OR action LIKE 'rpc.nfs_%' \
              OR action LIKE 'rpc.shares_%' OR action LIKE 'user.%' OR action LIKE 'group.%' \
              OR action LIKE 'rpc.identity_%' OR action LIKE 'app.%' OR action LIKE 'runtime.%' \
              OR action LIKE 'rpc.runtime_%')",
        ),
        _ => None,
    }
}

fn filter_where_clause(filter: &AuditFilter) -> String {
    let mut conditions: Vec<String> = Vec::new();
    if filter.action.is_some() {
        conditions.push("action = ?".to_owned());
    }
    if filter.outcome.is_some() {
        conditions.push("outcome = ?".to_owned());
    }
    if filter.source.is_some() {
        conditions.push("source = ?".to_owned());
    }
    if let Some(module) = &filter.module {
        if let Some(condition) = audit_module_condition(module) {
            conditions.push(condition.to_owned());
        }
    }
    if conditions.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", conditions.join(" AND "))
    }
}

/// 审计查询条件。
#[derive(Debug, Clone, Default)]
pub struct AuditFilter {
    /// 1..=500，默认 100。
    pub limit: Option<i64>,
    pub offset: Option<i64>,
    /// 精确匹配动作名，例如 `auth.login`。
    pub action: Option<String>,
    pub outcome: Option<AuditOutcome>,
    pub source: Option<AuditSource>,
    /// 固定模块：auth / storage / file / share / user / app / system。
    pub module: Option<String>,
}

fn decode_event(row: &sqlx::sqlite::SqliteRow) -> Result<AuditEvent, sqlx::Error> {
    let id: String = row.try_get("id")?;
    let at: String = row.try_get("at")?;
    let source: String = row.try_get("source")?;
    let outcome: String = row.try_get("outcome")?;
    let detail: Option<String> = row.try_get("detail")?;

    Ok(AuditEvent {
        id: id.parse::<AuditId>().map_err(|error| {
            sqlx::Error::Decode(Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("审计事件 id 不是 UUID：{error}"),
            )))
        })?,
        at: parse_rfc3339(&at)?,
        source: match source.as_str() {
            "helper" => AuditSource::Helper,
            _ => AuditSource::Core,
        },
        actor: Actor {
            kind: row.try_get("actor_kind")?,
            name: row.try_get("actor_name")?,
            uid: row
                .try_get::<Option<i64>, _>("actor_uid")?
                .and_then(|value| u32::try_from(value).ok()),
        },
        action: row.try_get("action")?,
        target: row.try_get("target")?,
        outcome: match outcome.as_str() {
            "failure" => AuditOutcome::Failure,
            "denied" => AuditOutcome::Denied,
            _ => AuditOutcome::Success,
        },
        request_id: row.try_get("request_id")?,
        detail: match detail {
            Some(text) => Some(serde_json::from_str(&text).map_err(|error| {
                sqlx::Error::Decode(Box::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("审计 detail 不是合法 JSON：{error}"),
                )))
            })?),
            None => None,
        },
    })
}

pub(crate) fn parse_rfc3339(value: &str) -> Result<chrono::DateTime<chrono::Utc>, sqlx::Error> {
    chrono::DateTime::parse_from_rfc3339(value)
        .map(|value| value.with_timezone(&chrono::Utc))
        .map_err(|error| {
            sqlx::Error::Decode(Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("时间不是 RFC3339：{value}（{error}）"),
            )))
        })
}
