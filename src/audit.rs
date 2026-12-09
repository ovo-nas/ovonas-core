//! 审计事件写入与查询（§2.1 / ADR-0004）。
//!
//! 审计表只追加：这里只提供 `record` 与 `recent`，不提供更新与删除。
//! 写入失败不会让业务请求失败，但一定会留下 `tracing` 错误日志——
//! 审计丢失是严重问题，不能静默吞掉。

use ovonas_common::audit::{Actor, AuditEvent, AuditOutcome, AuditSource};
use ovonas_common::ids::AuditId;
use sqlx::{Row, SqlitePool};

/// 审计事件仓库。
#[derive(Debug, Clone)]
pub struct AuditLog {
    pool: SqlitePool,
}

impl AuditLog {
    #[must_use]
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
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

        Ok(())
    }

    /// 便捷写入：失败只记日志。
    pub async fn record_lossy(&self, event: &AuditEvent) {
        if let Err(error) = self.record(event).await {
            tracing::error!(error = %error, action = %event.action, "审计事件写入失败");
        }
    }

    /// 最近的审计事件，按时间倒序。
    pub async fn recent(&self, limit: i64) -> Result<Vec<AuditEvent>, sqlx::Error> {
        let rows = sqlx::query(
            "SELECT id, at, source, actor_kind, actor_name, actor_uid, action, target, outcome, request_id, detail \
             FROM audit_events ORDER BY at DESC LIMIT ?1",
        )
        .bind(limit.clamp(1, 500))
        .fetch_all(&self.pool)
        .await?;

        rows.iter().map(decode_event).collect()
    }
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
