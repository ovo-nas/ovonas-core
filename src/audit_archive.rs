//! 审计日志归档：策略持久化、JSONL 导出、任务执行与周期触发。
//!
//! 只归档 Core 的 SQLite `audit_events` 表，`/var/log/ovonas/audit.log`
//! 追加文件保持只追加语义，不在这里移动或截断。归档文件写入
//! `<database.backup_dir>/audit/`，权限 0600，文件名由服务端生成。

use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use ovonas_common::audit::{Actor, AuditEvent, AuditOutcome, AuditSource};
use ovonas_common::error::{Problem, codes};
use ovonas_common::task::Task;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sqlx::{Row as _, SqlitePool};
use uuid::Uuid;

use crate::app::AppState;
use crate::audit::decode_event;

/// 任务类型与互斥目标。
pub const TASK_KIND: &str = "audit.archive";
pub const TASK_TARGET: &str = "audit/archive";
const O_NOFOLLOW: i32 = 0o400000;
const BATCH_SIZE: i64 = 1000;
const CHECK_INTERVAL: Duration = Duration::from_secs(60);

fn default_by_size() -> bool {
    true
}

fn default_size_threshold_mb() -> i64 {
    100
}

fn default_age_threshold_days() -> i64 {
    30
}

fn default_keep_archives() -> i64 {
    7
}

/// 审计归档策略（单行表 id=1）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArchivePolicy {
    pub enabled: bool,
    #[serde(default = "default_by_size")]
    pub by_size: bool,
    #[serde(default = "default_size_threshold_mb")]
    pub size_threshold_mb: i64,
    #[serde(default)]
    pub by_age: bool,
    #[serde(default = "default_age_threshold_days")]
    pub age_threshold_days: i64,
    #[serde(default = "default_keep_archives")]
    pub keep_archives: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

impl Default for ArchivePolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            by_size: true,
            size_threshold_mb: default_size_threshold_mb(),
            by_age: false,
            age_threshold_days: default_age_threshold_days(),
            keep_archives: default_keep_archives(),
            updated_at: None,
        }
    }
}

/// 一次归档的记录。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArchiveRecord {
    pub id: String,
    pub created_at: String,
    pub file_name: String,
    pub from_at: Option<String>,
    pub to_at: String,
    pub rows_count: i64,
    pub bytes: i64,
    pub sha256: String,
    pub trigger: String,
}

/// 策略视图（前端弹窗与保存位置展示用）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchivePolicyView {
    #[serde(flatten)]
    pub policy: ArchivePolicy,
    pub archive_dir: String,
    pub last_archive: Option<ArchiveRecord>,
}

/// 归档历史列表。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveList {
    pub items: Vec<ArchiveRecord>,
    pub total: i64,
}

/// 归档任务载荷。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveTaskPayload {
    /// `manual` / `age` / `size`。
    pub trigger: String,
    /// RFC3339 截止时间（包含该时刻）。
    pub cutoff: String,
    #[serde(default = "default_actor_kind")]
    pub actor_kind: String,
    #[serde(default = "default_actor_name")]
    pub actor_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_uid: Option<u32>,
}

fn default_actor_kind() -> String {
    "system".to_owned()
}

fn default_actor_name() -> String {
    "system".to_owned()
}

impl ArchiveTaskPayload {
    #[must_use]
    pub fn system(trigger: &str, cutoff: String) -> Self {
        Self {
            trigger: trigger.to_owned(),
            cutoff,
            actor_kind: "system".to_owned(),
            actor_name: "system".to_owned(),
            actor_uid: None,
        }
    }

    #[must_use]
    pub fn manual(cutoff: String, actor: Actor) -> Self {
        Self {
            trigger: "manual".to_owned(),
            cutoff,
            actor_kind: actor.kind,
            actor_name: actor.name,
            actor_uid: actor.uid,
        }
    }

    fn actor(&self) -> Actor {
        Actor {
            kind: self.actor_kind.clone(),
            name: self.actor_name.clone(),
            uid: self.actor_uid,
        }
    }
}

/// 校验策略字段范围。
pub fn validate_policy(policy: &ArchivePolicy) -> Result<(), Problem> {
    if policy.enabled && !policy.by_size && !policy.by_age {
        return Err(Problem::new(
            codes::VALIDATION,
            "启用自动归档时至少选择一种归档条件",
        ));
    }
    if !(1..=102_400).contains(&policy.size_threshold_mb) {
        return Err(Problem::new(
            codes::VALIDATION,
            "大小阈值必须在 1–102400 MB 之间",
        ));
    }
    if !(1..=3650).contains(&policy.age_threshold_days) {
        return Err(Problem::new(
            codes::VALIDATION,
            "时间阈值必须在 1–3650 天之间",
        ));
    }
    if !(1..=100).contains(&policy.keep_archives) {
        return Err(Problem::new(codes::VALIDATION, "保留份数必须在 1–100 之间"));
    }
    Ok(())
}

/// 读取归档策略；未配置时返回默认值。
pub async fn load_policy(pool: &SqlitePool) -> Result<ArchivePolicy, Problem> {
    let row = sqlx::query(
        "SELECT enabled, by_size, size_threshold_mb, by_age, age_threshold_days, \
         keep_archives, updated_at FROM audit_archive_policy WHERE id = 1",
    )
    .fetch_optional(pool)
    .await
    .map_err(db_problem)?;
    let Some(row) = row else {
        return Ok(ArchivePolicy::default());
    };
    Ok(ArchivePolicy {
        enabled: row.try_get::<i64, _>("enabled").map_err(db_problem)? != 0,
        by_size: row.try_get::<i64, _>("by_size").map_err(db_problem)? != 0,
        size_threshold_mb: row.try_get("size_threshold_mb").map_err(db_problem)?,
        by_age: row.try_get::<i64, _>("by_age").map_err(db_problem)? != 0,
        age_threshold_days: row.try_get("age_threshold_days").map_err(db_problem)?,
        keep_archives: row.try_get("keep_archives").map_err(db_problem)?,
        updated_at: row.try_get("updated_at").map_err(db_problem)?,
    })
}

/// 保存归档策略并返回新值。
pub async fn save_policy(
    pool: &SqlitePool,
    policy: &ArchivePolicy,
) -> Result<ArchivePolicy, Problem> {
    validate_policy(policy)?;
    let now = Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO audit_archive_policy \
         (id, enabled, by_size, size_threshold_mb, by_age, age_threshold_days, keep_archives, updated_at) \
         VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7) \
         ON CONFLICT(id) DO UPDATE SET enabled = excluded.enabled, \
         by_size = excluded.by_size, size_threshold_mb = excluded.size_threshold_mb, \
         by_age = excluded.by_age, age_threshold_days = excluded.age_threshold_days, \
         keep_archives = excluded.keep_archives, updated_at = excluded.updated_at",
    )
    .bind(i64::from(policy.enabled))
    .bind(i64::from(policy.by_size))
    .bind(policy.size_threshold_mb)
    .bind(i64::from(policy.by_age))
    .bind(policy.age_threshold_days)
    .bind(policy.keep_archives)
    .bind(&now)
    .execute(pool)
    .await
    .map_err(db_problem)?;
    let mut saved = policy.clone();
    saved.updated_at = Some(now);
    Ok(saved)
}

/// 最近一次归档记录。
pub async fn last_archive(pool: &SqlitePool) -> Result<Option<ArchiveRecord>, Problem> {
    let row = sqlx::query(
        "SELECT id, created_at, file_name, from_at, to_at, rows_count, bytes, sha256, trigger \
         FROM audit_archives ORDER BY created_at DESC, id DESC LIMIT 1",
    )
    .fetch_optional(pool)
    .await
    .map_err(db_problem)?;
    row.as_ref().map(decode_archive).transpose()
}

/// 归档历史分页。
pub async fn list_archives(
    pool: &SqlitePool,
    limit: i64,
    offset: i64,
) -> Result<ArchiveList, Problem> {
    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_archives")
        .fetch_one(pool)
        .await
        .map_err(db_problem)?;
    let rows = sqlx::query(
        "SELECT id, created_at, file_name, from_at, to_at, rows_count, bytes, sha256, trigger \
         FROM audit_archives ORDER BY created_at DESC, id DESC LIMIT ?1 OFFSET ?2",
    )
    .bind(limit.clamp(1, 200))
    .bind(offset.max(0))
    .fetch_all(pool)
    .await
    .map_err(db_problem)?;
    let items = rows
        .iter()
        .map(decode_archive)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ArchiveList { items, total })
}

/// 读取策略视图（包含服务端固定保存位置与最近归档）。
pub async fn policy_view(
    pool: &SqlitePool,
    archive_dir: &Path,
) -> Result<ArchivePolicyView, Problem> {
    Ok(ArchivePolicyView {
        policy: load_policy(pool).await?,
        archive_dir: archive_dir.display().to_string(),
        last_archive: last_archive(pool).await?,
    })
}

fn decode_archive(row: &sqlx::sqlite::SqliteRow) -> Result<ArchiveRecord, Problem> {
    Ok(ArchiveRecord {
        id: row.try_get("id").map_err(db_problem)?,
        created_at: row.try_get("created_at").map_err(db_problem)?,
        file_name: row.try_get("file_name").map_err(db_problem)?,
        from_at: row.try_get("from_at").map_err(db_problem)?,
        to_at: row.try_get("to_at").map_err(db_problem)?,
        rows_count: row.try_get("rows_count").map_err(db_problem)?,
        bytes: row.try_get("bytes").map_err(db_problem)?,
        sha256: row.try_get("sha256").map_err(db_problem)?,
        trigger: row.try_get("trigger").map_err(db_problem)?,
    })
}

fn db_problem(error: sqlx::Error) -> Problem {
    Problem::new(codes::INTERNAL, "审计归档数据库操作失败").with_detail(error.to_string())
}

/// 归档目录：固定位于数据库备份目录下的 `audit/`。
#[must_use]
pub fn archive_dir_from_backup(backup_dir: &Path) -> PathBuf {
    backup_dir.join("audit")
}

async fn count_events_to(pool: &SqlitePool, cutoff: &str) -> Result<i64, Problem> {
    sqlx::query_scalar("SELECT COUNT(*) FROM audit_events WHERE at <= ?1")
        .bind(cutoff)
        .fetch_one(pool)
        .await
        .map_err(db_problem)
}

async fn estimate_table_bytes(pool: &SqlitePool) -> Result<i64, Problem> {
    sqlx::query_scalar(
        "SELECT COALESCE(SUM( \
            LENGTH(id) + LENGTH(at) + LENGTH(source) + LENGTH(actor_kind) \
            + LENGTH(actor_name) + LENGTH(action) + LENGTH(outcome) \
            + LENGTH(COALESCE(actor_uid, '')) + LENGTH(COALESCE(target, '')) \
            + LENGTH(COALESCE(request_id, '')) + LENGTH(COALESCE(detail, '')) + 96 \
         ), 0) FROM audit_events",
    )
    .fetch_one(pool)
    .await
    .map_err(db_problem)
}

async fn size_cutoff(
    pool: &SqlitePool,
    total_bytes: i64,
    threshold: i64,
) -> Result<Option<String>, Problem> {
    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events")
        .fetch_one(pool)
        .await
        .map_err(db_problem)?;
    if total == 0 {
        return Ok(None);
    }
    // 按“超出阈值的量 + 25% 余量”估算需要归档的最旧行数，而不是固定砍一半。
    let average = (total_bytes / total).max(1);
    let excess = (total_bytes - threshold).max(1);
    let target = excess.saturating_add(threshold / 4);
    let count_needed = ((target + average - 1) / average).max(1);
    let offset = (count_needed - 1).clamp(0, total - 1);
    let cutoff: Option<String> =
        sqlx::query_scalar("SELECT at FROM audit_events ORDER BY at ASC, id ASC LIMIT 1 OFFSET ?1")
            .bind(offset)
            .fetch_optional(pool)
            .await
            .map_err(db_problem)?;
    Ok(cutoff)
}

/// 按当前策略判断是否需要创建自动归档任务；返回任务引用（如已存在任务则忽略）。
pub async fn maybe_enqueue_auto(state: &AppState) -> Result<Option<String>, Problem> {
    let policy = load_policy(&state.db).await?;
    if !policy.enabled {
        return Ok(None);
    }
    let now = Utc::now();
    let mut cutoff: Option<(String, &'static str)> = None;
    if policy.by_age {
        let age_cutoff = (now - ChronoDuration::days(policy.age_threshold_days)).to_rfc3339();
        if count_events_to(&state.db, &age_cutoff).await? > 0 {
            cutoff = Some((age_cutoff, "age"));
        }
    }
    if cutoff.is_none() && policy.by_size {
        let threshold = policy.size_threshold_mb.saturating_mul(1024 * 1024);
        let total_bytes = estimate_table_bytes(&state.db).await?;
        if total_bytes >= threshold
            && let Some(size_cutoff) = size_cutoff(&state.db, total_bytes, threshold).await?
        {
            cutoff = Some((size_cutoff, "size"));
        }
    }
    let Some((cutoff, trigger)) = cutoff else {
        return Ok(None);
    };
    let task = Task::new(
        TASK_KIND,
        serde_json::to_value(ArchiveTaskPayload::system(trigger, cutoff)).map_err(|error| {
            Problem::new(codes::INTERNAL, "归档任务序列化失败").with_detail(error.to_string())
        })?,
    )
    .with_target(TASK_TARGET);
    match state.tasks.enqueue(&task, None).await {
        Ok(created) => Ok(Some(created.id.to_string())),
        Err(error) if error.problem().code == codes::CONFLICT => Ok(None),
        Err(error) => Err(error.into_problem()),
    }
}

/// 启动周期归档检查（每 60 秒读取一次策略，达到阈值时入队）。
pub fn spawn(state: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(CHECK_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            if let Err(error) = maybe_enqueue_auto(&state).await {
                tracing::warn!(%error, "审计归档策略检查失败");
            }
        }
    })
}

/// 执行一个审计归档任务（本地操作，不需要 Helper 票据）。
pub async fn run_task(
    pool: &SqlitePool,
    backup_dir: &Path,
    task: &Task,
) -> Result<Option<Value>, Problem> {
    let payload: ArchiveTaskPayload =
        serde_json::from_value(task.payload.clone()).map_err(|error| {
            Problem::new(codes::VALIDATION, "归档任务载荷不合法").with_detail(error.to_string())
        })?;
    if !matches!(payload.trigger.as_str(), "manual" | "age" | "size") {
        return Err(Problem::new(codes::VALIDATION, "归档任务触发类型不合法"));
    }
    // 只接受规范 RFC3339；非法时间不会被拼进 SQL 比较值。
    chrono::DateTime::parse_from_rfc3339(&payload.cutoff).map_err(|error| {
        Problem::new(codes::VALIDATION, "归档截止时间不合法").with_detail(error.to_string())
    })?;
    let total = count_events_to(pool, &payload.cutoff).await?;
    if total == 0 {
        return Ok(Some(json!({ "rows": 0, "trigger": payload.trigger })));
    }
    let archive_dir = archive_dir_from_backup(backup_dir);
    prepare_archive_dir(&archive_dir)?;

    let stamp = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let suffix = Uuid::new_v4().simple().to_string();
    let file_name = format!("audit-{stamp}-{}.jsonl", &suffix[..8]);
    let path = archive_dir.join(&file_name);
    let mut options = std::fs::OpenOptions::new();
    options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW);
    let mut file = options.open(&path).map_err(|error| {
        Problem::new(codes::INTERNAL, "创建审计归档文件失败").with_detail(error.to_string())
    })?;

    let mut hasher = Sha256::new();
    let mut bytes_total: u64 = 0;
    let mut rows_total: i64 = 0;
    let mut from_at: Option<String> = None;
    let mut cursor_at: Option<String> = None;
    let mut cursor_id: Option<String> = None;
    let mut exported_ids: Vec<String> = Vec::new();
    let mut read_tx = pool.begin().await.map_err(db_problem)?;

    let write_result: Result<(), Problem> = async {
        loop {
            let rows = match (&cursor_at, &cursor_id) {
                (Some(at), Some(id)) => sqlx::query(
                    "SELECT id, at, source, actor_kind, actor_name, actor_uid, action, target, \
                     outcome, request_id, detail FROM audit_events \
                     WHERE at <= ?1 AND (at > ?2 OR (at = ?2 AND id > ?3)) \
                     ORDER BY at ASC, id ASC LIMIT ?4",
                )
                .bind(&payload.cutoff)
                .bind(at)
                .bind(id)
                .bind(BATCH_SIZE)
                .fetch_all(&mut *read_tx)
                .await
                .map_err(db_problem)?,
                _ => sqlx::query(
                    "SELECT id, at, source, actor_kind, actor_name, actor_uid, action, target, \
                     outcome, request_id, detail FROM audit_events \
                     WHERE at <= ?1 ORDER BY at ASC, id ASC LIMIT ?2",
                )
                .bind(&payload.cutoff)
                .bind(BATCH_SIZE)
                .fetch_all(&mut *read_tx)
                .await
                .map_err(db_problem)?,
            };
            if rows.is_empty() {
                break;
            }
            for row in rows {
                let event = decode_event(&row).map_err(|error| {
                    Problem::new(codes::INTERNAL, "读取审计事件失败").with_detail(error.to_string())
                })?;
                let mut line = serde_json::to_string(&event).map_err(|error| {
                    Problem::new(codes::INTERNAL, "序列化审计事件失败")
                        .with_detail(error.to_string())
                })?;
                line.push('\n');
                file.write_all(line.as_bytes()).map_err(|error| {
                    Problem::new(codes::INTERNAL, "写入审计归档失败").with_detail(error.to_string())
                })?;
                hasher.update(line.as_bytes());
                bytes_total += line.len() as u64;
                rows_total += 1;
                if from_at.is_none() {
                    from_at = Some(event.at.to_rfc3339());
                }
                cursor_at = Some(event.at.to_rfc3339());
                cursor_id = Some(event.id.to_string());
                exported_ids.push(event.id.to_string());
            }
        }
        file.sync_all().map_err(|error| {
            Problem::new(codes::INTERNAL, "同步审计归档文件失败").with_detail(error.to_string())
        })?;
        Ok(())
    }
    .await;
    if let Err(problem) = write_result {
        let _ = read_tx.rollback().await;
        let _ = std::fs::remove_file(&path);
        return Err(problem);
    }
    read_tx.commit().await.map_err(db_problem)?;
    drop(file);
    if rows_total == 0 {
        let _ = std::fs::remove_file(&path);
        return Ok(Some(json!({ "rows": 0, "trigger": payload.trigger })));
    }
    let digest = hex(&hasher.finalize());
    let metadata = std::fs::symlink_metadata(&path).map_err(|error| {
        Problem::new(codes::INTERNAL, "校验审计归档文件失败").with_detail(error.to_string())
    })?;
    if !metadata.file_type().is_file() || metadata.len() != bytes_total {
        let _ = std::fs::remove_file(&path);
        return Err(Problem::new(codes::INTERNAL, "审计归档文件校验失败"));
    }

    let now = Utc::now().to_rfc3339();
    let archive_id = Uuid::new_v4().to_string();
    let mut tx = pool.begin().await.map_err(db_problem)?;
    // 只删除本次快照中实际导出的 id，避免并发插入/清理导致误删未归档事件。
    let mut removed: i64 = 0;
    for chunk in exported_ids.chunks(400) {
        let placeholders = (0..chunk.len())
            .map(|index| format!("?{}", index + 1))
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!("DELETE FROM audit_events WHERE id IN ({placeholders})");
        let mut query = sqlx::query(&sql);
        for id in chunk {
            query = query.bind(id);
        }
        removed += query
            .execute(&mut *tx)
            .await
            .map_err(db_problem)?
            .rows_affected() as i64;
    }
    if removed > rows_total {
        let _ = tx.rollback().await;
        let _ = std::fs::remove_file(&path);
        return Err(Problem::new(
            codes::CONFLICT,
            "审计归档删除数量异常，已回滚",
        ));
    }
    sqlx::query(
        "INSERT INTO audit_archives \
         (id, created_at, file_name, from_at, to_at, rows_count, bytes, sha256, trigger) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
    )
    .bind(&archive_id)
    .bind(&now)
    .bind(&file_name)
    .bind(&from_at)
    .bind(&payload.cutoff)
    .bind(rows_total)
    .bind(bytes_total as i64)
    .bind(&digest)
    .bind(&payload.trigger)
    .execute(&mut *tx)
    .await
    .map_err(db_problem)?;
    sqlx::query("UPDATE audit_archive_policy SET archived_through = ?1 WHERE id = 1")
        .bind(&payload.cutoff)
        .execute(&mut *tx)
        .await
        .map_err(db_problem)?;
    tx.commit().await.map_err(db_problem)?;

    let policy = load_policy(pool).await?;
    if let Err(error) = prune_archives(pool, &archive_dir, policy.keep_archives).await {
        tracing::warn!(%error, "清理旧审计归档失败");
    }
    if let Err(error) = prune_orphan_files(pool, &archive_dir).await {
        tracing::warn!(%error, "清理孤儿审计归档文件失败");
    }

    let audit_event = AuditEvent::new(AuditSource::Core, payload.actor(), "audit.archive")
        .with_target(TASK_TARGET)
        .with_outcome(AuditOutcome::Success)
        .with_detail(json!({
            "rows": rows_total,
            "bytes": bytes_total,
            "file": file_name,
            "sha256": digest,
            "cutoff": payload.cutoff,
            "trigger": payload.trigger,
        }));
    crate::audit::AuditLog::new(pool.clone())
        .record_lossy(&audit_event)
        .await;

    Ok(Some(json!({
        "rows": rows_total,
        "bytes": bytes_total,
        "file": file_name,
        "sha256": digest,
        "cutoff": payload.cutoff,
        "trigger": payload.trigger,
    })))
}

fn prepare_archive_dir(dir: &Path) -> Result<(), Problem> {
    if let Some(parent) = dir.parent() {
        match std::fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(
                        Problem::new(codes::INTERNAL, "审计归档上级目录必须是普通目录")
                            .with_detail(parent.display().to_string()),
                    );
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir_all(parent).map_err(|error| {
                    Problem::new(codes::INTERNAL, "创建审计归档上级目录失败")
                        .with_detail(error.to_string())
                })?;
            }
            Err(error) => {
                return Err(Problem::new(codes::INTERNAL, "读取审计归档上级目录失败")
                    .with_detail(error.to_string()));
            }
        }
    }
    let created = match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(Problem::new(codes::INTERNAL, "审计归档目录必须是普通目录"));
            }
            false
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir(dir).map_err(|error| {
                Problem::new(codes::INTERNAL, "创建审计归档目录失败").with_detail(error.to_string())
            })?;
            true
        }
        Err(error) => {
            return Err(Problem::new(codes::INTERNAL, "读取审计归档目录失败")
                .with_detail(error.to_string()));
        }
    };
    if created {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(|error| {
            Problem::new(codes::INTERNAL, "设置审计归档目录权限失败").with_detail(error.to_string())
        })?;
    }
    Ok(())
}

async fn prune_archives(pool: &SqlitePool, archive_dir: &Path, keep: i64) -> Result<(), Problem> {
    let rows = sqlx::query(
        "SELECT id, file_name FROM audit_archives ORDER BY created_at DESC, id DESC LIMIT -1 OFFSET ?1",
    )
    .bind(keep.max(1))
    .fetch_all(pool)
    .await
    .map_err(db_problem)?;
    for row in rows {
        let id: String = row.try_get("id").map_err(db_problem)?;
        let file_name: String = row.try_get("file_name").map_err(db_problem)?;
        if file_name.is_empty()
            || file_name == "."
            || file_name == ".."
            || file_name.contains('/')
            || file_name.contains('\\')
        {
            continue;
        }
        let path = archive_dir.join(&file_name);
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_file() && !meta.file_type().is_symlink() => {
                if let Err(error) = std::fs::remove_file(&path) {
                    tracing::warn!(path = %path.display(), %error, "删除旧审计归档文件失败");
                    continue;
                }
            }
            Ok(_) => continue,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                tracing::warn!(path = %path.display(), %error, "检查旧审计归档失败");
                continue;
            }
        }
        sqlx::query("DELETE FROM audit_archives WHERE id = ?1")
            .bind(&id)
            .execute(pool)
            .await
            .map_err(db_problem)?;
    }
    Ok(())
}

async fn prune_orphan_files(pool: &SqlitePool, archive_dir: &Path) -> Result<(), Problem> {
    let known: std::collections::HashSet<String> =
        sqlx::query_scalar::<_, String>("SELECT file_name FROM audit_archives")
            .fetch_all(pool)
            .await
            .map_err(db_problem)?
            .into_iter()
            .collect();
    let entries = match std::fs::read_dir(archive_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(Problem::new(codes::INTERNAL, "读取审计归档目录失败")
                .with_detail(error.to_string()));
        }
    };
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() || !file_type.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("audit-") && name.ends_with(".jsonl") && !known.contains(&name) {
            if let Err(error) = std::fs::remove_file(entry.path()) {
                tracing::warn!(file = %name, %error, "删除孤儿审计归档文件失败");
            }
        }
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn temp_pool() -> (tempfile::TempDir, SqlitePool) {
        let dir = tempfile::tempdir().expect("tempdir");
        let options = sqlx::sqlite::SqliteConnectOptions::new()
            .filename(dir.path().join("ovonas.db"))
            .create_if_missing(true);
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .expect("connect");
        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .expect("migrate");
        (dir, pool)
    }

    #[tokio::test]
    async fn policy_round_trip_and_validation() {
        let (_dir, pool) = temp_pool().await;
        let default = load_policy(&pool).await.expect("load default");
        assert!(!default.enabled);
        assert_eq!(default.size_threshold_mb, 100);
        let mut invalid = default.clone();
        invalid.enabled = true;
        invalid.by_size = false;
        invalid.by_age = false;
        assert!(save_policy(&pool, &invalid).await.is_err());
        let mut wanted = default;
        wanted.enabled = true;
        wanted.by_age = true;
        wanted.age_threshold_days = 7;
        let saved = save_policy(&pool, &wanted).await.expect("save");
        assert!(saved.updated_at.is_some());
        let loaded = load_policy(&pool).await.expect("load");
        assert!(loaded.enabled && loaded.by_age);
        assert_eq!(loaded.age_threshold_days, 7);
    }

    #[tokio::test]
    async fn run_task_exports_and_deletes_only_events_before_cutoff() {
        let (dir, pool) = temp_pool().await;
        let log = crate::audit::AuditLog::new(pool.clone());
        let old = Utc::now() - ChronoDuration::days(40);
        for index in 0..3 {
            let mut event = AuditEvent::new(
                AuditSource::Core,
                Actor::system(),
                format!("test.old.{index}"),
            );
            event.at = old + ChronoDuration::seconds(index);
            log.record(&event).await.expect("old event");
        }
        let recent = AuditEvent::new(AuditSource::Core, Actor::system(), "test.recent");
        log.record(&recent).await.expect("recent");
        let cutoff = (Utc::now() - ChronoDuration::days(30)).to_rfc3339();
        let task = Task::new(
            TASK_KIND,
            serde_json::to_value(ArchiveTaskPayload::system("age", cutoff)).expect("payload"),
        );
        let backup_dir = dir.path().join("backups");
        let result = run_task(&pool, &backup_dir, &task)
            .await
            .expect("archive")
            .expect("result");
        assert_eq!(result["rows"], 3);
        let archive_files: Vec<_> = std::fs::read_dir(backup_dir.join("audit"))
            .expect("archive dir")
            .filter_map(Result::ok)
            .collect();
        assert_eq!(archive_files.len(), 1);
        let meta = archive_files[0].metadata().expect("meta");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let text = std::fs::read_to_string(archive_files[0].path()).expect("read");
        assert_eq!(text.lines().count(), 3);
        assert!(text.contains("test.old.0"));
        assert!(!text.contains("test.recent"));
        let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events")
            .fetch_one(&pool)
            .await
            .expect("count");
        // 只剩 recent 以及归档动作写入的 audit.archive。
        assert_eq!(remaining, 2);
        let record = last_archive(&pool).await.expect("record").expect("exists");
        assert_eq!(record.rows_count, 3);
        assert_eq!(record.trigger, "age");
        assert_eq!(result["sha256"], record.sha256);
    }

    #[tokio::test]
    async fn run_task_removes_unregistered_orphan_archive_files() {
        let (dir, pool) = temp_pool().await;
        let backup_dir = dir.path().join("backups");
        let archive_dir = backup_dir.join("audit");
        prepare_archive_dir(&archive_dir).expect("prepare dir");
        let orphan = archive_dir.join("audit-orphan.jsonl");
        std::fs::write(&orphan, "{\"old\":true}\n").expect("orphan");
        let log = crate::audit::AuditLog::new(pool.clone());
        let mut old = AuditEvent::new(AuditSource::Core, Actor::system(), "test.old");
        old.at = Utc::now() - ChronoDuration::days(40);
        log.record(&old).await.expect("record old");
        let task = Task::new(
            TASK_KIND,
            serde_json::to_value(ArchiveTaskPayload::system("age", Utc::now().to_rfc3339()))
                .expect("payload"),
        );
        let result = run_task(&pool, &backup_dir, &task)
            .await
            .expect("archive")
            .expect("result");
        assert_eq!(result["rows"], 1);
        assert!(!orphan.exists(), "孤儿归档文件应被清理");
        let names: Vec<_> = std::fs::read_dir(&archive_dir)
            .expect("dir")
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names.len(), 1);
        assert!(names[0].starts_with("audit-") && names[0].ends_with(".jsonl"));
    }

    #[tokio::test]
    async fn manual_archive_with_no_events_is_noop() {
        let (dir, pool) = temp_pool().await;
        let task = Task::new(
            TASK_KIND,
            serde_json::to_value(ArchiveTaskPayload::system(
                "manual",
                Utc::now().to_rfc3339(),
            ))
            .expect("payload"),
        );
        let result = run_task(&pool, &dir.path().join("backups"), &task)
            .await
            .expect("noop")
            .expect("result");
        assert_eq!(result["rows"], 0);
        assert!(!dir.path().join("backups/audit").exists());
    }
}
