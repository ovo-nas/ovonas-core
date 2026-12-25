//! 用户已安装商店应用记录（按用户隔离）。

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sqlx::{Row as _, SqlitePool};

/// 已安装应用记录。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledApp {
    pub user_id: i64,
    pub app_id: String,
    pub project: String,
    pub version: Option<String>,
    pub repository: Option<String>,
    pub commit: Option<String>,
    pub compose_sha256: String,
    pub compose: String,
    pub status: String,
    pub installed_at: String,
    pub updated_at: String,
}

/// 读取某用户全部已安装应用。
pub async fn list_for_user(
    pool: &SqlitePool,
    user_id: i64,
) -> Result<Vec<InstalledApp>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT user_id, app_id, project, version, repository, commit_sha, compose_sha256, \
         compose, status, installed_at, updated_at FROM installed_apps WHERE user_id = ?1 \
         ORDER BY app_id",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;
    rows.iter().map(decode).collect()
}

/// 读取单个已安装应用。
pub async fn get(
    pool: &SqlitePool,
    user_id: i64,
    app_id: &str,
) -> Result<Option<InstalledApp>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT user_id, app_id, project, version, repository, commit_sha, compose_sha256, \
         compose, status, installed_at, updated_at FROM installed_apps \
         WHERE user_id = ?1 AND app_id = ?2",
    )
    .bind(user_id)
    .bind(app_id)
    .fetch_optional(pool)
    .await?;
    row.as_ref().map(decode).transpose()
}

/// 写入或更新安装记录。
pub async fn upsert(pool: &SqlitePool, record: &InstalledApp) -> Result<(), sqlx::Error> {
    let now = Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO installed_apps \
         (user_id, app_id, project, version, repository, commit_sha, compose_sha256, compose, status, installed_at, updated_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) \
         ON CONFLICT(user_id, app_id) DO UPDATE SET \
         project = excluded.project, version = excluded.version, repository = excluded.repository, \
         commit_sha = excluded.commit_sha, compose_sha256 = excluded.compose_sha256, \
         compose = excluded.compose, status = excluded.status, updated_at = excluded.updated_at",
    )
    .bind(record.user_id)
    .bind(&record.app_id)
    .bind(&record.project)
    .bind(&record.version)
    .bind(&record.repository)
    .bind(&record.commit)
    .bind(&record.compose_sha256)
    .bind(&record.compose)
    .bind(&record.status)
    .bind(if record.installed_at.is_empty() {
        now.as_str()
    } else {
        record.installed_at.as_str()
    })
    .bind(&now)
    .execute(pool)
    .await?;
    Ok(())
}

/// 删除安装记录。
pub async fn delete(pool: &SqlitePool, user_id: i64, app_id: &str) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM installed_apps WHERE user_id = ?1 AND app_id = ?2")
        .bind(user_id)
        .bind(app_id)
        .execute(pool)
        .await?;
    Ok(())
}

fn decode(row: &sqlx::sqlite::SqliteRow) -> Result<InstalledApp, sqlx::Error> {
    Ok(InstalledApp {
        user_id: row.try_get("user_id")?,
        app_id: row.try_get("app_id")?,
        project: row.try_get("project")?,
        version: row.try_get("version")?,
        repository: row.try_get("repository")?,
        commit: row.try_get("commit_sha")?,
        compose_sha256: row.try_get("compose_sha256")?,
        compose: row.try_get("compose")?,
        status: row.try_get("status")?,
        installed_at: row.try_get("installed_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

/// 任务类型常量。
pub mod kind {
    pub const INSTALL: &str = "app.install";
    pub const UPDATE: &str = "app.update";
    pub const UNINSTALL: &str = "app.uninstall";
}

/// 安装/更新任务载荷（票据不落库，仅保存在 TaskManager 内存中）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppDeployTaskPayload {
    pub user_id: i64,
    pub app_id: String,
    pub project: String,
    pub version: Option<String>,
    pub repository: Option<String>,
    pub commit: Option<String>,
    pub compose: String,
    pub compose_sha256: String,
}

/// 卸载任务载荷。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppUninstallTaskPayload {
    pub user_id: i64,
    pub app_id: String,
    pub project: String,
}
