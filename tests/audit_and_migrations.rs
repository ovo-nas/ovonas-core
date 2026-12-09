#![allow(clippy::unwrap_used, clippy::expect_used)]

//! 底层审计与迁移行为：
//! - 审计双写（SQLite + JSON Lines，同一 `AuditId`）；
//! - 只在存在未应用迁移时提示备份。

use ovonas_common::audit::{Actor, AuditEvent, AuditOutcome, AuditSource};
use ovonas_core::audit::AuditLog;

async fn temp_pool() -> (tempfile::TempDir, sqlx::SqlitePool) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("ovonas.db");
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(&path)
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
async fn audit_is_written_to_database_and_file_with_same_id() {
    let (dir, pool) = temp_pool().await;
    let audit_path = dir.path().join("logs/audit.log");
    let log = AuditLog::with_file(pool.clone(), audit_path.clone());

    let event = AuditEvent::new(
        AuditSource::Core,
        Actor::administrator("alice", Some(1000)),
        "storage.pool.create",
    )
    .with_target("/dev/disk/by-id/ata-x")
    .with_outcome(AuditOutcome::Success);

    log.record(&event).await.expect("写审计");

    let text = std::fs::read_to_string(&audit_path).expect("审计文件存在");
    let line: serde_json::Value = serde_json::from_str(text.trim()).expect("一行 JSON");
    assert_eq!(line["id"], event.id.to_string());
    assert_eq!(line["source"], "core");
    assert_eq!(line["target"], "/dev/disk/by-id/ata-x");

    let rows = log.recent(10).await.expect("查询");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, event.id);
}

#[tokio::test]
async fn pending_migrations_is_false_after_migrate_and_true_on_fresh_database() {
    let (_dir, pool) = temp_pool().await;
    assert!(
        !ovonas_core::db::has_pending_migrations(&pool)
            .await
            .expect("查询")
    );

    // 全新文件没有 `_sqlx_migrations`，应视为"有未应用迁移"（需要升级前备份）。
    let fresh_dir = tempfile::tempdir().expect("tempdir");
    let fresh = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(fresh_dir.path().join("fresh.db"))
        .create_if_missing(true);
    let fresh_pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(fresh)
        .await
        .expect("connect");
    assert!(
        ovonas_core::db::has_pending_migrations(&fresh_pool)
            .await
            .expect("查询")
    );
}
