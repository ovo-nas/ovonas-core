//! 共享 CRUD 与 RBAC 的 HTTP 契约测试。
#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use axum::http::StatusCode;
use common::TestApp;
use ovonas_common::error::codes;
use serde_json::json;

async fn seed_pool(app: &TestApp) -> String {
    let id = "11111111-1111-4111-8111-111111111111".to_owned();
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO pools (id, name, fs_type, fs_uuid, mount_path, status, origin, created_at, updated_at) \
         VALUES (?1, 'media', 'ext4', 'fs-uuid', '/srv/ovonas-data/media', 'online', 'created', ?2, ?2)",
    )
    .bind(&id)
    .bind(now)
    .execute(&app.state.db)
    .await
    .expect("insert pool");
    id
}

#[tokio::test]
async fn administrator_can_crud_simplified_shares() {
    let app = TestApp::new().await;
    let pool = seed_pool(&app).await;
    let (cookie, csrf) = app.login_admin().await;

    // WebDAV 不再需要用户/组 ACL，也不再使用共享内子路径；旧字段即使传入也会被忽略。
    let created = app
        .post_json(
            "/api/v1/shares",
            json!({
                "name": "media",
                "protocol": "webdav",
                "pool_id": pool,
                "path": "movies",
                "read_only": true,
                "allowed_users": [1],
                "guest_ok": true
            }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.raw_body);
    assert_eq!(created.body["name"], "media");
    assert_eq!(created.body["protocol"], "webdav");
    assert_eq!(created.body["path"], "");
    assert!(created.body.get("allowed_users").is_none());
    assert!(created.body.get("guest_ok").is_none());
    let id = created.body["id"].as_str().expect("id").to_owned();

    let list = app.get_with("/api/v1/shares", Some(&cookie), &[]).await;
    assert_eq!(list.status, StatusCode::OK);
    assert_eq!(list.body["items"].as_array().unwrap().len(), 1);
    let services = list.body["services"].as_array().expect("services");
    assert_eq!(services.len(), 4);
    let webdav = services
        .iter()
        .find(|item| item["protocol"] == "webdav")
        .expect("webdav status");
    assert!(webdav["scheme"] == "https" || webdav["scheme"] == "http");

    let updated = app
        .patch_json(
            &format!("/api/v1/shares/{id}"),
            json!({ "read_only": false, "comment": "Movies" }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.raw_body);
    assert_eq!(updated.body["read_only"], false);
    assert_eq!(updated.body["comment"], "Movies");

    let nfs = app
        .post_json(
            "/api/v1/shares",
            json!({
                "name": "nfsmedia",
                "protocol": "nfs",
                "pool_id": pool,
                "path": "movies",
                "nfs_clients": "192.168.1.0/24 10.0.0.5"
            }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(nfs.status, StatusCode::CREATED, "{}", nfs.raw_body);
    assert_eq!(nfs.body["path"], "movies");
    assert_eq!(nfs.body["nfs_clients"], "192.168.1.0/24 10.0.0.5");

    let bad_clients = app
        .post_json(
            "/api/v1/shares",
            json!({
                "name": "badnfs",
                "protocol": "nfs",
                "pool_id": pool,
                "path": "x",
                "nfs_clients": "*(rw)"
            }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(bad_clients.status, StatusCode::BAD_REQUEST);

    let deleted = app
        .delete_json(
            &format!("/api/v1/shares/{id}"),
            json!({}),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn share_validation_and_rbac() {
    let app = TestApp::new().await;
    let pool = seed_pool(&app).await;
    let (cookie, csrf) = app.login_admin().await;

    let bad = app
        .post_json(
            "/api/v1/shares",
            json!({
                "name": "Bad Name",
                "protocol": "smb",
                "pool_id": pool,
                "path": "../etc"
            }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);

    // 非 NFS 不需要 ACL，创建应直接成功并归一化为池根入口。
    let smb = app
        .post_json(
            "/api/v1/shares",
            json!({
                "name": "smbroot",
                "protocol": "smb",
                "pool_id": pool
            }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(smb.status, StatusCode::CREATED, "{}", smb.raw_body);
    assert_eq!(smb.body["path"], "");

    let nfs_missing_clients = app
        .post_json(
            "/api/v1/shares",
            json!({
                "name": "nfsnoclients",
                "protocol": "nfs",
                "pool_id": pool
            }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(nfs_missing_clients.status, StatusCode::BAD_REQUEST);
    assert_eq!(nfs_missing_clients.code(), codes::VALIDATION);

    let viewer = app.login("viewer", common::VIEWER_PASSWORD).await;
    let denied = app.get_with("/api/v1/shares", Some(&viewer.0), &[]).await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    assert_eq!(denied.code(), codes::FORBIDDEN);
}
