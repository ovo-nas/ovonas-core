//! 文件共享四协议开关的 HTTP 契约测试。
#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use axum::http::StatusCode;
use common::TestApp;
use ovonas_common::error::codes;
use ovonas_core::shares::ShareProtocol;
use serde_json::json;

async fn seed_pool(app: &TestApp, id: &str, name: &str, status: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO pools (id, name, fs_type, fs_uuid, mount_path, status, origin, created_at, updated_at) \
         VALUES (?1, ?2, 'ext4', ?3, ?4, ?5, 'created', ?6, ?6)",
    )
    .bind(id)
    .bind(name)
    .bind(format!("fs-{id}"))
    .bind(format!("/mnt/{name}"))
    .bind(status)
    .bind(now)
    .execute(&app.state.db)
    .await
    .expect("insert pool");
}

#[tokio::test]
async fn lists_four_protocols_and_toggles_each() {
    let app = TestApp::new().await;
    seed_pool(
        &app,
        "11111111-1111-4111-8111-111111111111",
        "data",
        "online",
    )
    .await;
    seed_pool(
        &app,
        "22222222-2222-4222-8222-222222222222",
        "offline",
        "unmounted",
    )
    .await;
    let (cookie, csrf) = app.login_admin().await;

    let list = app.get_with("/api/v1/shares", Some(&cookie), &[]).await;
    assert_eq!(list.status, StatusCode::OK, "{}", list.raw_body);
    let items = list.body["items"].as_array().expect("items");
    assert_eq!(items.len(), 4);
    assert_eq!(
        items
            .iter()
            .map(|item| item["protocol"].as_str().expect("protocol"))
            .collect::<Vec<_>>(),
        ["smb", "webdav", "ftp", "nfs"]
    );
    for item in items {
        assert_eq!(item["enabled"], false);
        // 只暴露在线存储池，未挂载的池不出现在入口列表中。
        let pools = item["pools"].as_array().expect("pools");
        assert_eq!(pools.len(), 1);
        assert_eq!(pools[0]["pool_name"], "data");
    }
    assert_eq!(items[1]["scheme"], "http");
    assert_eq!(items[3]["nfs_clients"], "127.0.0.1/32");

    for protocol in ["webdav", "ftp", "smb", "nfs"] {
        let enabled = app
            .patch_json(
                &format!("/api/v1/shares/{protocol}"),
                json!({ "enabled": true }),
                Some(&cookie),
                Some(&csrf),
            )
            .await;
        assert_eq!(
            enabled.status,
            StatusCode::OK,
            "{protocol}: {}",
            enabled.raw_body
        );
        assert_eq!(enabled.body["enabled"], true);
        let expected = match protocol {
            "smb" => ShareProtocol::Smb,
            "webdav" => ShareProtocol::Webdav,
            "ftp" => ShareProtocol::Ftp,
            _ => ShareProtocol::Nfs,
        };
        assert!(app.state.share_runtime.is_enabled(expected));

        let disabled = app
            .patch_json(
                &format!("/api/v1/shares/{protocol}"),
                json!({ "enabled": false }),
                Some(&cookie),
                Some(&csrf),
            )
            .await;
        assert_eq!(disabled.status, StatusCode::OK);
        assert_eq!(disabled.body["enabled"], false);
        assert!(!app.state.share_runtime.is_enabled(expected));
    }

    // 重启后协议开关来自 SQLite；重新启动应用仍保持数据库中的值。
    let mut app = app;
    app.restart().await;
    let (cookie, _) = app.login_admin().await;
    let list = app.get_with("/api/v1/shares", Some(&cookie), &[]).await;
    assert_eq!(list.status, StatusCode::OK);
    assert!(
        list.body["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["enabled"] == false)
    );
}

#[tokio::test]
async fn nfs_clients_validation_and_rbac() {
    let app = TestApp::new().await;
    let (cookie, csrf) = app.login_admin().await;

    let bad = app
        .patch_json(
            "/api/v1/shares/nfs",
            json!({ "enabled": true, "nfs_clients": "*(rw)" }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    assert_eq!(bad.code(), codes::VALIDATION);

    let empty = app
        .patch_json(
            "/api/v1/shares/nfs",
            json!({ "nfs_clients": "" }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(empty.status, StatusCode::BAD_REQUEST);

    let only_nfs = app
        .patch_json(
            "/api/v1/shares/webdav",
            json!({ "nfs_clients": "192.168.1.0/24" }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(only_nfs.status, StatusCode::BAD_REQUEST);

    let valid = app
        .patch_json(
            "/api/v1/shares/nfs",
            json!({ "enabled": true, "nfs_clients": "192.168.1.0/24 10.0.0.5" }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(valid.status, StatusCode::OK, "{}", valid.raw_body);
    assert_eq!(valid.body["nfs_clients"], "192.168.1.0/24 10.0.0.5");
    assert_eq!(valid.body["pools"].as_array().unwrap().len(), 0);

    let viewer = app.login("viewer", common::VIEWER_PASSWORD).await;
    let denied = app.get_with("/api/v1/shares", Some(&viewer.0), &[]).await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    assert_eq!(denied.code(), codes::FORBIDDEN);

    let operator = app.login_operator().await;
    let operator_list = app.get_with("/api/v1/shares", Some(&operator.0), &[]).await;
    assert_eq!(operator_list.status, StatusCode::OK);
    let operator_toggle = app
        .patch_json(
            "/api/v1/shares/ftp",
            json!({ "enabled": true }),
            Some(&operator.0),
            Some(&operator.1),
        )
        .await;
    assert_eq!(operator_toggle.status, StatusCode::OK);
}
