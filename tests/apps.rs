//! 应用商店 API 与审计归档 API 的 HTTP 契约测试。
#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use axum::http::StatusCode;
use common::TestApp;
use ovonas_common::error::codes;
use serde_json::json;

fn write_catalog_app(app: &TestApp, id: &str, compose: &str) {
    let dir = app.state.config.apps.catalog_dir.join(id);
    std::fs::create_dir_all(&dir).expect("catalog dir");
    std::fs::write(
        dir.join("app.yaml"),
        format!(
            "schema_version: 1\nid: {id}\nname: {id}\nversion: \"1.0.0\"\ndescription: test\ndeployment:\n  compose: compose.yaml\n"
        ),
    )
    .expect("app.yaml");
    std::fs::write(dir.join("compose.yaml"), compose).expect("compose.yaml");
    std::fs::write(dir.join("README.md"), "# test\n").expect("README");
}

const GOOD_COMPOSE: &str = "services:\n  web:\n    image: docker.io/library/nginx:alpine\n    ports:\n      - \"18080:80\"\n";
const BAD_COMPOSE: &str =
    "services:\n  web:\n    image: docker.io/library/nginx:alpine\n    privileged: true\n";

#[tokio::test]
async fn apps_install_requires_permission_ticket_and_safe_compose() {
    let app = TestApp::new().await;
    write_catalog_app(&app, "good-app", GOOD_COMPOSE);
    write_catalog_app(&app, "bad-app", BAD_COMPOSE);

    let (cookie, csrf) = app.login_admin().await;
    let (viewer_cookie, _) = app.login("viewer", common::VIEWER_PASSWORD).await;

    let list = app
        .get_with("/api/v1/apps", Some(&viewer_cookie), &[])
        .await;
    assert_eq!(list.status, StatusCode::OK, "{}", list.raw_body);
    let items = list.body["items"].as_array().expect("items");
    assert_eq!(items.len(), 2);

    let detail = app
        .get_with("/api/v1/apps/good-app", Some(&viewer_cookie), &[])
        .await;
    assert_eq!(detail.status, StatusCode::OK, "{}", detail.raw_body);
    assert!(detail.body["compose_sha256"].as_str().is_some());
    assert_eq!(
        detail.body["project"].as_str(),
        ovonas_common::app::app_project_name("good-app").as_deref()
    );

    let denied = app
        .post_json(
            "/api/v1/apps/good-app/install",
            json!({}),
            Some(&viewer_cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);

    let no_ticket = app
        .post_json(
            "/api/v1/apps/good-app/install",
            json!({}),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(no_ticket.status, StatusCode::FORBIDDEN);
    assert_eq!(no_ticket.code(), codes::REAUTH_REQUIRED);

    let bad = app
        .request_json_with_headers(
            "POST",
            "/api/v1/apps/bad-app/install",
            json!({}),
            Some(&cookie),
            Some(&csrf),
            &[("x-ovonas-ticket", "dummy-ticket")],
        )
        .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST, "{}", bad.raw_body);
    assert_eq!(bad.code(), codes::APP_COMPOSE_REJECTED);

    let accepted = app
        .request_json_with_headers(
            "POST",
            "/api/v1/apps/good-app/install",
            json!({}),
            Some(&cookie),
            Some(&csrf),
            &[("x-ovonas-ticket", "dummy-ticket")],
        )
        .await;
    assert_eq!(
        accepted.status,
        StatusCode::ACCEPTED,
        "{}",
        accepted.raw_body
    );
    let task_id = accepted.body["task_id"].as_str().expect("task_id");
    let task = app
        .get_with(&format!("/api/v1/tasks/{task_id}"), Some(&cookie), &[])
        .await;
    assert_eq!(task.status, StatusCode::OK, "{}", task.raw_body);
    assert_eq!(task.body["kind"], "app.install");
    assert_eq!(task.body["status"], "queued");

    // 未安装的应用不能更新或卸载。
    let update_missing = app
        .request_json_with_headers(
            "POST",
            "/api/v1/apps/good-app/update",
            json!({}),
            Some(&cookie),
            Some(&csrf),
            &[("x-ovonas-ticket", "dummy-ticket")],
        )
        .await;
    assert_eq!(update_missing.status, StatusCode::NOT_FOUND);
    assert_eq!(update_missing.code(), codes::APP_NOT_INSTALLED);
}

#[tokio::test]
async fn apps_detail_reflects_installed_record() {
    let app = TestApp::new().await;
    write_catalog_app(&app, "good-app", GOOD_COMPOSE);
    let (cookie, csrf) = app.login_admin().await;
    let detail = app
        .get_with("/api/v1/apps/good-app", Some(&cookie), &[])
        .await;
    let sha = detail.body["compose_sha256"]
        .as_str()
        .expect("sha")
        .to_owned();
    let project = ovonas_common::app::app_project_name("good-app").expect("project");
    sqlx::query(
        "INSERT INTO installed_apps \
         (user_id, app_id, project, version, repository, commit_sha, compose_sha256, compose, status, installed_at, updated_at) \
         VALUES (1, 'good-app', ?1, '1.0.0', NULL, NULL, ?2, ?3, 'installed', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
    )
    .bind(&project)
    .bind(&sha)
    .bind(GOOD_COMPOSE)
    .execute(&app.state.db)
    .await
    .expect("insert installed app");
    let detail = app
        .get_with("/api/v1/apps/good-app", Some(&cookie), &[])
        .await;
    assert_eq!(detail.body["installed"], true);
    assert_eq!(detail.body["installed_version"], "1.0.0");

    let uninstall = app
        .request_json_with_headers(
            "POST",
            "/api/v1/apps/good-app/uninstall",
            json!({}),
            Some(&cookie),
            Some(&csrf),
            &[("x-ovonas-ticket", "dummy-ticket")],
        )
        .await;
    assert_eq!(
        uninstall.status,
        StatusCode::ACCEPTED,
        "{}",
        uninstall.raw_body
    );
}

#[tokio::test]
async fn archive_policy_api_requires_complete_policy_and_ticket() {
    let app = TestApp::new().await;
    app.enable_ticket_consume();
    let (cookie, csrf) = app.login_admin().await;
    let policy = app
        .get_with("/api/v1/audit/archive/policy", Some(&cookie), &[])
        .await;
    assert_eq!(policy.status, StatusCode::OK, "{}", policy.raw_body);
    assert_eq!(policy.body["enabled"], false);

    let missing_fields = app
        .request_json_with_headers(
            "PUT",
            "/api/v1/audit/archive/policy",
            json!({ "enabled": true }),
            Some(&cookie),
            Some(&csrf),
            &[("x-ovonas-ticket", "dummy-ticket")],
        )
        .await;
    assert_eq!(missing_fields.status, StatusCode::BAD_REQUEST);

    let no_ticket = app
        .request_json_with_headers(
            "PUT",
            "/api/v1/audit/archive/policy",
            json!({
                "enabled": true,
                "by_size": true,
                "size_threshold_mb": 100,
                "by_age": true,
                "age_threshold_days": 30,
                "keep_archives": 7,
            }),
            Some(&cookie),
            Some(&csrf),
            &[],
        )
        .await;
    assert_eq!(no_ticket.status, StatusCode::FORBIDDEN);
    assert_eq!(no_ticket.code(), codes::REAUTH_REQUIRED);

    let saved = app
        .request_json_with_headers(
            "PUT",
            "/api/v1/audit/archive/policy",
            json!({
                "enabled": true,
                "by_size": true,
                "size_threshold_mb": 100,
                "by_age": true,
                "age_threshold_days": 30,
                "keep_archives": 7,
            }),
            Some(&cookie),
            Some(&csrf),
            &[("x-ovonas-ticket", "dummy-ticket")],
        )
        .await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.raw_body);
    assert_eq!(saved.body["enabled"], true);

    let bad_limit = app
        .get_with("/api/v1/audit/archive/archives?limit=0", Some(&cookie), &[])
        .await;
    assert_eq!(bad_limit.status, StatusCode::BAD_REQUEST);
}
