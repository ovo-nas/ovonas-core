//! HTTP 契约：认证失败 / 权限拒绝 / problem+json 形状 / 健康检查 / OpenAPI / 审计。

// 测试代码允许 unwrap/expect（业务代码禁止）。
#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use axum::http::StatusCode;
use common::TestApp;
use ovonas_common::audit::AuditOutcome;
use ovonas_common::error::codes;

#[tokio::test]
async fn unauthenticated_request_returns_problem_json() {
    let app = TestApp::new().await;

    let response = app.get("/api/v1/tasks").await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    assert_eq!(response.content_type(), "application/problem+json");
    assert_eq!(response.code(), codes::UNAUTHENTICATED);

    // problem+json 的必要字段都在。
    assert!(response.body["message"].is_string());
    assert!(response.body.get("detail").is_some());
    assert!(!response.raw_body.is_empty());

    // 伪造的会话 Cookie 同样被拒绝。
    let forged = app
        .get_with("/api/v1/tasks", Some("ovonas_session=deadbeef"), &[])
        .await;
    assert_eq!(forged.status, StatusCode::UNAUTHORIZED);
    assert_eq!(forged.code(), codes::UNAUTHENTICATED);
}

#[tokio::test]
async fn readonly_role_is_forbidden_from_audit_log() {
    let app = TestApp::new().await;
    let (viewer, _csrf) = app.login_viewer().await;

    let denied = app
        .get_with("/api/v1/audit/events", Some(&viewer), &[])
        .await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    assert_eq!(denied.content_type(), "application/problem+json");
    assert_eq!(denied.code(), codes::FORBIDDEN);

    // 只读角色仍然可以做只读的常规查询。
    let tasks = app.get_with("/api/v1/tasks", Some(&viewer), &[]).await;
    assert_eq!(tasks.status, StatusCode::OK);

    // 管理员可以看审计日志。
    let (admin, _csrf) = app.login_admin().await;
    let allowed = app
        .get_with("/api/v1/audit/events", Some(&admin), &[])
        .await;
    assert_eq!(allowed.status, StatusCode::OK);
    assert!(allowed.body["items"].is_array());
}

#[tokio::test]
async fn every_request_is_audited_with_the_session_user() {
    let app = TestApp::new().await;
    let (cookie, _csrf) = app.login_admin().await;

    // 触发一次业务请求。
    let _ = app.get_with("/api/v1/tasks", Some(&cookie), &[]).await;

    let events = app.state.audit.recent(100).await.expect("读取审计");
    assert!(events.iter().any(|event| event.action == "auth.login"
        && event.outcome == AuditOutcome::Success
        && event.actor.name == "admin"));

    assert!(events.iter().any(|event| event.action == "http.access"
        && event.actor.kind == "administrator"
        && event.actor.name == "admin"
        && event.target.as_deref() == Some("/api/v1/tasks")));

    // 未认证请求也有记录，actor 为匿名。
    let _ = app.get("/api/v1/tasks").await;
    let events = app.state.audit.recent(100).await.expect("读取审计");
    assert!(
        events
            .iter()
            .any(|event| event.action == "http.access" && event.actor.name == "anonymous")
    );
}

#[tokio::test]
async fn health_is_public_and_reports_helper_down() {
    let app = TestApp::new().await;

    let response = app.get("/api/v1/health").await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.body["version"], ovonas_common::VERSION);
    // Helper socket 在测试里不存在。
    assert_eq!(response.body["helper"]["reachable"], false);
    assert_eq!(response.body["status"], "degraded");

    // 未版本化的别名同样可用。
    let alias = app.get("/api/health").await;
    assert_eq!(alias.status, StatusCode::OK);
}

#[tokio::test]
async fn openapi_document_is_generated() {
    let app = TestApp::new().await;
    let response = app.get("/api/v1/openapi.json").await;
    assert_eq!(response.status, StatusCode::OK);
    assert!(response.body["openapi"].is_string());
    assert!(response.body["paths"]["/api/v1/tasks"].is_object());
    assert!(response.body["components"]["schemas"]["TaskView"].is_object());
}

#[tokio::test]
async fn malformed_json_and_unknown_routes_are_problem_json() {
    let app = TestApp::new().await;

    let invalid = app
        .post_json(
            "/api/v1/auth/login",
            serde_json::json!({ "username": 1 }),
            None,
            None,
        )
        .await;
    assert_eq!(invalid.status, StatusCode::BAD_REQUEST);
    assert_eq!(invalid.content_type(), "application/problem+json");
    assert_eq!(invalid.code(), codes::VALIDATION);

    let unknown = app.get("/api/v1/does-not-exist").await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert_eq!(unknown.content_type(), "application/problem+json");
    assert_eq!(unknown.code(), codes::NOT_FOUND);

    // 非法任务 id 按 task.not_found 处理，而不是 500。
    let (cookie, _csrf) = app.login_admin().await;
    let bad_id = app
        .get_with("/api/v1/tasks/not-a-uuid", Some(&cookie), &[])
        .await;
    assert_eq!(bad_id.status, StatusCode::NOT_FOUND);
    assert_eq!(bad_id.code(), codes::TASK_NOT_FOUND);
}
