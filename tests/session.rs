//! 会话生命周期、过期与登录锁定的集成测试。

// 测试代码允许 unwrap/expect（业务代码禁止）。
#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use axum::http::StatusCode;
use common::{ADMIN_PASSWORD, TestApp};
use ovonas_common::error::codes;

#[tokio::test]
async fn login_sets_hardened_cookie_and_session_endpoint_works() {
    let app = TestApp::new().await;

    let response = app
        .post_json(
            "/api/v1/auth/login",
            serde_json::json!({ "username": "admin", "password": ADMIN_PASSWORD }),
            None,
            None,
        )
        .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.raw_body);

    let set_cookie = response.set_cookie().expect("应设置 Cookie");
    assert!(
        set_cookie.contains("HttpOnly"),
        "Cookie 必须 HttpOnly：{set_cookie}"
    );
    assert!(
        set_cookie.contains("Secure"),
        "Cookie 必须 Secure：{set_cookie}"
    );
    assert!(
        set_cookie.contains("SameSite=Lax"),
        "Cookie 必须 SameSite=Lax：{set_cookie}"
    );
    // CSRF token 只出现在 JSON 里，不进 Cookie。
    let csrf = response.body["csrf_token"]
        .as_str()
        .expect("应返回 csrf_token")
        .to_owned();
    assert!(!set_cookie.contains(&csrf), "CSRF token 不应写进 Cookie");

    // 同一次登录的 Cookie + CSRF 才能对上。
    let cookie = set_cookie
        .split(';')
        .next()
        .expect("Set-Cookie 非空")
        .to_owned();

    let session = app
        .get_with("/api/v1/auth/session", Some(&cookie), &[])
        .await;
    assert_eq!(session.status, StatusCode::OK);
    assert_eq!(session.body["user"]["username"], "admin");
    assert_eq!(session.body["user"]["role"], "administrator");
    assert_eq!(session.body["csrf_token"], csrf);

    // 多 Cookie 头里也能正确取出会话（浏览器常带其它 Cookie）。
    let header = common::cookie_header_with_prefix("theme=dark", &cookie);
    let prefixed = app
        .get_with("/api/v1/auth/session", Some(&header), &[])
        .await;
    assert_eq!(prefixed.status, StatusCode::OK);
}

#[tokio::test]
async fn idle_timeout_invalidates_session() {
    let app = TestApp::new().await;
    let (cookie, _csrf) = app.login_admin().await;

    assert_eq!(
        app.get_with("/api/v1/auth/session", Some(&cookie), &[])
            .await
            .status,
        StatusCode::OK
    );

    // 30 分钟闲置过期。
    app.clock.advance(chrono::Duration::minutes(31));
    let expired = app
        .get_with("/api/v1/auth/session", Some(&cookie), &[])
        .await;
    assert_eq!(expired.status, StatusCode::UNAUTHORIZED);
    assert_eq!(expired.code(), codes::UNAUTHENTICATED);
}

#[tokio::test]
async fn absolute_timeout_wins_over_activity() {
    let app = TestApp::new().await;
    let (cookie, _csrf) = app.login_admin().await;

    // 每 20 分钟活跃一次，闲置计时被刷新；but 8 小时绝对上限仍然生效。
    for _ in 0..23 {
        app.clock.advance(chrono::Duration::minutes(20));
        let response = app
            .get_with("/api/v1/auth/session", Some(&cookie), &[])
            .await;
        assert_eq!(response.status, StatusCode::OK, "{}", response.raw_body);
    }

    app.clock.advance(chrono::Duration::minutes(20));
    let expired = app
        .get_with("/api/v1/auth/session", Some(&cookie), &[])
        .await;
    assert_eq!(expired.status, StatusCode::UNAUTHORIZED);
    assert_eq!(expired.code(), codes::UNAUTHENTICATED);
}

#[tokio::test]
async fn five_failures_lock_the_account_for_fifteen_minutes() {
    let app = TestApp::new().await;

    for attempt in 1..=4 {
        let response = app
            .post_json(
                "/api/v1/auth/login",
                serde_json::json!({ "username": "admin", "password": "wrong" }),
                None,
                None,
            )
            .await;
        assert_eq!(
            response.status,
            StatusCode::UNAUTHORIZED,
            "第 {attempt} 次失败应是 401"
        );
        assert_eq!(response.code(), codes::UNAUTHENTICATED);
    }

    // 第 5 次失败触发锁定。
    let locked = app
        .post_json(
            "/api/v1/auth/login",
            serde_json::json!({ "username": "admin", "password": "wrong" }),
            None,
            None,
        )
        .await;
    assert_eq!(locked.status, StatusCode::LOCKED);
    assert_eq!(locked.code(), codes::LOCKED);

    // 锁定期内密码正确也拒绝。
    let during_lock = app
        .post_json(
            "/api/v1/auth/login",
            serde_json::json!({ "username": "admin", "password": ADMIN_PASSWORD }),
            None,
            None,
        )
        .await;
    assert_eq!(during_lock.status, StatusCode::LOCKED);

    // 15 分钟后解锁。
    app.clock.advance(chrono::Duration::minutes(16));
    let (cookie, _csrf) = app.login_admin().await;
    assert!(!cookie.is_empty());
}

#[tokio::test]
async fn logout_requires_csrf_and_invalidates_session() {
    let app = TestApp::new().await;
    let (cookie, csrf) = app.login_admin().await;

    // 没有 CSRF 头的 POST 被拒绝。
    let denied = app
        .post_json(
            "/api/v1/auth/logout",
            serde_json::json!({}),
            Some(&cookie),
            None,
        )
        .await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    assert_eq!(denied.code(), codes::CSRF);

    let ok = app
        .post_json(
            "/api/v1/auth/logout",
            serde_json::json!({}),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(ok.status, StatusCode::NO_CONTENT);

    let after = app
        .get_with("/api/v1/auth/session", Some(&cookie), &[])
        .await;
    assert_eq!(after.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn unknown_user_and_bad_password_are_indistinguishable() {
    let app = TestApp::new().await;

    let unknown = app
        .post_json(
            "/api/v1/auth/login",
            serde_json::json!({ "username": "nobody", "password": "x" }),
            None,
            None,
        )
        .await;
    assert_eq!(unknown.status, StatusCode::UNAUTHORIZED);
    assert_eq!(unknown.code(), codes::UNAUTHENTICATED);

    let wrong = app
        .post_json(
            "/api/v1/auth/login",
            serde_json::json!({ "username": "admin", "password": "x" }),
            None,
            None,
        )
        .await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong.code(), codes::UNAUTHENTICATED);
    // 两者的 message 完全一致，只有剩余次数可能不同。
    assert_eq!(unknown.body["message"], wrong.body["message"]);
}
