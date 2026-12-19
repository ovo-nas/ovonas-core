//! P1 基础管理：用户/组 CRUD、RBAC、审计过滤、设置写回与只读系统端点。

// 测试代码允许 unwrap/expect（业务代码禁止）。
#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use axum::http::StatusCode;
use common::TestApp;
use ovonas_common::error::codes;
use serde_json::json;

async fn admin_id(app: &TestApp) -> i64 {
    sqlx::query_scalar::<_, i64>("SELECT id FROM users WHERE username = 'admin'")
        .fetch_one(&app.state.db)
        .await
        .expect("admin 应存在")
}

async fn find_user(app: &TestApp, username: &str) -> Option<i64> {
    sqlx::query_scalar::<_, i64>("SELECT id FROM users WHERE username = ?1")
        .bind(username)
        .fetch_optional(&app.state.db)
        .await
        .expect("查询用户")
}

#[tokio::test]
async fn administrator_can_create_read_update_users() {
    let app = TestApp::new().await;
    let (cookie, csrf) = app.login_admin().await;

    let created = app
        .post_json(
            "/api/v1/users",
            json!({
                "username": "alice",
                "display_name": "Alice",
                "password": "alice-password",
                "role": "user",
            }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.raw_body);
    let id = created.body["id"].as_i64().expect("应返回 id");
    assert_eq!(created.body["username"], "alice");
    assert_eq!(created.body["role"], "user");
    assert!(created.body["host_uid"].as_u64().unwrap() >= 10_000);
    assert!(
        !created.raw_body.contains("password_hash"),
        "响应绝不能包含密码哈希：{}",
        created.raw_body
    );
    assert!(!created.raw_body.contains("alice-password"));

    let list = app.get_with("/api/v1/users", Some(&cookie), &[]).await;
    assert_eq!(list.status, StatusCode::OK);
    assert!(
        list.body["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["username"] == "alice")
    );

    let detail = app
        .get_with(&format!("/api/v1/users/{id}"), Some(&cookie), &[])
        .await;
    assert_eq!(detail.status, StatusCode::OK);
    assert_eq!(detail.body["display_name"], "Alice");
    assert_eq!(detail.body["deletion_hint"]["op"], "user.delete");

    let updated = app
        .patch_json(
            &format!("/api/v1/users/{id}"),
            json!({ "display_name": "Alice A.", "role": "operator" }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.raw_body);
    assert_eq!(updated.body["display_name"], "Alice A.");
    assert_eq!(updated.body["role"], "operator");

    // 用户名修改属于身份映射变更，未重新认证会被拒绝。
    let rename_without_ticket = app
        .patch_json(
            &format!("/api/v1/users/{id}"),
            json!({ "username": "alice-renamed" }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(rename_without_ticket.status, StatusCode::FORBIDDEN);
    assert_eq!(rename_without_ticket.code(), codes::REAUTH_REQUIRED);

    // 保留用户名校验与唯一性（仓储层直接验证）。
    let duplicate = ovonas_core::users::update(
        &app.state.db,
        id,
        ovonas_core::users::UserPatch {
            username: Some("admin".to_owned()),
            ..Default::default()
        },
    )
    .await
    .expect_err("重名必须拒绝");
    assert_eq!(duplicate.problem().code, codes::USERNAME_TAKEN);

    // 用户名唯一。
    let duplicate = app
        .post_json(
            "/api/v1/users",
            json!({ "username": "alice", "password": "another-password" }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(duplicate.status, StatusCode::CONFLICT);
    assert_eq!(duplicate.code(), codes::USERNAME_TAKEN);

    // 非法用户名与过短密码都是 400。
    for bad in [
        json!({ "username": "Root", "password": "long-enough" }),
        json!({ "username": "bob", "password": "short" }),
    ] {
        let response = app
            .post_json("/api/v1/users", bad, Some(&cookie), Some(&csrf))
            .await;
        assert_eq!(
            response.status,
            StatusCode::BAD_REQUEST,
            "{}",
            response.raw_body
        );
        assert_eq!(response.code(), codes::VALIDATION);
    }
}

#[tokio::test]
async fn operator_is_read_only_for_user_management() {
    let app = TestApp::new().await;
    let (cookie, csrf) = app.login_operator().await;

    let list = app.get_with("/api/v1/users", Some(&cookie), &[]).await;
    assert_eq!(list.status, StatusCode::OK, "Operator 可以只读列表");

    let created = app
        .post_json(
            "/api/v1/users",
            json!({ "username": "bob", "password": "bob-password", "role": "administrator" }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(created.status, StatusCode::FORBIDDEN);
    assert_eq!(created.code(), codes::FORBIDDEN);

    let target = find_user(&app, "admin").await.expect("admin 存在");
    let updated = app
        .patch_json(
            &format!("/api/v1/users/{target}"),
            json!({ "role": "user" }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(updated.status, StatusCode::FORBIDDEN);

    let deleted = app
        .delete_json(
            &format!("/api/v1/users/{target}"),
            json!({ "ticket": "anything", "confirm_username": "admin" }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(deleted.status, StatusCode::FORBIDDEN);

    // Operator 也不能建组 / 改成员。
    let group = app
        .post_json(
            "/api/v1/groups",
            json!({ "name": "media" }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(group.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn readonly_user_can_only_read_own_profile() {
    let app = TestApp::new().await;
    let (cookie, csrf) = app.login_viewer().await;

    let own = app.get_with("/api/v1/users/me", Some(&cookie), &[]).await;
    assert_eq!(own.status, StatusCode::OK, "{}", own.raw_body);
    assert_eq!(own.body["username"], "viewer");
    assert!(own.body.get("deletion_hint").is_none());

    let own_id = own.body["id"].as_i64().expect("id");
    let by_id = app
        .get_with(&format!("/api/v1/users/{own_id}"), Some(&cookie), &[])
        .await;
    assert_eq!(by_id.status, StatusCode::OK);

    let list = app.get_with("/api/v1/users", Some(&cookie), &[]).await;
    assert_eq!(list.status, StatusCode::FORBIDDEN);

    let admin = admin_id(&app).await;
    let other = app
        .get_with(&format!("/api/v1/users/{admin}"), Some(&cookie), &[])
        .await;
    assert_eq!(other.status, StatusCode::FORBIDDEN);

    let patch = app
        .patch_json(
            "/api/v1/users/me",
            json!({ "display_name": "hacked" }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    // 路由参数是 i64，`me` 不匹配；用真实 id 再试一次，仍应 403。
    assert!(patch.status == StatusCode::BAD_REQUEST || patch.status == StatusCode::FORBIDDEN);
    let patch = app
        .patch_json(
            &format!("/api/v1/users/{own_id}"),
            json!({ "display_name": "hacked" }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(patch.status, StatusCode::FORBIDDEN);

    // 普通用户不能看审计。
    let audit = app.get_with("/api/v1/audit", Some(&cookie), &[]).await;
    assert_eq!(audit.status, StatusCode::FORBIDDEN);

    // 但会话仍是有效的（只读角色可以看系统状态），只是 Helper 不可用。
    let metrics = app
        .get_with("/api/v1/system/metrics", Some(&cookie), &[])
        .await;
    assert_eq!(metrics.status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn deleting_user_requires_a_ticket_and_keeps_data_on_failure() {
    let app = TestApp::new().await;
    let (cookie, csrf) = app.login_admin().await;

    let created = app
        .post_json(
            "/api/v1/users",
            json!({ "username": "carol", "password": "carol-password" }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED);
    let id = created.body["id"].as_i64().expect("id");

    let missing = app
        .delete_json(
            &format!("/api/v1/users/{id}"),
            json!({ "ticket": "", "confirm_username": "carol" }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(missing.status, StatusCode::BAD_REQUEST);

    let wrong_confirm = app
        .delete_json(
            &format!("/api/v1/users/{id}"),
            json!({ "ticket": "fake", "confirm_username": "someone-else" }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(wrong_confirm.status, StatusCode::BAD_REQUEST);

    // 测试环境没有 Helper：票据无法校验，必须 503 且用户仍然存在。
    let unavailable = app
        .delete_json(
            &format!("/api/v1/users/{id}"),
            json!({ "ticket": "fake-ticket", "confirm_username": "carol" }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(unavailable.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(unavailable.code(), codes::UNAVAILABLE);
    assert!(find_user(&app, "carol").await.is_some());

    // 最后一个启用的管理员不能被直接删除（仓储层保护）。
    let admin = admin_id(&app).await;
    let error = ovonas_core::users::delete(&app.state.db, admin)
        .await
        .expect_err("最后一名管理员必须被保护");
    assert_eq!(error.problem().code, codes::USER_LAST_ADMIN);
}

#[tokio::test]
async fn group_membership_round_trip() {
    let app = TestApp::new().await;
    let (cookie, csrf) = app.login_admin().await;

    let group = app
        .post_json(
            "/api/v1/groups",
            json!({ "name": "media" }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(group.status, StatusCode::CREATED, "{}", group.raw_body);
    let group_id = group.body["id"].as_i64().expect("组 id");
    assert!(group.body["gid"].as_u64().unwrap() >= 10_000);

    let user = app
        .post_json(
            "/api/v1/users",
            json!({ "username": "dave", "password": "dave-password" }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    let user_id = user.body["id"].as_i64().expect("用户 id");

    let added = app
        .post_json(
            &format!("/api/v1/groups/{group_id}/members/{user_id}"),
            json!({}),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(added.status, StatusCode::NO_CONTENT);

    let list = app.get_with("/api/v1/groups", Some(&cookie), &[]).await;
    assert_eq!(list.status, StatusCode::OK);
    let media = list.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["name"] == "media")
        .expect("应包含 media 组");
    assert!(
        media["members"]
            .as_array()
            .unwrap()
            .iter()
            .any(|member| member["username"] == "dave")
    );

    let removed = app
        .delete_json(
            &format!("/api/v1/groups/{group_id}/members/{user_id}"),
            json!({}),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);

    let again = app
        .delete_json(
            &format!("/api/v1/groups/{group_id}/members/{user_id}"),
            json!({}),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);
    assert_eq!(again.code(), codes::GROUP_MEMBER_NOT_FOUND);
}

#[tokio::test]
async fn audit_query_supports_action_outcome_and_pagination() {
    let app = TestApp::new().await;
    let (cookie, csrf) = app.login_admin().await;

    let _ = app
        .post_json(
            "/api/v1/users",
            json!({ "username": "erin", "password": "erin-password" }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;

    let filtered = app
        .get_with(
            "/api/v1/audit?limit=10&action=user.create&outcome=success",
            Some(&cookie),
            &[],
        )
        .await;
    assert_eq!(filtered.status, StatusCode::OK);
    let items = filtered.body["items"].as_array().expect("items");
    assert!(!items.is_empty(), "应能查到 user.create");
    assert!(
        items
            .iter()
            .all(|item| item["action"] == "user.create" && item["outcome"] == "success")
    );

    let denied = app
        .get_with("/api/v1/audit?limit=50&outcome=denied", Some(&cookie), &[])
        .await;
    assert_eq!(denied.status, StatusCode::OK);
    assert!(
        denied.body["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["outcome"] == "denied")
    );

    let invalid = app
        .get_with("/api/v1/audit?outcome=maybe", Some(&cookie), &[])
        .await;
    assert_eq!(invalid.status, StatusCode::BAD_REQUEST);
    assert_eq!(invalid.code(), codes::VALIDATION);

    // 别名与 limit 上限。
    let alias = app
        .get_with("/api/v1/audit/events?limit=1000", Some(&cookie), &[])
        .await;
    assert_eq!(alias.status, StatusCode::OK);

    let (viewer, _) = app.login_viewer().await;
    let forbidden = app
        .get_with("/api/v1/audit?action=auth.login", Some(&viewer), &[])
        .await;
    assert_eq!(forbidden.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn settings_are_redacted_and_writable_only_by_administrator() {
    let app = TestApp::new().await;
    let (cookie, csrf) = app.login_admin().await;

    let current = app.get_with("/api/v1/settings", Some(&cookie), &[]).await;
    assert_eq!(current.status, StatusCode::OK);
    assert!(current.body["hostname"].is_string());
    assert!(current.body["storage"]["pool_root"].is_string());
    assert!(current.body["auth"]["session_idle_minutes"].is_i64());
    for secret in ["ticket_key", "password", "secret", "private_key"] {
        assert!(
            !current.raw_body.to_lowercase().contains(secret),
            "GET /settings 不应包含 {secret}：{}",
            current.raw_body
        );
    }

    let updated = app
        .patch_json(
            "/api/v1/settings",
            json!({ "hostname": "nas-test.local", "session_idle_minutes": 15 }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.raw_body);
    assert_eq!(updated.body["hostname"], "nas-test.local");
    assert_eq!(updated.body["auth"]["session_idle_minutes"], 15);
    assert_eq!(updated.body["restart_required"], true);

    let config_path = app
        .state
        .config_path
        .as_ref()
        .expect("测试应配置 config_path");
    let text = std::fs::read_to_string(config_path.as_path()).expect("读取配置");
    assert!(text.contains("nas-test.local"));
    assert!(text.contains("session_idle_minutes = 15"));
    assert!(
        config_path.with_file_name("config.toml.bak").exists(),
        "写回前应备份"
    );

    let unsupported = app
        .patch_json(
            "/api/v1/settings",
            json!({ "database": { "path": "/tmp/evil.db" } }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(unsupported.status, StatusCode::BAD_REQUEST);
    assert_eq!(unsupported.code(), codes::SETTINGS_UNSUPPORTED_KEY);

    // Operator 可以读（ConfigView）但不能写（ConfigEdit）。
    let (operator, operator_csrf) = app.login_operator().await;
    let read = app.get_with("/api/v1/settings", Some(&operator), &[]).await;
    assert_eq!(read.status, StatusCode::OK);
    let write = app
        .patch_json(
            "/api/v1/settings",
            json!({ "hostname": "hijacked.local" }),
            Some(&operator),
            Some(&operator_csrf),
        )
        .await;
    assert_eq!(write.status, StatusCode::FORBIDDEN);

    let (viewer, _) = app.login_viewer().await;
    let hidden = app.get_with("/api/v1/settings", Some(&viewer), &[]).await;
    assert_eq!(hidden.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn system_read_endpoints_require_authentication_and_helper() {
    let app = TestApp::new().await;

    for path in [
        "/api/v1/system/metrics",
        "/api/v1/network",
        "/api/v1/services",
        "/api/v1/dependencies",
    ] {
        let anonymous = app.get(path).await;
        assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED, "{path}");
    }

    let (viewer, _) = app.login_viewer().await;
    for path in [
        "/api/v1/system/metrics",
        "/api/v1/network",
        "/api/v1/services",
        "/api/v1/dependencies",
    ] {
        let response = app.get_with(path, Some(&viewer), &[]).await;
        // 路由存在、RBAC 通过，但测试环境没有 Helper。
        assert_eq!(
            response.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{path}: {}",
            response.raw_body
        );
        assert_eq!(response.code(), codes::UNAVAILABLE);
    }
}

#[tokio::test]
async fn setup_bootstrap_only_when_no_users_exist() {
    let app = TestApp::new().await;

    // 已有测试账号时，公开状态接口应返回不需要初始化。
    let status = app.get("/api/v1/setup/status").await;
    assert_eq!(status.status, StatusCode::OK);
    assert_eq!(status.body["needs_setup"], false);

    // 清空用户后模拟全新安装。
    sqlx::query("DELETE FROM users")
        .execute(&app.state.db)
        .await
        .expect("清空用户");
    let status = app.get("/api/v1/setup/status").await;
    assert_eq!(status.status, StatusCode::OK);
    assert_eq!(status.body["needs_setup"], true);

    let no_token = app
        .post_json(
            "/api/v1/setup/admin",
            json!({ "username": "admin", "password": "setup-password" }),
            None,
            None,
        )
        .await;
    assert_eq!(
        no_token.status,
        StatusCode::FORBIDDEN,
        "{}",
        no_token.raw_body
    );
    assert_eq!(no_token.code(), codes::SETUP_TOKEN_INVALID);

    let created = app
        .post_json(
            "/api/v1/setup/admin",
            json!({
                "username": "admin",
                "password": "setup-password",
                "host_uid": 1000,
                "host_gid": 1000,
                "setup_token": "test-setup-token",
            }),
            None,
            None,
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.raw_body);
    assert_eq!(created.body["user"]["username"], "admin");
    assert_eq!(created.body["user"]["role"], "administrator");
    let (super_flag,): (i64,) =
        sqlx::query_as("SELECT is_super_admin FROM users WHERE username = 'admin'")
            .fetch_one(&app.state.db)
            .await
            .expect("查询超级管理员标记");
    assert_eq!(super_flag, 1, "首次安装创建的管理员必须是超级管理员");
    assert!(created.set_cookie().is_some(), "首次创建应直接建立会话");
    assert!(!created.raw_body.contains("setup-password"));

    // 已初始化后再次调用必须拒绝，不能追加管理员。
    let again = app
        .post_json(
            "/api/v1/setup/admin",
            json!({ "username": "attacker", "password": "attacker-password" }),
            None,
            None,
        )
        .await;
    assert_eq!(again.status, StatusCode::CONFLICT, "{}", again.raw_body);
    assert_eq!(again.code(), codes::CONFLICT);

    let status = app.get("/api/v1/setup/status").await;
    assert_eq!(status.body["needs_setup"], false);

    // 创建的管理员可以正常登录。
    let login = app
        .post_json(
            "/api/v1/auth/login",
            json!({ "username": "admin", "password": "setup-password" }),
            None,
            None,
        )
        .await;
    assert_eq!(login.status, StatusCode::OK, "{}", login.raw_body);
}

#[tokio::test]
async fn super_admin_cannot_be_deleted_disabled_or_demoted() {
    let app = TestApp::new().await;
    let admin = admin_id(&app).await;
    sqlx::query("UPDATE users SET is_super_admin = 1 WHERE id = ?1")
        .bind(admin)
        .execute(&app.state.db)
        .await
        .expect("标记超级管理员");

    let demote = ovonas_core::users::update(
        &app.state.db,
        admin,
        ovonas_core::users::UserPatch {
            role: Some(ovonas_common::auth::Role::Operator),
            ..Default::default()
        },
    )
    .await
    .expect_err("超级管理员不可降级");
    assert_eq!(demote.problem().code, codes::USER_SUPER_ADMIN_PROTECTED);

    let disable = ovonas_core::users::update(
        &app.state.db,
        admin,
        ovonas_core::users::UserPatch {
            disabled: Some(true),
            ..Default::default()
        },
    )
    .await
    .expect_err("超级管理员不可禁用");
    assert_eq!(disable.problem().code, codes::USER_SUPER_ADMIN_PROTECTED);

    let delete = ovonas_core::users::delete(&app.state.db, admin)
        .await
        .expect_err("超级管理员不可删除");
    assert_eq!(delete.problem().code, codes::USER_SUPER_ADMIN_PROTECTED);

    let updated = ovonas_core::users::update(
        &app.state.db,
        admin,
        ovonas_core::users::UserPatch {
            display_name: Some("Root Admin".to_owned()),
            ..Default::default()
        },
    )
    .await
    .expect("超级管理员可修改昵称");
    assert_eq!(updated.display_name.as_deref(), Some("Root Admin"));
    assert!(updated.is_super_admin);
}
