//! 集成测试共用的测试夹具。
//!
//! 每个测试都跑在真实的 axum `Router` 上（`tower::ServiceExt::oneshot`），
//! 不需要监听端口；数据库用 `tempfile` 建的真实 SQLite 文件，因此"重启恢复"
//! 这类场景可以被真实验证。

#![allow(dead_code)]
// 测试代码允许 unwrap/expect（业务代码禁止）。
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode, header};
use ovonas_common::auth::Role;
use ovonas_common::config::{Argon2Config, Config};
use ovonas_common::secret::SecretString;
use ovonas_core::clock::ManualClock;
use ovonas_core::{AppState, db, router, session};
use serde_json::Value;
use tower::ServiceExt;

/// 测试用管理员密码。
pub const ADMIN_PASSWORD: &str = "admin-password";
/// 测试用只读账号密码。
pub const VIEWER_PASSWORD: &str = "viewer-password";
/// 测试用 Operator 账号密码。
pub const OPERATOR_PASSWORD: &str = "operator-password";

/// 解析后的响应。
#[derive(Debug)]
pub struct TestResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Value,
    pub raw_body: String,
}

impl TestResponse {
    #[must_use]
    pub fn content_type(&self) -> String {
        self.headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    }

    /// problem+json 的机器码。
    #[must_use]
    pub fn code(&self) -> String {
        self.body
            .get("code")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    }

    #[must_use]
    pub fn set_cookie(&self) -> Option<String> {
        self.headers
            .get(header::SET_COOKIE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    }
}

/// 一个完整的测试应用。
pub struct TestApp {
    pub state: AppState,
    pub clock: Arc<ManualClock>,
    pub router: Router,
    dir: tempfile::TempDir,
}

impl std::fmt::Debug for TestApp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestApp").finish_non_exhaustive()
    }
}

impl TestApp {
    /// 创建临时数据库、跑迁移、写入两个测试账号。
    pub async fn new() -> Self {
        let dir = tempfile::tempdir().expect("创建临时目录");
        let mut config = Config::default();
        config.database.path = dir.path().join("ovonas.db");
        config.database.backup_dir = dir.path().join("backups");
        config.web.dist_dir = dir.path().join("web");
        // 测试里用最低 Argon2 代价，否则每个测试都要多花几十毫秒。
        config.auth.argon2 = Argon2Config {
            m_cost_kib: 4_096,
            t_cost: 1,
            p_cost: 1,
        };
        // Helper 不存在：健康检查应返回 degraded，业务接口返回 503。
        config.helper.socket = dir.path().join("helper.sock");
        config.helper.timeout_ms = 200;

        let pool = db::connect(&config.database).await.expect("连接数据库");
        db::migrate(&pool).await.expect("执行迁移");

        // 设置写回需要真实配置文件；测试用完整序列化后的 config.toml。
        let config_path = dir.path().join("config.toml");
        std::fs::write(
            &config_path,
            toml::to_string(&config).expect("序列化测试配置"),
        )
        .expect("写测试配置");

        let clock = Arc::new(ManualClock::new(chrono::Utc::now()));
        let state = AppState::with_clock(Arc::new(config), pool, clock.clone())
            .with_config_path(config_path);
        let router = router(state.clone());
        let app = Self {
            state,
            clock,
            router,
            dir,
        };
        app.seed().await;
        app
    }

    async fn seed(&self) {
        let argon2 = &self.state.config.auth.argon2;
        session::admin::upsert_user(
            &self.state.db,
            "admin",
            &SecretString::new(ADMIN_PASSWORD),
            Role::Administrator,
            Some(1000),
            Some(1000),
            argon2,
        )
        .await
        .expect("创建管理员");
        session::admin::upsert_user(
            &self.state.db,
            "viewer",
            &SecretString::new(VIEWER_PASSWORD),
            Role::ReadOnly,
            None,
            None,
            argon2,
        )
        .await
        .expect("创建只读账号");
        session::admin::upsert_user(
            &self.state.db,
            "operator",
            &SecretString::new(OPERATOR_PASSWORD),
            Role::Operator,
            None,
            None,
            argon2,
        )
        .await
        .expect("创建 Operator 账号");
    }

    /// 模拟进程重启：关闭连接池，再用同一个数据库文件重建 `AppState`。
    pub async fn restart(&mut self) {
        let config = self.state.config.clone();
        let config_path = self.state.config_path.clone();
        self.state.db.close().await;

        let pool = db::connect(&config.database).await.expect("重新连接数据库");
        db::migrate(&pool).await.expect("迁移幂等");
        let mut state = AppState::with_clock(config, pool, self.clock.clone());
        if let Some(path) = config_path {
            state = state.with_config_path((*path).clone());
        }
        self.router = router(state.clone());
        self.state = state;
    }

    /// 直接借用数据目录（测试中途需要自己开连接时用）。
    #[must_use]
    pub fn dir(&self) -> &std::path::Path {
        self.dir.path()
    }

    /// 发送请求。
    pub async fn send(&self, request: Request<Body>) -> TestResponse {
        let response = self
            .router
            .clone()
            .oneshot(request)
            .await
            .expect("路由不应失败");

        let status = response.status();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("读取响应体");
        let raw_body = String::from_utf8_lossy(&bytes).into_owned();
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or(Value::Null)
        };

        TestResponse {
            status,
            headers,
            body,
            raw_body,
        }
    }

    /// GET，可选会话 Cookie 与额外请求头。
    pub async fn get_with(
        &self,
        path: &str,
        cookie: Option<&str>,
        extra: &[(&str, &str)],
    ) -> TestResponse {
        let mut builder = Request::builder().method("GET").uri(path);
        if let Some(cookie) = cookie {
            builder = builder.header(header::COOKIE, cookie);
        }
        for (name, value) in extra {
            builder = builder.header(*name, *value);
        }
        let request = builder.body(Body::empty()).expect("构造 GET 请求");
        self.send(request).await
    }

    pub async fn get(&self, path: &str) -> TestResponse {
        self.get_with(path, None, &[]).await
    }

    /// 发送带 JSON 请求体的任意方法。
    pub async fn request_json(
        &self,
        method: &str,
        path: &str,
        body: Value,
        cookie: Option<&str>,
        csrf: Option<&str>,
    ) -> TestResponse {
        let payload = serde_json::to_vec(&body).expect("序列化请求体");
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(cookie) = cookie {
            builder = builder.header(header::COOKIE, cookie);
        }
        if let Some(csrf) = csrf {
            builder = builder.header("x-csrf-token", csrf);
        }
        let request = builder.body(Body::from(payload)).expect("构造 JSON 请求");
        self.send(request).await
    }

    /// POST JSON，可选会话 Cookie 与 CSRF token。
    pub async fn post_json(
        &self,
        path: &str,
        body: Value,
        cookie: Option<&str>,
        csrf: Option<&str>,
    ) -> TestResponse {
        self.request_json("POST", path, body, cookie, csrf).await
    }

    /// PATCH JSON。
    pub async fn patch_json(
        &self,
        path: &str,
        body: Value,
        cookie: Option<&str>,
        csrf: Option<&str>,
    ) -> TestResponse {
        self.request_json("PATCH", path, body, cookie, csrf).await
    }

    /// DELETE JSON。
    pub async fn delete_json(
        &self,
        path: &str,
        body: Value,
        cookie: Option<&str>,
        csrf: Option<&str>,
    ) -> TestResponse {
        self.request_json("DELETE", path, body, cookie, csrf).await
    }

    /// 以指定角色登录。
    pub async fn login_operator(&self) -> (String, String) {
        self.login("operator", OPERATOR_PASSWORD).await
    }

    /// 登录，返回 `(Cookie 头值, CSRF token)`。
    pub async fn login(&self, username: &str, password: &str) -> (String, String) {
        let response = self
            .post_json(
                "/api/v1/auth/login",
                serde_json::json!({ "username": username, "password": password }),
                None,
                None,
            )
            .await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "登录应成功：{}",
            response.raw_body
        );

        let cookie = response.set_cookie().expect("登录响应应带 Set-Cookie");
        // 只保留 `name=value` 部分：浏览器发回来时也只带这一段。
        let cookie = cookie
            .split(';')
            .next()
            .expect("Set-Cookie 非空")
            .to_owned();
        let csrf = response.body["csrf_token"]
            .as_str()
            .expect("登录响应应含 csrf_token")
            .to_owned();
        (cookie, csrf)
    }

    /// 以管理员身份登录。
    pub async fn login_admin(&self) -> (String, String) {
        self.login("admin", ADMIN_PASSWORD).await
    }

    /// 以只读账号登录。
    pub async fn login_viewer(&self) -> (String, String) {
        self.login("viewer", VIEWER_PASSWORD).await
    }
}

/// 构造一个带指定 Cookie 的请求头值（用于验证多 Cookie 解析）。
#[must_use]
pub fn cookie_header_with_prefix(prefix: &str, session_cookie: &str) -> String {
    format!("{prefix}; {session_cookie}")
}

/// 确保 `HeaderValue` 可用（避免测试里出现未使用的导入告警）。
#[must_use]
pub fn header_value(value: &str) -> HeaderValue {
    HeaderValue::from_str(value).expect("合法请求头")
}
