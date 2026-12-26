//! 集成测试共用的测试夹具。
//!
//! 每个测试都跑在真实的 axum `Router` 上（`tower::ServiceExt::oneshot`），
//! 不需要监听端口；数据库用 `tempfile` 建的真实 SQLite 文件，因此"重启恢复"
//! 这类场景可以被真实验证。

#![allow(dead_code)]
// 测试代码允许 unwrap/expect（业务代码禁止）。
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode, header};
use ovonas_common::auth::Role;
use ovonas_common::config::Config;
use ovonas_common::error::{Problem, codes};
use ovonas_common::rpc::{
    IdentityOperationResult, LinuxUserIdsResult, LinuxUserResult, Request as RpcRequestEnvelope,
    RpcRequest, RpcResult, SetupTokenResult, UserAuthResult, UserPasswordResult,
};
use ovonas_core::clock::ManualClock;
use ovonas_core::{AppState, db, router, session};
use ovonas_rpc::server::{ServerConfig as RpcServerConfig, serve};
use serde_json::Value;
use tower::ServiceExt;

/// 测试用管理员密码。
pub const ADMIN_PASSWORD: &str = "admin-password";
/// 测试用只读账号密码。
pub const VIEWER_PASSWORD: &str = "viewer-password";
/// 测试用 Operator 账号密码。
pub const OPERATOR_PASSWORD: &str = "operator-password";

#[derive(Clone, Default)]
struct MockHelper {
    credentials: Arc<Mutex<HashMap<String, String>>>,
    identities: Arc<Mutex<HashMap<i64, String>>>,
    ticket_consume_enabled: Arc<AtomicBool>,
}

impl MockHelper {
    fn new() -> Self {
        Self::default()
    }

    fn enable_ticket_consume(&self) {
        self.ticket_consume_enabled.store(true, Ordering::Relaxed);
    }

    fn seed_credentials<I>(&self, entries: I)
    where
        I: IntoIterator<Item = (&'static str, &'static str)>,
    {
        let mut credentials = self.credentials.lock().expect("mock credentials lock");
        for (username, password) in entries {
            credentials.insert(username.to_owned(), password.to_owned());
        }
    }

    fn allowed_uid() -> u32 {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            std::fs::metadata("/proc/self")
                .map(|m| m.uid())
                .unwrap_or(0)
        }
        #[cfg(not(unix))]
        {
            0
        }
    }

    async fn spawn(self, socket_path: std::path::PathBuf) {
        let creds = Arc::clone(&self.credentials);
        let ids = Arc::clone(&self.identities);
        let ticket_consume_enabled = Arc::clone(&self.ticket_consume_enabled);
        tokio::spawn(async move {
            let handler = move |request: RpcRequestEnvelope| {
                let creds = Arc::clone(&creds);
                let ids = Arc::clone(&ids);
                let ticket_consume_enabled = Arc::clone(&ticket_consume_enabled);
                async move {
                    let id = request.id();
                    match request.body {
                        RpcRequest::UserAuthenticate(params) => {
                            let username = params.username.trim().to_owned();
                            let password = params.password.expose().to_owned();
                            let ok = creds
                                .lock()
                                .expect("mock credentials lock")
                                .get(&username)
                                .is_some_and(|stored| stored == &password);
                            if ok {
                                let user_id = ids
                                    .lock()
                                    .expect("mock identities lock")
                                    .iter()
                                    .find_map(|(uid, name)| (name == &username).then_some(*uid))
                                    .unwrap_or(0);
                                ovonas_common::rpc::Response::ok(
                                    id,
                                    RpcResult::UserAuthenticated(UserAuthResult {
                                        user_id,
                                        uid: 1000,
                                        gid: 1000,
                                        username: username.clone(),
                                        host_username: username,
                                    }),
                                )
                            } else {
                                ovonas_common::rpc::Response::denied(
                                    id,
                                    Problem::new(codes::UNAUTHENTICATED, "用户名或密码错误"),
                                )
                            }
                        }
                        RpcRequest::UserSetPassword(params) => {
                            let username = ids
                                .lock()
                                .expect("mock identities lock")
                                .get(&params.user_id)
                                .cloned()
                                .unwrap_or_else(|| format!("u{}", params.user_id));
                            creds
                                .lock()
                                .expect("mock credentials lock")
                                .insert(username.clone(), params.password.expose().to_owned());
                            ovonas_common::rpc::Response::ok(
                                id,
                                RpcResult::UserPasswordChanged(UserPasswordResult {
                                    user_id: params.user_id,
                                    username: username.clone(),
                                    host_username: username,
                                }),
                            )
                        }
                        RpcRequest::IdentityPut(params) => {
                            let mut ids = ids.lock().expect("mock identities lock");
                            if let Some(old) =
                                ids.insert(params.entry.user_id, params.entry.username.clone())
                                && old != params.entry.username
                            {
                                let mut creds = creds.lock().expect("mock credentials lock");
                                if let Some(password) = creds.remove(&old) {
                                    creds.insert(params.entry.username.clone(), password);
                                }
                            }
                            ovonas_common::rpc::Response::ok(
                                id,
                                RpcResult::Identity(IdentityOperationResult::Entry(params.entry)),
                            )
                        }
                        RpcRequest::IdentityRemove(params) => {
                            let old = ids
                                .lock()
                                .expect("mock identities lock")
                                .remove(&params.user_id);
                            if let Some(username) = old {
                                creds
                                    .lock()
                                    .expect("mock credentials lock")
                                    .remove(&username);
                            }
                            ovonas_common::rpc::Response::ok(
                                id,
                                RpcResult::Identity(IdentityOperationResult::Removed),
                            )
                        }
                        RpcRequest::SetupTokenVerify(params) => {
                            let valid = !params.token.trim().is_empty();
                            ovonas_common::rpc::Response::ok(
                                id,
                                RpcResult::SetupToken(SetupTokenResult { valid }),
                            )
                        }
                        RpcRequest::LinuxUserNextIds(params) => ovonas_common::rpc::Response::ok(
                            id,
                            RpcResult::LinuxUserIds(LinuxUserIdsResult {
                                uid: params.start,
                                gid: params.start,
                            }),
                        ),
                        RpcRequest::LinuxUserEnsure(params) => ovonas_common::rpc::Response::ok(
                            id,
                            RpcResult::LinuxUser(LinuxUserResult {
                                username: params.username,
                                uid: params.uid,
                                gid: params.gid,
                                changed: true,
                            }),
                        ),
                        RpcRequest::LinuxUserSync(params) => ovonas_common::rpc::Response::ok(
                            id,
                            RpcResult::LinuxUser(LinuxUserResult {
                                username: params.new_username,
                                uid: params.new_uid,
                                gid: params.new_gid,
                                changed: true,
                            }),
                        ),
                        RpcRequest::LinuxUserDelete(params) => ovonas_common::rpc::Response::ok(
                            id,
                            RpcResult::LinuxUser(LinuxUserResult {
                                username: params.username,
                                uid: params.uid,
                                gid: params.gid,
                                changed: true,
                            }),
                        ),
                        RpcRequest::SmbApply(params) => ovonas_common::rpc::Response::ok(
                            id,
                            RpcResult::Smb(ovonas_common::rpc::SmbApplyResult {
                                config_path: "/tmp/ovonas-test-smb.conf".to_owned(),
                                reloaded: params.enabled,
                                message: None,
                            }),
                        ),
                        RpcRequest::NfsApply(params) => ovonas_common::rpc::Response::ok(
                            id,
                            RpcResult::Nfs(ovonas_common::rpc::NfsApplyResult {
                                config_path: "/tmp/ovonas-test.exports".to_owned(),
                                reloaded: params.enabled,
                                message: None,
                            }),
                        ),
                        RpcRequest::IdentityList(_) => ovonas_common::rpc::Response::ok(
                            id,
                            RpcResult::Identity(IdentityOperationResult::Listing(Vec::new())),
                        ),
                        RpcRequest::ConsumeTicket(params)
                            if ticket_consume_enabled.load(Ordering::Relaxed) =>
                        {
                            let now = chrono::Utc::now();
                            ovonas_common::rpc::Response::ok(
                                id,
                                RpcResult::TicketAccepted(ovonas_common::rpc::TicketAccepted {
                                    ticket: ovonas_common::rpc::Ticket {
                                        op: params.op,
                                        target: params.target,
                                        operation_digest: params.operation_digest,
                                        nonce: ovonas_common::ids::TicketId::new(),
                                        issued_at: now,
                                        expires_at: now + chrono::Duration::seconds(120),
                                    },
                                }),
                            )
                        }
                        _ => ovonas_common::rpc::Response::denied(
                            id,
                            Problem::new(codes::UNAVAILABLE, "测试 Mock Helper 不支持此方法"),
                        ),
                    }
                }
            };
            let _ = serve(
                RpcServerConfig {
                    socket_path,
                    allowed_uid: Self::allowed_uid(),
                    socket_mode: 0o600,
                },
                handler,
            )
            .await;
        });
    }
}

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
    ticket_consume: Arc<AtomicBool>,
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
        config.web.allow_local_settings_fallback = true;
        config.apps.catalog_dir = dir.path().join("catalog");
        std::fs::create_dir_all(&config.apps.catalog_dir).expect("创建测试 Catalog 目录");
        config.helper.socket = dir.path().join("helper.sock");
        config.helper.timeout_ms = 200;
        let euid = MockHelper::allowed_uid();
        config.helper.peer_uid = euid;
        config.helper.allow_non_root = euid != 0;

        let mock = MockHelper::new();
        let ticket_consume = Arc::clone(&mock.ticket_consume_enabled);
        mock.seed_credentials([
            ("admin", ADMIN_PASSWORD),
            ("viewer", VIEWER_PASSWORD),
            ("operator", OPERATOR_PASSWORD),
        ]);
        mock.spawn(config.helper.socket.clone()).await;
        for _ in 0..200 {
            if config.helper.socket.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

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
            ticket_consume,
        };
        app.seed().await;
        app
    }

    pub fn enable_ticket_consume(&self) {
        self.ticket_consume.store(true, Ordering::Relaxed);
    }

    async fn seed(&self) {
        session::admin::upsert_user(
            &self.state.db,
            "admin",
            Role::Administrator,
            Some(1000),
            Some(1000),
        )
        .await
        .expect("创建管理员");
        session::admin::upsert_user(&self.state.db, "viewer", Role::ReadOnly, None, None)
            .await
            .expect("创建只读账号");
        session::admin::upsert_user(&self.state.db, "operator", Role::Operator, None, None)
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
        self.request_json_with_headers(method, path, body, cookie, csrf, &[])
            .await
    }

    /// 同上，并附带额外请求头（例如一次性票据）。
    pub async fn request_json_with_headers(
        &self,
        method: &str,
        path: &str,
        body: Value,
        cookie: Option<&str>,
        csrf: Option<&str>,
        extra: &[(&str, &str)],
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
        for (name, value) in extra {
            builder = builder.header(*name, *value);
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
