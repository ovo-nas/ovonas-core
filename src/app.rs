//! `AppState`、路由装配、审计中间件与静态资源托管。

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{MatchedPath, Request, State};
use axum::http::{HeaderName, HeaderValue, Method, header};
use axum::middleware::Next;
use axum::response::Response;
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use ovonas_common::audit::{Actor, AuditEvent, AuditOutcome, AuditSource};
use ovonas_common::config::Config;
use ovonas_rpc::HelperClient;
use sqlx::SqlitePool;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::services::{ServeDir, ServeFile};
use tower_http::trace::TraceLayer;

use crate::audit::AuditLog;
use crate::clock::{Clock, SystemClock};
use crate::session::SessionStore;
use crate::session::cookie::{self, SESSION_COOKIE};
use crate::session::login::LoginThrottle;
use crate::storage::StorageRepository;
use crate::tasks::{StorageTaskRunner, TaskManager};

/// 全应用共享状态。字段全部可廉价克隆（`Arc` / 连接池句柄 / `Clone` 结构）。
#[derive(Debug, Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub db: SqlitePool,
    pub helper: Arc<HelperClient>,
    pub sessions: Arc<SessionStore>,
    pub throttle: Arc<LoginThrottle>,
    pub tasks: TaskManager,
    /// 存储池管理记录（与底层文件系统 UUID 分离）。
    pub storage: StorageRepository,
    pub audit: AuditLog,
    /// 会话与登录限速共用的时钟（测试时替换为手动时钟）。
    pub clock: Arc<dyn Clock>,
    pub started_at: DateTime<Utc>,
    /// 启动时加载的 `config.toml` 路径；`None` 表示只读配置（PATCH 返回 501）。
    pub config_path: Option<Arc<PathBuf>>,
    /// 首次安装引导的创建锁（防止并发创建两个“第一个管理员”）。
    pub setup_lock: Arc<tokio::sync::Mutex<()>>,
    /// 文件共享四协议运行时开关（SMB / WebDAV / FTP / NFS）。
    pub share_runtime: crate::share_runtime::ShareRuntime,
}

impl AppState {
    /// 用系统时钟构造状态。
    #[must_use]
    pub fn new(config: Arc<Config>, db: SqlitePool) -> Self {
        Self::with_clock(config, db, Arc::new(SystemClock))
    }

    /// 可注入时钟的构造器（测试用）。
    #[must_use]
    pub fn with_clock(config: Arc<Config>, db: SqlitePool, clock: Arc<dyn Clock>) -> Self {
        let helper = Arc::new(HelperClient::new(
            config.helper.socket.clone(),
            config.helper.peer_uid,
            Duration::from_millis(config.helper.timeout_ms.max(1)),
        ));
        let sessions = Arc::new(SessionStore::new(clock.clone(), &config.auth));
        let throttle = Arc::new(LoginThrottle::new(clock.clone(), &config.auth));
        let audit = AuditLog::with_file(db.clone(), config.logging.audit_log.clone());
        let storage = StorageRepository::new(db.clone());
        // 任务执行器注入 AppState：worker 通过 Helper 执行高危操作，并把结果写回任务表。
        let runner = Arc::new(StorageTaskRunner::new(
            helper.clone(),
            storage.clone(),
            db.clone(),
            config.database.backup_dir.clone(),
        ));
        let tasks = TaskManager::new(db.clone(), runner, audit.clone());
        let share_runtime = crate::share_runtime::ShareRuntime::from_config(&config);

        Self {
            share_runtime,
            tasks,
            storage,
            audit,
            sessions,
            throttle,
            helper,
            clock,
            started_at: Utc::now(),
            config_path: None,
            setup_lock: Arc::new(tokio::sync::Mutex::new(())),
            db,
            config,
        }
    }

    /// 启动任务 worker（生产环境在重启恢复之后调用；测试里按需调用）。
    pub fn start_workers(&self) {
        let _worker = self.tasks.spawn_worker();
    }

    /// 记录配置文件路径，启用 `PATCH /api/v1/settings` 的写回。
    #[must_use]
    pub fn with_config_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.config_path = Some(Arc::new(path.into()));
        self
    }
}

/// 组装完整应用：`/api/v1` + `/api/health` + SPA 静态托管。
pub fn router(state: AppState) -> Router {
    let api = crate::api::router().layer(axum::middleware::from_fn_with_state(
        state.clone(),
        audit_middleware,
    ));

    let index = state.config.web.dist_dir.join("index.html");
    let static_files =
        ServeDir::new(state.config.web.dist_dir.clone()).fallback(ServeFile::new(index));

    let mut app = Router::new()
        .nest("/api/v1", api)
        // 未版本化的健康检查别名（systemd / 反向代理探针常用）。
        .route("/api/health", get(crate::api::health::health))
        .fallback_service(static_files)
        .layer(axum::middleware::from_fn(security_headers))
        .layer(TraceLayer::new_for_http());

    if let Some(cors) = dev_cors(&state.config.web.dev_origins) {
        app = app.layer(cors);
    }

    app.with_state(state)
}

/// 基础浏览器安全响应头（CSP / nosniff / frame / referrer / permissions）。
async fn security_headers(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    let add = |headers: &mut axum::http::HeaderMap, name: &'static str, value: &'static str| {
        if let Ok(value) = HeaderValue::from_str(value) {
            headers.insert(axum::http::HeaderName::from_static(name), value);
        }
    };
    add(headers, "x-content-type-options", "nosniff");
    add(headers, "x-frame-options", "DENY");
    add(headers, "referrer-policy", "no-referrer");
    add(
        headers,
        "permissions-policy",
        "camera=(), microphone=(), geolocation=()",
    );
    add(
        headers,
        "content-security-policy",
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
    );
    response
}

/// 开发模式跨域：仅在配置了 `web.dev_origins` 时启用，且必须显式列出来源
/// （`allow_credentials` 不允许通配）。
fn dev_cors(origins: &[String]) -> Option<CorsLayer> {
    let allowed: Vec<HeaderValue> = origins
        .iter()
        .filter(|origin| !origin.trim().is_empty())
        .filter_map(|origin| match HeaderValue::from_str(origin) {
            Ok(value) => Some(value),
            Err(error) => {
                tracing::warn!(origin = %origin, %error, "忽略非法的 web.dev_origins 条目");
                None
            }
        })
        .collect();

    if allowed.is_empty() {
        return None;
    }

    Some(
        CorsLayer::new()
            .allow_origin(AllowOrigin::list(allowed))
            .allow_credentials(true)
            .allow_methods([
                Method::GET,
                Method::POST,
                Method::PUT,
                Method::PATCH,
                Method::DELETE,
                Method::OPTIONS,
            ])
            .allow_headers([
                header::CONTENT_TYPE,
                header::ACCEPT,
                HeaderName::from_static(cookie::CSRF_HEADER),
                HeaderName::from_static("x-ovonas-ticket"),
                HeaderName::from_static("x-ovonas-digest"),
            ]),
    )
}

/// 审计中间件：为每个 API 请求写一条 `http.access` 事件。
///
/// * `actor` 取自会话 Cookie（未登录记为 `unknown/anonymous`）；
/// * `target` 用 `MatchedPath`（路由模板），避免路径参数把审计表打爆；
/// * 同时生成 `X-Request-Id` 响应头，便于用户在日志里定位。
async fn audit_middleware(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map(|matched| matched.as_str().to_owned())
        .unwrap_or_else(|| path.clone());

    // `axum::body::Body` 不是 `Sync`，因此不能把 `&Request` 带过 await 点
    // （会让中间件 future 失去 `Send`）。这里先取出 Cookie 头的拥有所有权的副本。
    let cookie_header = request
        .headers()
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let actor = resolve_actor(&state, cookie_header.as_deref()).await;
    let request_id = uuid::Uuid::new_v4().to_string();

    let started = std::time::Instant::now();
    let mut response = next.run(request).await;
    let status = response.status();

    if let Ok(value) = HeaderValue::from_str(&request_id) {
        response.headers_mut().insert("x-request-id", value);
    }

    let outcome = if status.is_success() || status.is_redirection() {
        AuditOutcome::Success
    } else if status == 401 || status == 403 || status == 423 {
        AuditOutcome::Denied
    } else {
        AuditOutcome::Failure
    };

    let event = AuditEvent::new(AuditSource::Core, actor, "http.access")
        .with_target(route)
        .with_outcome(outcome)
        .with_request_id(&request_id)
        .with_detail(serde_json::json!({
            "method": method.as_str(),
            "path": path,
            "status": status.as_u16(),
            "duration_ms": started.elapsed().as_millis(),
        }));

    state.audit.record_lossy(&event).await;
    response
}

/// 尽力从 Cookie 解析当前用户；解析失败一律当作匿名，不影响请求本身。
async fn resolve_actor(state: &AppState, cookie_header: Option<&str>) -> Actor {
    let token = cookie_header.and_then(|raw| cookie::parse_cookie(raw, SESSION_COOKIE));

    let Some(token) = token else {
        return Actor {
            kind: "unknown".to_owned(),
            name: "anonymous".to_owned(),
            uid: None,
        };
    };

    match state.sessions.peek(&token).await {
        Some(user) => Actor {
            kind: if matches!(user.role, ovonas_common::auth::Role::Administrator) {
                "administrator".to_owned()
            } else {
                "user".to_owned()
            },
            name: user.username,
            uid: user.host_uid,
        },
        None => Actor {
            kind: "unknown".to_owned(),
            name: "anonymous".to_owned(),
            uid: None,
        },
    }
}

/// 静态资源目录是否存在的启动检查（缺目录时只告警：API 仍可用）。
pub fn warn_if_missing_dist(dist: &Path) {
    if !dist.is_dir() {
        tracing::warn!(
            dist = %dist.display(),
            "前端静态资源目录不存在，SPA 页面将返回 404（API 不受影响）"
        );
    }
}

/// 便于测试和其它模块复用的 JSON 响应类型别名。
pub type ApiResponse<T> = Json<T>;
