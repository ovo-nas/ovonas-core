//! 内置 WebDAV 服务（§6）。
//!
//! * HTTP Basic Auth：ovoNAS 用户名 + Argon2 密码；
//! * URL `/{share_name}/{path}` 映射到共享的池内目录；
//! * 文件 I/O 全部经 [`FileAccess`] → Helper，Core 不直接碰用户数据；
//! * `read_only` 共享拒绝所有写方法；删除进回收站。

use std::future::Future;
use std::io::BufReader;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use axum::Router;
use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use bytes::Buf;
use dav_server::DavHandler;
use dav_server::davpath::DavPath;
use dav_server::fakels::FakeLs;
use dav_server::fs::{
    DavDirEntry, DavFile, DavFileSystem, DavMetaData, DavProp, FsError, FsFuture, FsStream,
    OpenOptions, ReadDirMeta,
};
use ovonas_common::audit::{Actor, AuditEvent, AuditOutcome, AuditSource};
use ovonas_common::error::codes;
use ovonas_common::rpc::FileEntry;
use ovonas_common::secret::SecretString;

use crate::app::AppState;
use crate::error::ApiError;
use crate::file_access::FileAccess;
use crate::shares::{self, ShareProtocol, ShareRecord};
use crate::users;

/// 启动 WebDAV 服务；绑定失败只记录错误，不阻塞 Core 主服务。
pub async fn run(state: AppState) {
    let bind = state.config.shares.webdav_bind.clone();
    let listener = match tokio::net::TcpListener::bind(&bind).await {
        Ok(listener) => listener,
        Err(error) => {
            tracing::error!(bind, %error, "WebDAV 监听失败");
            return;
        }
    };
    let app = Router::new()
        .fallback(any(handle))
        .with_state(state.clone());

    // 可选 TLS：与 FTP/FTPS 共用 `[server.tls]` 证书配置。启用 TLS 时必须提供
    // 有效证书与私钥，否则拒绝启动明文 WebDAV（Basic Auth 不应以明文传输）。
    if state.config.server.tls.enabled {
        let acceptor = match build_tls_acceptor(&state) {
            Ok(acceptor) => acceptor,
            Err(error) => {
                tracing::error!(bind, %error, "WebDAV TLS 初始化失败，拒绝以明文启动");
                return;
            }
        };
        tracing::info!(bind, tls = true, "WebDAV 服务已启动（HTTPS）");
        let tls_listener = TlsListener {
            tcp: listener,
            acceptor,
        };
        if let Err(error) = axum::serve(tls_listener, app).await {
            tracing::error!(%error, "WebDAV 服务退出");
        }
    } else {
        tracing::info!(bind, tls = false, "WebDAV 服务已启动");
        if let Err(error) = axum::serve(listener, app).await {
            tracing::error!(%error, "WebDAV 服务退出");
        }
    }
}

/// 从 `server.tls` 加载证书/私钥并构造 TLS acceptor。
#[allow(deprecated)]
fn build_tls_acceptor(state: &AppState) -> Result<tokio_rustls::TlsAcceptor, String> {
    let tls = &state.config.server.tls;
    let cert_path = tls
        .certificate
        .as_ref()
        .ok_or_else(|| "缺少 server.tls.certificate".to_owned())?;
    let key_path = tls
        .private_key
        .as_ref()
        .ok_or_else(|| "缺少 server.tls.private_key".to_owned())?;

    let mut cert_reader = BufReader::new(
        std::fs::File::open(cert_path)
            .map_err(|error| format!("无法打开证书 {}：{error}", cert_path.display()))?,
    );
    let certs = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("证书 PEM 解析失败：{error}"))?;
    if certs.is_empty() {
        return Err(format!("证书 {} 中没有有效证书", cert_path.display()));
    }

    let mut key_reader = BufReader::new(
        std::fs::File::open(key_path)
            .map_err(|error| format!("无法打开私钥 {}：{error}", key_path.display()))?,
    );
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|error| format!("私钥 PEM 解析失败：{error}"))?
        .ok_or_else(|| format!("私钥 {} 中没有有效私钥", key_path.display()))?;

    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|error| format!("TLS 协议版本初始化失败：{error}"))?
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .map_err(|error| format!("证书与私钥不匹配或无效：{error}"))?;

    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(config)))
}

/// axum `Listener` 适配器：每接受一个 TCP 连接后执行 TLS 握手。
struct TlsListener {
    tcp: tokio::net::TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
}

impl axum::serve::Listener for TlsListener {
    type Io = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.tcp.accept().await {
                Ok((stream, addr)) => {
                    match tokio::time::timeout(
                        Duration::from_secs(10),
                        self.acceptor.accept(stream),
                    )
                    .await
                    {
                        Ok(Ok(tls)) => return (tls, addr),
                        Ok(Err(error)) => {
                            tracing::debug!(%error, "WebDAV TLS 握手失败");
                        }
                        Err(_) => {
                            tracing::debug!("WebDAV TLS 握手超时");
                        }
                    }
                }
                Err(error) => {
                    tracing::warn!(%error, "WebDAV accept 失败");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.tcp.local_addr()
    }
}

async fn handle(State(state): State<AppState>, request: Request) -> Response {
    let path = request.uri().path().to_owned();
    let share_name = path
        .trim_start_matches('/')
        .split('/')
        .next()
        .unwrap_or_default()
        .to_owned();

    if share_name.is_empty() {
        return (StatusCode::OK, "ovoNAS WebDAV\n").into_response();
    }

    let Some((username, password)) = basic_auth(request.headers()) else {
        return unauthorized();
    };

    let user = match authenticate(&state, &username, &password).await {
        Ok(user) => user,
        Err(_) => return unauthorized(),
    };

    let share = match find_share(&state, &share_name).await {
        Ok(share) => share,
        Err(status) => return (status, "共享不存在或已停用\n").into_response(),
    };
    if !allowed(&state, &share, user.id).await {
        return (StatusCode::FORBIDDEN, "无权访问该共享\n").into_response();
    }

    let access = match FileAccess::for_user(&state, user.id, &share.pool_id.to_string()).await {
        Ok(access) => access.with_base(&share.path),
        Err(error) => return problem_response(error),
    };
    let fs = ShareFs {
        access,
        read_only: share.read_only,
        state: state.clone(),
        pool_id: share.pool_id.to_string(),
        base: share.path.trim().trim_matches('/').to_owned(),
    };
    let prefix = format!("/{share_name}");
    let dav = DavHandler::builder()
        .filesystem(Box::new(fs))
        .locksystem(FakeLs::new())
        .strip_prefix(prefix)
        .autoindex(true)
        .hide_symlinks(true)
        .build_handler();
    dav.handle(request).await.into_response()
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Basic realm=\"ovoNAS\"")],
        "需要认证\n",
    )
        .into_response()
}

fn basic_auth(headers: &axum::http::HeaderMap) -> Option<(String, String)> {
    use base64::Engine as _;
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let encoded = raw
        .strip_prefix("Basic ")
        .or_else(|| raw.strip_prefix("basic "))?;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let (user, password) = text.split_once(':')?;
    Some((user.to_owned(), password.to_owned()))
}

async fn audit_auth(state: &AppState, username: &str, outcome: AuditOutcome) {
    state
        .audit
        .record_lossy(
            &AuditEvent::new(
                AuditSource::Core,
                Actor::user(username, None),
                "auth.webdav.login",
            )
            .with_target(username)
            .with_outcome(outcome)
            .with_detail(serde_json::json!({ "protocol": "webdav" })),
        )
        .await;
}

async fn authenticate(
    state: &AppState,
    username: &str,
    password: &str,
) -> Result<users::UserRecord, ()> {
    // WebDAV Basic Auth 同样走登录限流与同等代价的 Argon2 校验，避免暴力破解与
    // 时间侧信道；解锁由 Core 的 Clock 控制。
    if state.throttle.check(username).is_err() {
        audit_auth(state, username, AuditOutcome::Denied).await;
        return Err(());
    }
    let user = match users::find_by_username(&state.db, username).await {
        Ok(user) => user,
        Err(_) => {
            audit_auth(state, username, AuditOutcome::Failure).await;
            return Err(());
        }
    };
    let Some(user) = user else {
        let secret = SecretString::new(password.to_owned());
        let _ = crate::linux_auth::authenticate(state, username, &secret).await;
        state.throttle.record_failure(username);
        audit_auth(state, username, AuditOutcome::Failure).await;
        return Err(());
    };
    if user.disabled {
        state.throttle.record_failure(username);
        audit_auth(state, username, AuditOutcome::Denied).await;
        return Err(());
    }
    let secret = SecretString::new(password.to_owned());
    match crate::linux_auth::authenticate(state, username, &secret).await {
        Ok(()) => {
            state.throttle.record_success(username);
            audit_auth(state, username, AuditOutcome::Success).await;
            Ok(user)
        }
        Err(_) => {
            state.throttle.record_failure(username);
            audit_auth(state, username, AuditOutcome::Failure).await;
            Err(())
        }
    }
}

async fn find_share(state: &AppState, name: &str) -> Result<ShareRecord, StatusCode> {
    let shares = shares::list(&state.db, Some(ShareProtocol::Webdav))
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    shares
        .into_iter()
        .find(|share| share.name == name && share.enabled)
        .ok_or(StatusCode::NOT_FOUND)
}

async fn allowed(state: &AppState, share: &ShareRecord, user_id: i64) -> bool {
    if share.allowed_users.is_empty() && share.allowed_groups.is_empty() {
        return true;
    }
    if share.allowed_users.contains(&user_id) {
        return true;
    }
    if share.allowed_groups.is_empty() {
        return false;
    }
    let groups: Vec<i64> =
        sqlx::query_scalar("SELECT group_id FROM group_members WHERE user_id = ?1")
            .bind(user_id)
            .fetch_all(&state.db)
            .await
            .unwrap_or_default();
    groups
        .iter()
        .any(|group| share.allowed_groups.contains(group))
}

fn problem_response(error: ApiError) -> Response {
    (StatusCode::INTERNAL_SERVER_ERROR, error.to_string()).into_response()
}

fn fs_error(error: &ApiError) -> FsError {
    match error.problem().code.as_str() {
        codes::FILE_NOT_FOUND => FsError::NotFound,
        codes::FORBIDDEN | codes::FILE_IDENTITY_UNMAPPED => FsError::Forbidden,
        codes::FILE_CONFLICT => FsError::Exists,
        codes::FILE_PATH_INVALID | codes::VALIDATION => FsError::Forbidden,
        _ => FsError::GeneralFailure,
    }
}

fn rel_path(path: &DavPath) -> Result<String, FsError> {
    let raw = path.as_pathbuf();
    let value = raw.to_string_lossy().trim_matches('/').to_owned();
    if value.split('/').any(|part| part == ".." || part == ".") {
        return Err(FsError::Forbidden);
    }
    Ok(value)
}

#[derive(Debug, Clone)]
struct ShareFs {
    access: FileAccess,
    read_only: bool,
    state: AppState,
    pool_id: String,
    base: String,
}

impl ShareFs {
    fn full_path(&self, rel: &str) -> String {
        let rel = rel.trim().trim_matches('/');
        if self.base.is_empty() {
            rel.to_owned()
        } else if rel.is_empty() {
            self.base.clone()
        } else {
            format!("{}/{}", self.base, rel)
        }
    }

    fn like_tree_prefix(path: &str) -> String {
        let mut escaped = String::with_capacity(path.len() + 4);
        for ch in path.chars() {
            if matches!(ch, '\\' | '%' | '_') {
                escaped.push('\\');
            }
            escaped.push(ch);
        }
        escaped.push_str("/%");
        escaped
    }

    async fn delete_props(&self, rel: &str) {
        let full = self.full_path(rel);
        let prefix = Self::like_tree_prefix(&full);
        if let Err(error) = sqlx::query(
            "DELETE FROM webdav_properties WHERE pool_id = ?1 \
             AND (path = ?2 OR path LIKE ?3 ESCAPE '\\')",
        )
        .bind(&self.pool_id)
        .bind(&full)
        .bind(&prefix)
        .execute(&self.state.db)
        .await
        {
            tracing::warn!(%error, path = %full, "清理 WebDAV 属性失败");
        }
    }

    async fn move_props(&self, from_rel: &str, to_rel: &str) {
        let from = self.full_path(from_rel);
        let to = self.full_path(to_rel);
        if from == to {
            return;
        }
        let result: Result<(), sqlx::Error> = async {
            let mut tx = self.state.db.begin().await?;
            // 覆盖目标时，目标路径原有的死属性一并清理。
            let to_prefix = Self::like_tree_prefix(&to);
            sqlx::query(
                "DELETE FROM webdav_properties WHERE pool_id = ?1 \
                 AND (path = ?2 OR path LIKE ?3 ESCAPE '\\')",
            )
            .bind(&self.pool_id)
            .bind(&to)
            .bind(&to_prefix)
            .execute(&mut *tx)
            .await?;
            let from_prefix = Self::like_tree_prefix(&from);
            let rows = sqlx::query(
                "SELECT id, path FROM webdav_properties \
                 WHERE pool_id = ?1 AND (path = ?2 OR path LIKE ?3 ESCAPE '\\')",
            )
            .bind(&self.pool_id)
            .bind(&from)
            .bind(&from_prefix)
            .fetch_all(&mut *tx)
            .await?;
            for row in rows {
                use sqlx::Row as _;
                let id: i64 = row.try_get("id")?;
                let old_path: String = row.try_get("path")?;
                let suffix = old_path.strip_prefix(&from).unwrap_or_default();
                let new_path = format!("{to}{suffix}");
                sqlx::query("UPDATE webdav_properties SET path = ?1 WHERE id = ?2")
                    .bind(&new_path)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await?;
            Ok(())
        }
        .await;
        if let Err(error) = result {
            tracing::warn!(%error, from = %from, to = %to, "迁移 WebDAV 属性失败");
        }
    }
}

#[async_trait]
impl DavFileSystem for ShareFs {
    fn open<'a>(
        &'a self,
        path: &'a DavPath,
        options: OpenOptions,
    ) -> FsFuture<'a, Box<dyn DavFile>> {
        Box::pin(async move {
            let rel = rel_path(path)?;
            if options.write || options.create || options.append || options.truncate {
                if self.read_only {
                    return Err(FsError::Forbidden);
                }
                let overwrite = !options.create_new;
                let session = self
                    .access
                    .open_write(&rel, overwrite)
                    .await
                    .map_err(|error| fs_error(&error))?;
                Ok(Box::new(ShareFile {
                    access: self.access.clone(),
                    path: rel,
                    read: None,
                    write: Some(session),
                    pos: 0,
                    closed: false,
                }) as Box<dyn DavFile>)
            } else {
                let handle = self
                    .access
                    .open_read(&rel)
                    .await
                    .map_err(|error| fs_error(&error))?;
                Ok(Box::new(ShareFile {
                    access: self.access.clone(),
                    path: rel,
                    read: Some(handle),
                    write: None,
                    pos: 0,
                    closed: false,
                }) as Box<dyn DavFile>)
            }
        })
    }

    fn read_dir<'a>(
        &'a self,
        path: &'a DavPath,
        _meta: ReadDirMeta,
    ) -> FsFuture<'a, FsStream<Box<dyn DavDirEntry>>> {
        Box::pin(async move {
            let rel = rel_path(path)?;
            let listing = self
                .access
                .list(&rel)
                .await
                .map_err(|error| fs_error(&error))?;
            let entries: Vec<Box<dyn DavDirEntry>> = listing
                .entries
                .into_iter()
                .map(|entry| Box::new(ShareDirEntry(entry)) as Box<dyn DavDirEntry>)
                .collect();
            let stream = futures_util::stream::iter(entries.into_iter().map(Ok));
            Ok(Box::pin(stream) as FsStream<Box<dyn DavDirEntry>>)
        })
    }

    fn metadata<'a>(&'a self, path: &'a DavPath) -> FsFuture<'a, Box<dyn DavMetaData>> {
        Box::pin(async move {
            let rel = rel_path(path)?;
            let entry = self
                .access
                .stat(&rel)
                .await
                .map_err(|error| fs_error(&error))?;
            Ok(Box::new(ShareMeta(entry)) as Box<dyn DavMetaData>)
        })
    }

    fn symlink_metadata<'a>(&'a self, path: &'a DavPath) -> FsFuture<'a, Box<dyn DavMetaData>> {
        self.metadata(path)
    }

    fn create_dir<'a>(&'a self, path: &'a DavPath) -> FsFuture<'a, ()> {
        Box::pin(async move {
            if self.read_only {
                return Err(FsError::Forbidden);
            }
            let rel = rel_path(path)?;
            let (parent, name) = split_parent(&rel)?;
            self.access
                .mkdir(&parent, &name)
                .await
                .map_err(|error| fs_error(&error))?;
            Ok(())
        })
    }

    fn remove_dir<'a>(&'a self, path: &'a DavPath) -> FsFuture<'a, ()> {
        Box::pin(async move {
            if self.read_only {
                return Err(FsError::Forbidden);
            }
            let rel = rel_path(path)?;
            self.access
                .trash(&rel)
                .await
                .map_err(|error| fs_error(&error))?;
            self.delete_props(&rel).await;
            Ok(())
        })
    }

    fn remove_file<'a>(&'a self, path: &'a DavPath) -> FsFuture<'a, ()> {
        self.remove_dir(path)
    }

    fn rename<'a>(&'a self, from: &'a DavPath, to: &'a DavPath) -> FsFuture<'a, ()> {
        Box::pin(async move {
            if self.read_only {
                return Err(FsError::Forbidden);
            }
            let from = rel_path(from)?;
            let to = rel_path(to)?;
            self.access
                .rename(&from, &to, true)
                .await
                .map_err(|error| fs_error(&error))?;
            self.move_props(&from, &to).await;
            Ok(())
        })
    }

    fn have_props<'a>(
        &'a self,
        path: &'a DavPath,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        Box::pin(async move { rel_path(path).is_ok() })
    }

    fn get_props<'a>(&'a self, path: &'a DavPath, _do_content: bool) -> FsFuture<'a, Vec<DavProp>> {
        Box::pin(async move {
            let rel = rel_path(path)?;
            let full = self.full_path(&rel);
            let rows = sqlx::query(
                "SELECT name, namespace, prefix, xml FROM webdav_properties \
                 WHERE pool_id = ?1 AND path = ?2 ORDER BY namespace, name",
            )
            .bind(&self.pool_id)
            .bind(&full)
            .fetch_all(&self.state.db)
            .await
            .map_err(|error| {
                tracing::warn!(%error, path = %full, "读取 WebDAV 属性失败");
                FsError::GeneralFailure
            })?;
            let mut props = Vec::with_capacity(rows.len());
            for row in rows {
                use sqlx::Row as _;
                let name: String = row.try_get("name").map_err(|_| FsError::GeneralFailure)?;
                let namespace: String = row
                    .try_get("namespace")
                    .map_err(|_| FsError::GeneralFailure)?;
                let prefix: Option<String> =
                    row.try_get("prefix").map_err(|_| FsError::GeneralFailure)?;
                let xml: Option<Vec<u8>> =
                    row.try_get("xml").map_err(|_| FsError::GeneralFailure)?;
                props.push(DavProp {
                    name,
                    prefix,
                    namespace: (!namespace.is_empty()).then_some(namespace),
                    xml,
                });
            }
            Ok(props)
        })
    }

    fn get_prop<'a>(&'a self, path: &'a DavPath, prop: DavProp) -> FsFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let rel = rel_path(path)?;
            let full = self.full_path(&rel);
            let namespace = prop.namespace.unwrap_or_default();
            let row = sqlx::query(
                "SELECT xml FROM webdav_properties \
                 WHERE pool_id = ?1 AND path = ?2 AND name = ?3 AND namespace = ?4",
            )
            .bind(&self.pool_id)
            .bind(&full)
            .bind(&prop.name)
            .bind(&namespace)
            .fetch_optional(&self.state.db)
            .await
            .map_err(|_| FsError::GeneralFailure)?;
            let Some(row) = row else {
                return Err(FsError::NotFound);
            };
            use sqlx::Row as _;
            let xml: Option<Vec<u8>> = row.try_get("xml").map_err(|_| FsError::GeneralFailure)?;
            Ok(xml.unwrap_or_default())
        })
    }

    fn patch_props<'a>(
        &'a self,
        path: &'a DavPath,
        patch: Vec<(bool, DavProp)>,
    ) -> FsFuture<'a, Vec<(StatusCode, DavProp)>> {
        Box::pin(async move {
            if self.read_only {
                return Err(FsError::Forbidden);
            }
            let rel = rel_path(path)?;
            self.access
                .stat(&rel)
                .await
                .map_err(|error| fs_error(&error))?;
            let full = self.full_path(&rel);
            let mut tx = self
                .state
                .db
                .begin()
                .await
                .map_err(|_| FsError::GeneralFailure)?;
            let mut result = Vec::with_capacity(patch.len());
            for (set, prop) in patch {
                let namespace = prop.namespace.clone().unwrap_or_default();
                if set {
                    let xml = prop.xml.clone().unwrap_or_default();
                    let now = chrono::Utc::now().to_rfc3339();
                    sqlx::query(
                        "INSERT INTO webdav_properties \
                         (pool_id, path, name, namespace, prefix, xml, updated_at) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                         ON CONFLICT(pool_id, path, name, namespace) DO UPDATE SET \
                         prefix = excluded.prefix, xml = excluded.xml, updated_at = excluded.updated_at",
                    )
                    .bind(&self.pool_id)
                    .bind(&full)
                    .bind(&prop.name)
                    .bind(&namespace)
                    .bind(&prop.prefix)
                    .bind(&xml)
                    .bind(&now)
                    .execute(&mut *tx)
                    .await
                    .map_err(|_| FsError::GeneralFailure)?;
                } else {
                    sqlx::query(
                        "DELETE FROM webdav_properties \
                         WHERE pool_id = ?1 AND path = ?2 AND name = ?3 AND namespace = ?4",
                    )
                    .bind(&self.pool_id)
                    .bind(&full)
                    .bind(&prop.name)
                    .bind(&namespace)
                    .execute(&mut *tx)
                    .await
                    .map_err(|_| FsError::GeneralFailure)?;
                }
                result.push((StatusCode::OK, prop));
            }
            tx.commit().await.map_err(|_| FsError::GeneralFailure)?;
            Ok(result)
        })
    }
}

fn split_parent(rel: &str) -> Result<(String, String), FsError> {
    let (parent, name) = rel
        .rsplit_once('/')
        .map_or(("", rel), |(parent, name)| (parent, name));
    if name.is_empty() || name == "." || name == ".." {
        return Err(FsError::Forbidden);
    }
    Ok((parent.to_owned(), name.to_owned()))
}

struct ShareFile {
    access: FileAccess,
    path: String,
    read: Option<crate::file_access::ReadHandle>,
    write: Option<String>,
    pos: u64,
    closed: bool,
}

impl std::fmt::Debug for ShareFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShareFile")
            .field("path", &self.path)
            .field("pos", &self.pos)
            .finish_non_exhaustive()
    }
}

impl Drop for ShareFile {
    fn drop(&mut self) {
        if let Some(session) = self.write.take() {
            let access = self.access.clone();
            tokio::spawn(async move { access.abort_write(&session).await });
        }
    }
}

#[async_trait]
impl DavFile for ShareFile {
    fn metadata(&'_ mut self) -> FsFuture<'_, Box<dyn DavMetaData>> {
        Box::pin(async move {
            let entry = self
                .access
                .stat(&self.path)
                .await
                .map_err(|error| fs_error(&error))?;
            Ok(Box::new(ShareMeta(entry)) as Box<dyn DavMetaData>)
        })
    }

    fn write_buf(&'_ mut self, mut buf: Box<dyn Buf + Send>) -> FsFuture<'_, ()> {
        let bytes = buf.copy_to_bytes(buf.remaining());
        self.write_bytes(bytes)
    }

    fn write_bytes(&'_ mut self, buf: bytes::Bytes) -> FsFuture<'_, ()> {
        Box::pin(async move {
            if self.closed {
                return Err(FsError::Forbidden);
            }
            let Some(session) = &self.write else {
                return Err(FsError::Forbidden);
            };
            self.access
                .write_chunk(session, self.pos, &buf)
                .await
                .map_err(|error| fs_error(&error))?;
            self.pos += buf.len() as u64;
            Ok(())
        })
    }

    fn read_bytes(&'_ mut self, count: usize) -> FsFuture<'_, bytes::Bytes> {
        Box::pin(async move {
            if self.closed {
                return Ok(bytes::Bytes::new());
            }
            let Some(handle) = &self.read else {
                return Err(FsError::Forbidden);
            };
            if self.pos >= handle.size {
                return Ok(bytes::Bytes::new());
            }
            let len = (handle.size - self.pos).min(count as u64) as u32;
            let (bytes, _) = self
                .access
                .read_chunk(handle, self.pos, len)
                .await
                .map_err(|error| fs_error(&error))?;
            self.pos += bytes.len() as u64;
            Ok(bytes::Bytes::from(bytes))
        })
    }

    fn seek(&'_ mut self, pos: std::io::SeekFrom) -> FsFuture<'_, u64> {
        Box::pin(async move {
            self.pos = match pos {
                std::io::SeekFrom::Start(value) => value,
                std::io::SeekFrom::Current(delta) => (self.pos as i64 + delta).max(0) as u64,
                std::io::SeekFrom::End(delta) => {
                    let size = self.read.as_ref().map_or(0, |handle| handle.size);
                    (size as i64 + delta).max(0) as u64
                }
            };
            Ok(self.pos)
        })
    }

    fn flush(&'_ mut self) -> FsFuture<'_, ()> {
        Box::pin(async move {
            if let Some(session) = self.write.take() {
                self.access
                    .close_write(&session)
                    .await
                    .map_err(|error| fs_error(&error))?;
                self.closed = true;
            }
            Ok(())
        })
    }
}

#[derive(Clone)]
struct ShareMeta(FileEntry);

impl std::fmt::Debug for ShareMeta {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShareMeta")
            .field("name", &self.0.name)
            .finish()
    }
}

impl DavMetaData for ShareMeta {
    fn len(&self) -> u64 {
        self.0.size_bytes
    }

    fn modified(&self) -> Result<SystemTime, FsError> {
        let ts = self.0.modified_at.timestamp();
        Ok(UNIX_EPOCH + Duration::from_secs(ts.max(0) as u64))
    }

    fn is_dir(&self) -> bool {
        self.0.kind == "directory"
    }

    fn is_symlink(&self) -> bool {
        self.0.kind == "symlink"
    }
}

struct ShareDirEntry(FileEntry);

impl std::fmt::Debug for ShareDirEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShareDirEntry")
            .field("name", &self.0.name)
            .finish()
    }
}

#[async_trait]
impl DavDirEntry for ShareDirEntry {
    fn name(&self) -> Vec<u8> {
        self.0.name.as_bytes().to_vec()
    }

    fn metadata(&'_ self) -> FsFuture<'_, Box<dyn DavMetaData>> {
        let entry = self.0.clone();
        Box::pin(async move { Ok(Box::new(ShareMeta(entry)) as Box<dyn DavMetaData>) })
    }

    fn is_dir(&'_ self) -> FsFuture<'_, bool> {
        let is_dir = self.0.kind == "directory";
        Box::pin(async move { Ok(is_dir) })
    }
}

/// 测试用：URL 共享名与路径拆分。
#[allow(dead_code)]
fn split_url(path: &str) -> Option<(String, String)> {
    let mut parts = path.trim_start_matches('/').splitn(2, '/');
    let share = parts.next()?.to_owned();
    if share.is_empty() {
        return None;
    }
    Some((share, parts.next().unwrap_or_default().to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_url() {
        assert_eq!(
            split_url("/media/movies/a.mkv"),
            Some(("media".to_owned(), "movies/a.mkv".to_owned()))
        );
        assert_eq!(
            split_url("/media"),
            Some(("media".to_owned(), String::new()))
        );
        assert_eq!(split_url("/"), None);
    }

    #[test]
    fn split_parent_rejects_empty_name() {
        assert!(split_parent("").is_err());
        assert_eq!(
            split_parent("a/b").expect("split"),
            ("a".to_owned(), "b".to_owned())
        );
    }
}
