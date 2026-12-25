//! 内置 FTP 服务（§6）。
//!
//! * 登录：ovoNAS 用户名 + Argon2 密码；
//! * 虚拟根：`/` 列出可访问的 FTP 共享，`/<共享名>/...` 映射到共享目录；
//! * 文件 I/O 全部经 [`FileAccess`] → Helper；删除进回收站；
//! * 只读共享拒绝写命令。

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use ovonas_common::audit::{Actor, AuditEvent, AuditOutcome, AuditSource};
use ovonas_common::rpc::FILE_CHUNK_MAX;
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};
use unftp_core::auth::{
    AuthenticationError, Authenticator, Credentials, Principal, UserDetail, UserDetailError,
    UserDetailProvider,
};
use unftp_core::storage::{
    Error as FtpError, ErrorKind, Fileinfo, Metadata, Permissions, StorageBackend,
};

use crate::app::AppState;
use crate::error::ApiError;
use crate::file_access::FileAccess;
use crate::shares::{self, ShareProtocol, ShareRecord};
use crate::users;

/// 启动 FTP 服务。
pub async fn run(state: AppState) {
    let bind = state.config.shares.ftp_bind.clone();
    let backend_state = state.clone();
    let auth_state = state.clone();
    let provider_state = state.clone();
    let provider = Arc::new(FtpUserProvider {
        state: provider_state,
    });
    let authenticator = Arc::new(FtpAuth { state: auth_state });
    let mut builder: libunftp::ServerBuilder<ShareBackend, FtpUser> =
        libunftp::ServerBuilder::with_user_detail_provider(
            Box::new(move || ShareBackend {
                state: backend_state.clone(),
            }),
            provider,
        )
        .authenticator(authenticator)
        .passive_ports(50000..=50100)
        .greeting("ovoNAS FTP ready");

    // 可选 FTPS：配置 `[server.tls] enabled=true` 且提供证书/私钥时启用，
    // 并强制控制通道与数据通道都使用 TLS（拒绝明文降级）。
    let mut ftps = false;
    if state.config.server.tls.enabled {
        match (
            state.config.server.tls.certificate.as_ref(),
            state.config.server.tls.private_key.as_ref(),
        ) {
            (Some(cert), Some(key)) => {
                if !cert.is_file() || !key.is_file() {
                    tracing::error!(
                        cert = %cert.display(),
                        key = %key.display(),
                        "FTP TLS 已启用但证书/私钥文件不存在，拒绝以明文启动 FTP"
                    );
                    return;
                }
                builder = builder
                    .ftps(cert.clone(), key.clone())
                    .ftps_required(true, true);
                ftps = true;
            }
            _ => {
                tracing::error!(
                    "FTP TLS 已启用但未配置 server.tls.certificate / private_key，拒绝以明文启动 FTP"
                );
                return;
            }
        }
    }

    let server = match builder.build() {
        Ok(server) => server,
        Err(error) => {
            tracing::error!(%error, "FTP 服务构造失败");
            return;
        }
    };
    tracing::info!(bind, ftps, "FTP 服务已启动");
    if let Err(error) = server.listen(bind).await {
        tracing::error!(%error, "FTP 服务退出");
    }
}

#[derive(Debug, Clone)]
struct FtpUser {
    id: i64,
    username: String,
}

impl fmt::Display for FtpUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.username)
    }
}

impl UserDetail for FtpUser {}

async fn audit_auth(state: &AppState, username: &str, outcome: AuditOutcome) {
    state
        .audit
        .record_lossy(
            &AuditEvent::new(
                AuditSource::Core,
                Actor::user(username, None),
                "auth.ftp.login",
            )
            .with_target(username)
            .with_outcome(outcome)
            .with_detail(serde_json::json!({ "protocol": "ftp" })),
        )
        .await;
}

#[derive(Debug)]
struct FtpAuth {
    state: AppState,
}

#[async_trait]
impl Authenticator for FtpAuth {
    async fn authenticate(
        &self,
        username: &str,
        creds: &Credentials,
    ) -> Result<Principal, AuthenticationError> {
        if self.state.throttle.check(username).is_err() {
            audit_auth(&self.state, username, AuditOutcome::Denied).await;
            return Err(AuthenticationError::BadUser);
        }
        let user = match users::find_by_username(&self.state.db, username).await {
            Ok(user) => user,
            Err(_) => {
                audit_auth(&self.state, username, AuditOutcome::Failure).await;
                return Err(AuthenticationError::BadUser);
            }
        };
        let Some(user) = user else {
            if let Some(password) = creds.password.clone() {
                let secret = ovonas_common::secret::SecretString::new(password);
                let _ = crate::linux_auth::authenticate(&self.state, username, &secret).await;
            }
            // 不存在的用户名不写入按账号限流表，避免随机用户名挤占真实账号计数。
            audit_auth(&self.state, username, AuditOutcome::Failure).await;
            return Err(AuthenticationError::BadUser);
        };
        if user.disabled {
            self.state.throttle.record_failure(username);
            audit_auth(&self.state, username, AuditOutcome::Denied).await;
            return Err(AuthenticationError::BadUser);
        }
        let Some(password) = creds.password.clone() else {
            audit_auth(&self.state, username, AuditOutcome::Failure).await;
            return Err(AuthenticationError::BadPassword);
        };
        let secret = ovonas_common::secret::SecretString::new(password);
        match crate::linux_auth::authenticate(&self.state, username, &secret).await {
            Ok(()) => {
                self.state.throttle.record_success(username);
                audit_auth(&self.state, username, AuditOutcome::Success).await;
                Ok(Principal {
                    username: username.to_owned(),
                })
            }
            Err(_) => {
                self.state.throttle.record_failure(username);
                audit_auth(&self.state, username, AuditOutcome::Failure).await;
                Err(AuthenticationError::BadPassword)
            }
        }
    }
}

#[derive(Debug)]
struct FtpUserProvider {
    state: AppState,
}

#[async_trait]
impl UserDetailProvider for FtpUserProvider {
    type User = FtpUser;

    async fn provide_user_detail(&self, principal: &Principal) -> Result<FtpUser, UserDetailError> {
        let user = users::find_by_username(&self.state.db, &principal.username)
            .await
            .map_err(|error| UserDetailError::Generic(error.to_string()))?
            .ok_or_else(|| UserDetailError::UserNotFound {
                username: principal.username.clone(),
            })?;
        Ok(FtpUser {
            id: user.id,
            username: user.username,
        })
    }
}

#[derive(Debug, Clone)]
struct ShareBackend {
    state: AppState,
}

struct Target {
    access: FileAccess,
    read_only: bool,
    share: String,
    rel: String,
}

async fn load_share(state: &AppState, name: &str) -> Result<ShareRecord, FtpError> {
    let shares = shares::list(&state.db, Some(ShareProtocol::Ftp))
        .await
        .map_err(|error| error_to_ftp(&error, ErrorKind::PermanentDirectoryNotAvailable))?;
    shares
        .into_iter()
        .find(|share| share.name == name && share.enabled)
        .ok_or_else(|| FtpError::from(ErrorKind::PermanentDirectoryNotAvailable))
}

async fn can_access(state: &AppState, share: &ShareRecord, user_id: i64) -> bool {
    if share.allowed_users.is_empty() && share.allowed_groups.is_empty() {
        return false;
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

async fn resolve(state: &AppState, user: &FtpUser, path: &Path) -> Result<Target, FtpError> {
    let raw = path.to_string_lossy();
    let mut parts = raw.trim_matches('/').splitn(2, '/');
    let share_name = parts.next().unwrap_or_default();
    if share_name.is_empty() {
        return Err(FtpError::from(ErrorKind::PermanentFileNotAvailable));
    }
    let rel = parts.next().unwrap_or_default().to_owned();
    if rel.split('/').any(|part| part == ".." || part == ".") {
        return Err(FtpError::from(ErrorKind::PermissionDenied));
    }
    let share = load_share(state, share_name).await?;
    if !can_access(state, &share, user.id).await {
        return Err(FtpError::from(ErrorKind::PermissionDenied));
    }
    let access = FileAccess::for_user(state, user.id, &share.pool_id.to_string())
        .await
        .map_err(|error| error_to_ftp(&error, ErrorKind::PermanentFileNotAvailable))?
        .with_base(&share.path);
    Ok(Target {
        access,
        read_only: share.read_only,
        share: share.name,
        rel,
    })
}

fn error_to_ftp(error: &ApiError, fallback: ErrorKind) -> FtpError {
    use ovonas_common::error::codes;
    let kind = match error.problem().code.as_str() {
        codes::FILE_NOT_FOUND => ErrorKind::PermanentFileNotAvailable,
        codes::FORBIDDEN | codes::FILE_IDENTITY_UNMAPPED => ErrorKind::PermissionDenied,
        codes::FILE_CONFLICT => ErrorKind::PermanentFileNotAvailable,
        _ => fallback,
    };
    FtpError::new(kind, error.to_string())
}

#[async_trait]
impl StorageBackend<FtpUser> for ShareBackend {
    type Metadata = FtpMeta;

    async fn metadata<P: AsRef<Path> + Send + std::fmt::Debug>(
        &self,
        user: &FtpUser,
        path: P,
    ) -> Result<Self::Metadata, FtpError> {
        let raw = path.as_ref().to_string_lossy().trim_matches('/').to_owned();
        if raw.is_empty() {
            return Ok(FtpMeta::virtual_dir("/".to_owned()));
        }
        let target = resolve(&self.state, user, path.as_ref()).await?;
        if target.rel.is_empty() {
            let entry =
                target.access.stat("").await.map_err(|error| {
                    error_to_ftp(&error, ErrorKind::PermanentDirectoryNotAvailable)
                })?;
            return Ok(FtpMeta::from_entry(entry));
        }
        let entry = target
            .access
            .stat(&target.rel)
            .await
            .map_err(|error| error_to_ftp(&error, ErrorKind::PermanentFileNotAvailable))?;
        Ok(FtpMeta::from_entry(entry))
    }

    async fn list<P: AsRef<Path> + Send + std::fmt::Debug>(
        &self,
        user: &FtpUser,
        path: P,
    ) -> Result<Vec<Fileinfo<PathBuf, Self::Metadata>>, FtpError> {
        let raw = path.as_ref().to_string_lossy().trim_matches('/').to_owned();
        if raw.is_empty() {
            let all = shares::list(&self.state.db, Some(ShareProtocol::Ftp))
                .await
                .map_err(|error| error_to_ftp(&error, ErrorKind::PermanentDirectoryNotAvailable))?;
            let mut items = Vec::new();
            for share in all {
                if share.enabled && can_access(&self.state, &share, user.id).await {
                    items.push(Fileinfo {
                        path: PathBuf::from(format!("/{}", share.name)),
                        metadata: FtpMeta::virtual_dir(format!("/{}", share.name)),
                    });
                }
            }
            return Ok(items);
        }
        let target = resolve(&self.state, user, path.as_ref()).await?;
        let entries = target
            .access
            .list_all(&target.rel)
            .await
            .map_err(|error| error_to_ftp(&error, ErrorKind::PermanentDirectoryNotAvailable))?;
        Ok(entries
            .into_iter()
            .map(|entry| Fileinfo {
                path: PathBuf::from(format!(
                    "/{}/{}{}",
                    target.share,
                    target.rel,
                    if target.rel.is_empty() { "" } else { "/" }
                ))
                .join(&entry.name),
                metadata: FtpMeta::from_entry(entry),
            })
            .collect())
    }

    async fn get<P: AsRef<Path> + Send + std::fmt::Debug>(
        &self,
        user: &FtpUser,
        path: P,
        start_pos: u64,
    ) -> Result<Box<dyn AsyncRead + Send + Sync + Unpin>, FtpError> {
        let target = resolve(&self.state, user, path.as_ref()).await?;
        if target.rel.is_empty() {
            return Err(FtpError::from(ErrorKind::PermanentFileNotAvailable));
        }
        let handle = target
            .access
            .open_read(&target.rel)
            .await
            .map_err(|error| error_to_ftp(&error, ErrorKind::PermanentFileNotAvailable))?;
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<Vec<u8>, std::io::Error>>(4);
        let access = target.access.clone();
        let read_handle = handle.clone();
        tokio::spawn(async move {
            let mut offset = start_pos.min(read_handle.size);
            while offset < read_handle.size {
                let len = (read_handle.size - offset).min(u64::from(FILE_CHUNK_MAX)) as u32;
                match access.read_chunk(&read_handle, offset, len).await {
                    Ok((bytes, eof)) => {
                        if bytes.is_empty() {
                            break;
                        }
                        let read = bytes.len() as u64;
                        if tx.send(Ok(bytes)).await.is_err() {
                            break;
                        }
                        offset += read;
                        if eof {
                            break;
                        }
                    }
                    Err(error) => {
                        let _ = tx.send(Err(std::io::Error::other(error.to_string()))).await;
                        break;
                    }
                }
            }
            let _ = access.close_read(&read_handle).await;
        });
        Ok(Box::new(ChannelReader {
            rx: Mutex::new(rx),
            pending: Vec::new(),
            pending_pos: 0,
        }))
    }

    async fn put<
        P: AsRef<Path> + Send + std::fmt::Debug,
        R: AsyncRead + Send + Sync + Unpin + 'static,
    >(
        &self,
        user: &FtpUser,
        mut input: R,
        path: P,
        start_pos: u64,
    ) -> Result<u64, FtpError> {
        let target = resolve(&self.state, user, path.as_ref()).await?;
        if target.read_only || target.rel.is_empty() {
            return Err(FtpError::from(ErrorKind::PermissionDenied));
        }
        // 支持 REST 续传与 APPE 追加：先读取已有前缀并以分块方式写入新临时文件，
        // 再在 start_pos 之后追加本次数据（内存仍固定在单块大小）。
        if start_pos > 0 {
            let entry = target
                .access
                .stat(&target.rel)
                .await
                .map_err(|error| error_to_ftp(&error, ErrorKind::PermanentFileNotAvailable))?;
            if start_pos > entry.size_bytes {
                return Err(FtpError::from(ErrorKind::LocalError));
            }
        }
        let session = target
            .access
            .open_write(&target.rel, true)
            .await
            .map_err(|error| error_to_ftp(&error, ErrorKind::LocalError))?;
        let mut offset = 0u64;
        if start_pos > 0 {
            let read_handle = match target.access.open_read(&target.rel).await {
                Ok(handle) => handle,
                Err(error) => {
                    target.access.abort_write(&session).await;
                    return Err(error_to_ftp(&error, ErrorKind::LocalError));
                }
            };
            while offset < start_pos {
                let len = (start_pos - offset).min(u64::from(FILE_CHUNK_MAX)) as u32;
                match target.access.read_chunk(&read_handle, offset, len).await {
                    Ok((bytes, _)) if !bytes.is_empty() => {
                        if let Err(error) =
                            target.access.write_chunk(&session, offset, &bytes).await
                        {
                            target.access.abort_write(&session).await;
                            let _ = target.access.close_read(&read_handle).await;
                            return Err(error_to_ftp(&error, ErrorKind::LocalError));
                        }
                        offset += bytes.len() as u64;
                    }
                    Ok(_) => {
                        target.access.abort_write(&session).await;
                        let _ = target.access.close_read(&read_handle).await;
                        return Err(FtpError::from(ErrorKind::LocalError));
                    }
                    Err(error) => {
                        target.access.abort_write(&session).await;
                        let _ = target.access.close_read(&read_handle).await;
                        return Err(error_to_ftp(&error, ErrorKind::LocalError));
                    }
                }
            }
            let _ = target.access.close_read(&read_handle).await;
        }
        let mut buffer = vec![0u8; FILE_CHUNK_MAX as usize];
        loop {
            let read = match input.read(&mut buffer).await {
                Ok(0) => break,
                Ok(read) => read,
                Err(error) => {
                    target.access.abort_write(&session).await;
                    return Err(FtpError::new(ErrorKind::LocalError, error));
                }
            };
            if let Err(error) = target
                .access
                .write_chunk(&session, offset, &buffer[..read])
                .await
            {
                target.access.abort_write(&session).await;
                return Err(error_to_ftp(&error, ErrorKind::LocalError));
            }
            offset += read as u64;
        }
        match target.access.close_write(&session).await {
            Ok(_) => Ok(offset),
            Err(error) => {
                target.access.abort_write(&session).await;
                Err(error_to_ftp(&error, ErrorKind::LocalError))
            }
        }
    }

    async fn del<P: AsRef<Path> + Send + std::fmt::Debug>(
        &self,
        user: &FtpUser,
        path: P,
    ) -> Result<(), FtpError> {
        let target = resolve(&self.state, user, path.as_ref()).await?;
        if target.read_only || target.rel.is_empty() {
            return Err(FtpError::from(ErrorKind::PermissionDenied));
        }
        target
            .access
            .trash(&target.rel)
            .await
            .map_err(|error| error_to_ftp(&error, ErrorKind::PermanentFileNotAvailable))
    }

    async fn mkd<P: AsRef<Path> + Send + std::fmt::Debug>(
        &self,
        user: &FtpUser,
        path: P,
    ) -> Result<(), FtpError> {
        let target = resolve(&self.state, user, path.as_ref()).await?;
        if target.read_only || target.rel.is_empty() {
            return Err(FtpError::from(ErrorKind::PermissionDenied));
        }
        let (parent, name) = split_parent(&target.rel)?;
        target
            .access
            .mkdir(&parent, &name)
            .await
            .map_err(|error| error_to_ftp(&error, ErrorKind::PermanentDirectoryNotAvailable))?;
        Ok(())
    }

    async fn rename<P: AsRef<Path> + Send + std::fmt::Debug>(
        &self,
        user: &FtpUser,
        from: P,
        to: P,
    ) -> Result<(), FtpError> {
        let from = resolve(&self.state, user, from.as_ref()).await?;
        let to = resolve(&self.state, user, to.as_ref()).await?;
        if from.read_only
            || to.read_only
            || from.share != to.share
            || from.rel.is_empty()
            || to.rel.is_empty()
        {
            return Err(FtpError::from(ErrorKind::PermissionDenied));
        }
        from.access
            .rename(&from.rel, &to.rel, true)
            .await
            .map_err(|error| error_to_ftp(&error, ErrorKind::PermanentFileNotAvailable))?;
        Ok(())
    }

    async fn rmd<P: AsRef<Path> + Send + std::fmt::Debug>(
        &self,
        user: &FtpUser,
        path: P,
    ) -> Result<(), FtpError> {
        let target = resolve(&self.state, user, path.as_ref()).await?;
        if target.read_only || target.rel.is_empty() {
            return Err(FtpError::from(ErrorKind::PermissionDenied));
        }
        target
            .access
            .trash(&target.rel)
            .await
            .map_err(|error| error_to_ftp(&error, ErrorKind::PermanentDirectoryNotAvailable))
    }

    async fn cwd<P: AsRef<Path> + Send + std::fmt::Debug>(
        &self,
        user: &FtpUser,
        path: P,
    ) -> Result<(), FtpError> {
        let meta = self.metadata(user, path).await?;
        if meta.is_dir() {
            Ok(())
        } else {
            Err(FtpError::from(ErrorKind::PermanentDirectoryNotAvailable))
        }
    }
}

fn split_parent(rel: &str) -> Result<(String, String), FtpError> {
    let (parent, name) = rel.rsplit_once('/').map_or(("", rel), |(p, n)| (p, n));
    if name.is_empty() || name == "." || name == ".." {
        return Err(FtpError::from(ErrorKind::FileNameNotAllowedError));
    }
    Ok((parent.to_owned(), name.to_owned()))
}

struct ChannelReader {
    rx: Mutex<tokio::sync::mpsc::Receiver<Result<Vec<u8>, std::io::Error>>>,
    pending: Vec<u8>,
    pending_pos: usize,
}

impl AsyncRead for ChannelReader {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if self.pending_pos < self.pending.len() {
                let available = &self.pending[self.pending_pos..];
                let len = available.len().min(buf.remaining());
                buf.put_slice(&available[..len]);
                self.pending_pos += len;
                if self.pending_pos >= self.pending.len() {
                    self.pending.clear();
                    self.pending_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            let polled = {
                let mut rx = match self.rx.lock() {
                    Ok(guard) => guard,
                    Err(_) => {
                        return Poll::Ready(Err(std::io::Error::other("FTP 读取通道锁失效")));
                    }
                };
                rx.poll_recv(cx)
            };
            match polled {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Ok(chunk))) => {
                    self.pending = chunk;
                    self.pending_pos = 0;
                }
                Poll::Ready(Some(Err(error))) => return Poll::Ready(Err(error)),
            }
        }
    }
}

#[derive(Debug, Clone)]
struct FtpMeta {
    len: u64,
    is_dir: bool,
    modified: SystemTime,
    uid: u32,
    gid: u32,
}

impl FtpMeta {
    fn virtual_dir(_path: String) -> Self {
        Self {
            len: 0,
            is_dir: true,
            modified: UNIX_EPOCH,
            uid: 0,
            gid: 0,
        }
    }

    fn from_entry(entry: ovonas_common::rpc::FileEntry) -> Self {
        let modified =
            UNIX_EPOCH + Duration::from_secs(entry.modified_at.timestamp().max(0) as u64);
        Self {
            len: entry.size_bytes,
            is_dir: entry.kind == "directory",
            modified,
            uid: entry.uid,
            gid: entry.gid,
        }
    }
}

impl Metadata for FtpMeta {
    fn len(&self) -> u64 {
        self.len
    }

    fn is_dir(&self) -> bool {
        self.is_dir
    }

    fn is_file(&self) -> bool {
        !self.is_dir
    }

    fn is_symlink(&self) -> bool {
        false
    }

    fn modified(&self) -> Result<SystemTime, FtpError> {
        Ok(self.modified)
    }

    fn gid(&self) -> u32 {
        self.gid
    }

    fn uid(&self) -> u32 {
        self.uid
    }

    fn permissions(&self) -> Permissions {
        Permissions(if self.is_dir { 0o755 } else { 0o644 })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn channel_reader_streams_chunks_across_small_reads() {
        let (tx, rx) = tokio::sync::mpsc::channel(2);
        tx.send(Ok(b"hello".to_vec())).await.expect("send");
        tx.send(Ok(b" world".to_vec())).await.expect("send");
        drop(tx);
        let mut reader = ChannelReader {
            rx: Mutex::new(rx),
            pending: Vec::new(),
            pending_pos: 0,
        };
        let mut out = Vec::new();
        let mut buf = [0u8; 3];
        loop {
            let read = reader.read(&mut buf).await.expect("read");
            if read == 0 {
                break;
            }
            out.extend_from_slice(&buf[..read]);
        }
        assert_eq!(out, b"hello world");
    }

    #[test]
    fn splits_virtual_paths() {
        assert_eq!(
            split_parent("movies/a.mkv").expect("split"),
            ("movies".to_owned(), "a.mkv".to_owned())
        );
        assert!(split_parent("a/..").is_err());
        assert!(split_parent("..").is_err());
    }
}
