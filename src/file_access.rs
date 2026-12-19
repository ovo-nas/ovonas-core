//! WebDAV / FTP 与文件 API 共用的 Helper 文件访问客户端。
//!
//! 所有方法都只通过 Helper RPC 执行；Core 不直接 `std::fs` 碰用户数据。
//! 身份以 `user_id` 为准，Helper 会用自己的映射表覆盖/校验 uid/gid。

use std::sync::Arc;

use ovonas_common::error::{Problem, codes};
use ovonas_common::rpc::{
    FILE_CHUNK_MAX, FileEntry, FileIdentity, FileListParams, FileListResult, FileMkdirParams,
    FileMoveCleanupParams, FileOperationResult, FileReadChunkParams, FileReadCloseParams,
    FileReadOpenParams, FileRenameParams, FileTrashParams, FileWriteAbortParams,
    FileWriteChunkParams, FileWriteCloseParams, FileWriteOpenParams, Request, RpcRequest,
    RpcResult, decode_file_chunk, encode_file_chunk,
};

use ovonas_rpc::HelperClient;
use sqlx::SqlitePool;

use crate::app::AppState;
use crate::error::ApiError;
use crate::storage::StorageRepository;

/// 固定到“某个用户 + 某个池”的文件访问器。
#[derive(Debug, Clone)]
pub struct FileAccess {
    helper: Arc<HelperClient>,
    identity: FileIdentity,
    pool_id: String,
    mount_path: String,
    /// 共享的池内基础路径（空字符串 = 池根）。
    base: String,
}

/// 读会话句柄。
#[derive(Debug, Clone)]
pub struct ReadHandle {
    pub session_id: String,
    pub size: u64,
    pub etag: String,
}

impl FileAccess {
    /// 加载用户身份与池记录（使用完整 AppState）。
    pub async fn for_user(state: &AppState, user_id: i64, pool_id: &str) -> Result<Self, ApiError> {
        Self::for_user_parts(
            state.helper.clone(),
            state.storage.clone(),
            state.db.clone(),
            user_id,
            pool_id,
        )
        .await
    }

    /// 用独立组件构造（任务执行器没有完整 AppState 时使用）。
    pub async fn for_user_parts(
        helper: Arc<HelperClient>,
        storage: StorageRepository,
        db: SqlitePool,
        user_id: i64,
        pool_id: &str,
    ) -> Result<Self, ApiError> {
        let pool =
            storage
                .get(pool_id.parse().map_err(|_| {
                    ApiError::validation("pool_id 不是合法 UUID", pool_id.to_owned())
                })?)
                .await?;
        let identity = load_identity_db(&db, user_id).await?;
        Ok(Self {
            helper,
            identity,
            pool_id: pool.id.to_string(),
            mount_path: pool.mount_path,
            base: String::new(),
        })
    }

    /// 设置共享的池内基础路径（例如共享目录 `movies`）。
    #[must_use]
    pub fn with_base(mut self, base: &str) -> Self {
        self.base = base.trim().trim_matches('/').to_owned();
        self
    }

    fn full(&self, path: &str) -> String {
        let path = path.trim().trim_matches('/');
        if self.base.is_empty() {
            path.to_owned()
        } else if path.is_empty() {
            self.base.clone()
        } else {
            format!("{}/{}", self.base, path)
        }
    }

    #[must_use]
    pub fn user_id(&self) -> i64 {
        self.identity.user_id
    }

    #[must_use]
    pub fn uid(&self) -> u32 {
        self.identity.uid
    }

    async fn call(&self, request: RpcRequest) -> Result<FileOperationResult, ApiError> {
        match self.helper.call(&Request::new(request)).await {
            Ok(RpcResult::File(result)) => Ok(result),
            Ok(other) => Err(ApiError::internal(format!(
                "Helper 返回了非文件结果：{other:?}"
            ))),
            Err(ovonas_rpc::ClientError::Denied(problem)) => Err(ApiError::from_problem(problem)),
            Err(error) => Err(ApiError::unavailable(error.to_string())),
        }
    }

    /// 列目录。
    pub async fn list(&self, path: &str) -> Result<FileListResult, ApiError> {
        let result = self
            .call(RpcRequest::FileList(FileListParams {
                pool_id: self.pool_id.clone(),
                mount_path: self.mount_path.clone(),
                path: self.full(path),
                offset: 0,
                limit: Some(5000),
                identity: self.identity.clone(),
            }))
            .await?;
        match result {
            FileOperationResult::Listing(listing) => Ok(listing),
            _ => Err(ApiError::internal("Helper 返回了错误的目录结果")),
        }
    }

    /// 分页读取目录全部条目（最多 10 万条，防止异常目录拖垮任务）。
    pub async fn list_all(&self, path: &str) -> Result<Vec<FileEntry>, ApiError> {
        let mut entries = Vec::new();
        let mut offset = 0u32;
        for _ in 0..200 {
            let result = self
                .call(RpcRequest::FileList(FileListParams {
                    pool_id: self.pool_id.clone(),
                    mount_path: self.mount_path.clone(),
                    path: self.full(path),
                    offset,
                    limit: Some(5000),
                    identity: self.identity.clone(),
                }))
                .await?;
            let FileOperationResult::Listing(listing) = result else {
                return Err(ApiError::internal("Helper 返回了错误的目录结果"));
            };
            entries.extend(listing.entries);
            match listing.next_offset {
                Some(next) if next > offset => offset = next,
                _ => break,
            }
        }
        Ok(entries)
    }

    /// 读取元数据。
    pub async fn stat(&self, path: &str) -> Result<FileEntry, ApiError> {
        let result = self
            .call(RpcRequest::FileStat(ovonas_common::rpc::FileStatParams {
                pool_id: self.pool_id.clone(),
                mount_path: self.mount_path.clone(),
                path: self.full(path),
                identity: self.identity.clone(),
            }))
            .await?;
        match result {
            FileOperationResult::Entry(entry) => Ok(entry),
            _ => Err(ApiError::internal("Helper 返回了错误的元数据结果")),
        }
    }

    /// 创建目录。
    pub async fn mkdir(&self, parent: &str, name: &str) -> Result<FileEntry, ApiError> {
        let result = self
            .call(RpcRequest::FileMkdir(FileMkdirParams {
                pool_id: self.pool_id.clone(),
                mount_path: self.mount_path.clone(),
                parent: parent.to_owned(),
                name: name.to_owned(),
                identity: self.identity.clone(),
            }))
            .await?;
        match result {
            FileOperationResult::Entry(entry) => Ok(entry),
            _ => Err(ApiError::internal("Helper 返回了错误的目录创建结果")),
        }
    }

    /// 移到回收站（WebDAV/FTP 已认证会话使用，无需二次认证票据）。
    pub async fn trash(&self, path: &str) -> Result<(), ApiError> {
        let result = self
            .call(RpcRequest::FileTrash(FileTrashParams {
                pool_id: self.pool_id.clone(),
                mount_path: self.mount_path.clone(),
                path: self.full(path),
                identity: self.identity.clone(),
            }))
            .await?;
        match result {
            FileOperationResult::Delete(_) => Ok(()),
            _ => Err(ApiError::internal("Helper 返回了错误的删除结果")),
        }
    }

    /// 后台移动任务成功复制后的源清理（直接移除，不进入回收站）。
    pub async fn move_cleanup(&self, path: &str) -> Result<(), ApiError> {
        let result = self
            .call(RpcRequest::FileMoveCleanup(FileMoveCleanupParams {
                pool_id: self.pool_id.clone(),
                mount_path: self.mount_path.clone(),
                path: self.full(path),
                identity: self.identity.clone(),
            }))
            .await?;
        match result {
            FileOperationResult::Purged => Ok(()),
            _ => Err(ApiError::internal("Helper 返回了错误的移动清理结果")),
        }
    }

    /// 重命名/移动。
    pub async fn rename(
        &self,
        from: &str,
        to: &str,
        overwrite: bool,
    ) -> Result<FileEntry, ApiError> {
        let result = self
            .call(RpcRequest::FileRename(FileRenameParams {
                pool_id: self.pool_id.clone(),
                mount_path: self.mount_path.clone(),
                from: self.full(from),
                to: self.full(to),
                overwrite,
                identity: self.identity.clone(),
            }))
            .await?;
        match result {
            FileOperationResult::Renamed(renamed) => Ok(renamed.entry),
            _ => Err(ApiError::internal("Helper 返回了错误的重命名结果")),
        }
    }

    /// 打开读会话。
    pub async fn open_read(&self, path: &str) -> Result<ReadHandle, ApiError> {
        let result = self
            .call(RpcRequest::FileReadOpen(FileReadOpenParams {
                pool_id: self.pool_id.clone(),
                mount_path: self.mount_path.clone(),
                path: self.full(path),
                identity: self.identity.clone(),
            }))
            .await?;
        match result {
            FileOperationResult::ReadOpen(open) => Ok(ReadHandle {
                session_id: open.session_id,
                size: open.size,
                etag: open.etag,
            }),
            _ => Err(ApiError::internal("Helper 返回了错误的读会话")),
        }
    }

    /// 读取一个分块。
    pub async fn read_chunk(
        &self,
        handle: &ReadHandle,
        offset: u64,
        len: u32,
    ) -> Result<(Vec<u8>, bool), ApiError> {
        let result = self
            .call(RpcRequest::FileReadChunk(FileReadChunkParams {
                session_id: handle.session_id.clone(),
                user_id: self.identity.user_id,
                offset,
                len,
            }))
            .await?;
        match result {
            FileOperationResult::ReadChunk(chunk) => {
                let bytes = decode_file_chunk(&chunk.data).map_err(ApiError::from_problem)?;
                Ok((bytes, chunk.eof))
            }
            _ => Err(ApiError::internal("Helper 返回了错误的读分块")),
        }
    }

    /// 关闭读会话。
    pub async fn close_read(&self, handle: &ReadHandle) -> Result<(), ApiError> {
        let _ = self
            .call(RpcRequest::FileReadClose(FileReadCloseParams {
                session_id: handle.session_id.clone(),
                user_id: self.identity.user_id,
            }))
            .await?;
        Ok(())
    }

    /// 读取整个文件；`max` 防止失控内存占用。
    pub async fn read_all(&self, path: &str, max: u64) -> Result<Vec<u8>, ApiError> {
        let handle = self.open_read(path).await?;
        if handle.size > max {
            let _ = self.close_read(&handle).await;
            return Err(ApiError::from_problem(
                Problem::new(codes::FILE_IO_ERROR, "文件超过 WebDAV/FTP 缓冲上限")
                    .with_detail(format!("size={} max={max}", handle.size)),
            ));
        }
        let mut out = Vec::with_capacity(handle.size as usize);
        let mut offset = 0;
        while offset < handle.size {
            let len = (handle.size - offset).min(u64::from(FILE_CHUNK_MAX)) as u32;
            let (bytes, eof) = self.read_chunk(&handle, offset, len).await?;
            if bytes.is_empty() {
                break;
            }
            offset += bytes.len() as u64;
            out.extend_from_slice(&bytes);
            if eof {
                break;
            }
        }
        let _ = self.close_read(&handle).await;
        Ok(out)
    }

    /// 打开写会话。
    pub async fn open_write(&self, path: &str, overwrite: bool) -> Result<String, ApiError> {
        let result = self
            .call(RpcRequest::FileWriteOpen(FileWriteOpenParams {
                pool_id: self.pool_id.clone(),
                mount_path: self.mount_path.clone(),
                path: self.full(path),
                overwrite,
                mode: Some(0o644),
                identity: self.identity.clone(),
            }))
            .await?;
        match result {
            FileOperationResult::WriteOpen(open) => Ok(open.session_id),
            _ => Err(ApiError::internal("Helper 返回了错误的写会话")),
        }
    }

    pub async fn write_chunk(
        &self,
        session_id: &str,
        offset: u64,
        bytes: &[u8],
    ) -> Result<(), ApiError> {
        let result = self
            .call(RpcRequest::FileWriteChunk(FileWriteChunkParams {
                session_id: session_id.to_owned(),
                user_id: self.identity.user_id,
                offset,
                data: encode_file_chunk(bytes),
            }))
            .await?;
        match result {
            FileOperationResult::WriteChunk(_) => Ok(()),
            _ => Err(ApiError::internal("Helper 返回了错误的写分块")),
        }
    }

    pub async fn close_write(&self, session_id: &str) -> Result<FileEntry, ApiError> {
        let result = self
            .call(RpcRequest::FileWriteClose(FileWriteCloseParams {
                session_id: session_id.to_owned(),
                user_id: self.identity.user_id,
            }))
            .await?;
        match result {
            FileOperationResult::WriteClose(entry) => Ok(entry),
            _ => Err(ApiError::internal("Helper 返回了错误的写关闭结果")),
        }
    }

    pub async fn abort_write(&self, session_id: &str) {
        let _ = self
            .call(RpcRequest::FileWriteAbort(FileWriteAbortParams {
                session_id: session_id.to_owned(),
                user_id: self.identity.user_id,
            }))
            .await;
    }

    /// 覆盖写整个文件。
    pub async fn write_all(
        &self,
        path: &str,
        bytes: &[u8],
        overwrite: bool,
    ) -> Result<FileEntry, ApiError> {
        let session = self.open_write(path, overwrite).await?;
        let mut offset = 0u64;
        for chunk in bytes.chunks(FILE_CHUNK_MAX as usize) {
            if let Err(error) = self.write_chunk(&session, offset, chunk).await {
                self.abort_write(&session).await;
                return Err(error);
            }
            offset += chunk.len() as u64;
        }
        match self.close_write(&session).await {
            Ok(entry) => Ok(entry),
            Err(error) => {
                self.abort_write(&session).await;
                Err(error)
            }
        }
    }
}

/// 按 ovoNAS 用户 id 读取宿主机身份映射（Core 侧的视图；Helper 仍会校验）。
pub async fn load_identity(state: &AppState, user_id: i64) -> Result<FileIdentity, ApiError> {
    load_identity_db(&state.db, user_id).await
}

/// 从数据库读取用户身份映射（供任务执行器复用）。
pub async fn load_identity_db(db: &SqlitePool, user_id: i64) -> Result<FileIdentity, ApiError> {
    use sqlx::Row;
    let row = sqlx::query(
        "SELECT username, host_uid, host_gid FROM users WHERE id = ?1 AND disabled = 0",
    )
    .bind(user_id)
    .fetch_optional(db)
    .await
    .map_err(ApiError::from)?
    .ok_or_else(|| {
        ApiError::from_problem(Problem::new(codes::FILE_IDENTITY_UNMAPPED, "用户未映射"))
    })?;
    let username: String = row.try_get("username").map_err(ApiError::from)?;
    let uid: Option<i64> = row.try_get("host_uid").map_err(ApiError::from)?;
    let gid: Option<i64> = row.try_get("host_gid").map_err(ApiError::from)?;
    let (Some(uid), Some(gid)) = (uid, gid) else {
        return Err(ApiError::from_problem(
            Problem::new(codes::FILE_IDENTITY_UNMAPPED, "用户未映射宿主机 UID/GID")
                .with_detail(format!("user_id={user_id}")),
        ));
    };
    let groups: Vec<i64> = sqlx::query_scalar(
        "SELECT g.gid FROM groups g JOIN group_members m ON m.group_id = g.id \
         WHERE m.user_id = ?1 ORDER BY g.gid",
    )
    .bind(user_id)
    .fetch_all(db)
    .await
    .map_err(ApiError::from)?;
    Ok(FileIdentity {
        user_id,
        uid: u32::try_from(uid).unwrap_or(0),
        gid: u32::try_from(gid).unwrap_or(0),
        groups: groups
            .into_iter()
            .filter_map(|value| u32::try_from(value).ok())
            .collect(),
        username: Some(username),
    })
}
