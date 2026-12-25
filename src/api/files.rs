//! `/api/v1/storage/pools/{id}/files/*`：文件浏览、上传、下载、新建目录与删除。
//!
//! Core **不直接访问用户数据**（ADR-0003）：
//! * 只把 `pool_id + mount_path + 相对路径 + 目标 UID/GID` 交给 Helper；
//! * 上传/下载用分块 RPC 流式转发（ADR-0019），Core 不落盘、不缓存整个文件；
//! * 删除必须先 `POST /auth/reauth` 获得一次性票据，票据绑定
//!   `file.delete + <pool>:<path> + 摘要`，Helper 会独立重算并消费。

use axum::Json;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use ovonas_common::audit::{AuditEvent, AuditOutcome, AuditSource};
use ovonas_common::auth::Permission;
use ovonas_common::error::{Problem, codes};
use ovonas_common::ids::PoolId;
use ovonas_common::ids::UserId;
use ovonas_common::rpc::{
    FILE_CHUNK_MAX, FileDeleteResult, FileEntry, FileIdentity, FileListParams, FileListResult,
    FileMkdirParams, FileOperationResult, FilePurgeBatchItem, FilePurgeBatchParams,
    FilePurgeParams, FileReadChunkParams, FileReadCloseParams, FileReadOpenParams,
    FileRenameParams, FileTrashEmptyParams, FileTrashListParams, FileTrashListResult,
    FileTrashParams, FileTrashPurgeParams, FileTrashRestoreParams, FileWriteAbortParams,
    FileWriteChunkParams, FileWriteCloseParams, FileWriteOpenParams, OperationKind, Request,
    RpcRequest, RpcResult, TicketToken, TicketUse, decode_file_chunk, file_purge_batch_digest,
    file_purge_batch_target, file_purge_digest, file_purge_target, file_trash_empty_digest,
    file_trash_empty_target, file_trash_purge_digest, file_trash_purge_target,
};
use ovonas_common::task::Task;
use ovonas_storage::pool::PoolStatus;
use serde::Deserialize;
use serde_json::json;

use crate::api::auth::AuthUser;
use crate::api::dto::TaskAccepted;
use crate::app::AppState;
use crate::error::ApiError;
use crate::storage::{FileTaskPayload, file_kind};

/// 一次性票据与客户端摘要头（与 storage 的契约一致）。
const TICKET_HEADER: &str = "x-ovonas-ticket";

/// 文件列表查询参数。
#[derive(Debug, Deserialize)]
pub struct FileQuery {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub offset: u32,
    #[serde(default)]
    pub limit: Option<u32>,
    #[serde(default)]
    pub overwrite: Option<bool>,
}

/// 新建目录请求。兼容两种形态：
/// * `{ "path": "<父目录>", "name": "<目录名>" }`（Web）
/// * `{ "path": "<完整路径>" }`（CLI）
#[derive(Debug, Deserialize)]
pub struct MkdirRequest {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub name: Option<String>,
}

fn parse_pool(raw: &str) -> Result<PoolId, ApiError> {
    raw.trim().parse::<PoolId>().map_err(|_| {
        ApiError::from_problem(
            Problem::new(codes::STORAGE_POOL_NOT_FOUND, "存储池记录不存在")
                .with_detail(format!("{raw} 不是合法 UUID")),
        )
    })
}

async fn load_pool(state: &AppState, raw: &str) -> Result<crate::storage::PoolRecord, ApiError> {
    state.storage.get(parse_pool(raw)?).await
}

/// 文件相关操作要求存储池处于已挂载状态；未挂载时给出明确提示，
/// 避免 Helper 以泛化的路径错误拒绝。
fn ensure_pool_mounted(pool: &crate::storage::PoolRecord) -> Result<(), ApiError> {
    if matches!(pool.status, PoolStatus::Unmounted | PoolStatus::Missing) {
        return Err(ApiError::conflict(
            "存储池未挂载",
            "请先到「设置 → 存储」挂载该存储池后再访问文件",
        ));
    }
    Ok(())
}

/// 读取当前会话用户在宿主机上的身份映射与附加组。
async fn load_identity(state: &AppState, auth: &AuthUser) -> Result<FileIdentity, ApiError> {
    use sqlx::Row;

    let row =
        sqlx::query("SELECT host_uid, host_gid, uuid FROM users WHERE id = ?1 AND disabled = 0")
            .bind(auth.session.user.id)
            .fetch_optional(&state.db)
            .await
            .map_err(ApiError::from)?
            .ok_or_else(|| ApiError::from_problem(Problem::new(codes::FORBIDDEN, "账号已停用")))?;

    let host_uid: Option<i64> = row.try_get("host_uid").map_err(ApiError::from)?;
    let user_uuid: Option<String> = row.try_get("uuid").map_err(ApiError::from)?;
    let host_gid: Option<i64> = row.try_get("host_gid").map_err(ApiError::from)?;
    let (Some(uid), Some(gid)) = (host_uid, host_gid) else {
        return Err(ApiError::from_problem(
            Problem::new(
                codes::FILE_IDENTITY_UNMAPPED,
                "当前账号未映射宿主机 UID/GID，无法执行文件操作",
            )
            .with_detail("请在用户管理中为账号设置 host_uid 与 host_gid"),
        ));
    };
    let uid = u32::try_from(uid).map_err(|_| {
        ApiError::from_problem(Problem::new(
            codes::FILE_IDENTITY_UNMAPPED,
            "host_uid 超出范围",
        ))
    })?;
    let gid = u32::try_from(gid).map_err(|_| {
        ApiError::from_problem(Problem::new(
            codes::FILE_IDENTITY_UNMAPPED,
            "host_gid 超出范围",
        ))
    })?;

    let groups: Vec<i64> = sqlx::query_scalar(
        "SELECT g.gid FROM groups g JOIN group_members m ON m.group_id = g.id \
         WHERE m.user_id = ?1 ORDER BY g.gid",
    )
    .bind(auth.session.user.id)
    .fetch_all(&state.db)
    .await
    .map_err(ApiError::from)?;

    Ok(FileIdentity {
        user_id: auth.session.user.id,
        uid,
        gid,
        groups: groups
            .into_iter()
            .filter_map(|value| u32::try_from(value).ok())
            .collect(),
        username: Some(auth.session.user.username.clone()),
        user_uuid,
    })
}

async fn call_file(state: &AppState, request: RpcRequest) -> Result<FileOperationResult, ApiError> {
    match state.helper.call(&Request::new(request)).await {
        Ok(RpcResult::File(result)) => Ok(result),
        Ok(other) => Err(ApiError::internal(format!(
            "Helper 返回了非文件结果：{other:?}"
        ))),
        Err(ovonas_rpc::ClientError::Denied(problem)) => Err(ApiError::from_problem(problem)),
        Err(error) => Err(ApiError::unavailable(error.to_string())),
    }
}

fn normalize_path(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    let trimmed = trimmed.trim_start_matches('/');
    if trimmed.contains('\0') {
        return Err(ApiError::from_problem(Problem::new(
            codes::FILE_PATH_INVALID,
            "路径包含 NUL",
        )));
    }
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.split('/').any(|part| part == ".." || part == ".") {
        return Err(ApiError::from_problem(Problem::new(
            codes::FILE_PATH_INVALID,
            "路径不能包含 . 或 ..",
        )));
    }
    if trimmed.split('/').any(|part| part == ".ovonas-trash") {
        return Err(ApiError::from_problem(Problem::new(
            codes::FORBIDDEN,
            "回收站是内部目录，请通过回收站功能访问",
        )));
    }
    Ok(trimmed.trim_end_matches('/').to_owned())
}

fn require_path(query: &FileQuery) -> Result<String, ApiError> {
    let path = normalize_path(&query.path)?;
    if path.is_empty() {
        return Err(ApiError::from_problem(Problem::new(
            codes::FILE_PATH_INVALID,
            "该操作需要文件路径",
        )));
    }
    Ok(path)
}

/// `GET /storage/pools/{id}/files?path=&offset=&limit=`
pub async fn list_files(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(pool_id): Path<String>,
    Query(query): Query<FileQuery>,
) -> Result<Json<FileListResult>, ApiError> {
    auth.require(Permission::FileRead)?;
    let pool = load_pool(&state, &pool_id).await?;
    ensure_pool_mounted(&pool)?;
    let identity = load_identity(&state, &auth).await?;
    let path = normalize_path(&query.path)?;

    let result = call_file(
        &state,
        RpcRequest::FileList(FileListParams {
            pool_id: pool.id.to_string(),
            mount_path: pool.mount_path,
            path,
            offset: query.offset,
            limit: query.limit,
            identity,
        }),
    )
    .await?;
    match result {
        FileOperationResult::Listing(listing) => Ok(Json(listing)),
        _ => Err(ApiError::internal("Helper 返回了错误的文件结果类型")),
    }
}

/// `POST /storage/pools/{id}/dirs`
pub async fn create_directory(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(pool_id): Path<String>,
    Json(request): Json<MkdirRequest>,
) -> Result<Json<FileEntry>, ApiError> {
    auth.require(Permission::FileWrite)?;
    let pool = load_pool(&state, &pool_id).await?;
    ensure_pool_mounted(&pool)?;
    let identity = load_identity(&state, &auth).await?;

    let (parent, name) = match request.name {
        Some(name) => (normalize_path(&request.path)?, name),
        None => {
            let full = normalize_path(&request.path)?;
            let (parent, name) = full
                .rsplit_once('/')
                .map_or(("", full.as_str()), |(parent, name)| (parent, name));
            (parent.to_owned(), name.to_owned())
        }
    };
    if name.is_empty() {
        return Err(ApiError::from_problem(Problem::new(
            codes::FILE_PATH_INVALID,
            "目录名不能为空",
        )));
    }

    let result = call_file(
        &state,
        RpcRequest::FileMkdir(FileMkdirParams {
            pool_id: pool.id.to_string(),
            mount_path: pool.mount_path,
            parent,
            name,
            identity,
        }),
    )
    .await?;
    match result {
        FileOperationResult::Entry(entry) => Ok(Json(entry)),
        _ => Err(ApiError::internal("Helper 返回了错误的目录结果类型")),
    }
}

/// `DELETE /storage/pools/{id}/files?path=`：移入回收站。
///
/// 普通删除可恢复，只要求登录会话 + CSRF + FileWrite + Helper UID/GID 权限校验；
/// 永久删除在 `/files/purge` 与 `/trash` 走 `file.purge` 票据。
pub async fn delete_file(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(pool_id): Path<String>,
    Query(query): Query<FileQuery>,
) -> Result<Json<FileDeleteResult>, ApiError> {
    auth.require(Permission::FileWrite)?;
    let pool = load_pool(&state, &pool_id).await?;
    ensure_pool_mounted(&pool)?;
    let identity = load_identity(&state, &auth).await?;
    let path = require_path(&query)?;

    let result = call_file(
        &state,
        RpcRequest::FileTrash(FileTrashParams {
            pool_id: pool.id.to_string(),
            mount_path: pool.mount_path,
            path: path.clone(),
            identity,
        }),
    )
    .await;

    let outcome = if result.is_ok() {
        AuditOutcome::Success
    } else {
        AuditOutcome::Failure
    };
    state
        .audit
        .record_lossy(
            &AuditEvent::new(AuditSource::Core, auth.actor(), "file.delete")
                .with_target(format!("{}:{path}", pool.id))
                .with_outcome(outcome)
                .with_detail(serde_json::json!({ "pool": pool.id.to_string(), "path": path })),
        )
        .await;

    match result? {
        FileOperationResult::Delete(deleted) => Ok(Json(deleted)),
        _ => Err(ApiError::internal("Helper 返回了错误的删除结果类型")),
    }
}

fn ticket_header(headers: &HeaderMap) -> Result<String, ApiError> {
    headers
        .get(TICKET_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| {
            ApiError::from_problem(
                Problem::new(codes::REAUTH_REQUIRED, "缺少二次认证票据").with_detail(format!(
                    "先调用 POST /api/v1/auth/reauth（op={}）",
                    OperationKind::FilePurge.as_str()
                )),
            )
        })
}

/// `DELETE /storage/pools/{id}/files/purge?path=`：永久删除（Shift+Delete）。
pub async fn purge_file(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(pool_id): Path<String>,
    Query(query): Query<FileQuery>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    auth.require(Permission::FileWrite)?;
    let pool = load_pool(&state, &pool_id).await?;
    ensure_pool_mounted(&pool)?;
    let identity = load_identity(&state, &auth).await?;
    let path = require_path(&query)?;
    let token = ticket_header(&headers)?;
    let target = file_purge_target(&pool.id.to_string(), &path);
    let digest = file_purge_digest(&pool.id.to_string(), &path);
    let ticket = TicketUse {
        token: TicketToken::new(token),
        op: OperationKind::FilePurge,
        target: target.clone(),
        operation_digest: digest.clone(),
    };
    let result = call_file(
        &state,
        RpcRequest::FilePurge(FilePurgeParams {
            ticket,
            pool_id: pool.id.to_string(),
            mount_path: pool.mount_path,
            path: path.clone(),
            identity,
        }),
    )
    .await;
    let outcome = if result.is_ok() {
        AuditOutcome::Success
    } else {
        AuditOutcome::Failure
    };
    state
        .audit
        .record_lossy(
            &AuditEvent::new(AuditSource::Core, auth.actor(), "file.purge")
                .with_target(target)
                .with_outcome(outcome)
                .with_detail(serde_json::json!({ "pool": pool.id.to_string(), "path": path })),
        )
        .await;
    match result? {
        FileOperationResult::Purged => Ok(StatusCode::NO_CONTENT),
        _ => Err(ApiError::internal("Helper 返回了错误的永久删除结果类型")),
    }
}

#[derive(Debug, Deserialize)]
pub struct PurgeBatchItemRequest {
    pub pool_id: String,
    pub path: String,
}

#[derive(Debug, Deserialize)]
pub struct PurgeBatchRequest {
    pub items: Vec<PurgeBatchItemRequest>,
}

/// `POST /storage/files/purge`：
/// 批量永久删除多个文件/目录，可跨存储池；一张 `file.purge` 票据绑定全部目标。
pub async fn purge_files_batch(
    State(state): State<AppState>,
    auth: AuthUser,
    headers: HeaderMap,
    Json(request): Json<PurgeBatchRequest>,
) -> Result<StatusCode, ApiError> {
    auth.require(Permission::FileWrite)?;
    if request.items.is_empty() {
        return Err(ApiError::validation("批量永久删除列表不能为空", "items"));
    }
    if request.items.len() > 1000 {
        return Err(ApiError::validation("一次最多永久删除 1000 项", "items"));
    }
    let identity = load_identity(&state, &auth).await?;
    let mut mount_paths = std::collections::HashMap::<String, String>::new();
    let mut pairs: Vec<(String, String)> = Vec::with_capacity(request.items.len());
    for item in request.items {
        let path = normalize_path(&item.path)?;
        if path.is_empty() {
            return Err(ApiError::validation("永久删除需要文件路径", "path"));
        }
        let pool = load_pool(&state, &item.pool_id).await?;
        ensure_pool_mounted(&pool)?;
        let pool_id = pool.id.to_string();
        mount_paths.insert(pool_id.clone(), pool.mount_path);
        pairs.push((pool_id, path));
    }
    pairs.sort();
    pairs.dedup();
    let token = ticket_header(&headers)?;
    let target = file_purge_batch_target();
    let digest = file_purge_batch_digest(&pairs);
    let ticket = TicketUse {
        token: TicketToken::new(token),
        op: OperationKind::FilePurge,
        target: target.clone(),
        operation_digest: digest,
    };
    let items = pairs
        .iter()
        .map(|(pool_id, path)| FilePurgeBatchItem {
            pool_id: pool_id.clone(),
            mount_path: mount_paths.get(pool_id).cloned().unwrap_or_default(),
            path: path.clone(),
        })
        .collect();
    let result = call_file(
        &state,
        RpcRequest::FilePurgeBatch(FilePurgeBatchParams {
            ticket,
            items,
            identity,
        }),
    )
    .await;
    let outcome = if result.is_ok() {
        AuditOutcome::Success
    } else {
        AuditOutcome::Failure
    };
    state
        .audit
        .record_lossy(
            &AuditEvent::new(AuditSource::Core, auth.actor(), "file.purge.batch")
                .with_target(target)
                .with_outcome(outcome)
                .with_detail(serde_json::json!({
                    "count": pairs.len(),
                    "items": pairs,
                })),
        )
        .await;
    match result? {
        FileOperationResult::Purged => Ok(StatusCode::NO_CONTENT),
        _ => Err(ApiError::internal(
            "Helper 返回了错误的批量永久删除结果类型",
        )),
    }
}

/// `GET /storage/pools/{id}/trash`：列出当前用户在指定池的回收站。
pub async fn list_trash(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(pool_id): Path<String>,
) -> Result<Json<FileTrashListResult>, ApiError> {
    auth.require(Permission::FileWrite)?;
    let pool = load_pool(&state, &pool_id).await?;
    ensure_pool_mounted(&pool)?;
    let identity = load_identity(&state, &auth).await?;
    let result = call_file(
        &state,
        RpcRequest::FileTrashList(FileTrashListParams {
            pool_id: pool.id.to_string(),
            mount_path: pool.mount_path,
            identity,
        }),
    )
    .await?;
    match result {
        FileOperationResult::TrashListing(listing) => Ok(Json(listing)),
        _ => Err(ApiError::internal("Helper 返回了错误的回收站列表")),
    }
}

#[derive(Debug, Deserialize)]
pub struct TrashRestoreRequest {
    pub trashed_name: String,
}

/// `POST /storage/pools/{id}/trash/restore`：恢复回收站条目到原路径。
pub async fn restore_trash(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(pool_id): Path<String>,
    Json(request): Json<TrashRestoreRequest>,
) -> Result<Json<FileEntry>, ApiError> {
    auth.require(Permission::FileWrite)?;
    let pool = load_pool(&state, &pool_id).await?;
    ensure_pool_mounted(&pool)?;
    let identity = load_identity(&state, &auth).await?;
    let result = call_file(
        &state,
        RpcRequest::FileTrashRestore(FileTrashRestoreParams {
            pool_id: pool.id.to_string(),
            mount_path: pool.mount_path,
            trashed_name: request.trashed_name.clone(),
            identity,
        }),
    )
    .await;
    let outcome = if result.is_ok() {
        AuditOutcome::Success
    } else {
        AuditOutcome::Failure
    };
    state
        .audit
        .record_lossy(
            &AuditEvent::new(AuditSource::Core, auth.actor(), "file.trash.restore")
                .with_target(format!("{}:{}", pool.id, request.trashed_name))
                .with_outcome(outcome),
        )
        .await;
    match result? {
        FileOperationResult::Restored(restored) => Ok(Json(restored.entry)),
        _ => Err(ApiError::internal("Helper 返回了错误的恢复结果类型")),
    }
}

#[derive(Debug, Deserialize)]
pub struct TrashQuery {
    #[serde(default)]
    pub name: Option<String>,
}

/// `DELETE /storage/pools/{id}/trash?name=`：永久删除单条；不带 `name` 清空当前用户回收站。
pub async fn purge_trash(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(pool_id): Path<String>,
    Query(query): Query<TrashQuery>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    auth.require(Permission::FileWrite)?;
    let pool = load_pool(&state, &pool_id).await?;
    ensure_pool_mounted(&pool)?;
    let identity = load_identity(&state, &auth).await?;
    let token = ticket_header(&headers)?;

    if let Some(name) = query
        .name
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        let target = file_trash_purge_target(&pool.id.to_string(), name);
        let digest = file_trash_purge_digest(&pool.id.to_string(), name);
        let ticket = TicketUse {
            token: TicketToken::new(token),
            op: OperationKind::FilePurge,
            target: target.clone(),
            operation_digest: digest,
        };
        let result = call_file(
            &state,
            RpcRequest::FileTrashPurge(FileTrashPurgeParams {
                ticket,
                pool_id: pool.id.to_string(),
                mount_path: pool.mount_path,
                trashed_name: name.to_owned(),
                identity,
            }),
        )
        .await;
        let outcome = if result.is_ok() {
            AuditOutcome::Success
        } else {
            AuditOutcome::Failure
        };
        state
            .audit
            .record_lossy(
                &AuditEvent::new(AuditSource::Core, auth.actor(), "file.trash.purge")
                    .with_target(target)
                    .with_outcome(outcome),
            )
            .await;
        match result? {
            FileOperationResult::Purged => Ok(Json(json!({ "count": 1 }))),
            _ => Err(ApiError::internal("Helper 返回了错误的永久删除结果类型")),
        }
    } else {
        let target = file_trash_empty_target(&pool.id.to_string());
        let digest = file_trash_empty_digest(&pool.id.to_string());
        let ticket = TicketUse {
            token: TicketToken::new(token),
            op: OperationKind::FilePurge,
            target: target.clone(),
            operation_digest: digest,
        };
        let result = call_file(
            &state,
            RpcRequest::FileTrashEmpty(FileTrashEmptyParams {
                ticket,
                pool_id: pool.id.to_string(),
                mount_path: pool.mount_path,
                identity,
            }),
        )
        .await;
        let outcome = if result.is_ok() {
            AuditOutcome::Success
        } else {
            AuditOutcome::Failure
        };
        state
            .audit
            .record_lossy(
                &AuditEvent::new(AuditSource::Core, auth.actor(), "file.trash.empty")
                    .with_target(target)
                    .with_outcome(outcome),
            )
            .await;
        match result? {
            FileOperationResult::TrashEmptied { count } => Ok(Json(json!({ "count": count }))),
            _ => Err(ApiError::internal("Helper 返回了错误的清空回收站结果类型")),
        }
    }
}

/// `PUT /storage/pools/{id}/files?path=&overwrite=`
///
/// 请求体是原始字节流；按 512 KiB 分块转发给 Helper，Core 不缓存整个文件。
pub async fn upload_file(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(pool_id): Path<String>,
    Query(query): Query<FileQuery>,
    body: Body,
) -> Result<Json<FileEntry>, ApiError> {
    auth.require(Permission::FileWrite)?;
    let pool = load_pool(&state, &pool_id).await?;
    ensure_pool_mounted(&pool)?;
    let identity = load_identity(&state, &auth).await?;
    let user_id = identity.user_id;
    let path = require_path(&query)?;

    let opened = call_file(
        &state,
        RpcRequest::FileWriteOpen(FileWriteOpenParams {
            pool_id: pool.id.to_string(),
            mount_path: pool.mount_path,
            path: path.clone(),
            overwrite: query.overwrite.unwrap_or(false),
            mode: Some(0o644),
            identity,
        }),
    )
    .await?;
    let FileOperationResult::WriteOpen(opened) = opened else {
        return Err(ApiError::internal("Helper 返回了错误的上传会话"));
    };
    let session_id = opened.session_id;

    let mut stream = body.into_data_stream();
    let mut buffer: Vec<u8> = Vec::with_capacity(FILE_CHUNK_MAX as usize);
    let mut offset: u64 = 0;
    let mut failure: Option<ApiError> = None;

    while let Some(chunk) = stream.next().await {
        match chunk {
            Ok(bytes) => {
                buffer.extend_from_slice(&bytes);
                while buffer.len() >= FILE_CHUNK_MAX as usize {
                    let rest = buffer.split_off(FILE_CHUNK_MAX as usize);
                    let part = std::mem::replace(&mut buffer, rest);
                    if let Err(error) =
                        write_chunk(&state, &session_id, user_id, offset, &part).await
                    {
                        failure = Some(error);
                        break;
                    }
                    offset += part.len() as u64;
                }
                if failure.is_some() {
                    break;
                }
            }
            Err(error) => {
                failure = Some(ApiError::from_problem(
                    Problem::new(codes::FILE_IO_ERROR, "读取上传请求体失败")
                        .with_detail(error.to_string()),
                ));
                break;
            }
        }
    }

    if failure.is_none() && !buffer.is_empty() {
        if let Err(error) = write_chunk(&state, &session_id, user_id, offset, &buffer).await {
            failure = Some(error);
        }
    }

    if let Some(error) = failure {
        let _ = abort_write(&state, &session_id, user_id).await;
        return Err(error);
    }

    let closed = call_file(
        &state,
        RpcRequest::FileWriteClose(FileWriteCloseParams {
            session_id: session_id.clone(),
            user_id,
        }),
    )
    .await;
    match closed {
        Ok(FileOperationResult::WriteClose(entry)) => Ok(Json(entry)),
        Ok(_) => Err(ApiError::internal("Helper 返回了错误的上传结果类型")),
        Err(error) => {
            let _ = abort_write(&state, &session_id, user_id).await;
            Err(error)
        }
    }
}

async fn write_chunk(
    state: &AppState,
    session_id: &str,
    user_id: i64,
    offset: u64,
    bytes: &[u8],
) -> Result<(), ApiError> {
    let result = call_file(
        state,
        RpcRequest::FileWriteChunk(FileWriteChunkParams {
            session_id: session_id.to_owned(),
            user_id,
            offset,
            data: ovonas_common::rpc::encode_file_chunk(bytes),
        }),
    )
    .await?;
    match result {
        FileOperationResult::WriteChunk(_) => Ok(()),
        _ => Err(ApiError::internal("Helper 返回了错误的上传分块结果")),
    }
}

async fn abort_write(state: &AppState, session_id: &str, user_id: i64) -> Result<(), ApiError> {
    let _ = call_file(
        state,
        RpcRequest::FileWriteAbort(FileWriteAbortParams {
            session_id: session_id.to_owned(),
            user_id,
        }),
    )
    .await;
    Ok(())
}

#[derive(Debug, Deserialize)]
pub struct RenameRequest {
    pub from: String,
    pub to: String,
    #[serde(default)]
    pub overwrite: bool,
}

/// `POST /storage/pools/{id}/files/rename`：重命名或同池移动。
pub async fn rename_file(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(pool_id): Path<String>,
    Json(request): Json<RenameRequest>,
) -> Result<Json<FileEntry>, ApiError> {
    auth.require(Permission::FileWrite)?;
    let pool = load_pool(&state, &pool_id).await?;
    ensure_pool_mounted(&pool)?;
    let identity = load_identity(&state, &auth).await?;
    let from = normalize_path(&request.from)?;
    let to = normalize_path(&request.to)?;
    if from.is_empty() || to.is_empty() {
        return Err(ApiError::validation("重命名需要源路径与目标路径", "path"));
    }
    let result = call_file(
        &state,
        RpcRequest::FileRename(FileRenameParams {
            pool_id: pool.id.to_string(),
            mount_path: pool.mount_path,
            from: from.clone(),
            to: to.clone(),
            overwrite: request.overwrite,
            identity,
        }),
    )
    .await;
    let outcome = if result.is_ok() {
        AuditOutcome::Success
    } else {
        AuditOutcome::Failure
    };
    state
        .audit
        .record_lossy(
            &AuditEvent::new(AuditSource::Core, auth.actor(), "file.rename")
                .with_target(format!("{}:{from}", pool.id))
                .with_outcome(outcome)
                .with_detail(serde_json::json!({
                    "pool": pool.id.to_string(),
                    "from": from,
                    "to": to,
                })),
        )
        .await;
    match result? {
        FileOperationResult::Renamed(renamed) => Ok(Json(renamed.entry)),
        _ => Err(ApiError::internal("Helper 返回了错误的重命名结果类型")),
    }
}

/// `GET /storage/pools/{id}/files/content?path=`
pub async fn download_file(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(pool_id): Path<String>,
    Query(query): Query<FileQuery>,
) -> Result<Response, ApiError> {
    auth.require(Permission::FileRead)?;
    let pool = load_pool(&state, &pool_id).await?;
    ensure_pool_mounted(&pool)?;
    let identity = load_identity(&state, &auth).await?;
    let user_id = identity.user_id;
    let path = require_path(&query)?;

    let opened = call_file(
        &state,
        RpcRequest::FileReadOpen(FileReadOpenParams {
            pool_id: pool.id.to_string(),
            mount_path: pool.mount_path,
            path: path.clone(),
            identity,
        }),
    )
    .await?;
    let FileOperationResult::ReadOpen(opened) = opened else {
        return Err(ApiError::internal("Helper 返回了错误的下载会话"));
    };

    let helper = state.helper.clone();
    let session_id = opened.session_id;
    let size = opened.size;
    let stream = futures_util::stream::try_unfold(
        (helper, session_id, size, user_id, 0u64),
        |(helper, session_id, size, user_id, offset)| async move {
            if offset >= size {
                let _ = helper
                    .call(&Request::new(RpcRequest::FileReadClose(
                        FileReadCloseParams {
                            session_id,
                            user_id,
                        },
                    )))
                    .await;
                return Ok::<_, ApiError>(None);
            }
            let len = (size - offset).min(u64::from(FILE_CHUNK_MAX)) as u32;
            let response = helper
                .call(&Request::new(RpcRequest::FileReadChunk(
                    FileReadChunkParams {
                        session_id: session_id.clone(),
                        user_id,
                        offset,
                        len,
                    },
                )))
                .await;
            let result = match response {
                Ok(RpcResult::File(result)) => result,
                Ok(_) => return Err(ApiError::internal("Helper 返回了错误的下载分块结果")),
                Err(ovonas_rpc::ClientError::Denied(problem)) => {
                    return Err(ApiError::from_problem(problem));
                }
                Err(error) => return Err(ApiError::unavailable(error.to_string())),
            };
            let FileOperationResult::ReadChunk(chunk) = result else {
                return Err(ApiError::internal("Helper 返回了错误的下载分块"));
            };
            let bytes = decode_file_chunk(&chunk.data).map_err(ApiError::from_problem)?;
            let next = offset + bytes.len() as u64;
            if next < size && (chunk.eof || bytes.is_empty()) {
                // 文件在下载期间被截断/替换：立即关闭会话并终止流，避免在同一 offset 空转。
                let _ = helper
                    .call(&Request::new(RpcRequest::FileReadClose(
                        FileReadCloseParams {
                            session_id: session_id.clone(),
                            user_id,
                        },
                    )))
                    .await;
                return Err(ApiError::from_problem(Problem::new(
                    codes::FILE_IO_ERROR,
                    "文件在下载过程中被截断或修改",
                )));
            }
            Ok(Some((
                axum::body::Bytes::from(bytes),
                (helper, session_id, size, user_id, next),
            )))
        },
    );

    let filename = path.rsplit('/').next().unwrap_or("download");
    let disposition = format!("attachment; filename*=UTF-8''{}", percent_encode(filename));
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_LENGTH, size.to_string())
        .header(header::CONTENT_DISPOSITION, disposition)
        .body(Body::from_stream(stream))
        .map_err(|error| ApiError::internal(format!("构造下载响应失败：{error}")))
}

fn percent_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.as_bytes() {
        let safe =
            byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'.' | b'_' | b'~' | b' ');
        if safe {
            if *byte == b' ' {
                out.push_str("%20");
            } else {
                out.push(char::from(*byte));
            }
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// 让 `IntoResponse` 在类型推导中可见（handler 返回 `Result<Response, ApiError>`）。
#[allow(dead_code)]
fn _assert_into_response<T: IntoResponse>() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_relative_paths() {
        assert_eq!(normalize_path("/docs/a.txt").expect("ok"), "docs/a.txt");
        assert_eq!(normalize_path("docs//a.txt").expect("ok"), "docs//a.txt");
        assert!(normalize_path("docs/../etc").is_err());
        assert!(normalize_path("a\0b").is_err());
    }

    #[test]
    fn splits_cli_full_path() {
        let full = "docs/a.txt";
        let (parent, name) = full
            .rsplit_once('/')
            .map_or(("", full), |(parent, name)| (parent, name));
        assert_eq!(parent, "docs");
        assert_eq!(name, "a.txt");
    }

    #[test]
    fn encodes_content_disposition() {
        assert_eq!(percent_encode("a b.txt"), "a%20b.txt");
        assert_eq!(percent_encode("中文.txt"), "%E4%B8%AD%E6%96%87.txt");
    }
}

/// `POST /storage/pools/{id}/files/tasks`：后台复制/移动。
#[derive(Debug, Deserialize)]
pub struct FileTaskRequest {
    /// `copy` / `move`。
    pub operation: String,
    pub source: String,
    #[serde(default)]
    pub destination: Option<String>,
    /// 目标存储池；缺省与源存储池相同。跨池复制/剪切时填写。
    #[serde(default, alias = "dest_pool_id")]
    pub destination_pool_id: Option<String>,
    #[serde(default)]
    pub overwrite: bool,
}

pub async fn create_file_task(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(pool_id): Path<String>,
    Json(request): Json<FileTaskRequest>,
) -> Result<(StatusCode, Json<TaskAccepted>), ApiError> {
    auth.require(Permission::FileRead)?;
    auth.require(Permission::FileWrite)?;
    let pool = load_pool(&state, &pool_id).await?;
    ensure_pool_mounted(&pool)?;
    let _ = load_identity(&state, &auth).await?;
    let operation = request.operation.trim().to_ascii_lowercase();
    let move_source = match operation.as_str() {
        "copy" => false,
        "move" => true,
        _ => {
            return Err(ApiError::validation(
                "operation 只能是 copy 或 move",
                operation,
            ));
        }
    };
    let source = normalize_path(&request.source)?;
    if source.is_empty() {
        return Err(ApiError::validation("source 不能为空", "source"));
    }
    let destination = normalize_path(
        request
            .destination
            .as_deref()
            .ok_or_else(|| ApiError::validation("缺少 destination", "destination"))?,
    )?;
    if destination.is_empty() {
        return Err(ApiError::validation("destination 不能为空", "destination"));
    }
    let source_pool_id = pool.id.to_string();
    let destination_pool_id = match request
        .destination_pool_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(raw) if raw != source_pool_id => {
            let destination = load_pool(&state, raw).await?;
            ensure_pool_mounted(&destination)?;
            destination.id.to_string()
        }
        _ => source_pool_id.clone(),
    };
    let payload = FileTaskPayload {
        pool_id: source_pool_id.clone(),
        destination_pool_id: Some(destination_pool_id.clone()),
        source: source.clone(),
        destination: destination.clone(),
        overwrite: request.overwrite,
        move_source,
        user_id: auth.session.user.id,
    };
    let task_kind = if move_source {
        file_kind::MOVE
    } else {
        file_kind::COPY
    };
    let task = Task::new(task_kind, json!(payload))
        .with_target(format!("file:{destination_pool_id}:{destination}"))
        .with_owner(UserId::new(auth.session.user.id));
    let created = state.tasks.enqueue(&task, None).await?;
    state
        .audit
        .record_lossy(
            &AuditEvent::new(AuditSource::Core, auth.actor(), "file.task.create")
                .with_target(format!("{destination_pool_id}:{destination}"))
                .with_outcome(AuditOutcome::Success)
                .with_detail(json!({
                    "task_id": created.id.to_string(),
                    "operation": operation,
                    "source": source,
                    "source_pool": source_pool_id,
                    "destination": destination,
                    "destination_pool": destination_pool_id,
                })),
        )
        .await;
    Ok((
        StatusCode::ACCEPTED,
        Json(TaskAccepted {
            task_id: created.id.to_string(),
            status: created.status.as_str().to_owned(),
        }),
    ))
}
