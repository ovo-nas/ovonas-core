//! SMB 共享应用：把 `shares` 表中的 SMB 记录翻译成 Helper 的结构化配置。
//!
//! Core 不写 Samba 配置，也不执行 `smbcontrol`；只做数据库到 RPC 的映射。
//! Helper 负责生成 include 文件、校验路径/用户名并重载 Samba。

use std::path::Path;

use ovonas_common::rpc::{
    Request, RpcRequest, RpcResult, SmbApplyParams, SmbApplyResult, SmbSetPasswordParams,
    SmbShareSpec,
};
use sqlx::Row;

use crate::app::AppState;
use crate::error::ApiError;
use crate::shares::{self, ShareProtocol};

async fn host_uid(state: &AppState, user_id: i64) -> Option<u32> {
    let row = sqlx::query("SELECT host_uid FROM users WHERE id = ?1 AND disabled = 0")
        .bind(user_id)
        .fetch_optional(&state.db)
        .await
        .ok()??;
    row.try_get::<Option<i64>, _>("host_uid")
        .ok()?
        .and_then(|value| u32::try_from(value).ok())
}

async fn group_gid(state: &AppState, group_id: i64) -> Option<u32> {
    let row = sqlx::query("SELECT gid FROM groups WHERE id = ?1")
        .bind(group_id)
        .fetch_optional(&state.db)
        .await
        .ok()??;
    row.try_get::<i64, _>("gid")
        .ok()
        .and_then(|value| u32::try_from(value).ok())
}

/// 重新生成并应用 SMB 配置。
pub async fn apply(state: &AppState) -> Result<SmbApplyResult, ApiError> {
    let enabled = state.config.shares.smb_enabled;
    let mut specs = Vec::new();
    if enabled {
        for share in shares::list(&state.db, Some(ShareProtocol::Smb)).await? {
            if !share.enabled {
                continue;
            }
            let pool = state.storage.get(share.pool_id).await?;
            let path = if share.path.is_empty() {
                pool.mount_path.clone()
            } else {
                Path::new(&pool.mount_path)
                    .join(&share.path)
                    .to_string_lossy()
                    .into_owned()
            };
            let mut allowed_uids = Vec::new();
            for user_id in &share.allowed_users {
                if let Some(uid) = host_uid(state, *user_id).await {
                    allowed_uids.push(uid);
                }
            }
            let mut allowed_gids = Vec::new();
            for group_id in &share.allowed_groups {
                if let Some(gid) = group_gid(state, *group_id).await {
                    allowed_gids.push(gid);
                }
            }
            specs.push(SmbShareSpec {
                name: share.name,
                path,
                read_only: share.read_only,
                guest_ok: share.guest_ok,
                allowed_uids,
                allowed_gids,
                comment: share.comment,
            });
        }
    }

    match state
        .helper
        .call(&Request::new(RpcRequest::SmbApply(SmbApplyParams {
            enabled,
            shares: specs,
        })))
        .await
    {
        Ok(RpcResult::Smb(result)) => Ok(result),
        Ok(other) => Err(ApiError::internal(format!(
            "Helper 返回了非 SMB 结果：{other:?}"
        ))),
        Err(ovonas_rpc::ClientError::Denied(problem)) => Err(ApiError::from_problem(problem)),
        Err(error) => Err(ApiError::unavailable(error.to_string())),
    }
}

/// 为用户设置 Samba 密码（best-effort；只在 smb_enabled 时由用户 API 调用）。
pub async fn set_password(
    state: &AppState,
    user_id: i64,
    password: ovonas_common::secret::SecretString,
) -> Result<(), ApiError> {
    match state
        .helper
        .call(&Request::new(RpcRequest::SmbSetPassword(
            SmbSetPasswordParams { user_id, password },
        )))
        .await
    {
        Ok(RpcResult::SmbPassword(_)) => Ok(()),
        Ok(other) => Err(ApiError::internal(format!(
            "Helper 返回了非 SMB 密码结果：{other:?}"
        ))),
        Err(ovonas_rpc::ClientError::Denied(problem)) => Err(ApiError::from_problem(problem)),
        Err(error) => Err(ApiError::unavailable(error.to_string())),
    }
}

/// 启动/共享变更后的 best-effort 应用；失败只告警，不影响 API 主流程。
pub async fn apply_or_warn(state: &AppState, context: &str) {
    if !state.config.shares.smb_enabled {
        let path = state
            .config
            .shares
            .smb_config_dir
            .join(&state.config.shares.smb_include_file);
        if !path.exists() {
            return;
        }
    }
    match apply(state).await {
        Ok(result) => {
            tracing::info!(
                context,
                config = %result.config_path,
                reloaded = result.reloaded,
                message = result.message.as_deref().unwrap_or(""),
                "SMB 共享配置已应用"
            );
        }
        Err(error) => {
            tracing::warn!(context, %error, "SMB 共享配置应用失败");
        }
    }
}
