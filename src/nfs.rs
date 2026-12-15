//! NFS 共享应用：把 `shares` 表中的 NFS 记录翻译成 Helper 的结构化配置。
//!
//! Core 不写 `/etc/exports.d`，也不执行 `exportfs`；Helper 负责生成、
//! 校验并 reload。

use std::path::Path;

use ovonas_common::rpc::{
    NfsApplyParams, NfsApplyResult, NfsExportSpec, Request, RpcRequest, RpcResult,
};

use crate::app::AppState;
use crate::error::ApiError;
use crate::shares::{self, ShareProtocol};

/// 重新生成并应用 NFS 导出配置。
pub async fn apply(state: &AppState) -> Result<NfsApplyResult, ApiError> {
    let enabled = state.config.shares.nfs_enabled;
    let mut exports = Vec::new();
    if enabled {
        for share in shares::list(&state.db, Some(ShareProtocol::Nfs)).await? {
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
            exports.push(NfsExportSpec {
                name: share.name,
                path,
                read_only: share.read_only,
                clients: share.nfs_clients,
            });
        }
    }

    match state
        .helper
        .call(&Request::new(RpcRequest::NfsApply(NfsApplyParams {
            enabled,
            exports,
        })))
        .await
    {
        Ok(RpcResult::Nfs(result)) => Ok(result),
        Ok(other) => Err(ApiError::internal(format!(
            "Helper 返回了非 NFS 结果：{other:?}"
        ))),
        Err(ovonas_rpc::ClientError::Denied(problem)) => Err(ApiError::from_problem(problem)),
        Err(error) => Err(ApiError::unavailable(error.to_string())),
    }
}

/// 启动/共享变更后的 best-effort 应用。
pub async fn apply_or_warn(state: &AppState, context: &str) {
    if !state.config.shares.nfs_enabled {
        let path = state
            .config
            .shares
            .nfs_exports_dir
            .join(&state.config.shares.nfs_exports_file);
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
                "NFS 导出配置已应用"
            );
        }
        Err(error) => tracing::warn!(context, %error, "NFS 导出配置应用失败"),
    }
}
