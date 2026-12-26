//! NFS 共享应用：按协议开关把所有在线存储池翻译成 Helper 的结构化导出配置。
//!
//! Core 不写 `/etc/exports.d`，也不执行 `exportfs`；Helper 负责生成、
//! 校验并 reload。NFS 使用 `sec=sys` 客户端 UID 映射，不做用户级过滤，
//! 客户端范围由协议级 `nfs_clients` 限制（显式 IP/CIDR，不允许 `*`）。

use ovonas_common::rpc::{
    NfsApplyParams, NfsApplyResult, NfsExportSpec, Request, RpcRequest, RpcResult,
};

use crate::app::AppState;
use crate::error::ApiError;
use crate::shares::{self, ShareProtocol, shared_pools};

/// 重新生成并应用 NFS 导出配置。
pub async fn apply(state: &AppState) -> Result<NfsApplyResult, ApiError> {
    let enabled = state.share_runtime.is_enabled(ShareProtocol::Nfs);
    let mut exports = Vec::new();
    if enabled {
        let clients = shares::get_protocol(&state.db, ShareProtocol::Nfs)
            .await?
            .nfs_clients;
        if clients.trim().is_empty() {
            return Err(ApiError::validation(
                "NFS 客户端列表不能为空",
                "nfs_clients",
            ));
        }
        for pool in shared_pools(state).await? {
            exports.push(NfsExportSpec {
                name: pool.name.clone(),
                path: pool.mount_path.clone(),
                read_only: false,
                clients: clients.clone(),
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
    if !state.share_runtime.is_enabled(ShareProtocol::Nfs) {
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
