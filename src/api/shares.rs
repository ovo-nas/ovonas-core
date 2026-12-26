//! `/api/v1/shares`：文件共享四协议开关（SMB / WebDAV / FTP / NFS）。
//!
//! 不再逐条创建共享记录：每个协议一个开关，启用后自动暴露所有在线存储池；
//! 在线用户按系统权限与个人 UUID 目录隔离访问。`PATCH /shares/{protocol}`
//! 更新开关与 NFS 客户端列表，并立即重载对应协议服务。

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use ovonas_common::audit::{AuditEvent, AuditOutcome, AuditSource};
use ovonas_common::auth::Permission;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::api::auth::AuthUser;
use crate::app::AppState;
use crate::error::ApiError;
use crate::shares::{self, ProtocolRecord, ShareProtocol};
use crate::storage::PoolRecord;

/// 协议对应的存储池访问入口。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ShareEndpointView {
    pub pool_id: String,
    pub pool_name: String,
    /// 存储池挂载路径（NFS 导出路径）。
    pub mount_path: String,
    /// 客户端可使用的访问地址或共享名。
    pub url: String,
}

/// 单个协议开关视图。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ShareProtocolView {
    pub protocol: String,
    pub enabled: bool,
    /// `smb` / `https` / `http` / `ftps` / `ftp` / `nfs`
    pub scheme: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bind: Option<String>,
    pub tls: bool,
    pub detail: String,
    /// 仅 NFS：允许的客户端 IP/CIDR 列表。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nfs_clients: Option<String>,
    pub pools: Vec<ShareEndpointView>,
}

/// 四个协议开关列表。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ShareProtocolList {
    pub items: Vec<ShareProtocolView>,
}

/// 更新协议开关。
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateShareProtocolRequest {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub nfs_clients: Option<String>,
}

fn bind_port(bind: &str, default: u16) -> u16 {
    bind.rsplit_once(':')
        .and_then(|(_, port)| port.parse::<u16>().ok())
        .unwrap_or(default)
}

fn hostname(state: &AppState) -> &str {
    let host = state.config.server.hostname.trim();
    if host.is_empty() {
        "ovonas.local"
    } else {
        host
    }
}

fn protocol_view(
    state: &AppState,
    record: &ProtocolRecord,
    pools: &[PoolRecord],
) -> ShareProtocolView {
    let host = hostname(state);
    let tls = state.config.server.tls.enabled;
    let webdav_port = bind_port(&state.config.shares.webdav_bind, 8080);
    let ftp_port = bind_port(&state.config.shares.ftp_bind, 2121);

    let (scheme, bind, detail) = match record.protocol {
        ShareProtocol::Smb => (
            "smb".to_owned(),
            None,
            "Samba 认证后按系统权限访问；自动共享所有在线存储池，每个用户只能看到自己的 UUID 目录"
                .to_owned(),
        ),
        ShareProtocol::Webdav => (
            if tls { "https" } else { "http" }.to_owned(),
            Some(state.config.shares.webdav_bind.clone()),
            if tls {
                "WebDAV over HTTPS（复用 server.tls 证书）；入口 /<存储池名>/".to_owned()
            } else {
                "WebDAV over HTTP（启用 server.tls 后自动切换 HTTPS）；入口 /<存储池名>/".to_owned()
            },
        ),
        ShareProtocol::Ftp => (
            if tls { "ftps" } else { "ftp" }.to_owned(),
            Some(state.config.shares.ftp_bind.clone()),
            if tls {
                "FTPS（控制与数据通道强制 TLS）；根目录列出在线存储池".to_owned()
            } else {
                "FTP（启用 server.tls 后自动切换 FTPS）；根目录列出在线存储池".to_owned()
            },
        ),
        ShareProtocol::Nfs => (
            "nfs".to_owned(),
            None,
            "NFS 导出所有在线存储池，按 NFS 客户端列表授权（AUTH_SYS 不做用户级过滤）".to_owned(),
        ),
    };
    let pools = pools
        .iter()
        .map(|pool| ShareEndpointView {
            pool_id: pool.id.to_string(),
            pool_name: pool.name.clone(),
            mount_path: pool.mount_path.clone(),
            url: match record.protocol {
                ShareProtocol::Smb => format!("smb://{host}/{}", pool.name),
                ShareProtocol::Webdav => {
                    format!("{scheme}://{host}:{webdav_port}/{}", pool.name)
                }
                ShareProtocol::Ftp => format!("{scheme}://{host}:{ftp_port}/{}", pool.name),
                ShareProtocol::Nfs => format!("nfs://{host}{}", pool.mount_path),
            },
        })
        .collect();
    ShareProtocolView {
        protocol: record.protocol.as_str().to_owned(),
        enabled: record.enabled,
        scheme,
        bind,
        tls,
        detail,
        nfs_clients: (record.protocol == ShareProtocol::Nfs).then(|| record.nfs_clients.clone()),
        pools,
    }
}

/// `GET /api/v1/shares`
#[utoipa::path(
    get,
    path = "/api/v1/shares",
    tag = "shares",
    responses(
        (status = 200, description = "4 个文件共享协议开关与在线存储池入口", body = ShareProtocolList),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "缺少 ShareConfig 权限", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn list_shares(
    auth: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<ShareProtocolList>, ApiError> {
    auth.require(Permission::ShareConfig)?;
    let records = shares::list_protocols(&state.db).await?;
    let pools = shares::shared_pools(&state).await?;
    Ok(Json(ShareProtocolList {
        items: records
            .iter()
            .map(|record| protocol_view(&state, record, &pools))
            .collect(),
    }))
}

/// `PATCH /api/v1/shares/{protocol}`
#[utoipa::path(
    patch,
    path = "/api/v1/shares/{protocol}",
    tag = "shares",
    params(("protocol" = String, Path, description = "协议：smb / webdav / ftp / nfs")),
    request_body = UpdateShareProtocolRequest,
    responses(
        (status = 200, description = "协议开关已更新并立即生效", body = ShareProtocolView),
        (status = 400, description = "输入不合法", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "缺少 ShareConfig 权限", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 500, description = "协议配置应用失败（已恢复原开关）", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn update_share_protocol(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(raw_protocol): Path<String>,
    payload: Result<Json<UpdateShareProtocolRequest>, JsonRejection>,
) -> Result<Json<ShareProtocolView>, ApiError> {
    auth.require(Permission::ShareConfig)?;
    let Json(body) =
        payload.map_err(|rejection| ApiError::validation("请求体不合法", rejection.body_text()))?;
    let protocol = ShareProtocol::parse(&raw_protocol)?;
    if body.enabled.is_none() && body.nfs_clients.is_none() {
        return Err(ApiError::validation(
            "至少需要提供 enabled 或 nfs_clients",
            "body",
        ));
    }
    if protocol != ShareProtocol::Nfs && body.nfs_clients.is_some() {
        return Err(ApiError::validation(
            "只有 NFS 支持设置 nfs_clients",
            "nfs_clients",
        ));
    }
    let current = shares::get_protocol(&state.db, protocol).await?;
    let enabled = body.enabled.unwrap_or(current.enabled);
    let nfs_clients = match body.nfs_clients {
        Some(raw) => shares::validate_nfs_clients(&raw)?,
        None => current.nfs_clients.clone(),
    };
    if protocol == ShareProtocol::Nfs && enabled && nfs_clients.trim().is_empty() {
        return Err(ApiError::validation(
            "启用 NFS 前必须填写客户端 IP/CIDR 列表",
            "nfs_clients",
        ));
    }

    let updated = shares::save_protocol(&state.db, protocol, enabled, &nfs_clients).await?;
    state.share_runtime.set_enabled(protocol, enabled);

    let apply_result = match protocol {
        ShareProtocol::Smb => crate::smb::apply(&state).await.map(|_| ()),
        ShareProtocol::Nfs => crate::nfs::apply(&state).await.map(|_| ()),
        ShareProtocol::Webdav | ShareProtocol::Ftp => Ok(()),
    };
    if let Err(error) = apply_result {
        // 应用失败：恢复数据库开关与运行时状态，并尽力恢复原协议配置。
        let _ =
            shares::save_protocol(&state.db, protocol, current.enabled, &current.nfs_clients).await;
        state.share_runtime.set_enabled(protocol, current.enabled);
        match protocol {
            ShareProtocol::Smb => crate::smb::apply_or_warn(&state, "share.toggle.revert").await,
            ShareProtocol::Nfs => crate::nfs::apply_or_warn(&state, "share.toggle.revert").await,
            ShareProtocol::Webdav | ShareProtocol::Ftp => {}
        }
        audit_protocol(&state, &auth, protocol, enabled, AuditOutcome::Failure).await;
        return Err(error);
    }

    audit_protocol(&state, &auth, protocol, enabled, AuditOutcome::Success).await;
    let pools = shares::shared_pools(&state).await?;
    Ok(Json(protocol_view(&state, &updated, &pools)))
}

async fn audit_protocol(
    state: &AppState,
    auth: &AuthUser,
    protocol: ShareProtocol,
    enabled: bool,
    outcome: AuditOutcome,
) {
    let mut detail = serde_json::json!({
        "protocol": protocol.as_str(),
        "enabled": enabled,
    });
    if protocol == ShareProtocol::Nfs
        && let Ok(record) = shares::get_protocol(&state.db, protocol).await
    {
        detail["nfs_clients"] = serde_json::Value::String(record.nfs_clients);
    }
    state
        .audit
        .record_lossy(
            &AuditEvent::new(AuditSource::Core, auth.actor(), "share.protocol.update")
                .with_target(protocol.as_str())
                .with_outcome(outcome)
                .with_detail(detail),
        )
        .await;
}
