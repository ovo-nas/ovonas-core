//! `/api/v1/shares`：SMB / WebDAV / FTP 共享定义。
//!
//! 共享只描述“哪个池的哪个目录以什么协议暴露”；协议服务本身由
//! `shares::smb` / `webdav` / `ftp` 模块消费本表。

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use ovonas_common::audit::{AuditEvent, AuditOutcome, AuditSource};
use ovonas_common::auth::Permission;
use ovonas_common::ids::PoolId;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::api::auth::AuthUser;
use crate::app::AppState;
use crate::error::ApiError;
use crate::shares::{self, NewShare, SharePatch, ShareProtocol, ShareRecord};

/// 共享视图。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ShareView {
    pub id: String,
    pub name: String,
    pub protocol: String,
    pub pool_id: String,
    /// 仅 NFS 使用；SMB / WebDAV / FTP 恒为空（池根入口 + 系统权限隔离）。
    pub path: String,
    pub read_only: bool,
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// 仅 NFS 使用。
    pub nfs_clients: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

impl From<ShareRecord> for ShareView {
    fn from(record: ShareRecord) -> Self {
        Self {
            id: record.id,
            name: record.name,
            protocol: record.protocol.as_str().to_owned(),
            pool_id: record.pool_id.to_string(),
            path: record.path,
            read_only: record.read_only,
            enabled: record.enabled,
            comment: record.comment,
            nfs_clients: record.nfs_clients,
            created_at: record.created_at,
            updated_at: record.updated_at,
        }
    }
}

/// 共享协议服务入口（供 UI 展示访问地址与 HTTPS 状态）。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ShareServiceView {
    pub protocol: String,
    pub enabled: bool,
    /// `smb` / `https` / `http` / `ftps` / `ftp` / `nfs`
    pub scheme: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    pub tls: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ShareList {
    pub items: Vec<ShareView>,
    pub services: Vec<ShareServiceView>,
}

fn bind_port(bind: &str, default: u16) -> u16 {
    bind.rsplit_once(':')
        .and_then(|(_, port)| port.parse::<u16>().ok())
        .unwrap_or(default)
}

fn share_services(state: &AppState) -> Vec<ShareServiceView> {
    let host = state.config.server.hostname.trim();
    let host = if host.is_empty() {
        "ovonas.local"
    } else {
        host
    };
    let tls = state.config.server.tls.enabled;
    let smb_enabled = state.config.shares.smb_enabled;
    let webdav_enabled = state.config.shares.webdav_enabled;
    let ftp_enabled = state.config.shares.ftp_enabled;
    let nfs_enabled = state.config.shares.nfs_enabled;

    let webdav_port = bind_port(&state.config.shares.webdav_bind, 8080);
    let webdav_scheme = if tls { "https" } else { "http" };
    let ftp_port = bind_port(&state.config.shares.ftp_bind, 2121);
    let ftp_scheme = if tls { "ftps" } else { "ftp" };

    vec![
        ShareServiceView {
            protocol: "smb".to_owned(),
            enabled: smb_enabled,
            scheme: "smb".to_owned(),
            bind: None,
            endpoint: smb_enabled.then(|| format!("smb://{host}")),
            tls: false,
            detail: Some(if smb_enabled {
                "Samba 认证后按系统权限访问；每个用户只能进入自己的 UUID 目录".to_owned()
            } else {
                "未启用 SMB 服务".to_owned()
            }),
        },
        ShareServiceView {
            protocol: "webdav".to_owned(),
            enabled: webdav_enabled,
            scheme: webdav_scheme.to_owned(),
            bind: Some(state.config.shares.webdav_bind.clone()),
            endpoint: webdav_enabled.then(|| format!("{webdav_scheme}://{host}:{webdav_port}")),
            tls,
            detail: Some(if !webdav_enabled {
                "未启用 WebDAV 服务".to_owned()
            } else if tls {
                "WebDAV over HTTPS（复用 server.tls 证书）".to_owned()
            } else {
                "当前为明文 HTTP；在 config.toml 启用 [server.tls] 后自动切换为 HTTPS".to_owned()
            }),
        },
        ShareServiceView {
            protocol: "ftp".to_owned(),
            enabled: ftp_enabled,
            scheme: ftp_scheme.to_owned(),
            bind: Some(state.config.shares.ftp_bind.clone()),
            endpoint: ftp_enabled.then(|| format!("{ftp_scheme}://{host}:{ftp_port}")),
            tls,
            detail: Some(if !ftp_enabled {
                "未启用 FTP 服务".to_owned()
            } else if tls {
                "显式/隐式 FTPS：控制与数据通道强制 TLS".to_owned()
            } else {
                "当前为明文 FTP；在 config.toml 启用 [server.tls] 后自动切换为 FTPS".to_owned()
            }),
        },
        ShareServiceView {
            protocol: "nfs".to_owned(),
            enabled: nfs_enabled,
            scheme: "nfs".to_owned(),
            bind: None,
            endpoint: nfs_enabled.then(|| format!("nfs://{host}/")),
            tls: false,
            detail: Some(if nfs_enabled {
                "NFS 导出按客户端 CIDR 授权（AUTH_SYS 不做用户级过滤）".to_owned()
            } else {
                "未启用 NFS 服务".to_owned()
            }),
        },
    ]
}

#[derive(Debug, Deserialize)]
pub struct ShareQuery {
    pub protocol: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateShareRequest {
    pub name: String,
    pub protocol: String,
    pub pool_id: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub comment: Option<String>,
    #[serde(default)]
    pub nfs_clients: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateShareRequest {
    pub name: Option<String>,
    pub path: Option<String>,
    pub read_only: Option<bool>,
    pub enabled: Option<bool>,
    pub comment: Option<String>,
    pub nfs_clients: Option<String>,
}

fn parse_pool(raw: &str) -> Result<PoolId, ApiError> {
    raw.trim()
        .parse::<PoolId>()
        .map_err(|_| ApiError::validation("pool_id 不是合法 UUID", raw))
}

/// `GET /api/v1/shares`
#[utoipa::path(
    get,
    path = "/api/v1/shares",
    tag = "shares",
    params(("protocol" = Option<String>, Query, description = "可选协议过滤：smb / webdav / ftp / nfs")),
    responses(
        (status = 200, description = "共享列表", body = ShareList),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "缺少 ShareConfig 权限", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn list_shares(
    auth: AuthUser,
    State(state): State<AppState>,
    Query(query): Query<ShareQuery>,
) -> Result<Json<ShareList>, ApiError> {
    auth.require(Permission::ShareConfig)?;
    let protocol = query
        .protocol
        .as_deref()
        .map(ShareProtocol::parse)
        .transpose()?;
    let items = shares::list(&state.db, protocol).await?;
    Ok(Json(ShareList {
        items: items.into_iter().map(ShareView::from).collect(),
        services: share_services(&state),
    }))
}

/// `POST /api/v1/shares`
#[utoipa::path(
    post,
    path = "/api/v1/shares",
    tag = "shares",
    request_body = CreateShareRequest,
    responses(
        (status = 201, description = "共享已创建", body = ShareView),
        (status = 400, description = "输入不合法", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "缺少 ShareConfig 权限", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn create_share(
    auth: AuthUser,
    State(state): State<AppState>,
    payload: Result<Json<CreateShareRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<ShareView>), ApiError> {
    auth.require(Permission::ShareConfig)?;
    let Json(payload) =
        payload.map_err(|rejection| ApiError::validation("请求体不合法", rejection.body_text()))?;

    let share = shares::create(
        &state.db,
        NewShare {
            name: payload.name,
            protocol: ShareProtocol::parse(&payload.protocol)?,
            pool_id: parse_pool(&payload.pool_id)?,
            path: payload.path,
            read_only: payload.read_only,
            enabled: payload.enabled,
            comment: payload.comment,
            nfs_clients: payload.nfs_clients.unwrap_or_default(),
        },
    )
    .await?;

    audit_share(&state, &auth, "share.create", &share, AuditOutcome::Success).await;
    match share.protocol {
        ShareProtocol::Smb => crate::smb::apply_or_warn(&state, "share.create").await,
        ShareProtocol::Nfs => crate::nfs::apply_or_warn(&state, "share.create").await,
        ShareProtocol::Webdav | ShareProtocol::Ftp => {}
    }
    Ok((StatusCode::CREATED, Json(share.into())))
}

/// `GET /api/v1/shares/{id}`
#[utoipa::path(
    get,
    path = "/api/v1/shares/{id}",
    tag = "shares",
    params(("id" = String, Path, description = "共享 id")),
    responses(
        (status = 200, description = "共享详情", body = ShareView),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "缺少 ShareConfig 权限", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "共享不存在", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn get_share(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<ShareView>, ApiError> {
    auth.require(Permission::ShareConfig)?;
    Ok(Json(shares::get(&state.db, &id).await?.into()))
}

/// `PATCH /api/v1/shares/{id}`
#[utoipa::path(
    patch,
    path = "/api/v1/shares/{id}",
    tag = "shares",
    params(("id" = String, Path, description = "共享 id")),
    request_body = UpdateShareRequest,
    responses(
        (status = 200, description = "共享已更新", body = ShareView),
        (status = 400, description = "输入不合法", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "缺少 ShareConfig 权限", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "共享不存在", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn update_share(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
    payload: Result<Json<UpdateShareRequest>, JsonRejection>,
) -> Result<Json<ShareView>, ApiError> {
    auth.require(Permission::ShareConfig)?;
    let Json(payload) =
        payload.map_err(|rejection| ApiError::validation("请求体不合法", rejection.body_text()))?;
    let updated = shares::update(
        &state.db,
        &id,
        SharePatch {
            name: payload.name,
            path: payload.path,
            read_only: payload.read_only,
            enabled: payload.enabled,
            comment: payload.comment,
            nfs_clients: payload.nfs_clients,
        },
    )
    .await?;
    audit_share(
        &state,
        &auth,
        "share.update",
        &updated,
        AuditOutcome::Success,
    )
    .await;
    match updated.protocol {
        ShareProtocol::Smb => crate::smb::apply_or_warn(&state, "share.update").await,
        ShareProtocol::Nfs => crate::nfs::apply_or_warn(&state, "share.update").await,
        ShareProtocol::Webdav | ShareProtocol::Ftp => {}
    }
    Ok(Json(updated.into()))
}

/// `DELETE /api/v1/shares/{id}`
#[utoipa::path(
    delete,
    path = "/api/v1/shares/{id}",
    tag = "shares",
    params(("id" = String, Path, description = "共享 id")),
    responses(
        (status = 204, description = "共享已删除"),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "缺少 ShareConfig 权限", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "共享不存在", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn delete_share(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    auth.require(Permission::ShareConfig)?;
    let share = shares::get(&state.db, &id).await?;
    shares::delete(&state.db, &id).await?;
    audit_share(&state, &auth, "share.delete", &share, AuditOutcome::Success).await;
    match share.protocol {
        ShareProtocol::Smb => crate::smb::apply_or_warn(&state, "share.delete").await,
        ShareProtocol::Nfs => crate::nfs::apply_or_warn(&state, "share.delete").await,
        ShareProtocol::Webdav | ShareProtocol::Ftp => {}
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn audit_share(
    state: &AppState,
    auth: &AuthUser,
    action: &str,
    share: &ShareRecord,
    outcome: AuditOutcome,
) {
    state
        .audit
        .record_lossy(
            &AuditEvent::new(AuditSource::Core, auth.actor(), action)
                .with_target(&share.name)
                .with_outcome(outcome)
                .with_detail(serde_json::json!({
                    "share_id": share.id,
                    "protocol": share.protocol.as_str(),
                    "pool_id": share.pool_id.to_string(),
                    "path": share.path,
                })),
        )
        .await;
}
