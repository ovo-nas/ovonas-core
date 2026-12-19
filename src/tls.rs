//! Core 管理面 TLS：与 WebDAV/FTPS 共用 `[server.tls]` 证书配置。
//!
//! 非回环监听必须启用 TLS；证书缺失或不合法时拒绝启动，避免明文管理面。

use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ovonas_common::config::TlsConfig;
use tokio_rustls::TlsAcceptor;

/// 从配置加载证书/私钥并构造 TLS acceptor。
#[allow(deprecated)]
pub fn build_acceptor(tls: &TlsConfig) -> Result<TlsAcceptor, String> {
    let cert_path: &Path = tls
        .certificate
        .as_deref()
        .ok_or_else(|| "缺少 server.tls.certificate".to_owned())?;
    let key_path: &Path = tls
        .private_key
        .as_deref()
        .ok_or_else(|| "缺少 server.tls.private_key".to_owned())?;

    let mut cert_reader = BufReader::new(
        File::open(cert_path)
            .map_err(|error| format!("无法打开证书 {}：{error}", cert_path.display()))?,
    );
    let certs = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("证书 PEM 解析失败：{error}"))?;
    if certs.is_empty() {
        return Err(format!("证书 {} 中没有有效证书", cert_path.display()));
    }

    let mut key_reader = BufReader::new(
        File::open(key_path)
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
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// axum `Listener` 适配器：接受 TCP 后执行 TLS 握手。
pub struct TlsListener {
    tcp: tokio::net::TcpListener,
    acceptor: TlsAcceptor,
}

impl std::fmt::Debug for TlsListener {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TlsListener")
            .field("tcp", &self.tcp)
            .finish_non_exhaustive()
    }
}

impl TlsListener {
    #[must_use]
    pub fn new(tcp: tokio::net::TcpListener, acceptor: TlsAcceptor) -> Self {
        Self { tcp, acceptor }
    }
}

impl axum::serve::Listener for TlsListener {
    type Io = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;
    type Addr = std::net::SocketAddr;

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
                            tracing::debug!(%error, "管理面 TLS 握手失败");
                        }
                        Err(_) => tracing::debug!("管理面 TLS 握手超时"),
                    }
                }
                Err(error) => {
                    tracing::warn!(%error, "接受 TCP 连接失败");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.tcp.local_addr()
    }
}
