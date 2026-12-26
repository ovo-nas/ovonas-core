//! 本地 DNS-over-HTTPS 代理（仅在网络配置选择 DoH 时启动）。
//!
//! systemd-resolved 原生不支持 DoH，因此 Helper 会把 resolved 的上游 DNS 指向
//! `127.0.0.1:5353`；本模块监听该回环地址的 UDP/TCP DNS 请求，转发到固定
//! DoH 提供方（Cloudflare / Google / Quad9），避免任意 URL 带来的 SSRF 风险。
//! Core 定期读取 Helper 写入的 `/etc/ovonas/network.json`，配置变化时热切换。

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use ovonas_common::rpc::NetworkConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const DNS_LISTEN: &str = "127.0.0.1:5353";
const STATE_FILE: &str = "/etc/ovonas/network.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DoHProvider {
    pub name: &'static str,
    pub host: &'static str,
    pub bootstrap: &'static str,
    pub url: &'static str,
}

/// 解析提供方名称；未知值返回 `None`（fail-closed）。
#[must_use]
pub fn provider(name: &str) -> Option<DoHProvider> {
    match name.trim().to_ascii_lowercase().as_str() {
        "cloudflare" => Some(DoHProvider {
            name: "cloudflare",
            host: "cloudflare-dns.com",
            bootstrap: "1.1.1.1",
            url: "https://cloudflare-dns.com/dns-query",
        }),
        "google" => Some(DoHProvider {
            name: "google",
            host: "dns.google",
            bootstrap: "8.8.8.8",
            url: "https://dns.google/dns-query",
        }),
        "quad9" => Some(DoHProvider {
            name: "quad9",
            host: "dns.quad9.net",
            bootstrap: "9.9.9.9",
            url: "https://dns.quad9.net/dns-query",
        }),
        _ => None,
    }
}

/// 从配置 JSON 中提取 DoH 提供方（纯函数，便于测试）。
#[must_use]
pub fn desired_from_state(text: &str) -> Option<DoHProvider> {
    let config: NetworkConfig = serde_json::from_str(text).ok()?;
    if config.dns.encryption != "doh" {
        return None;
    }
    provider(&config.dns.doh_provider)
}

fn desired_provider() -> Option<DoHProvider> {
    let text = std::fs::read_to_string(STATE_FILE).ok()?;
    desired_from_state(&text)
}

/// 启动配置轮询任务；在 Core 整个生命周期内运行。
pub fn spawn() {
    tokio::spawn(async move {
        let mut current: Option<(String, tokio::task::JoinHandle<()>)> = None;
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        loop {
            ticker.tick().await;
            let desired = desired_provider();
            let desired_name = desired.map(|item| item.name.to_owned());
            let active = current.as_ref().is_some_and(|(name, handle)| {
                Some(name.as_str()) == desired_name.as_deref() && !handle.is_finished()
            });
            if active {
                continue;
            }
            if let Some((_, handle)) = current.take() {
                handle.abort();
            }
            if let Some(provider) = desired {
                tracing::info!(
                    provider = provider.name,
                    listen = DNS_LISTEN,
                    "启动本地 DoH DNS 代理"
                );
                current = Some((provider.name.to_owned(), tokio::spawn(serve(provider))));
            }
        }
    });
}

async fn serve(provider: DoHProvider) {
    let client = match build_client(provider) {
        Ok(client) => client,
        Err(error) => {
            tracing::error!(provider = provider.name, %error, "DoH HTTP 客户端初始化失败");
            return;
        }
    };
    let udp = match UdpSocket::bind(DNS_LISTEN).await {
        Ok(socket) => Arc::new(socket),
        Err(error) => {
            tracing::error!(listen = DNS_LISTEN, %error, "DoH UDP 监听失败");
            return;
        }
    };
    let tcp = match TcpListener::bind(DNS_LISTEN).await {
        Ok(listener) => listener,
        Err(error) => {
            tracing::error!(listen = DNS_LISTEN, %error, "DoH TCP 监听失败");
            return;
        }
    };

    // 直接在同一 future 中驱动两个监听循环：poller abort 本任务时，UDP/TCP
    // socket 会一并释放，不会遗留仍在监听的子任务。
    tokio::select! {
        () = udp_loop(udp, client.clone(), provider.url.to_owned()) => {}
        () = tcp_loop(tcp, client, provider.url.to_owned()) => {}
    }
    tracing::warn!(provider = provider.name, "DoH DNS 代理退出");
}

fn build_client(provider: DoHProvider) -> Result<reqwest::Client, String> {
    let ip: IpAddr = provider
        .bootstrap
        .parse()
        .map_err(|_| "DoH bootstrap IP 不合法".to_owned())?;
    reqwest::Client::builder()
        .resolve(provider.host, SocketAddr::new(ip, 443))
        .https_only(true)
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|error| error.to_string())
}

async fn udp_loop(socket: Arc<UdpSocket>, client: reqwest::Client, url: String) {
    let mut buffer = vec![0u8; 4096];
    loop {
        let (len, peer) = match socket.recv_from(&mut buffer).await {
            Ok(value) => value,
            Err(error) => {
                tracing::warn!(%error, "DoH UDP 接收失败");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        if !(12..=4096).contains(&len) {
            continue;
        }
        let query = buffer[..len].to_vec();
        let socket = socket.clone();
        let client = client.clone();
        let url = url.clone();
        tokio::spawn(async move {
            match forward(&client, &url, &query).await {
                Ok(response) => {
                    let _ = socket.send_to(&response, peer).await;
                }
                Err(error) => {
                    tracing::debug!(%error, "DoH 查询失败");
                    if let Some(failure) = servfail(&query) {
                        let _ = socket.send_to(&failure, peer).await;
                    }
                }
            }
        });
    }
}

async fn tcp_loop(listener: TcpListener, client: reqwest::Client, url: String) {
    loop {
        match listener.accept().await {
            Ok((stream, _peer)) => {
                let client = client.clone();
                let url = url.clone();
                tokio::spawn(async move {
                    if let Err(error) = handle_tcp(stream, client, url).await {
                        tracing::debug!(%error, "DoH TCP 连接处理失败");
                    }
                });
            }
            Err(error) => {
                tracing::warn!(%error, "DoH TCP accept 失败");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn handle_tcp(
    mut stream: TcpStream,
    client: reqwest::Client,
    url: String,
) -> Result<(), std::io::Error> {
    let mut length = [0u8; 2];
    stream.read_exact(&mut length).await?;
    let len = usize::from(u16::from_be_bytes(length));
    if !(12..=4096).contains(&len) {
        return Ok(());
    }
    let mut query = vec![0u8; len];
    stream.read_exact(&mut query).await?;
    let response = match forward(&client, &url, &query).await {
        Ok(response) => response,
        Err(_) => match servfail(&query) {
            Some(response) => response,
            None => return Ok(()),
        },
    };
    if response.len() > usize::from(u16::MAX) {
        return Ok(());
    }
    stream
        .write_all(&(response.len() as u16).to_be_bytes())
        .await?;
    stream.write_all(&response).await?;
    stream.flush().await
}

async fn forward(client: &reqwest::Client, url: &str, query: &[u8]) -> Result<Vec<u8>, String> {
    let response = client
        .post(url)
        .header("content-type", "application/dns-message")
        .header("accept", "application/dns-message")
        .body(query.to_vec())
        .send()
        .await
        .map_err(|error| error.to_string())?;
    if !response.status().is_success() {
        return Err(format!("DoH HTTP 状态 {}", response.status()));
    }
    let bytes = response.bytes().await.map_err(|error| error.to_string())?;
    if bytes.len() < 12 || bytes.len() > usize::from(u16::MAX) {
        return Err("DoH 响应长度不合法".to_owned());
    }
    Ok(bytes.to_vec())
}

/// 最小 SERVFAIL 响应：保留查询 ID 与问题区（Question），设置 QR/RCODE=2，
/// 丢弃其余记录；resolved 等客户端要求响应至少包含原问题区，否则判定为非法回复。
fn servfail(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([query[4], query[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut offset = 12usize;
    for _ in 0..qdcount {
        loop {
            let len = *query.get(offset)?;
            offset += 1;
            if len == 0 {
                break;
            }
            if len & 0xc0 == 0xc0 {
                offset += 1;
                break;
            }
            offset = offset.checked_add(usize::from(len))?;
            if offset > query.len() {
                return None;
            }
        }
        offset = offset.checked_add(4)?;
        if offset > query.len() {
            return None;
        }
    }
    let mut out = query[..offset].to_vec();
    out[2] |= 0x80; // QR
    out[3] = (out[3] & 0xf0) | 0x02; // RCODE = SERVFAIL
    out[4..12].copy_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    // 多问题查询极少见；上面只保留第一个问题区，因此 QDCOUNT 固定为 1。
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_whitelist() {
        assert_eq!(
            provider("cloudflare").map(|p| p.host),
            Some("cloudflare-dns.com")
        );
        assert_eq!(provider("Google").map(|p| p.host), Some("dns.google"));
        assert_eq!(provider("quad9").map(|p| p.host), Some("dns.quad9.net"));
        assert!(provider("https://evil.example/dns-query").is_none());
    }

    #[test]
    fn desired_from_state_requires_valid_provider() {
        let text = r#"{
          "interfaces": [],
          "gateways": [],
          "dns": {
            "mode": "manual",
            "servers": [],
            "search_domains": [],
            "encryption": "doh",
            "tls_hostname": "",
            "doh_provider": "cloudflare"
          },
          "performance_mode": "balanced"
        }"#;
        assert_eq!(desired_from_state(text).map(|p| p.name), Some("cloudflare"));
        let invalid = text.replace("cloudflare", "evil");
        assert!(desired_from_state(&invalid).is_none());
        let none = text.replace("\"doh\"", "\"none\"");
        assert!(desired_from_state(&none).is_none());
    }

    #[test]
    fn servfail_preserves_id_and_question() {
        let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(&[
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
        ]);
        query.extend_from_slice(&[0, 1, 0, 1]);
        let response = servfail(&query).expect("servfail");
        assert_eq!(&response[..2], &[0x12, 0x34]);
        assert_eq!(response[2] & 0x80, 0x80);
        assert_eq!(response[3] & 0x0f, 0x02);
        assert_eq!(&response[4..12], &[0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&response[12..], &query[12..]);
        assert!(servfail(&[0; 5]).is_none());
        assert!(servfail(&[0; 12]).is_none());
    }

    #[tokio::test]
    async fn forward_posts_dns_message_to_mock_server() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buffer = vec![0u8; 2048];
            let mut total = 0usize;
            loop {
                let n = stream.read(&mut buffer[total..]).await.expect("read");
                if n == 0 {
                    break;
                }
                total += n;
                if let Some(pos) = buffer[..total].windows(4).position(|w| w == b"\r\n\r\n") {
                    let header = String::from_utf8_lossy(&buffer[..pos]).to_ascii_lowercase();
                    assert!(header.contains("content-type: application/dns-message"));
                    let body_start = pos + 4;
                    if let Some(line) = header
                        .lines()
                        .find(|line| line.starts_with("content-length:"))
                        .and_then(|line| line.split_once(':').map(|(_, v)| v.trim()))
                        .and_then(|v| v.parse::<usize>().ok())
                    {
                        if total >= body_start + line {
                            break;
                        }
                    }
                }
            }
            let body = [0u8; 12];
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            let _ = stream.shutdown().await;
        });
        let client = reqwest::Client::builder().build().expect("client");
        let query = [0x12, 0x34, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];
        let response = forward(&client, &format!("http://{addr}/dns-query"), &query)
            .await
            .expect("forward");
        assert_eq!(response.len(), 12);
        server.await.expect("server");
    }
}
