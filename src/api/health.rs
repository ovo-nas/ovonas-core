//! `GET /api/v1/health`（以及别名 `GET /api/health`）。
//!
//! 健康检查**不要求认证**：负载均衡 / systemd 探针需要能访问。
//! 因此这里只暴露版本号与"Helper 是否可达"，不返回主机名、路径等内部信息。

use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::State;
use ovonas_common::rpc::{PingParams, Request, RpcRequest, RpcResult};

use crate::api::dto::{HealthResponse, HelperHealth};
use crate::app::AppState;

/// Helper 探测的超时上限：健康检查不能把请求挂满配置里的 10 秒。
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// `GET /api/v1/health`
#[utoipa::path(
    get,
    path = "/api/v1/health",
    tag = "system",
    responses(
        (status = 200, description = "Core 与 Helper 的健康状态；status 为 ok 或 degraded", body = HealthResponse),
    )
)]
pub async fn health(State(state): State<AppState>) -> Json<HealthResponse> {
    let request = Request::new(RpcRequest::Ping(PingParams {
        echo: Some("health".to_owned()),
    }));

    let started = Instant::now();
    let probe = tokio::time::timeout(PROBE_TIMEOUT, state.helper.call(&request)).await;
    let latency_ms = u64::try_from(started.elapsed().as_millis()).ok();

    let helper = match probe {
        Ok(Ok(RpcResult::Pong(_))) => HelperHealth {
            reachable: true,
            latency_ms,
            error: None,
        },
        Ok(Ok(other)) => HelperHealth {
            reachable: false,
            latency_ms,
            error: Some(format!(
                "Helper 返回了意外载荷：{}",
                crate::api::rpc_result_kind(&other)
            )),
        },
        Ok(Err(error)) => HelperHealth {
            reachable: false,
            latency_ms,
            error: Some(error.to_string()),
        },
        Err(_) => HelperHealth {
            reachable: false,
            latency_ms,
            error: Some(format!("Helper 探测超时（{} 秒）", PROBE_TIMEOUT.as_secs())),
        },
    };

    let uptime_secs = (chrono::Utc::now() - state.started_at)
        .num_seconds()
        .max(0)
        .unsigned_abs();

    Json(HealthResponse {
        status: if helper.reachable { "ok" } else { "degraded" }.to_owned(),
        version: ovonas_common::VERSION.to_owned(),
        uptime_secs,
        helper,
    })
}
