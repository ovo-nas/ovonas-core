//! Core 启动后为用户态 Podman 的自动启动容器触发一次 `runtime_autostart`。
//!
//! 只在用户显式开启「开机自动启动托管容器」且服务未停用时启动带
//! `ovonas.autostart=true` 标签的容器；失败只记录日志，不阻塞 Core 启动。

use std::time::Duration;

use ovonas_common::rpc::{
    AutostartOutcome, Request, RpcRequest, RpcResult, RuntimeAutostartParams,
};
use sqlx::Row as _;

use crate::app::AppState;

const STARTUP_DELAY: Duration = Duration::from_secs(2);
const RPC_TIMEOUT: Duration = Duration::from_secs(90);

pub fn spawn(state: AppState) {
    tokio::spawn(async move {
        tokio::time::sleep(STARTUP_DELAY).await;
        let rows = match sqlx::query("SELECT id FROM users WHERE disabled = 0")
            .fetch_all(&state.db)
            .await
        {
            Ok(rows) => rows,
            Err(error) => {
                tracing::warn!(%error, "读取用户列表用于容器自动启动失败");
                return;
            }
        };
        for row in rows {
            let Ok(user_id) = row.try_get::<i64, _>("id") else {
                continue;
            };
            let request = Request::new(RpcRequest::RuntimeAutostart(RuntimeAutostartParams {
                user_id,
            }));
            match state.helper.call_with_timeout(&request, RPC_TIMEOUT).await {
                Ok(RpcResult::RuntimeAutostart(AutostartOutcome { started })) if started > 0 => {
                    tracing::info!(user_id, started, "已自动启动用户态托管容器");
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::debug!(user_id, %error, "用户态容器自动启动跳过/失败");
                }
            }
        }
    });
}
