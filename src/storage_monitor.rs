//! 存储池成员盘离线检测：自动卸载失联的池，写入主页告警。
//!
//! 监控只调用 Helper 的只读设备列表与内部自动卸载 RPC；池状态与告警写入 SQLite。
//! Helper 不可达时直接跳过本轮，不把“查不到设备”误判成磁盘全部离线。

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use ovonas_common::audit::{Actor, AuditEvent, AuditOutcome, AuditSource};
use ovonas_common::rpc::{
    Request, RpcRequest, RpcResult, StorageAutoMountParams, StorageAutoUnmountParams,
    StorageDeviceId, StorageFilesystem, StorageListDevicesParams,
};
use ovonas_storage::filesystem::FilesystemKind;
use ovonas_storage::pool::PoolStatus;
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

use crate::app::AppState;

/// 检测周期（秒）。
const CHECK_INTERVAL: Duration = Duration::from_secs(5);

/// 启动后台监控循环：先尝试自动挂载上次在线且成员齐全的池，再进入周期检测。
pub fn spawn(state: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if let Err(error) = auto_mount_startup(&state).await {
            tracing::warn!(%error, "启动时自动挂载存储池失败");
        }
        let mut interval = tokio::time::interval(CHECK_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            if let Err(error) = check_once(&state).await {
                tracing::warn!(%error, "存储池离线检测失败");
            }
        }
    })
}

async fn list_device_presence(state: &AppState) -> Result<HashSet<String>, String> {
    let response = state
        .helper
        .call(&Request::new(RpcRequest::StorageListDevices(
            StorageListDevicesParams {
                include_smart: Some(false),
            },
        )))
        .await
        .map_err(|error| format!("Helper 设备列表失败：{error}"))?;
    match response {
        RpcResult::StorageDevices(list) => {
            let mut present = HashSet::new();
            for device in list.items {
                present.insert(device.id);
                if let Some(stable_id) = device.stable_id {
                    present.insert(stable_id);
                }
            }
            Ok(present)
        }
        RpcResult::Denied(problem) => Err(format!("Helper 拒绝设备列表：{}", problem.message)),
        other => Err(format!("Helper 返回了意外的设备列表结果：{other:?}")),
    }
}

/// Core 启动时自动挂载：仅处理上次处于 `online`、所有成员盘当前都在线的池。
/// 不自动挂载用户主动卸载（unmounted）、成员缺失或缺失恢复后的池。
async fn auto_mount_startup(state: &AppState) -> Result<(), String> {
    let pools = state
        .storage
        .list()
        .await
        .map_err(|error| format!("读取存储池列表失败：{error}"))?;
    if pools.is_empty() {
        return Ok(());
    }
    let present = list_device_presence(state).await?;
    for pool in pools {
        if pool.status != PoolStatus::Online {
            continue;
        }
        if !pool
            .members
            .iter()
            .all(|member| present.contains(&member.stable_id))
        {
            // 成员缺失由周期检测标记离线并告警，不在此冒险挂载。
            continue;
        }
        let devices: Vec<StorageDeviceId> = pool
            .members
            .iter()
            .filter_map(|member| StorageDeviceId::from_path(&member.stable_id))
            .collect();
        if devices.len() != pool.members.len() {
            tracing::warn!(pool = %pool.name, "存储池成员标识非法，跳过自动挂载");
            continue;
        }
        let filesystem = match pool.filesystem {
            FilesystemKind::Ext4 => StorageFilesystem::Ext4,
            FilesystemKind::Btrfs => StorageFilesystem::Btrfs,
        };
        let params = StorageAutoMountParams {
            pool_id: pool.id.to_string(),
            pool_name: pool.name.clone(),
            filesystem,
            fs_uuid: pool.fs_uuid.clone(),
            mount_path: pool.mount_path.clone(),
            devices,
        };
        let response = state
            .helper
            .call(&Request::new(RpcRequest::StorageAutoMount(params)))
            .await;
        let (ok, error) = match response {
            Ok(RpcResult::StorageOperation(_)) => (true, None),
            Ok(RpcResult::Denied(problem)) => (false, Some(problem.message)),
            Ok(other) => (false, Some(format!("意外的自动挂载响应：{other:?}"))),
            Err(error) => (false, Some(error.to_string())),
        };
        let audit = AuditEvent::new(
            AuditSource::Core,
            Actor::system(),
            "storage.pool.auto_mount",
        )
        .with_target(pool.id.to_string())
        .with_outcome(if ok {
            AuditOutcome::Success
        } else {
            AuditOutcome::Failure
        })
        .with_detail(json!({
            "pool": pool.name,
            "mount_path": pool.mount_path,
            "error": error,
        }));
        state.audit.record_lossy(&audit).await;
        if ok {
            tracing::info!(pool = %pool.name, mount_path = %pool.mount_path, "存储池启动自动挂载成功");
        } else {
            tracing::warn!(pool = %pool.name, error = ?error, "存储池启动自动挂载失败");
        }
    }
    Ok(())
}

fn display_device(stable_id: &str) -> String {
    stable_id
        .rsplit('/')
        .next()
        .filter(|value| !value.is_empty())
        .unwrap_or(stable_id)
        .to_owned()
}

/// 执行一轮检测。公开给测试与排查使用。
pub async fn check_once(state: &AppState) -> Result<(), String> {
    let request = Request::new(RpcRequest::StorageListDevices(StorageListDevicesParams {
        include_smart: Some(false),
    }));
    let response = state
        .helper
        .call(&request)
        .await
        .map_err(|error| format!("Helper 设备列表失败：{error}"))?;
    let devices = match response {
        RpcResult::StorageDevices(list) => list.items,
        RpcResult::Denied(problem) => {
            return Err(format!("Helper 拒绝设备列表：{}", problem.message));
        }
        other => return Err(format!("Helper 返回了意外的设备列表结果：{other:?}")),
    };
    let mut present = HashSet::new();
    let mut mounted_devices = HashSet::new();
    for device in devices {
        let is_mounted = device.mounted;
        present.insert(device.id.clone());
        if let Some(stable_id) = &device.stable_id {
            present.insert(stable_id.clone());
        }
        if is_mounted {
            mounted_devices.insert(device.id);
            if let Some(stable_id) = device.stable_id {
                mounted_devices.insert(stable_id);
            }
        }
    }

    let pools = state
        .storage
        .list()
        .await
        .map_err(|error| format!("读取存储池列表失败：{error}"))?;
    let pool_ids: HashSet<String> = pools.iter().map(|pool| pool.id.to_string()).collect();

    // 读取现有告警；先清理已不存在的池（正常情况下 FK 级联已删除）。
    let alert_rows = sqlx::query("SELECT id, pool_id, device FROM storage_alerts")
        .fetch_all(&state.db)
        .await
        .map_err(|error| format!("读取告警失败：{error}"))?;
    let mut alerts_by_pool: HashMap<String, HashMap<String, String>> = HashMap::new();
    for row in alert_rows {
        let id: String = row.try_get("id").map_err(|error| error.to_string())?;
        let pool_id: String = row.try_get("pool_id").map_err(|error| error.to_string())?;
        let device: String = row.try_get("device").map_err(|error| error.to_string())?;
        if !pool_ids.contains(&pool_id) {
            let _ = sqlx::query("DELETE FROM storage_alerts WHERE id = ?1")
                .bind(&id)
                .execute(&state.db)
                .await;
            continue;
        }
        alerts_by_pool
            .entry(pool_id)
            .or_default()
            .insert(device, id);
    }

    for pool in pools {
        let pool_id = pool.id.to_string();
        let missing_members: Vec<_> = pool
            .members
            .iter()
            .filter(|member| !present.contains(&member.stable_id))
            .collect();
        let missing_ids: HashSet<&str> = missing_members
            .iter()
            .map(|member| member.stable_id.as_str())
            .collect();

        // 已恢复在线的成员：删除对应告警记录，下次掉线可重新告警。
        let existing_alerts = alerts_by_pool.remove(&pool_id).unwrap_or_default();
        for (device, alert_id) in &existing_alerts {
            if !missing_ids.contains(device.as_str()) {
                let _ = sqlx::query("DELETE FROM storage_alerts WHERE id = ?1")
                    .bind(alert_id)
                    .execute(&state.db)
                    .await;
            }
        }

        if missing_members.is_empty() {
            if pool.status == PoolStatus::Missing {
                if let Err(error) = state
                    .storage
                    .update_status(pool.id, PoolStatus::Unmounted)
                    .await
                {
                    tracing::warn!(pool = %pool.name, %error, "恢复存储池状态失败");
                } else {
                    tracing::info!(pool = %pool.name, "存储池成员已恢复在线，状态改为未挂载");
                }
            } else if matches!(pool.status, PoolStatus::Online | PoolStatus::Degraded) {
                // 成员都存在但没有任何成员处于挂载状态：可能是重启后未自动挂载，
                // 或外部执行了卸载。纠正陈旧状态，避免后续在线操作在 Helper 处才失败。
                let mounted = pool
                    .members
                    .iter()
                    .any(|member| mounted_devices.contains(&member.stable_id));
                if !mounted {
                    if let Err(error) = state
                        .storage
                        .update_status(pool.id, PoolStatus::Unmounted)
                        .await
                    {
                        tracing::warn!(pool = %pool.name, %error, "更新存储池未挂载状态失败");
                    } else {
                        state
                            .audit
                            .record_lossy(
                                &AuditEvent::new(
                                    AuditSource::Core,
                                    Actor::system(),
                                    "storage.pool.reconcile_unmounted",
                                )
                                .with_target(pool_id.clone())
                                .with_outcome(AuditOutcome::Success)
                                .with_detail(json!({
                                    "pool": pool.name,
                                    "reason": "mount_missing",
                                })),
                            )
                            .await;
                        tracing::info!(pool = %pool.name, "存储池当前未挂载，状态已校正为 unmounted");
                    }
                }
            }
            continue;
        }

        // 任一成员离线：尝试自动卸载（挂载点已不存在时 Helper 幂等跳过）。
        let should_unmount = matches!(pool.status, PoolStatus::Online | PoolStatus::Degraded);
        let mut unmount_ok = true;
        let mut unmount_error: Option<String> = None;
        if should_unmount {
            let auto_params = StorageAutoUnmountParams {
                pool_id: pool_id.clone(),
                pool_name: pool.name.clone(),
                filesystem: pool.filesystem.as_str().to_owned(),
                fs_uuid: pool.fs_uuid.clone(),
                mount_path: pool.mount_path.clone(),
            };
            let auto_response = state
                .helper
                .call(&Request::new(RpcRequest::StorageAutoUnmount(auto_params)))
                .await;
            match auto_response {
                Ok(RpcResult::StorageOperation(_)) => {}
                Ok(RpcResult::Denied(problem)) => {
                    unmount_ok = false;
                    unmount_error = Some(problem.message);
                }
                Ok(other) => {
                    unmount_ok = false;
                    unmount_error = Some(format!("意外的自动卸载响应：{other:?}"));
                }
                Err(error) => {
                    unmount_ok = false;
                    unmount_error = Some(error.to_string());
                }
            }
        }

        if pool.status != PoolStatus::Missing {
            if let Err(error) = state
                .storage
                .update_status(pool.id, PoolStatus::Missing)
                .await
            {
                tracing::warn!(pool = %pool.name, %error, "写入离线状态失败");
            }
            let audit = AuditEvent::new(AuditSource::Core, Actor::system(), "storage.pool.auto_unmount")
                .with_target(pool_id.clone())
                .with_outcome(if unmount_ok {
                    AuditOutcome::Success
                } else {
                    AuditOutcome::Failure
                })
                .with_detail(json!({
                    "pool": pool.name,
                    "missing_devices": missing_members.iter().map(|m| m.stable_id.clone()).collect::<Vec<_>>(),
                    "unmounted": should_unmount,
                    "error": unmount_error,
                }));
            state.audit.record_lossy(&audit).await;
            tracing::warn!(
                pool = %pool.name,
                missing = ?missing_members.iter().map(|m| m.stable_id.clone()).collect::<Vec<_>>(),
                unmount_ok,
                error = ?unmount_error,
                "存储池成员离线，已标记离线状态"
            );
        }

        for member in &missing_members {
            if existing_alerts.contains_key(&member.stable_id) {
                continue;
            }
            let display = display_device(&member.stable_id);
            let message = format!(
                "硬盘 {display} 已离线，为保证数据安全，{} 存储池已自动卸载",
                pool.name
            );
            let id = Uuid::new_v4().to_string();
            if let Err(error) = sqlx::query(
                "INSERT INTO storage_alerts (id, pool_id, device, message, created_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )
            .bind(&id)
            .bind(&pool_id)
            .bind(&member.stable_id)
            .bind(&message)
            .bind(chrono::Utc::now().to_rfc3339())
            .execute(&state.db)
            .await
            {
                tracing::warn!(%error, pool = %pool.name, "写入存储池离线告警失败");
            }
        }
    }

    Ok(())
}
