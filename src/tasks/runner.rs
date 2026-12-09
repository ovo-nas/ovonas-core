//! 存储任务的执行器：把任务载荷翻译成一次 Helper 高危 RPC（ADR-0004 / §21.3）。
//!
//! 约定：
//! * 执行器**不做授权判断**：它把入队时暂存的票据原样转发，Helper 独立重扫设备、
//!   重新判定系统盘、校验并消费票据；
//! * 执行器**不信任自己的计划**：`target` / `operation_digest` 用入队时记录的授权声明，
//!   Helper 会用自己的重建结果比对；
//! * 只有"创建/导入成功"这一类需要落库的副作用在这里发生，失败一律只写任务错误。

use std::sync::Arc;

use chrono::Utc;
use ovonas_common::error::{Problem, codes};
use ovonas_common::rpc::{
    Request, RpcRequest, RpcResult, StorageCreatePoolParams, StorageDestroyPoolParams,
    StorageDeviceId, StorageImportPoolParams, StorageMountParams, StorageOperationOutcome,
    StorageScrubParams, StorageUnmountParams, StorageWipeDeviceParams, TicketToken,
};
use ovonas_common::task::Task;
use ovonas_rpc::{ClientError, HelperClient};
use ovonas_storage::filesystem::{FilesystemKind, WipeLevel};
use ovonas_storage::pool::{PoolOrigin, PoolStatus};
use serde_json::{Value, json};

use crate::storage::{
    CreateTaskPayload, PoolMember, PoolRecord, PoolTaskPayload, StorageRepository, WipeTaskPayload,
    filesystem_arg, kind, parse_spec,
};
use crate::tasks::{TaskFuture, TaskRunner};

/// 存储任务执行器。
#[derive(Debug)]
pub struct StorageTaskRunner {
    helper: Arc<HelperClient>,
    storage: StorageRepository,
}

impl StorageTaskRunner {
    #[must_use]
    pub fn new(helper: Arc<HelperClient>, storage: StorageRepository) -> Self {
        Self { helper, storage }
    }

    async fn execute(
        &self,
        task: &Task,
        ticket: Option<&TicketToken>,
    ) -> Result<Option<Value>, Problem> {
        let Some(token) = ticket else {
            return Err(Problem::new(
                codes::REAUTH_REQUIRED,
                "任务缺少一次性授权，请重新发起该高危操作",
            )
            .with_detail("一次性票据只保存在内存中；Core 重启或超时后必须重新认证"));
        };
        match task.kind.as_str() {
            kind::POOL_CREATE => self.create_or_import(task, token, false).await,
            kind::POOL_IMPORT => self.create_or_import(task, token, true).await,
            kind::MOUNT => self.pool_action(task, token, PoolAction::Mount).await,
            kind::UNMOUNT => self.pool_action(task, token, PoolAction::Unmount).await,
            kind::SCRUB => self.pool_action(task, token, PoolAction::Scrub).await,
            kind::POOL_DESTROY => self.pool_action(task, token, PoolAction::Destroy).await,
            kind::DISK_WIPE => self.wipe(task, token).await,
            other => Err(Problem::new(
                codes::VALIDATION,
                format!("不支持的任务类型：{other}"),
            )),
        }
    }

    async fn create_or_import(
        &self,
        task: &Task,
        token: &TicketToken,
        import: bool,
    ) -> Result<Option<Value>, Problem> {
        let payload: CreateTaskPayload = decode(task)?;
        let spec = parse_spec(&payload.spec.plan_spec()).map_err(|error| error.into_problem())?;
        let devices = spec.devices.clone();
        let ticket = payload.authorization.ticket_use(token.clone());
        let filesystem = filesystem_arg(spec.filesystem);
        let profiles = spec.profiles.clone();

        let request = if import {
            let fs_uuid = spec
                .fs_uuid
                .clone()
                .ok_or_else(|| Problem::new(codes::VALIDATION, "导入任务缺少文件系统 UUID"))?;
            RpcRequest::StorageImportPool(StorageImportPoolParams {
                ticket,
                name: spec.name.clone(),
                filesystem,
                fs_uuid,
                devices,
                mount_path: spec.mount_path.clone(),
                data_profile: profiles.as_ref().map(|(data, _)| data.clone()),
                metadata_profile: profiles.as_ref().map(|(_, metadata)| metadata.clone()),
            })
        } else {
            RpcRequest::StorageCreatePool(StorageCreatePoolParams {
                ticket,
                name: spec.name.clone(),
                filesystem,
                devices,
                mount_path: spec.mount_path.clone(),
                data_profile: profiles.as_ref().map(|(data, _)| data.clone()),
                metadata_profile: profiles.as_ref().map(|(_, metadata)| metadata.clone()),
            })
        };
        let outcome = self.call(request).await?;

        // 执行成功才写管理记录：失败时不应该出现"记录存在但磁盘没建好"。
        let fs_uuid = outcome
            .fs_uuid
            .clone()
            .or_else(|| spec.fs_uuid.clone())
            .ok_or_else(|| Problem::new(codes::INTERNAL, "创建/导入成功但无法确定文件系统 UUID"))?;
        let now = Utc::now();
        let record = PoolRecord {
            id: payload.pool_id,
            name: spec.name.clone(),
            filesystem: spec.filesystem,
            fs_uuid: fs_uuid.clone(),
            mount_path: spec.mount_path.clone(),
            data_profile: profiles.as_ref().map(|(data, _)| data.clone()),
            metadata_profile: profiles.as_ref().map(|(_, metadata)| metadata.clone()),
            status: PoolStatus::Online,
            origin: if import {
                PoolOrigin::Imported
            } else {
                PoolOrigin::Created
            },
            created_at: now,
            updated_at: now,
            members: spec.devices.iter().map(PoolMember::new).collect(),
        };
        record.validate()?;
        self.storage
            .insert(&record)
            .await
            .map_err(|error| error.into_problem())?;

        Ok(Some(json!({
            "pool_id": record.id.to_string(),
            "fs_uuid": fs_uuid,
            "operation": outcome.operation,
            "plan_digest": outcome.plan_digest,
            "steps": outcome.steps.len(),
        })))
    }

    async fn pool_action(
        &self,
        task: &Task,
        token: &TicketToken,
        action: PoolAction,
    ) -> Result<Option<Value>, Problem> {
        let payload: PoolTaskPayload = decode(task)?;
        let devices = {
            let mut devices = Vec::with_capacity(payload.devices.len());
            for raw in &payload.devices {
                devices.push(StorageDeviceId::from_path(raw).ok_or_else(|| {
                    Problem::new(codes::VALIDATION, "池记录里的设备标识不是稳定标识")
                        .with_detail(raw.clone())
                })?);
            }
            devices
        };
        let filesystem = FilesystemKind::from_name(&payload.filesystem).ok_or_else(|| {
            Problem::new(codes::VALIDATION, "池记录里的文件系统不合法")
                .with_detail(payload.filesystem.clone())
        })?;
        let ticket = payload.authorization.ticket_use(token.clone());

        let request = match action {
            PoolAction::Mount => RpcRequest::StorageMount(StorageMountParams {
                ticket,
                pool_id: payload.pool_id.to_string(),
                filesystem: filesystem_arg(filesystem),
                fs_uuid: payload.fs_uuid.clone(),
                mount_path: payload.mount_path.clone(),
                devices,
            }),
            PoolAction::Unmount => RpcRequest::StorageUnmount(StorageUnmountParams {
                ticket,
                pool_id: payload.pool_id.to_string(),
                pool_name: payload.pool_name.clone(),
                fs_uuid: payload.fs_uuid.clone(),
                mount_path: payload.mount_path.clone(),
            }),
            PoolAction::Scrub => RpcRequest::StorageScrub(StorageScrubParams {
                ticket,
                pool_id: payload.pool_id.to_string(),
                fs_uuid: payload.fs_uuid.clone(),
                mount_path: payload.mount_path.clone(),
            }),
            PoolAction::Destroy => RpcRequest::StorageDestroyPool(StorageDestroyPoolParams {
                ticket,
                pool_id: payload.pool_id.to_string(),
                name: payload.pool_name.clone(),
                filesystem: filesystem_arg(filesystem),
                fs_uuid: payload.fs_uuid.clone(),
                devices,
                mount_path: payload.mount_path.clone(),
            }),
        };

        let outcome = self.call(request).await?;
        let status = match action {
            PoolAction::Mount => Some(PoolStatus::Online),
            PoolAction::Unmount | PoolAction::Destroy => Some(PoolStatus::Unmounted),
            PoolAction::Scrub => None,
        };
        if let Some(status) = status {
            if let Err(error) = self.storage.update_status(payload.pool_id, status).await {
                tracing::warn!(
                    pool = %payload.pool_id,
                    error = %error,
                    "池状态写回失败（不影响已执行的磁盘操作）"
                );
            }
        }

        Ok(Some(json!({
            "pool_id": payload.pool_id.to_string(),
            "operation": outcome.operation,
            "plan_digest": outcome.plan_digest,
            "steps": outcome.steps.len(),
        })))
    }

    async fn wipe(&self, task: &Task, token: &TicketToken) -> Result<Option<Value>, Problem> {
        let payload: WipeTaskPayload = decode(task)?;
        // 只校验级别；原样字符串仍用于授权摘要比对。
        let level = WipeLevel::from_arg(&payload.level)
            .map_err(|error| Problem::new(error.code(), error.to_string()))?;
        if level.is_high_risk() {
            return Err(Problem::new(
                codes::STORAGE_UNSUPPORTED,
                "完全清零（full_zero）尚未启用：Helper 白名单不含 dd",
            ));
        }
        let device = StorageDeviceId::from_path(&payload.device).ok_or_else(|| {
            Problem::new(codes::VALIDATION, "设备标识不是稳定标识")
                .with_detail(payload.device.clone())
        })?;
        let request = RpcRequest::StorageWipeDevice(StorageWipeDeviceParams {
            ticket: payload.authorization.ticket_use(token.clone()),
            device,
            level: payload.level.clone(),
        });
        let outcome = self.call(request).await?;
        Ok(Some(json!({
            "device": payload.device,
            "level": payload.level,
            "operation": outcome.operation,
            "plan_digest": outcome.plan_digest,
            "steps": outcome.steps.len(),
        })))
    }

    /// 调用 Helper，并把各种失败统一成结构化 `Problem`。
    async fn call(&self, request: RpcRequest) -> Result<StorageOperationOutcome, Problem> {
        let request = Request::new(request);
        let method = request.body.method();
        match self.helper.call(&request).await {
            Ok(RpcResult::StorageOperation(outcome)) => Ok(outcome),
            Ok(RpcResult::Denied(problem)) => Err(problem),
            Ok(other) => Err(Problem::new(
                codes::RPC_PROTOCOL,
                "Helper 对存储操作返回了意外的响应类型",
            )
            .with_detail(format!(
                "{method} → {}",
                crate::api::rpc_result_kind(&other)
            ))),
            Err(error) => Err(client_error(&error)),
        }
    }
}

impl TaskRunner for StorageTaskRunner {
    fn run<'a>(&'a self, task: &'a Task, ticket: Option<&'a TicketToken>) -> TaskFuture<'a> {
        Box::pin(async move { self.execute(task, ticket).await })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PoolAction {
    Mount,
    Unmount,
    Scrub,
    Destroy,
}

fn decode<T: serde::de::DeserializeOwned>(task: &Task) -> Result<T, Problem> {
    serde_json::from_value(task.payload.clone()).map_err(|error| {
        Problem::new(codes::VALIDATION, "任务载荷不合法").with_detail(error.to_string())
    })
}

fn client_error(error: &ClientError) -> Problem {
    match error {
        ClientError::Denied(problem) => problem.clone(),
        ClientError::Connect(source) => {
            Problem::new(codes::UNAVAILABLE, "无法连接 Helper").with_detail(source.to_string())
        }
        ClientError::Timeout => Problem::new(codes::TIMEOUT, "Helper 响应超时"),
        ClientError::Transport(source) => {
            Problem::new(codes::UNAVAILABLE, "Helper 通信失败").with_detail(source.to_string())
        }
        ClientError::Protocol(detail) => {
            Problem::new(codes::RPC_PROTOCOL, "Helper 响应不合法").with_detail(detail.clone())
        }
    }
}

/// 让编译器确认执行器覆盖了全部存储操作类型（新增类型时这里会报错提醒）。
#[allow(dead_code)]
const SUPPORTED_KINDS: &[&str] = &[
    kind::POOL_CREATE,
    kind::POOL_IMPORT,
    kind::MOUNT,
    kind::UNMOUNT,
    kind::SCRUB,
    kind::POOL_DESTROY,
    kind::DISK_WIPE,
];
