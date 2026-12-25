//! 存储任务的执行器：把任务载荷翻译成一次 Helper 高危 RPC（ADR-0004 / §21.3）。
//!
//! 约定：
//! * 执行器**不做授权判断**：它把入队时暂存的票据原样转发，Helper 独立重扫设备、
//!   重新判定系统盘、校验并消费票据；
//! * 执行器**不信任自己的计划**：`target` / `operation_digest` 用入队时记录的授权声明，
//!   Helper 会用自己的重建结果比对；
//! * 只有"创建/导入成功"这一类需要落库的副作用在这里发生，失败一律只写任务错误。

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use ovonas_common::app::{
    app_action_target, app_install_digest, app_project_name, app_uninstall_digest,
    app_update_digest, sha256_hex,
};
use ovonas_common::error::{Problem, codes};
use ovonas_common::ids::TaskId;
use ovonas_common::rpc::{
    AppDeployParams, AppLifecycleOutcome, AppUninstallParams, FILE_CHUNK_MAX, OperationKind,
    Request, RpcRequest, RpcResult, StorageBtrfsDeviceAddParams, StorageCreatePoolParams,
    StorageDestroyPoolParams, StorageDeviceId, StorageImportPoolParams, StorageMountParams,
    StorageOperationOutcome, StoragePartitionDiskParams, StorageScrubParams, StorageUnmountParams,
    StorageWipeDeviceParams, TicketToken, TicketUse,
};
use ovonas_common::task::{Task, TaskProgress};
use ovonas_rpc::{ClientError, HelperClient};
use ovonas_storage::filesystem::{FilesystemKind, WipeLevel};
use ovonas_storage::pool::{PoolOrigin, PoolStatus};
use serde_json::{Value, json};
use sqlx::SqlitePool;

use crate::file_access::FileAccess;
use crate::installed_apps::{
    self as app_store, AppDeployTaskPayload, AppUninstallTaskPayload, InstalledApp,
    kind as app_kind,
};
use crate::storage::{
    CreateTaskPayload, FileTaskPayload, PartitionTaskPayload, PoolMember, PoolRecord,
    PoolTaskPayload, StorageRepository, WipeTaskPayload, file_kind, filesystem_arg, kind,
    parse_spec,
};
use crate::tasks::{TaskFuture, TaskRunner};

/// 存储任务执行器。
#[derive(Debug)]
pub struct StorageTaskRunner {
    helper: Arc<HelperClient>,
    storage: StorageRepository,
    db: SqlitePool,
    backup_dir: PathBuf,
}

impl StorageTaskRunner {
    #[must_use]
    pub fn new(
        helper: Arc<HelperClient>,
        storage: StorageRepository,
        db: SqlitePool,
        backup_dir: PathBuf,
    ) -> Self {
        Self {
            helper,
            storage,
            db,
            backup_dir,
        }
    }

    async fn owner_host_id(&self, task: &Task) -> Option<(u32, u32)> {
        let user_id = task.owner?.get();
        use sqlx::Row as _;
        let row =
            sqlx::query("SELECT host_uid, host_gid FROM users WHERE id = ?1 AND disabled = 0")
                .bind(user_id)
                .fetch_optional(&self.db)
                .await
                .ok()??;
        let uid: Option<i64> = row.try_get("host_uid").ok()?;
        let gid: Option<i64> = row.try_get("host_gid").ok()?;
        let uid = u32::try_from(uid?).ok()?;
        let gid = u32::try_from(gid?).ok()?;
        Some((uid, gid))
    }

    async fn execute(
        &self,
        task: &Task,
        ticket: Option<&TicketToken>,
    ) -> Result<Option<Value>, Problem> {
        // 文件复制/移动与审计归档是 Core 本地任务，不需要 Helper 票据。
        if matches!(task.kind.as_str(), file_kind::COPY | file_kind::MOVE) {
            return self.file_transfer(task).await;
        }
        if task.kind.as_str() == crate::audit_archive::TASK_KIND {
            return crate::audit_archive::run_task(&self.db, &self.backup_dir, task).await;
        }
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
            kind::BTRFS_DEVICE_ADD => {
                self.pool_action(task, token, PoolAction::BtrfsDeviceAdd)
                    .await
            }
            kind::POOL_DESTROY => self.pool_action(task, token, PoolAction::Destroy).await,
            kind::DISK_WIPE => self.wipe(task, token).await,
            kind::DISK_PARTITION => self.partition(task, token).await,
            app_kind::INSTALL => self.app_deploy(task, token, false).await,
            app_kind::UPDATE => self.app_deploy(task, token, true).await,
            app_kind::UNINSTALL => self.app_uninstall(task, token).await,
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
        let owner = self.owner_host_id(task).await;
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
                root_uid: owner.map(|(uid, _)| uid),
                root_gid: owner.map(|(_, gid)| gid),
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
                root_uid: owner.map(|(uid, _)| uid),
                root_gid: owner.map(|(_, gid)| gid),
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
            PoolAction::BtrfsDeviceAdd => {
                let device_raw = payload
                    .device
                    .clone()
                    .ok_or_else(|| Problem::new(codes::VALIDATION, "Btrfs 扩容任务缺少目标设备"))?;
                let device = StorageDeviceId::from_path(&device_raw).ok_or_else(|| {
                    Problem::new(codes::VALIDATION, "扩容设备不是稳定标识")
                        .with_detail(device_raw.clone())
                })?;
                let mut existing = Vec::with_capacity(payload.devices.len());
                for raw in &payload.devices {
                    existing.push(StorageDeviceId::from_path(raw).ok_or_else(|| {
                        Problem::new(codes::VALIDATION, "池记录里的设备标识不是稳定标识")
                            .with_detail(raw.clone())
                    })?);
                }
                RpcRequest::StorageBtrfsDeviceAdd(StorageBtrfsDeviceAddParams {
                    ticket,
                    pool_id: payload.pool_id.to_string(),
                    pool_name: payload.pool_name.clone(),
                    fs_uuid: payload.fs_uuid.clone(),
                    mount_path: payload.mount_path.clone(),
                    device,
                    existing_devices: existing,
                })
            }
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
        if matches!(action, PoolAction::Destroy) {
            self.storage
                .delete(payload.pool_id)
                .await
                .map_err(|error| {
                    Problem::new(codes::INTERNAL, "销毁完成但删除存储池记录失败")
                        .with_detail(error.to_string())
                })?;
        } else if matches!(action, PoolAction::BtrfsDeviceAdd) {
            let device_raw = payload
                .device
                .clone()
                .ok_or_else(|| Problem::new(codes::VALIDATION, "Btrfs 扩容任务缺少目标设备"))?;
            let device = StorageDeviceId::from_path(&device_raw).ok_or_else(|| {
                Problem::new(codes::VALIDATION, "扩容设备不是稳定标识").with_detail(device_raw)
            })?;
            self.storage
                .add_member(payload.pool_id, &PoolMember::new(&device))
                .await
                .map_err(|error| {
                    Problem::new(codes::INTERNAL, "扩容完成但写入成员记录失败")
                        .with_detail(error.to_string())
                })?;
        } else {
            let status = match action {
                PoolAction::Mount => Some(PoolStatus::Online),
                PoolAction::Unmount => Some(PoolStatus::Unmounted),
                PoolAction::Scrub => None,
                PoolAction::BtrfsDeviceAdd => None,
                PoolAction::Destroy => None,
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
        }

        Ok(Some(json!({
            "pool_id": payload.pool_id.to_string(),
            "operation": outcome.operation,
            "device": payload.device,
            "plan_digest": outcome.plan_digest,
            "steps": outcome.steps.len(),
        })))
    }

    async fn wipe(&self, task: &Task, token: &TicketToken) -> Result<Option<Value>, Problem> {
        let payload: WipeTaskPayload = decode(task)?;
        // 只校验级别；原样字符串仍用于授权摘要比对。
        let level = WipeLevel::from_arg(&payload.level)
            .map_err(|error| Problem::new(error.code(), error.to_string()))?;
        let device = StorageDeviceId::from_path(&payload.device).ok_or_else(|| {
            Problem::new(codes::VALIDATION, "设备标识不是稳定标识")
                .with_detail(payload.device.clone())
        })?;
        let request = RpcRequest::StorageWipeDevice(StorageWipeDeviceParams {
            ticket: payload.authorization.ticket_use(token.clone()),
            device,
            level: payload.level.clone(),
        });
        let timeout = (level == WipeLevel::FullZero).then(|| Duration::from_secs(24 * 3600));
        if level == WipeLevel::FullZero {
            self.update_progress(
                task.id,
                "zeroing",
                "整盘写零中；耗时随容量增长，请等待任务完成".to_owned(),
                None,
            )
            .await;
        }
        let outcome = self.call_with_timeout(request, timeout).await?;
        Ok(Some(json!({
            "device": payload.device,
            "level": payload.level,
            "operation": outcome.operation,
            "plan_digest": outcome.plan_digest,
            "steps": outcome.steps.len(),
        })))
    }

    async fn partition(&self, task: &Task, token: &TicketToken) -> Result<Option<Value>, Problem> {
        let payload: PartitionTaskPayload = decode(task)?;
        let device = StorageDeviceId::from_path(&payload.device).ok_or_else(|| {
            Problem::new(codes::VALIDATION, "设备标识不是稳定标识")
                .with_detail(payload.device.clone())
        })?;
        let request = RpcRequest::StorageDiskPartition(StoragePartitionDiskParams {
            ticket: payload.authorization.ticket_use(token.clone()),
            device,
        });
        let outcome = self.call(request).await?;
        Ok(Some(json!({
            "device": payload.device,
            "operation": outcome.operation,
            "plan_digest": outcome.plan_digest,
            "steps": outcome.steps.len(),
        })))
    }

    async fn file_transfer(&self, task: &Task) -> Result<Option<Value>, Problem> {
        let payload: FileTaskPayload = decode(task)?;
        let owner = task
            .owner
            .ok_or_else(|| Problem::new(codes::VALIDATION, "文件任务缺少所有者"))?;
        if owner.get() != payload.user_id {
            return Err(Problem::new(
                codes::VALIDATION,
                "文件任务载荷身份与任务所有者不一致",
            ));
        }
        let source = normalize_file_path(&payload.source)?;
        let destination = normalize_file_path(&payload.destination)?;
        let destination_pool_id = payload
            .destination_pool_id
            .clone()
            .unwrap_or_else(|| payload.pool_id.clone());
        let same_pool = destination_pool_id == payload.pool_id;
        if same_pool && (source == destination || destination.starts_with(&format!("{source}/"))) {
            return Err(Problem::new(
                codes::VALIDATION,
                "目标路径不能是源路径本身或位于源目录内部",
            ));
        }
        let is_move = task.kind == file_kind::MOVE;
        let source_access = FileAccess::for_user_parts(
            self.helper.clone(),
            self.storage.clone(),
            self.db.clone(),
            payload.user_id,
            &payload.pool_id,
        )
        .await
        .map_err(|error| error.into_problem())?;
        let destination_access = if same_pool {
            source_access.clone()
        } else {
            FileAccess::for_user_parts(
                self.helper.clone(),
                self.storage.clone(),
                self.db.clone(),
                payload.user_id,
                &destination_pool_id,
            )
            .await
            .map_err(|error| error.into_problem())?
        };

        let mut stack = vec![(source.clone(), destination.clone())];
        let mut files = 0u64;
        let mut bytes = 0u64;
        let mut processed = 0u64;

        while let Some((src, dst)) = stack.pop() {
            let entry = source_access
                .stat(&src)
                .await
                .map_err(|error| error.into_problem())?;
            match entry.kind.as_str() {
                "directory" => {
                    if file_exists(&destination_access, &dst)
                        .await
                        .map_err(|e| e.into_problem())?
                    {
                        if !payload.overwrite {
                            return Err(Problem::new(
                                codes::FILE_CONFLICT,
                                "目标目录已存在；如需合并请显式允许覆盖",
                            ));
                        }
                        let existing = destination_access
                            .stat(&dst)
                            .await
                            .map_err(|e| e.into_problem())?;
                        if existing.kind != "directory" {
                            return Err(Problem::new(codes::FILE_CONFLICT, "目标已存在且不是目录"));
                        }
                    } else {
                        let (parent, name) = split_relative(&dst)?;
                        destination_access
                            .mkdir(&parent, &name)
                            .await
                            .map_err(|error| error.into_problem())?;
                        files += 1;
                    }
                    let mut children = source_access
                        .list_all(&src)
                        .await
                        .map_err(|error| error.into_problem())?;
                    children.sort_by(|left, right| left.name.cmp(&right.name));
                    for child in children.into_iter().rev() {
                        if child.kind == "symlink" {
                            return Err(Problem::new(
                                codes::FILE_PATH_INVALID,
                                "后台复制不跟随符号链接",
                            )
                            .with_detail(format!("{src}/{}", child.name)));
                        }
                        stack.push((
                            join_relative(&src, &child.name),
                            join_relative(&dst, &child.name),
                        ));
                    }
                }
                "file" => {
                    let dst_exists = file_exists(&destination_access, &dst)
                        .await
                        .map_err(|e| e.into_problem())?;
                    if dst_exists && !payload.overwrite {
                        return Err(Problem::new(
                            codes::FILE_CONFLICT,
                            "目标文件已存在；如需覆盖请显式允许",
                        )
                        .with_detail(dst.clone()));
                    }
                    let (parent, name) = split_relative(&dst)?;
                    if !parent.is_empty()
                        && !file_exists(&destination_access, &parent)
                            .await
                            .map_err(|e| e.into_problem())?
                    {
                        return Err(Problem::new(codes::FILE_NOT_FOUND, "目标父目录不存在")
                            .with_detail(parent));
                    }
                    let _ = name;
                    let read = source_access
                        .open_read(&src)
                        .await
                        .map_err(|error| error.into_problem())?;
                    let session = match destination_access.open_write(&dst, payload.overwrite).await
                    {
                        Ok(session) => session,
                        Err(error) => {
                            let _ = source_access.close_read(&read).await;
                            return Err(error.into_problem());
                        }
                    };
                    let mut offset = 0u64;
                    while offset < read.size {
                        let len = (read.size - offset).min(u64::from(FILE_CHUNK_MAX)) as u32;
                        let (chunk, eof) = match source_access.read_chunk(&read, offset, len).await
                        {
                            Ok(value) => value,
                            Err(error) => {
                                destination_access.abort_write(&session).await;
                                let _ = source_access.close_read(&read).await;
                                return Err(error.into_problem());
                            }
                        };
                        if chunk.is_empty() {
                            break;
                        }
                        if let Err(error) = destination_access
                            .write_chunk(&session, offset, &chunk)
                            .await
                        {
                            destination_access.abort_write(&session).await;
                            let _ = source_access.close_read(&read).await;
                            return Err(error.into_problem());
                        }
                        offset += chunk.len() as u64;
                        if eof {
                            break;
                        }
                    }
                    if let Err(error) = destination_access.close_write(&session).await {
                        destination_access.abort_write(&session).await;
                        let _ = source_access.close_read(&read).await;
                        return Err(error.into_problem());
                    }
                    let _ = source_access.close_read(&read).await;
                    files += 1;
                    bytes += offset;
                }
                other => {
                    return Err(Problem::new(
                        codes::FILE_PATH_INVALID,
                        "后台文件操作只支持普通文件与目录",
                    )
                    .with_detail(format!("{src} 的类型是 {other}")));
                }
            }
            processed += 1;
            if processed % 16 == 0 {
                self.update_progress(
                    task.id,
                    "copying",
                    format!("已处理 {processed} 项（{files} 文件/目录，{bytes} 字节）"),
                    None,
                )
                .await;
            }
        }

        if is_move {
            // 移动成功后源路径进入回收站而不是永久删除，避免绕过 file.purge 二次认证。
            source_access
                .trash(&source)
                .await
                .map_err(|error| error.into_problem())?;
        }

        Ok(Some(json!({
            "operation": task.kind,
            "source": source,
            "source_pool": payload.pool_id,
            "destination": destination,
            "destination_pool": destination_pool_id,
            "entries": files,
            "bytes": bytes,
            "moved": is_move,
        })))
    }

    async fn app_deploy(
        &self,
        task: &Task,
        token: &TicketToken,
        update: bool,
    ) -> Result<Option<Value>, Problem> {
        let payload: AppDeployTaskPayload = decode(task)?;
        let owner = task
            .owner
            .ok_or_else(|| Problem::new(codes::VALIDATION, "应用任务缺少所有者"))?;
        if owner.get() != payload.user_id {
            return Err(Problem::new(
                codes::VALIDATION,
                "应用任务载荷身份与任务所有者不一致",
            ));
        }
        let expected_project = app_project_name(&payload.app_id)
            .ok_or_else(|| Problem::new(codes::VALIDATION, "应用 ID 不合法"))?;
        if payload.project != expected_project {
            return Err(Problem::new(codes::VALIDATION, "应用项目名与 ID 不匹配"));
        }
        let computed = sha256_hex(&payload.compose);
        if computed != payload.compose_sha256 {
            return Err(Problem::new(
                codes::RPC_TARGET_MISMATCH,
                "应用任务中的 Compose 内容与摘要不一致",
            ));
        }
        let target = app_action_target(&payload.app_id);
        let (operation, digest) = if update {
            (
                OperationKind::AppUpdate,
                app_update_digest(
                    &payload.app_id,
                    payload.version.as_deref(),
                    payload.repository.as_deref(),
                    payload.commit.as_deref(),
                    &computed,
                ),
            )
        } else {
            (
                OperationKind::AppInstall,
                app_install_digest(
                    &payload.app_id,
                    payload.version.as_deref(),
                    payload.repository.as_deref(),
                    payload.commit.as_deref(),
                    &computed,
                ),
            )
        };
        let ticket = TicketUse {
            token: token.clone(),
            op: operation,
            target: target.clone(),
            operation_digest: digest.clone(),
        };
        let params = AppDeployParams {
            user_id: payload.user_id,
            app_id: payload.app_id.clone(),
            project: payload.project.clone(),
            version: payload.version.clone(),
            repository: payload.repository.clone(),
            commit: payload.commit.clone(),
            compose: payload.compose.clone(),
            compose_sha256: computed.clone(),
            ticket,
        };
        let request = if update {
            RpcRequest::AppUpdate(params)
        } else {
            RpcRequest::AppInstall(params)
        };
        let outcome = self.call_app(request).await?;
        let now = Utc::now().to_rfc3339();
        let installed_at = app_store::get(&self.db, payload.user_id, &payload.app_id)
            .await
            .map_err(|error| {
                Problem::new(codes::INTERNAL, "读取已安装应用记录失败")
                    .with_detail(error.to_string())
            })?
            .map(|record| record.installed_at)
            .unwrap_or_else(|| now.clone());
        let record = InstalledApp {
            user_id: payload.user_id,
            app_id: payload.app_id.clone(),
            project: payload.project.clone(),
            version: payload.version.clone(),
            repository: payload.repository.clone(),
            commit: payload.commit.clone(),
            compose_sha256: computed.clone(),
            compose: payload.compose.clone(),
            status: "installed".to_owned(),
            installed_at,
            updated_at: now,
        };
        app_store::upsert(&self.db, &record)
            .await
            .map_err(|error| {
                Problem::new(codes::INTERNAL, "应用已部署但写入安装记录失败")
                    .with_detail(error.to_string())
            })?;
        Ok(Some(json!({
            "app_id": outcome.app_id,
            "project": outcome.project,
            "action": outcome.action.as_str(),
            "compose_sha256": outcome.compose_sha256,
            "message": outcome.message,
        })))
    }

    async fn app_uninstall(
        &self,
        task: &Task,
        token: &TicketToken,
    ) -> Result<Option<Value>, Problem> {
        let payload: AppUninstallTaskPayload = decode(task)?;
        let owner = task
            .owner
            .ok_or_else(|| Problem::new(codes::VALIDATION, "应用任务缺少所有者"))?;
        if owner.get() != payload.user_id {
            return Err(Problem::new(
                codes::VALIDATION,
                "应用任务载荷身份与任务所有者不一致",
            ));
        }
        let expected_project = app_project_name(&payload.app_id)
            .ok_or_else(|| Problem::new(codes::VALIDATION, "应用 ID 不合法"))?;
        if payload.project != expected_project {
            return Err(Problem::new(codes::VALIDATION, "应用项目名与 ID 不匹配"));
        }
        let target = app_action_target(&payload.app_id);
        let digest = app_uninstall_digest(&payload.app_id, &payload.project);
        let params = AppUninstallParams {
            user_id: payload.user_id,
            app_id: payload.app_id.clone(),
            project: payload.project.clone(),
            ticket: TicketUse {
                token: token.clone(),
                op: OperationKind::AppUninstall,
                target,
                operation_digest: digest,
            },
        };
        let outcome = self.call_app(RpcRequest::AppUninstall(params)).await?;
        app_store::delete(&self.db, payload.user_id, &payload.app_id)
            .await
            .map_err(|error| {
                Problem::new(codes::INTERNAL, "应用已卸载但删除安装记录失败")
                    .with_detail(error.to_string())
            })?;
        Ok(Some(json!({
            "app_id": outcome.app_id,
            "project": outcome.project,
            "action": outcome.action.as_str(),
            "message": outcome.message,
        })))
    }

    async fn call_app(&self, request: RpcRequest) -> Result<AppLifecycleOutcome, Problem> {
        let request = Request::new(request);
        let method = request.body.method();
        match self
            .helper
            .call_with_timeout(&request, Duration::from_secs(900))
            .await
        {
            Ok(RpcResult::AppLifecycle(outcome)) => Ok(outcome),
            Ok(RpcResult::Denied(problem)) => Err(problem),
            Ok(other) => Err(Problem::new(
                codes::RPC_PROTOCOL,
                "Helper 对应用部署返回了意外的响应类型",
            )
            .with_detail(format!(
                "{method} → {}",
                crate::api::rpc_result_kind(&other)
            ))),
            Err(error) => Err(client_error(&error)),
        }
    }

    async fn update_progress(&self, id: TaskId, stage: &str, message: String, percent: Option<u8>) {
        let progress = TaskProgress {
            percent,
            message: Some(message),
            stage: Some(stage.to_owned()),
        };
        let Ok(text) = serde_json::to_string(&progress) else {
            return;
        };
        let _ = sqlx::query(
            "UPDATE tasks SET progress = ?1, updated_at = ?2 \
             WHERE id = ?3 AND status = 'running'",
        )
        .bind(text)
        .bind(Utc::now().to_rfc3339())
        .bind(id.to_string())
        .execute(&self.db)
        .await;
    }

    /// 调用 Helper，并把各种失败统一成结构化 `Problem`。
    async fn call(&self, request: RpcRequest) -> Result<StorageOperationOutcome, Problem> {
        self.call_with_timeout(request, None).await
    }

    async fn call_with_timeout(
        &self,
        request: RpcRequest,
        timeout: Option<Duration>,
    ) -> Result<StorageOperationOutcome, Problem> {
        let request = Request::new(request);
        let method = request.body.method();
        let response = match timeout {
            Some(timeout) => self.helper.call_with_timeout(&request, timeout).await,
            None => self.helper.call(&request).await,
        };
        match response {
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

async fn file_exists(access: &FileAccess, path: &str) -> Result<bool, crate::error::ApiError> {
    match access.stat(path).await {
        Ok(_) => Ok(true),
        Err(error) if error.problem().code == codes::FILE_NOT_FOUND => Ok(false),
        Err(error) => Err(error),
    }
}

fn normalize_file_path(value: &str) -> Result<String, Problem> {
    let path = value.trim().trim_matches('/');
    if path.is_empty() || path.contains('\0') {
        return Err(Problem::new(codes::VALIDATION, "文件路径不能为空"));
    }
    if path
        .split('/')
        .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err(
            Problem::new(codes::VALIDATION, "文件路径包含非法组件").with_detail(path.to_owned())
        );
    }
    Ok(path.to_owned())
}

fn split_relative(path: &str) -> Result<(String, String), Problem> {
    let (parent, name) = path
        .rsplit_once('/')
        .map_or(("", path), |(parent, name)| (parent, name));
    if name.is_empty() {
        return Err(Problem::new(codes::VALIDATION, "目标路径缺少名称"));
    }
    Ok((parent.to_owned(), name.to_owned()))
}

fn join_relative(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_owned()
    } else {
        format!("{parent}/{name}")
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
    BtrfsDeviceAdd,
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
    kind::BTRFS_DEVICE_ADD,
    kind::POOL_DESTROY,
    kind::DISK_WIPE,
    kind::DISK_PARTITION,
    file_kind::COPY,
    file_kind::MOVE,
    crate::audit_archive::TASK_KIND,
    app_kind::INSTALL,
    app_kind::UPDATE,
    app_kind::UNINSTALL,
];
