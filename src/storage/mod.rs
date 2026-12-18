//! 存储池记录、计划编排与任务载荷（§4 / ADR-0013）。
//!
//! 这里只做三件事：
//! 1. **持久化** ovoNAS 的管理记录（`pools` + `pool_members`），与底层文件系统 UUID 分离；
//! 2. **生成计划**：调用 `ovonas_storage` 的纯逻辑构造命令与规范化 JSON，
//!    再用 `ovonas_common::rpc::operation_digest` 算出授权摘要；
//! 3. **评估计划**：把设备快照（来自 Helper 的只读扫描）翻译成 `warnings` / `blockers`。
//!
//! Core 不执行任何命令：真正的执行发生在 Helper（`storage_*` 高危 RPC）。
//! 因此这里的 `blockers` 只是"给人看的建议"，最终裁决在 Helper 的设备重扫与系统盘判定。

use chrono::{DateTime, Utc};
use ovonas_common::error::{Problem, codes};
use ovonas_common::ids::PoolId;
use ovonas_common::rpc::{
    OperationKind, StorageDeviceId, StorageDeviceInfo, StorageFilesystem, TicketUse,
    operation_digest, storage_pool_target,
};
use ovonas_storage::device::{StableDeviceId, StableIdKind};
use ovonas_storage::filesystem::{BtrfsProfile, BtrfsProfiles, FilesystemKind};
use ovonas_storage::pool::{
    CreatePoolPlan, DestroyPoolPlan, ImportPoolPlan, MountPlan, PoolOrigin, PoolStatus, ScrubPlan,
    UnmountPlan, WipePlan,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};

use crate::error::ApiError;

/// 池成员（稳定标识 + 角色）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolMember {
    /// 完整稳定路径（`/dev/disk/by-id/...`）。
    pub stable_id: String,
    /// `by_id` / `partuuid` / `uuid`。
    pub stable_id_kind: String,
    /// `data` / `metadata`。
    pub role: String,
}

impl PoolMember {
    #[must_use]
    pub fn new(device: &StorageDeviceId) -> Self {
        Self {
            stable_id: device.as_path(),
            stable_id_kind: device.kind.as_str().to_owned(),
            role: "data".to_owned(),
        }
    }
}

/// 一条存储池管理记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolRecord {
    pub id: PoolId,
    pub name: String,
    pub filesystem: FilesystemKind,
    pub fs_uuid: String,
    pub mount_path: String,
    pub data_profile: Option<String>,
    pub metadata_profile: Option<String>,
    pub status: PoolStatus,
    pub origin: PoolOrigin,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub members: Vec<PoolMember>,
}

impl PoolRecord {
    /// 记录完整性校验（不访问设备）：成员必须是稳定标识，ext4 只能有一个。
    pub fn validate(&self) -> Result<(), Problem> {
        if self.members.is_empty() {
            return Err(Problem::new(codes::VALIDATION, "存储池记录缺少成员设备"));
        }
        let mut seen = std::collections::BTreeSet::new();
        for member in &self.members {
            if StorageDeviceId::from_path(&member.stable_id).is_none() {
                return Err(Problem::new(
                    codes::VALIDATION,
                    "成员设备必须是稳定标识（/dev/disk/by-id/...）",
                )
                .with_detail(member.stable_id.clone()));
            }
            if !seen.insert(member.stable_id.clone()) {
                return Err(Problem::new(codes::VALIDATION, "成员设备重复")
                    .with_detail(member.stable_id.clone()));
            }
        }
        if self.filesystem == FilesystemKind::Ext4 && self.members.len() != 1 {
            return Err(Problem::new(codes::VALIDATION, "ext4 只支持单设备存储池"));
        }
        Ok(())
    }

    /// 成员设备的稳定路径列表（展示与审计用）。
    #[must_use]
    pub fn member_paths(&self) -> Vec<String> {
        self.members
            .iter()
            .map(|member| member.stable_id.clone())
            .collect()
    }
}

const POOL_COLUMNS: &str = "id, name, fs_type, fs_uuid, mount_path, data_profile, metadata_profile, status, origin, created_at, updated_at";

/// 池记录的仓库。
#[derive(Debug, Clone)]
pub struct StorageRepository {
    pool: SqlitePool,
}

impl StorageRepository {
    #[must_use]
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    /// 写入新记录（池 + 成员，一个事务）。
    pub async fn insert(&self, record: &PoolRecord) -> Result<(), ApiError> {
        let mut tx = self.pool.begin().await.map_err(ApiError::from)?;
        let result = sqlx::query(
            "INSERT INTO pools \
             (id, name, fs_type, fs_uuid, mount_path, data_profile, metadata_profile, status, origin, created_at, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        )
        .bind(record.id.to_string())
        .bind(&record.name)
        .bind(record.filesystem.as_str())
        .bind(&record.fs_uuid)
        .bind(&record.mount_path)
        .bind(&record.data_profile)
        .bind(&record.metadata_profile)
        .bind(record.status.as_str())
        .bind(record.origin.as_str())
        .bind(record.created_at.to_rfc3339())
        .bind(record.updated_at.to_rfc3339())
        .execute(&mut *tx)
        .await;

        match result {
            Ok(_) => {}
            Err(sqlx::Error::Database(database)) if database.is_unique_violation() => {
                return Err(ApiError::conflict(
                    "存储池记录冲突",
                    format!("名称 {} 或文件系统 UUID 已被占用", record.name),
                ));
            }
            Err(error) => return Err(ApiError::from(error)),
        }

        for member in &record.members {
            sqlx::query(
                "INSERT INTO pool_members (pool_id, stable_id, stable_id_kind, role, added_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )
            .bind(record.id.to_string())
            .bind(&member.stable_id)
            .bind(&member.stable_id_kind)
            .bind(&member.role)
            .bind(record.created_at.to_rfc3339())
            .execute(&mut *tx)
            .await
            .map_err(ApiError::from)?;
        }

        tx.commit().await.map_err(ApiError::from)
    }

    /// 向现有池追加成员设备（Btrfs 在线扩容成功后调用）。
    pub async fn add_member(&self, id: PoolId, member: &PoolMember) -> Result<(), ApiError> {
        let mut tx = self.pool.begin().await.map_err(ApiError::from)?;
        let now = Utc::now().to_rfc3339();
        let insert = sqlx::query(
            "INSERT INTO pool_members (pool_id, stable_id, stable_id_kind, role, added_at) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .bind(id.to_string())
        .bind(&member.stable_id)
        .bind(&member.stable_id_kind)
        .bind(&member.role)
        .bind(&now)
        .execute(&mut *tx)
        .await;
        match insert {
            Ok(_) => {}
            Err(sqlx::Error::Database(database)) if database.is_unique_violation() => {
                return Err(ApiError::conflict(
                    "设备已是该存储池成员",
                    member.stable_id.clone(),
                ));
            }
            Err(error) => return Err(ApiError::from(error)),
        }
        let updated = sqlx::query("UPDATE pools SET updated_at = ?1 WHERE id = ?2")
            .bind(&now)
            .bind(id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(ApiError::from)?;
        if updated.rows_affected() == 0 {
            return Err(pool_not_found(&id.to_string()));
        }
        tx.commit().await.map_err(ApiError::from)
    }

    /// 按池 id 读取；不存在时返回 `storage.pool_not_found`。
    pub async fn get(&self, id: PoolId) -> Result<PoolRecord, ApiError> {
        let sql = format!("SELECT {POOL_COLUMNS} FROM pools WHERE id = ?1");
        let row = sqlx::query(&sql)
            .bind(id.to_string())
            .fetch_optional(&self.pool)
            .await
            .map_err(ApiError::from)?
            .ok_or_else(|| pool_not_found(&id.to_string()))?;
        let mut record = decode_pool(&row)?;
        record.members = self.members(id).await?;
        Ok(record)
    }

    /// 按名称读取（计划里检测重名冲突）。
    pub async fn find_by_name(&self, name: &str) -> Result<Option<PoolRecord>, ApiError> {
        let sql = format!("SELECT {POOL_COLUMNS} FROM pools WHERE name = ?1");
        let Some(row) = sqlx::query(&sql)
            .bind(name.trim())
            .fetch_optional(&self.pool)
            .await
            .map_err(ApiError::from)?
        else {
            return Ok(None);
        };
        let mut record = decode_pool(&row)?;
        record.members = self.members(record.id).await?;
        Ok(Some(record))
    }

    /// 按挂载点读取（拒绝两个池挂同一路径）。
    pub async fn find_by_mount_path(
        &self,
        mount_path: &str,
    ) -> Result<Option<PoolRecord>, ApiError> {
        let sql = format!("SELECT {POOL_COLUMNS} FROM pools WHERE mount_path = ?1");
        let Some(row) = sqlx::query(&sql)
            .bind(mount_path)
            .fetch_optional(&self.pool)
            .await
            .map_err(ApiError::from)?
        else {
            return Ok(None);
        };
        let mut record = decode_pool(&row)?;
        record.members = self.members(record.id).await?;
        Ok(Some(record))
    }

    /// 列出全部池（按名称排序，前端稳定）。
    pub async fn list(&self) -> Result<Vec<PoolRecord>, ApiError> {
        let sql = format!("SELECT {POOL_COLUMNS} FROM pools ORDER BY name ASC");
        let rows = sqlx::query(&sql)
            .fetch_all(&self.pool)
            .await
            .map_err(ApiError::from)?;
        let mut records = Vec::with_capacity(rows.len());
        for row in &rows {
            let mut record = decode_pool(row)?;
            record.members = self.members(record.id).await?;
            records.push(record);
        }
        Ok(records)
    }

    /// 更新状态（设备消失只改状态，不改成员列表）。
    pub async fn update_status(&self, id: PoolId, status: PoolStatus) -> Result<(), ApiError> {
        sqlx::query("UPDATE pools SET status = ?1, updated_at = ?2 WHERE id = ?3")
            .bind(status.as_str())
            .bind(Utc::now().to_rfc3339())
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(ApiError::from)?;
        Ok(())
    }

    /// 只删除管理记录（不碰磁盘）。
    pub async fn delete(&self, id: PoolId) -> Result<(), ApiError> {
        let affected = sqlx::query("DELETE FROM pools WHERE id = ?1")
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(ApiError::from)?
            .rows_affected();
        if affected == 0 {
            return Err(pool_not_found(&id.to_string()));
        }
        Ok(())
    }

    async fn members(&self, id: PoolId) -> Result<Vec<PoolMember>, ApiError> {
        let rows = sqlx::query(
            "SELECT stable_id, stable_id_kind, role FROM pool_members \
             WHERE pool_id = ?1 ORDER BY added_at ASC, stable_id ASC",
        )
        .bind(id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(ApiError::from)?;

        rows.iter()
            .map(|row| {
                Ok(PoolMember {
                    stable_id: row.try_get("stable_id").map_err(ApiError::from)?,
                    stable_id_kind: row.try_get("stable_id_kind").map_err(ApiError::from)?,
                    role: row.try_get("role").map_err(ApiError::from)?,
                })
            })
            .collect()
    }
}

fn pool_not_found(id: &str) -> ApiError {
    ApiError::new(
        axum::http::StatusCode::NOT_FOUND,
        Problem::new(codes::STORAGE_POOL_NOT_FOUND, "存储池记录不存在")
            .with_detail(format!("池 {id}")),
    )
}

fn decode_pool(row: &sqlx::sqlite::SqliteRow) -> Result<PoolRecord, ApiError> {
    let id: String = row.try_get("id").map_err(ApiError::from)?;
    let id = id
        .parse::<PoolId>()
        .map_err(|error| ApiError::internal(format!("池 id 不是 UUID：{error}")))?;
    let filesystem: String = row.try_get("fs_type").map_err(ApiError::from)?;
    let filesystem = FilesystemKind::from_name(&filesystem)
        .ok_or_else(|| ApiError::internal(format!("未知文件系统：{filesystem}")))?;
    let status: String = row.try_get("status").map_err(ApiError::from)?;
    let status = match status.as_str() {
        "online" => PoolStatus::Online,
        "degraded" => PoolStatus::Degraded,
        "missing" => PoolStatus::Missing,
        _ => PoolStatus::Unmounted,
    };
    let origin: String = row.try_get("origin").map_err(ApiError::from)?;
    let origin = if origin == "imported" {
        PoolOrigin::Imported
    } else {
        PoolOrigin::Created
    };
    let created_at: String = row.try_get("created_at").map_err(ApiError::from)?;
    let updated_at: String = row.try_get("updated_at").map_err(ApiError::from)?;

    Ok(PoolRecord {
        id,
        name: row.try_get("name").map_err(ApiError::from)?,
        filesystem,
        fs_uuid: row.try_get("fs_uuid").map_err(ApiError::from)?,
        mount_path: row.try_get("mount_path").map_err(ApiError::from)?,
        data_profile: row.try_get("data_profile").map_err(ApiError::from)?,
        metadata_profile: row.try_get("metadata_profile").map_err(ApiError::from)?,
        status,
        origin,
        created_at: crate::audit::parse_rfc3339(&created_at).map_err(ApiError::from)?,
        updated_at: crate::audit::parse_rfc3339(&updated_at).map_err(ApiError::from)?,
        members: Vec::new(),
    })
}

// ---------------------------------------------------------------------------
// 计划
// ---------------------------------------------------------------------------

/// 计划请求（来自 `POST /storage/pools/plan`，也是创建/导入任务的主体）。
#[derive(Debug, Clone, Default)]
pub struct PlanSpec {
    pub name: String,
    pub filesystem: String,
    pub devices: Vec<String>,
    pub mount_path: String,
    pub data_profile: Option<String>,
    pub metadata_profile: Option<String>,
    /// 导入时可显式给出；缺省时从设备快照里推断。
    pub fs_uuid: Option<String>,
    /// `create`（默认）/ `import`。
    pub mode: Option<String>,
}

/// 计划模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanMode {
    Create,
    Import,
}

impl PlanMode {
    fn parse(value: Option<&str>) -> Result<Self, ApiError> {
        match value.map(str::trim) {
            None | Some("") | Some("create") => Ok(Self::Create),
            Some("import") => Ok(Self::Import),
            Some(other) => Err(ApiError::validation(
                "mode 只接受 create 或 import",
                other.to_owned(),
            )),
        }
    }
}

/// 校验并解析后的计划输入。
#[derive(Debug, Clone)]
pub struct ParsedSpec {
    pub name: String,
    pub filesystem: FilesystemKind,
    pub devices: Vec<StorageDeviceId>,
    pub mount_path: String,
    pub profiles: Option<(String, String)>,
    pub fs_uuid: Option<String>,
    pub mode: PlanMode,
}

/// 纯解析：不访问设备/数据库，只做结构校验与默认值。
pub fn parse_spec(spec: &PlanSpec) -> Result<ParsedSpec, ApiError> {
    let mode = PlanMode::parse(spec.mode.as_deref())?;
    let name = spec.name.trim().to_owned();
    if name.is_empty() {
        return Err(ApiError::validation("name 不能为空", "name"));
    }
    if name.chars().count() > 64 || name.chars().any(char::is_control) || name.contains('/') {
        return Err(ApiError::validation(
            "name 不合法（≤64 字符、不能包含 / 或控制字符）",
            name,
        ));
    }
    let filesystem = FilesystemKind::from_name(spec.filesystem.trim()).ok_or_else(|| {
        ApiError::validation("filesystem 只支持 ext4 / btrfs", spec.filesystem.clone())
    })?;
    if spec.devices.is_empty() {
        return Err(ApiError::validation("至少需要 1 块设备", "devices"));
    }
    let mut devices = Vec::with_capacity(spec.devices.len());
    for raw in &spec.devices {
        let device = StorageDeviceId::from_path(raw).ok_or_else(|| {
            ApiError::validation(
                "设备必须是稳定标识（/dev/disk/by-id/...），禁止 /dev/sdX",
                raw.clone(),
            )
        })?;
        if devices.contains(&device) {
            return Err(ApiError::validation("设备重复", device.as_path()));
        }
        devices.push(device);
    }

    if filesystem == FilesystemKind::Ext4 && devices.len() != 1 {
        return Err(ApiError::validation(
            "ext4 只支持单设备存储池",
            format!("收到 {} 块设备", devices.len()),
        ));
    }

    let mount_path = spec.mount_path.trim().to_owned();
    if !mount_path.starts_with('/') {
        return Err(ApiError::validation(
            "mount_path 必须是绝对路径",
            mount_path,
        ));
    }
    if mount_path == "/" || mount_path.split('/').any(|part| part == "..") {
        return Err(ApiError::validation(
            "mount_path 不能是 / 且不能包含 ..",
            mount_path,
        ));
    }
    let mount_path = mount_path.trim_end_matches('/').to_owned();

    // profile：ext4 必须没有；btrfs 单盘缺省 single/single，多盘必须显式给出。
    let profiles = match (
        filesystem,
        spec.data_profile.as_deref().map(str::trim),
        spec.metadata_profile.as_deref().map(str::trim),
    ) {
        (FilesystemKind::Ext4, None, None) => None,
        (FilesystemKind::Ext4, _, _) => {
            return Err(ApiError::validation(
                "ext4 不支持 Btrfs profile",
                "data_profile",
            ));
        }
        (FilesystemKind::Btrfs, None, None) if devices.len() == 1 => {
            Some(("single".to_owned(), "single".to_owned()))
        }
        (FilesystemKind::Btrfs, None, None) => {
            return Err(ApiError::validation(
                "多设备 Btrfs 存储池必须显式给出 data_profile 与 metadata_profile",
                "data_profile",
            ));
        }
        (FilesystemKind::Btrfs, Some(data), Some(metadata)) => {
            Some((data.to_owned(), metadata.to_owned()))
        }
        (FilesystemKind::Btrfs, _, _) => {
            return Err(ApiError::validation(
                "data_profile 与 metadata_profile 必须同时给出",
                "metadata_profile",
            ));
        }
    };

    Ok(ParsedSpec {
        name,
        filesystem,
        devices,
        mount_path,
        profiles,
        fs_uuid: spec
            .fs_uuid
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned),
        mode,
    })
}

fn stable_device(device: &StorageDeviceId) -> StableDeviceId {
    let kind = match device.kind {
        ovonas_common::rpc::StorageIdKind::ById => StableIdKind::ById,
        ovonas_common::rpc::StorageIdKind::PartUuid => StableIdKind::PartUuid,
        ovonas_common::rpc::StorageIdKind::Uuid => StableIdKind::Uuid,
    };
    StableDeviceId::new(kind, device.value.clone())
}

fn stable_devices(devices: &[StorageDeviceId]) -> Vec<StableDeviceId> {
    devices.iter().map(stable_device).collect()
}

fn btrfs_profiles(profiles: &Option<(String, String)>) -> Result<Option<BtrfsProfiles>, ApiError> {
    match profiles {
        None => Ok(None),
        Some((data, metadata)) => {
            let profiles = BtrfsProfiles::from_args(data, metadata)
                .map_err(|error| ApiError::validation("profile 不合法", error.to_string()))?;
            Ok(Some(profiles))
        }
    }
}

/// 计划产物：可直接返回给客户端，也可作为创建/导入任务的输入。
#[derive(Debug, Clone)]
pub struct BuiltPlan {
    pub mode: PlanMode,
    pub operation: OperationKind,
    pub target: String,
    /// 规范化计划 JSON（含 steps），参与授权摘要。
    pub plan_json: Value,
    pub digest: String,
    pub filesystem: FilesystemKind,
    pub devices: Vec<StorageDeviceId>,
    pub mount_path: String,
    pub profiles: Option<(String, String)>,
    pub fs_uuid: Option<String>,
    pub warnings: Vec<String>,
    pub blockers: Vec<String>,
}

/// 只构造计划本身（不评估设备快照）：op / plan_json / target / digest。
fn core_plan(spec: &ParsedSpec) -> Result<(OperationKind, Value, String, String), ApiError> {
    let stable = stable_devices(&spec.devices);
    let profiles = btrfs_profiles(&spec.profiles)?;
    let target = storage_pool_target(&spec.name);

    match spec.mode {
        PlanMode::Create => {
            let plan = CreatePoolPlan::new(
                &spec.name,
                spec.filesystem,
                stable,
                &spec.mount_path,
                profiles,
            )
            .map_err(|error| ApiError::validation("计划不成立", error.to_string()))?;
            let digest =
                operation_digest(OperationKind::StoragePoolCreate, &target, &plan.plan_json);
            Ok((
                OperationKind::StoragePoolCreate,
                plan.plan_json,
                target,
                digest,
            ))
        }
        PlanMode::Import => {
            let fs_uuid = spec.fs_uuid.clone().ok_or_else(|| {
                ApiError::validation(
                    "导入需要 fs_uuid（或设备上已有可识别的文件系统）",
                    "fs_uuid",
                )
            })?;
            let plan = ImportPoolPlan::new(
                &spec.name,
                spec.filesystem,
                &fs_uuid,
                stable,
                &spec.mount_path,
                profiles,
            )
            .map_err(|error| ApiError::validation("导入计划不成立", error.to_string()))?;
            let digest =
                operation_digest(OperationKind::StoragePoolImport, &target, &plan.plan_json);
            Ok((
                OperationKind::StoragePoolImport,
                plan.plan_json,
                target,
                digest,
            ))
        }
    }
}

/// 只要计划本身（不读写任何设备/数据库）。
///
/// 用于提交（`POST /pools`）时重算摘要：它必须与 `GET plan` 时给客户端的那份完全一致，
/// 否则票据会绑定到另一份计划上。
pub fn plan_only(spec: &ParsedSpec) -> Result<BuiltPlan, ApiError> {
    let (operation, plan_json, target, digest) = core_plan(spec)?;
    Ok(BuiltPlan {
        mode: spec.mode,
        operation,
        target,
        plan_json,
        digest,
        filesystem: spec.filesystem,
        devices: spec.devices.clone(),
        mount_path: spec.mount_path.clone(),
        profiles: spec.profiles.clone(),
        fs_uuid: spec.fs_uuid.clone(),
        warnings: Vec::new(),
        blockers: Vec::new(),
    })
}

/// 构造计划（create 或 import），并根据设备快照评估风险。
pub fn build_plan(
    spec: &ParsedSpec,
    devices: &[StorageDeviceInfo],
    existing_pools: &[PoolRecord],
) -> Result<BuiltPlan, ApiError> {
    let mut plan = plan_only(spec)?;

    // ---- 记录冲突 ----
    if existing_pools
        .iter()
        .any(|pool| pool.name.eq_ignore_ascii_case(&spec.name))
    {
        plan.blockers
            .push(format!("名称 {} 已被现有存储池占用", spec.name));
    }
    if existing_pools
        .iter()
        .any(|pool| pool.mount_path == spec.mount_path)
    {
        plan.blockers
            .push(format!("挂载点 {} 已被现有存储池占用", spec.mount_path));
    }

    // ---- profile 风险提示（RAID 不是备份）----
    if let Some((data, _)) = &spec.profiles {
        if let Ok(profile) = BtrfsProfile::from_arg(data) {
            if profile.is_data_loss_risk() {
                plan.warnings.push(format!(
                    "data_profile={} 没有冗余：任意一块设备损坏都会导致数据不可用；RAID 不是备份",
                    profile.as_arg()
                ));
            }
        }
    }

    // ---- 设备快照 ----
    let mut existing_uuid: Option<String> = None;
    for device in &spec.devices {
        let path = device.as_path();
        let Some(info) = devices
            .iter()
            .find(|info| info.stable_id.as_deref() == Some(path.as_str()))
        else {
            plan.blockers.push(format!(
                "设备 {path} 不在设备快照中（可能不存在，或安全扫描未完成）"
            ));
            continue;
        };
        if info.system_disk || info.locked {
            plan.blockers.push(format!(
                "设备 {path} 被系统盘保护策略锁定：{}",
                info.lock_reason.as_deref().unwrap_or("原因未知")
            ));
        }
        if let Some(pool) = existing_pools
            .iter()
            .find(|pool| pool.members.iter().any(|member| member.stable_id == path))
        {
            plan.blockers
                .push(format!("设备 {path} 已被存储池 {} 使用", pool.name));
        }
        if info.kind != "disk" && info.kind != "partition" {
            plan.blockers
                .push(format!("设备 {path} 不是物理整盘（kind={}）", info.kind));
        }
        if info.mounted {
            plan.blockers.push(format!(
                "设备 {path} 正在被挂载（{}）",
                info.in_use_by.as_deref().unwrap_or("未知挂载点")
            ));
        } else if let Some(user) = &info.in_use_by {
            plan.blockers.push(format!("设备 {path} 正被 {user} 占用"));
        }
        if let Some(uuid) = &info.filesystem_uuid {
            existing_uuid.get_or_insert_with(|| uuid.clone());
            plan.warnings.push(format!(
                "设备 {path} 上已有文件系统（UUID {uuid}）；创建会销毁它的数据"
            ));
        }
    }

    let import_uuid = spec.fs_uuid.clone().or(existing_uuid);
    if spec.mode == PlanMode::Import {
        let fs_uuid = import_uuid.clone().ok_or_else(|| {
            ApiError::validation(
                "导入需要 fs_uuid（或设备上已有可识别的文件系统）",
                "fs_uuid",
            )
        })?;
        // UUID 必须落在请求的设备之一上，避免"授权 A 导入 B"。
        // 没有设备快照（Helper 不可用）时不据此下结论，由调用方补 blocker。
        let on_devices = devices.is_empty()
            || devices.iter().any(|info| {
                info.filesystem_uuid.as_deref() == Some(fs_uuid.as_str())
                    && info.stable_id.as_deref().is_some_and(|path| {
                        spec.devices.iter().any(|device| device.as_path() == path)
                    })
            });
        if !on_devices {
            plan.blockers.push(format!(
                "文件系统 UUID {fs_uuid} 不在请求的设备上，拒绝导入"
            ));
        }
    }
    plan.fs_uuid = import_uuid;
    Ok(plan)
}
/// 创建/导入计划在特定模式下的另一份摘要（用于兼容 CLI 的 create 票据导入）。
#[must_use]
pub fn create_digest_for_import(spec: &ParsedSpec) -> Option<String> {
    let stable = stable_devices(&spec.devices);
    let profiles = btrfs_profiles(&spec.profiles).ok().flatten();
    let plan = CreatePoolPlan::new(
        &spec.name,
        spec.filesystem,
        stable,
        &spec.mount_path,
        profiles,
    )
    .ok()?;
    Some(operation_digest(
        OperationKind::StoragePoolCreate,
        &storage_pool_target(&spec.name),
        &plan.plan_json,
    ))
}

// ---------------------------------------------------------------------------
// 执行计划（任务载荷用）
// ---------------------------------------------------------------------------

/// 挂载计划（从池记录派生）。
pub fn mount_plan(pool: &PoolRecord) -> Result<MountPlan, ApiError> {
    MountPlan::new(&pool.fs_uuid, pool.filesystem, pool.mount_path.as_str())
        .map_err(|error| ApiError::validation("挂载计划不成立", error.to_string()))
}

/// 卸载计划。
pub fn unmount_plan(pool: &PoolRecord) -> Result<UnmountPlan, ApiError> {
    UnmountPlan::from_mount(&pool.name, pool.mount_path.as_str())
        .map_err(|error| ApiError::validation("卸载计划不成立", error.to_string()))
}

/// scrub 计划。
pub fn scrub_plan(pool: &PoolRecord) -> Result<ScrubPlan, ApiError> {
    if pool.filesystem != FilesystemKind::Btrfs {
        return Err(ApiError::validation(
            "scrub 只支持 Btrfs 存储池",
            pool.filesystem.as_str(),
        ));
    }
    ScrubPlan::new(&pool.fs_uuid, pool.mount_path.as_str())
        .map_err(|error| ApiError::validation("scrub 计划不成立", error.to_string()))
}

/// 销毁计划。
pub fn destroy_plan(pool: &PoolRecord) -> Result<DestroyPoolPlan, ApiError> {
    let members: Vec<StableDeviceId> = pool
        .members
        .iter()
        .filter_map(|member| StorageDeviceId::from_path(&member.stable_id))
        .map(|device| stable_device(&device))
        .collect();
    DestroyPoolPlan::from_parts(
        pool.id,
        &pool.name,
        pool.filesystem,
        &pool.fs_uuid,
        &members,
        std::path::Path::new(&pool.mount_path),
    )
    .map_err(|error| ApiError::validation("销毁计划不成立", error.to_string()))
}

/// 清空计划（单设备）。
pub fn wipe_plan(
    device: &StorageDeviceId,
    level: ovonas_storage::filesystem::WipeLevel,
) -> Result<WipePlan, ApiError> {
    let stable = stable_devices(std::slice::from_ref(device));
    WipePlan::new(stable, level)
        .map_err(|error| ApiError::validation("清空计划不成立", error.to_string()))
}

/// 设备视图 → 稳定标识（用于成员设备展示与匹配）。
#[must_use]
pub fn device_for_stable_id<'a>(
    devices: &'a [StorageDeviceInfo],
    stable_id: &str,
) -> Option<&'a StorageDeviceInfo> {
    devices
        .iter()
        .find(|device| device.stable_id.as_deref() == Some(stable_id))
}

/// 文件系统类型 → RPC 枚举。
#[must_use]
pub fn filesystem_arg(filesystem: FilesystemKind) -> StorageFilesystem {
    match filesystem {
        FilesystemKind::Ext4 => StorageFilesystem::Ext4,
        FilesystemKind::Btrfs => StorageFilesystem::Btrfs,
    }
}

/// 解析 profile 字符串（仅用于校验）。
pub fn profile_value(value: &str) -> Result<BtrfsProfile, ApiError> {
    BtrfsProfile::from_arg(value)
        .map_err(|error| ApiError::validation("profile 不合法", error.to_string()))
}

/// 计划 JSON 里的步骤数量（用于日志/审计摘要）。
#[must_use]
pub fn step_count(plan_json: &Value) -> usize {
    plan_json
        .get("steps")
        .and_then(Value::as_array)
        .map_or(0, Vec::len)
}

/// 便捷：`json!({"pool_id": ...})` 形式的池动作计划（与 Helper 共用规则）。
#[must_use]
pub fn action_target(pool_id: PoolId) -> String {
    ovonas_common::rpc::storage_pool_id_target(&pool_id.to_string())
}

/// 便捷：把计划 JSON 包成 `{plan, target, operation_digest}` 三元组。
#[must_use]
pub fn plan_envelope(plan_json: &Value, target: &str, digest: &str) -> Value {
    json!({
        "plan": plan_json,
        "target": target,
        "operation_digest": digest,
    })
}

// ---------------------------------------------------------------------------
// 任务载荷（写入 tasks.payload，**不含票据/密码**）
// ---------------------------------------------------------------------------

/// 本次任务被授权的一次性操作声明（op / 目标 / 摘要）。
///
/// 摘要由 Core 用与 Helper 相同的规则算出；对 import 还可能是 CLI 使用的
/// "创建计划摘要"（兼容路径）。票据本身不落库，只存在于 `TaskManager` 内存里。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskAuthorization {
    pub op: OperationKind,
    pub target: String,
    pub operation_digest: String,
}

impl TaskAuthorization {
    /// 把暂存的票据原文与授权声明拼成 RPC 参数。
    #[must_use]
    pub fn ticket_use(&self, token: ovonas_common::rpc::TicketToken) -> TicketUse {
        TicketUse {
            token,
            op: self.op,
            target: self.target.clone(),
            operation_digest: self.operation_digest.clone(),
        }
    }
}

/// 创建/导入任务的主体（计划输入）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskPlanSpec {
    pub name: String,
    pub filesystem: String,
    pub devices: Vec<String>,
    pub mount_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fs_uuid: Option<String>,
}

impl TaskPlanSpec {
    /// 转回计划输入（用于在执行器里复用同一套校验）。
    #[must_use]
    pub fn plan_spec(&self) -> PlanSpec {
        PlanSpec {
            name: self.name.clone(),
            filesystem: self.filesystem.clone(),
            devices: self.devices.clone(),
            mount_path: self.mount_path.clone(),
            data_profile: self.data_profile.clone(),
            metadata_profile: self.metadata_profile.clone(),
            fs_uuid: self.fs_uuid.clone(),
            mode: None,
        }
    }

    #[must_use]
    pub fn from_parsed(spec: &ParsedSpec) -> Self {
        Self {
            name: spec.name.clone(),
            filesystem: spec.filesystem.as_str().to_owned(),
            devices: spec.devices.iter().map(StorageDeviceId::as_path).collect(),
            mount_path: spec.mount_path.clone(),
            data_profile: spec.profiles.as_ref().map(|(data, _)| data.clone()),
            metadata_profile: spec.profiles.as_ref().map(|(_, metadata)| metadata.clone()),
            fs_uuid: spec.fs_uuid.clone(),
        }
    }
}

/// 创建 / 导入任务载荷。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateTaskPayload {
    pub spec: TaskPlanSpec,
    /// 新记录的池标识（创建成功后用它写 `pools`）。
    pub pool_id: PoolId,
    pub authorization: TaskAuthorization,
}

/// 池级操作任务载荷（挂载 / 卸载 / scrub / 销毁）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolTaskPayload {
    pub pool_id: PoolId,
    pub pool_name: String,
    pub filesystem: String,
    pub fs_uuid: String,
    pub mount_path: String,
    #[serde(default)]
    pub devices: Vec<String>,
    /// Btrfs 在线扩容时的新增设备稳定标识。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    pub authorization: TaskAuthorization,
}

impl PoolTaskPayload {
    #[must_use]
    pub fn from_record(record: &PoolRecord, authorization: TaskAuthorization) -> Self {
        Self {
            pool_id: record.id,
            pool_name: record.name.clone(),
            filesystem: record.filesystem.as_str().to_owned(),
            fs_uuid: record.fs_uuid.clone(),
            mount_path: record.mount_path.clone(),
            devices: record.member_paths(),
            device: None,
            authorization,
        }
    }
}

/// 磁盘清空任务载荷。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WipeTaskPayload {
    pub device: String,
    /// 原样保留用户输入（`signatures` / `full-zero`），因为它参与授权摘要。
    pub level: String,
    pub authorization: TaskAuthorization,
}

/// 整盘分区任务载荷。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartitionTaskPayload {
    pub device: String,
    pub authorization: TaskAuthorization,
}

/// 后台文件复制/移动任务载荷。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileTaskPayload {
    /// 源存储池 ID。
    pub pool_id: String,
    /// 目标存储池 ID；缺省表示与源存储池相同（兼容旧任务数据）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_pool_id: Option<String>,
    pub source: String,
    pub destination: String,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default)]
    pub move_source: bool,
    pub user_id: i64,
}

/// 文件任务类型。
pub mod file_kind {
    pub const COPY: &str = "file.copy";
    pub const MOVE: &str = "file.move";
}

/// 任务类型（与 `OperationKind::as_str` 对齐；`storage.pool.import` 单独一型）。
pub mod kind {
    pub const POOL_CREATE: &str = "storage.pool.create";
    pub const POOL_IMPORT: &str = "storage.pool.import";
    pub const MOUNT: &str = "storage.mount";
    pub const UNMOUNT: &str = "storage.unmount";
    pub const SCRUB: &str = "storage.filesystem.check";
    pub const BTRFS_DEVICE_ADD: &str = "storage.btrfs.device_add";
    pub const POOL_DESTROY: &str = "storage.pool.destroy";
    pub const DISK_WIPE: &str = "storage.disk.wipe";
    pub const DISK_PARTITION: &str = "storage.disk.partition";
}

#[cfg(test)]
mod tests {
    use super::*;
    use ovonas_common::rpc::{StorageSmartInfo, operation_digest};

    fn spec(name: &str, fs: &str) -> PlanSpec {
        PlanSpec {
            name: name.to_owned(),
            filesystem: fs.to_owned(),
            devices: vec!["/dev/disk/by-id/ata-A".to_owned()],
            mount_path: "/mnt/tank".to_owned(),
            data_profile: None,
            metadata_profile: None,
            fs_uuid: None,
            mode: None,
        }
    }

    fn device(name: &str, uuid: Option<&str>) -> StorageDeviceInfo {
        StorageDeviceInfo {
            id: name.to_owned(),
            path: format!("/dev/{name}"),
            name: name.to_owned(),
            model: Some("Demo".to_owned()),
            serial: Some("SN".to_owned()),
            vendor: None,
            size_bytes: 1_000,
            kind: "disk".to_owned(),
            transport: "sata".to_owned(),
            stable_id: Some(format!("/dev/disk/by-id/ata-{name}")),
            stable_id_kind: Some("by_id".to_owned()),
            filesystem_uuid: uuid.map(str::to_owned),
            smart: StorageSmartInfo::unknown("未读取"),
            system_disk: false,
            locked: false,
            lock_reason: None,
            mounted: false,
            filesystem: None,
            in_use_by: None,
        }
    }

    #[test]
    fn parse_spec_validates_inputs() {
        assert!(parse_spec(&spec("tank", "btrfs")).is_ok());
        // 空名称 / 非法名称。
        assert!(parse_spec(&spec("  ", "btrfs")).is_err());
        assert!(parse_spec(&spec("a/b", "btrfs")).is_err());
        // 不支持的文件系统。
        assert!(parse_spec(&spec("tank", "xfs")).is_err());
        // 内核名 / 越界路径不是稳定标识。
        for device in ["/dev/sda", "sda", "/etc/passwd"] {
            let mut request = spec("tank", "btrfs");
            request.devices = vec![device.to_owned()];
            assert!(parse_spec(&request).is_err(), "{device} 必须被拒绝");
        }
        // 挂载点。
        for mount in ["relative/path", "/", "/mnt/../etc"] {
            let mut request = spec("tank", "btrfs");
            request.mount_path = mount.to_owned();
            assert!(parse_spec(&request).is_err(), "{mount} 必须被拒绝");
        }
        // ext4 多设备。
        let mut request = spec("tank", "ext4");
        request.devices = vec![
            "/dev/disk/by-id/ata-A".to_owned(),
            "/dev/disk/by-id/ata-B".to_owned(),
        ];
        assert!(parse_spec(&request).is_err());
        // 多设备 btrfs 必须显式给 profile。
        let mut request = spec("tank", "btrfs");
        request.devices = vec![
            "/dev/disk/by-id/ata-A".to_owned(),
            "/dev/disk/by-id/ata-B".to_owned(),
        ];
        assert!(parse_spec(&request).is_err());
        // ext4 不允许 profile。
        let mut request = spec("tank", "ext4");
        request.data_profile = Some("raid1".to_owned());
        request.metadata_profile = Some("raid1".to_owned());
        assert!(parse_spec(&request).is_err());
        // 重复设备。
        let mut request = spec("tank", "ext4");
        request.devices = vec![
            "/dev/disk/by-id/ata-A".to_owned(),
            "/dev/disk/by-id/ata-A".to_owned(),
        ];
        assert!(parse_spec(&request).is_err());
    }

    #[test]
    fn parse_spec_applies_safe_defaults() {
        let parsed = parse_spec(&spec("tank", "btrfs")).expect("单盘 btrfs");
        assert_eq!(
            parsed.profiles,
            Some(("single".to_owned(), "single".to_owned()))
        );
        assert_eq!(parsed.mount_path, "/mnt/tank");

        let mut request = spec("tank", "ext4");
        request.mount_path = "/mnt/tank/".to_owned();
        let parsed = parse_spec(&request).expect("ext4");
        assert_eq!(parsed.profiles, None);
        assert_eq!(parsed.mount_path, "/mnt/tank");

        let mut request = spec("tank", "btrfs");
        request.mode = Some("auto".to_owned());
        assert!(parse_spec(&request).is_err(), "mode 只接受 create/import");
    }

    #[test]
    fn create_plan_digest_matches_the_shared_formula() {
        let parsed = parse_spec(&spec("tank", "btrfs")).expect("spec");
        let plan = plan_only(&parsed).expect("plan");
        assert_eq!(plan.operation, OperationKind::StoragePoolCreate);
        assert_eq!(plan.target, "pool/tank");
        assert_eq!(
            plan.digest,
            operation_digest(
                OperationKind::StoragePoolCreate,
                "pool/tank",
                &plan.plan_json
            )
        );
        assert_eq!(plan.plan_json["kind"], serde_json::json!("create_pool"));
        assert_eq!(plan.plan_json["filesystem"], serde_json::json!("btrfs"));
        assert_eq!(
            plan.devices
                .iter()
                .map(StorageDeviceId::as_path)
                .collect::<Vec<_>>(),
            vec!["/dev/disk/by-id/ata-A"]
        );
    }

    #[test]
    fn import_plan_requires_uuid_and_uses_the_import_operation() {
        let mut request = spec("old", "ext4");
        request.mode = Some("import".to_owned());
        let parsed = parse_spec(&request).expect("结构合法");
        assert!(plan_only(&parsed).is_err(), "导入没有 fs_uuid 必须被拒绝");

        request.fs_uuid = Some("11111111-2222-3333-4444-555555555555".to_owned());
        let parsed = parse_spec(&request).expect("spec");
        let plan = plan_only(&parsed).expect("plan");
        assert_eq!(plan.operation, OperationKind::StoragePoolImport);
        assert_eq!(
            plan.fs_uuid.as_deref(),
            Some("11111111-2222-3333-4444-555555555555")
        );
        assert_eq!(plan.plan_json["kind"], serde_json::json!("import_pool"));
        assert_eq!(
            plan.digest,
            operation_digest(
                OperationKind::StoragePoolImport,
                "pool/old",
                &plan.plan_json
            )
        );
        // 导入摘要与创建摘要必须不同（动作不能串用）。
        let mut create_request = spec("old", "ext4");
        create_request.mode = Some("create".to_owned());
        let create_plan =
            plan_only(&parse_spec(&create_request).expect("create spec")).expect("create");
        assert_ne!(plan.digest, create_plan.digest);
        assert_eq!(
            create_digest_for_import(&parsed),
            Some(create_plan.digest),
            "CLI 兼容摘要必须等于同一规格的创建计划摘要"
        );
    }

    #[test]
    fn build_plan_collects_blockers_for_protected_busy_and_missing_devices() {
        let parsed = parse_spec(&spec("tank", "btrfs")).expect("spec");
        let mut system = device("A", None);
        system.system_disk = true;
        system.locked = true;
        system.lock_reason = Some("主系统磁盘".to_owned());
        let plan = build_plan(&parsed, &[system], &[]).expect("plan");
        assert!(plan.blockers.iter().any(|b| b.contains("系统盘保护")));
        assert!(plan.warnings.iter().any(|w| w.contains("没有冗余")));

        let mut busy = device("A", None);
        busy.mounted = true;
        busy.in_use_by = Some("/mnt/media".to_owned());
        let plan = build_plan(&parsed, &[busy], &[]).expect("plan");
        assert!(plan.blockers.iter().any(|b| b.contains("正在被挂载")));

        let plan = build_plan(&parsed, &[], &[]).expect("plan");
        assert!(plan.blockers.iter().any(|b| b.contains("不存在")));

        let mut virtual_device = device("A", None);
        virtual_device.kind = "virtual".to_owned();
        let plan = build_plan(&parsed, &[virtual_device], &[]).expect("plan");
        assert!(plan.blockers.iter().any(|b| b.contains("不是物理整盘")));
    }

    #[test]
    fn build_plan_reports_existing_pools_and_filesystems() {
        let parsed = parse_spec(&spec("tank", "btrfs")).expect("spec");
        let mut existing = PoolRecord {
            id: PoolId::new(),
            name: "tank".to_owned(),
            filesystem: FilesystemKind::Ext4,
            fs_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
            mount_path: "/mnt/tank".to_owned(),
            data_profile: None,
            metadata_profile: None,
            status: PoolStatus::Online,
            origin: PoolOrigin::Created,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            members: vec![PoolMember::new(&StorageDeviceId::by_id("ata-A"))],
        };
        existing.members[0].role = "data".to_owned();
        let plan = build_plan(
            &parsed,
            &[device("A", Some("99999999-2222-3333-4444-555555555555"))],
            &[existing],
        )
        .expect("plan");
        assert!(plan.blockers.iter().any(|b| b.contains("名称")));
        assert!(plan.blockers.iter().any(|b| b.contains("挂载点")));
        assert!(
            plan.blockers
                .iter()
                .any(|b| b.contains("已被存储池 tank 使用")),
            "{:?}",
            plan.blockers
        );
        assert!(
            plan.warnings.iter().any(|w| w.contains("已有文件系统")),
            "{:?}",
            plan.warnings
        );
        // 创建模式下 fs_uuid 会被推断出来，供"显式导入"建议使用。
        assert_eq!(
            plan.fs_uuid.as_deref(),
            Some("99999999-2222-3333-4444-555555555555")
        );
    }

    #[test]
    fn import_plan_blocks_uuid_on_another_device() {
        let mut request = spec("old", "ext4");
        request.mode = Some("import".to_owned());
        request.fs_uuid = Some("11111111-2222-3333-4444-555555555555".to_owned());
        let parsed = parse_spec(&request).expect("spec");
        // 请求的设备上没有该 UUID。
        let plan = build_plan(
            &parsed,
            &[device(
                "OTHER",
                Some("11111111-2222-3333-4444-555555555555"),
            )],
            &[],
        )
        .expect("plan");
        assert!(plan.blockers.iter().any(|b| b.contains("不在请求的设备上")));

        // UUID 在请求的设备上：没有阻塞项。
        let plan = build_plan(
            &parsed,
            &[device("A", Some("11111111-2222-3333-4444-555555555555"))],
            &[],
        )
        .expect("plan");
        assert!(plan.blockers.is_empty(), "{:?}", plan.blockers);
    }

    #[test]
    fn device_lookup_and_plan_helpers_are_consistent() {
        let devices = vec![device("A", None)];
        assert_eq!(
            device_for_stable_id(&devices, "/dev/disk/by-id/ata-A")
                .map(|device| device.name.as_str()),
            Some("A")
        );
        assert!(device_for_stable_id(&devices, "/dev/disk/by-id/ata-B").is_none());

        assert_eq!(
            filesystem_arg(FilesystemKind::Ext4),
            StorageFilesystem::Ext4
        );
        assert_eq!(
            filesystem_arg(FilesystemKind::Btrfs),
            StorageFilesystem::Btrfs
        );
        assert!(profile_value("raid1").is_ok());
        assert!(profile_value("raid5").is_err(), "RAID5 在第一阶段禁用");
        let pool_id: PoolId = "22222222-2222-3333-4444-555555555555"
            .parse()
            .expect("uuid");
        assert_eq!(
            action_target(pool_id),
            "22222222-2222-3333-4444-555555555555"
        );
        assert_eq!(step_count(&serde_json::json!({"steps": [{}, {}]})), 2);
    }

    #[test]
    fn record_validation_requires_stable_unique_members() {
        let mut record = PoolRecord {
            id: PoolId::new(),
            name: "tank".to_owned(),
            filesystem: FilesystemKind::Ext4,
            fs_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
            mount_path: "/mnt/tank".to_owned(),
            data_profile: None,
            metadata_profile: None,
            status: PoolStatus::Online,
            origin: PoolOrigin::Created,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            members: vec![PoolMember::new(&StorageDeviceId::by_id("ata-A"))],
        };
        record.validate().expect("合法记录");

        record.members = vec![
            PoolMember::new(&StorageDeviceId::by_id("ata-A")),
            PoolMember::new(&StorageDeviceId::by_id("ata-A")),
        ];
        assert!(record.validate().is_err(), "重复成员必须被拒绝");

        record.members = vec![PoolMember {
            stable_id: "/dev/sda".to_owned(),
            stable_id_kind: "by_id".to_owned(),
            role: "data".to_owned(),
        }];
        assert!(record.validate().is_err(), "内核名不能作为成员");
    }
}
