//! API 的对外视图模型（DTO）。
//!
//! 为什么不直接用 `ovonas_common` 的类型做响应体：那两个 crate 里的类型没有
//! （也不应该为了 Web 需求而）实现 `utoipa::ToSchema`。这里的视图类型保持与
//! 共享模型**同一份 JSON 形状**，只是补上 `ToSchema`，并保证不把内部字段
//! （例如密码哈希）意外序列化出去。

use chrono::{DateTime, Utc};
use ovonas_common::audit::AuditEvent;
use ovonas_common::error::Problem;
use ovonas_common::rpc::SystemInfo;
use ovonas_common::secret::SecretString;
use ovonas_common::task::{Task, TaskProgress};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

/// `application/problem+json` 的文档模型，字段与 [`Problem`] 一一对应。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ProblemDoc {
    /// 稳定机器码，例如 `auth.unauthenticated`。
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
}

impl From<Problem> for ProblemDoc {
    fn from(value: Problem) -> Self {
        Self {
            code: value.code,
            message: value.message,
            detail: value.detail,
            trace_id: value.trace_id,
        }
    }
}

impl From<&Problem> for ProblemDoc {
    fn from(value: &Problem) -> Self {
        Self {
            code: value.code.clone(),
            message: value.message.clone(),
            detail: value.detail.clone(),
            trace_id: value.trace_id.clone(),
        }
    }
}

/// 任务进度。
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct ProgressView {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub percent: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
}

impl From<&TaskProgress> for ProgressView {
    fn from(value: &TaskProgress) -> Self {
        Self {
            percent: value.percent,
            message: value.message.clone(),
            stage: value.stage.clone(),
        }
    }
}

/// 任务视图。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TaskView {
    pub id: String,
    pub kind: String,
    /// `queued` / `running` / `succeeded` / `failed` / `cancelled` / `interrupted`。
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[schema(value_type = Object)]
    pub payload: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub progress: Option<ProgressView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ProblemDoc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_id: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<&Task> for TaskView {
    fn from(value: &Task) -> Self {
        Self {
            id: value.id.to_string(),
            kind: value.kind.clone(),
            status: value.status.as_str().to_owned(),
            target: value.target.clone(),
            payload: value.payload.clone(),
            progress: value.progress.as_ref().map(ProgressView::from),
            result: value.result.clone(),
            error: value.error.as_ref().map(ProblemDoc::from),
            owner: value.owner.map(|id| id.get()),
            audit_id: value.audit_id.map(|id| id.to_string()),
            created_at: value.created_at,
            updated_at: value.updated_at,
        }
    }
}

/// 任务列表。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TaskList {
    pub items: Vec<TaskView>,
}

/// 系统信息（镜像 `ovonas_common::rpc::SystemInfo`）。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SystemInfoView {
    pub hostname: String,
    pub os_name: String,
    pub os_version: String,
    pub kernel: String,
    pub arch: String,
    pub cpu_count: u32,
    pub memory_total_kib: u64,
    pub memory_available_kib: u64,
    pub uptime_secs: u64,
    pub load_average: [f64; 3],
    pub ovonas_version: String,
    pub helper_privileged: bool,
}

impl From<SystemInfo> for SystemInfoView {
    fn from(value: SystemInfo) -> Self {
        Self {
            hostname: value.hostname,
            os_name: value.os_name,
            os_version: value.os_version,
            kernel: value.kernel,
            arch: value.arch,
            cpu_count: value.cpu_count,
            memory_total_kib: value.memory_total_kib,
            memory_available_kib: value.memory_available_kib,
            uptime_secs: value.uptime_secs,
            load_average: value.load_average,
            ovonas_version: value.ovonas_version,
            helper_privileged: value.helper_privileged,
        }
    }
}

/// Helper 可达性。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct HelperHealth {
    pub reachable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// 健康检查结果。HTTP 状态码恒为 200，`status` 用 `ok` / `degraded` 表达降级。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct HealthResponse {
    /// `ok` 或 `degraded`。
    pub status: String,
    pub version: String,
    pub uptime_secs: u64,
    pub helper: HelperHealth,
}

/// 当前登录用户。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UserView {
    pub id: i64,
    pub username: String,
    /// `administrator` / `operator` / `user` / `readonly`。
    pub role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_uid: Option<u32>,
}

/// 登录请求。`password` 用 [`SecretString`] 承载：`Debug` 打码、`Drop` 零化。
#[derive(Debug, Deserialize, ToSchema)]
pub struct LoginRequest {
    pub username: String,
    #[schema(value_type = String, format = Password)]
    pub password: SecretString,
}

/// 登录响应。`csrf_token` 必须由前端放进 `X-CSRF-Token` 头。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct LoginResponse {
    pub user: UserView,
    /// 非 HttpOnly：前端读出来放请求头，与 Cookie 组成双提交校验。
    pub csrf_token: String,
    pub expires_at: DateTime<Utc>,
}

/// 当前会话。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SessionResponse {
    pub user: UserView,
    pub csrf_token: String,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub idle_expires_at: DateTime<Utc>,
    pub absolute_expires_at: DateTime<Utc>,
}

/// 二次认证请求：密码只转发给 Helper，Core 不保存、不记录。
#[derive(Debug, Deserialize, ToSchema)]
pub struct ReauthRequest {
    /// 宿主机用户名；缺省时用当前登录名。
    #[serde(default)]
    pub admin_user: Option<String>,
    #[schema(value_type = String, format = Password)]
    pub password: SecretString,
    /// 高危操作类型，例如 `storage.pool.create`。
    pub op: String,
    /// 稳定目标标识（`/dev/disk/by-id/...`），禁止 `/dev/sdX`。
    pub target: String,
    /// 操作摘要，防止"授权 A 执行 B"。
    pub operation_digest: String,
}

/// 一次性授权结果（只转发 Helper 签发的令牌，不含密码）。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ReauthResponse {
    pub token: String,
    pub op: String,
    pub target: String,
    pub expires_at: DateTime<Utc>,
}

/// 审计事件里的主体。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ActorView {
    pub kind: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
}

/// 审计事件视图。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AuditEventView {
    pub id: String,
    pub at: DateTime<Utc>,
    pub source: String,
    pub actor: ActorView,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub detail: Option<Value>,
}

impl From<&AuditEvent> for AuditEventView {
    fn from(value: &AuditEvent) -> Self {
        Self {
            id: value.id.to_string(),
            at: value.at,
            source: value.source.as_str().to_owned(),
            actor: ActorView {
                kind: value.actor.kind.clone(),
                name: value.actor.name.clone(),
                uid: value.actor.uid,
            },
            action: value.action.clone(),
            target: value.target.clone(),
            outcome: value.outcome.as_str().to_owned(),
            request_id: value.request_id.clone(),
            detail: value.detail.clone(),
        }
    }
}

/// 审计事件列表。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AuditEventList {
    pub items: Vec<AuditEventView>,
    #[serde(default)]
    pub total: i64,
}

// ---------------------------------------------------------------------------
// P1：用户与组
// ---------------------------------------------------------------------------

/// 管理视图里的用户（密码由映射的宿主机 Linux 账号管理，不在此返回）。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ManagedUserView {
    pub id: i64,
    pub username: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// `administrator` / `operator` / `user` / `readonly`。
    pub role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_uid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_gid: Option<u32>,
    pub disabled: bool,
    /// 首次安装创建的受保护超级管理员：不可禁用、删除或降级。
    pub is_super_admin: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// 删除该用户所需的票据参数；只在单用户详情里返回。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deletion_hint: Option<DeletionHint>,
}

/// 删除用户的票据参数。前端把 `op`/`target`/`operation_digest` 原样提交给
/// `POST /api/v1/auth/reauth`，再把返回的 token 放进 `DELETE /users/{id}` 的 `ticket`。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DeletionHint {
    pub op: String,
    pub target: String,
    pub operation_digest: String,
}

impl ManagedUserView {
    /// `with_hint` 只在单用户详情里为 true。
    #[must_use]
    pub fn from_record(value: &crate::users::UserRecord, with_hint: bool) -> Self {
        Self {
            id: value.id,
            username: value.username.clone(),
            display_name: value.display_name.clone(),
            role: value.role.as_str().to_owned(),
            host_uid: value.host_uid,
            host_gid: value.host_gid,
            disabled: value.disabled,
            is_super_admin: value.is_super_admin,
            created_at: value.created_at,
            updated_at: value.updated_at,
            deletion_hint: with_hint.then(|| DeletionHint {
                op: ovonas_common::rpc::OperationKind::UserDelete
                    .as_str()
                    .to_owned(),
                target: ovonas_common::rpc::user_delete_target(value.id),
                operation_digest: ovonas_common::rpc::user_delete_digest(value.id, &value.username),
            }),
        }
    }
}

/// 用户列表。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UserList {
    pub items: Vec<ManagedUserView>,
}

/// 自动分配的宿主机 Linux UID/GID 建议。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct HostIdsView {
    pub host_uid: u32,
    pub host_gid: u32,
}

/// 创建用户请求。
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateUserRequest {
    pub username: String,
    #[serde(default)]
    pub display_name: Option<String>,
    /// 缺省为 `user`。
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub host_uid: Option<u32>,
    #[serde(default)]
    pub host_gid: Option<u32>,
    #[schema(value_type = String, format = Password)]
    pub password: SecretString,
    #[serde(default)]
    pub disabled: Option<bool>,
}

/// 更新用户请求；字段缺省表示不修改。
#[derive(Debug, Default, Deserialize, ToSchema)]
pub struct UpdateUserRequest {
    /// 新用户名（登录名）；修改需要重新认证票据。
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub host_uid: Option<u32>,
    #[serde(default)]
    pub host_gid: Option<u32>,
    #[serde(default)]
    pub disabled: Option<bool>,
    /// 新密码；通过 Helper `chpasswd` 更新映射的宿主机 Linux 账号，并吊销该用户现有会话。
    #[serde(default)]
    #[schema(value_type = Option<String>, format = Password)]
    pub password: Option<SecretString>,
}

/// 删除用户请求：必须携带 `POST /auth/reauth` 签发的一次性票据。
#[derive(Debug, Deserialize, ToSchema)]
pub struct DeleteUserRequest {
    pub ticket: String,
    /// 二次确认：必须与目标用户名完全一致。
    pub confirm_username: String,
}

/// 组成员（精简视图）。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct GroupMemberView {
    pub id: i64,
    pub username: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

/// 组。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct GroupView {
    pub id: i64,
    pub name: String,
    pub gid: u32,
    pub created_at: DateTime<Utc>,
    pub members: Vec<GroupMemberView>,
}

impl From<&crate::users::GroupWithMembers> for GroupView {
    fn from(value: &crate::users::GroupWithMembers) -> Self {
        Self {
            id: value.group.id,
            name: value.group.name.clone(),
            gid: value.group.gid,
            created_at: value.group.created_at,
            members: value
                .members
                .iter()
                .map(|user| GroupMemberView {
                    id: user.id,
                    username: user.username.clone(),
                    display_name: user.display_name.clone(),
                })
                .collect(),
        }
    }
}

/// 组列表。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct GroupList {
    pub items: Vec<GroupView>,
}

/// 创建组请求。
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateGroupRequest {
    pub name: String,
    #[serde(default)]
    pub gid: Option<u32>,
}

// ---------------------------------------------------------------------------
// P1：监控 / 网络 / 服务 / 依赖
// ---------------------------------------------------------------------------

/// CPU 指标。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CpuMetricsView {
    pub cores: u32,
    pub usage_percent: f64,
    pub user_percent: f64,
    pub system_percent: f64,
    pub iowait_percent: f64,
}

/// 内存指标。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct MemoryMetricsView {
    pub total_kib: u64,
    pub available_kib: u64,
    pub used_kib: u64,
    pub used_percent: f64,
}

/// Swap 指标。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SwapMetricsView {
    pub total_kib: u64,
    pub free_kib: u64,
    pub used_kib: u64,
}

/// 网络接口计数。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct NetworkCountersView {
    pub interface: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
}

/// 块设备计数。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DiskStatsView {
    pub device: String,
    pub reads_completed: u64,
    pub writes_completed: u64,
    pub read_sectors: u64,
    pub write_sectors: u64,
    pub io_in_progress: u64,
}

/// 系统指标快照。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SystemMetricsView {
    pub sampled_at: DateTime<Utc>,
    pub uptime_secs: u64,
    pub load_average: [f64; 3],
    pub cpu: CpuMetricsView,
    pub memory: MemoryMetricsView,
    pub swap: SwapMetricsView,
    pub network: Vec<NetworkCountersView>,
    pub disks: Vec<DiskStatsView>,
}

impl From<ovonas_common::rpc::SystemMetrics> for SystemMetricsView {
    fn from(value: ovonas_common::rpc::SystemMetrics) -> Self {
        Self {
            sampled_at: value.sampled_at,
            uptime_secs: value.uptime_secs,
            load_average: value.load_average,
            cpu: CpuMetricsView {
                cores: value.cpu.cores,
                usage_percent: value.cpu.usage_percent,
                user_percent: value.cpu.user_percent,
                system_percent: value.cpu.system_percent,
                iowait_percent: value.cpu.iowait_percent,
            },
            memory: MemoryMetricsView {
                total_kib: value.memory.total_kib,
                available_kib: value.memory.available_kib,
                used_kib: value.memory.used_kib,
                used_percent: value.memory.used_percent,
            },
            swap: SwapMetricsView {
                total_kib: value.swap.total_kib,
                free_kib: value.swap.free_kib,
                used_kib: value.swap.used_kib,
            },
            network: value
                .network
                .into_iter()
                .map(|item| NetworkCountersView {
                    interface: item.interface,
                    rx_bytes: item.rx_bytes,
                    tx_bytes: item.tx_bytes,
                    rx_packets: item.rx_packets,
                    tx_packets: item.tx_packets,
                    rx_errors: item.rx_errors,
                    tx_errors: item.tx_errors,
                })
                .collect(),
            disks: value
                .disks
                .into_iter()
                .map(|item| DiskStatsView {
                    device: item.device,
                    reads_completed: item.reads_completed,
                    writes_completed: item.writes_completed,
                    read_sectors: item.read_sectors,
                    write_sectors: item.write_sectors,
                    io_in_progress: item.io_in_progress,
                })
                .collect(),
        }
    }
}

/// 接口地址。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct InterfaceAddressView {
    pub address: String,
    pub prefix_len: u8,
    /// `ipv4` / `ipv6`。
    pub family: String,
}

/// 网络接口。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct NetworkInterfaceView {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    pub up: bool,
    pub loopback: bool,
    pub addresses: Vec<InterfaceAddressView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speed_mbps: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duplex: Option<String>,
    #[serde(default)]
    pub oper_state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub carrier: Option<bool>,
}

impl From<ovonas_common::rpc::NetworkInterface> for NetworkInterfaceView {
    fn from(item: ovonas_common::rpc::NetworkInterface) -> Self {
        Self {
            name: item.name,
            mac: item.mac,
            up: item.up,
            loopback: item.loopback,
            addresses: item
                .addresses
                .into_iter()
                .map(|address| InterfaceAddressView {
                    address: address.address,
                    prefix_len: address.prefix_len,
                    family: address.family,
                })
                .collect(),
            mtu: item.mtu,
            speed_mbps: item.speed_mbps,
            duplex: item.duplex,
            oper_state: item.oper_state,
            carrier: item.carrier,
        }
    }
}

/// 网关/多网关条目。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct NetworkGatewayView {
    pub interface: String,
    pub family: String,
    pub gateway: String,
    pub metric: u32,
}

impl From<ovonas_common::rpc::NetworkGateway> for NetworkGatewayView {
    fn from(value: ovonas_common::rpc::NetworkGateway) -> Self {
        Self {
            interface: value.interface,
            family: value.family,
            gateway: value.gateway,
            metric: value.metric,
        }
    }
}

impl From<NetworkGatewayView> for ovonas_common::rpc::NetworkGateway {
    fn from(value: NetworkGatewayView) -> Self {
        Self {
            interface: value.interface,
            family: value.family,
            gateway: value.gateway,
            metric: value.metric,
        }
    }
}

/// 接口持久化配置。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct NetworkInterfaceConfigView {
    pub name: String,
    pub mtu: u32,
    pub ipv4_mode: String,
    #[serde(default)]
    pub ipv4_addresses: Vec<String>,
    pub ipv6_mode: String,
    #[serde(default)]
    pub ipv6_addresses: Vec<String>,
}

impl From<ovonas_common::rpc::NetworkInterfaceConfig> for NetworkInterfaceConfigView {
    fn from(value: ovonas_common::rpc::NetworkInterfaceConfig) -> Self {
        Self {
            name: value.name,
            mtu: value.mtu,
            ipv4_mode: value.ipv4_mode,
            ipv4_addresses: value.ipv4_addresses,
            ipv6_mode: value.ipv6_mode,
            ipv6_addresses: value.ipv6_addresses,
        }
    }
}

impl From<NetworkInterfaceConfigView> for ovonas_common::rpc::NetworkInterfaceConfig {
    fn from(value: NetworkInterfaceConfigView) -> Self {
        Self {
            name: value.name,
            mtu: value.mtu,
            ipv4_mode: value.ipv4_mode,
            ipv4_addresses: value.ipv4_addresses,
            ipv6_mode: value.ipv6_mode,
            ipv6_addresses: value.ipv6_addresses,
        }
    }
}

/// DNS 配置。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct NetworkDnsConfigView {
    pub mode: String,
    #[serde(default)]
    pub servers: Vec<String>,
    #[serde(default)]
    pub search_domains: Vec<String>,
    pub encryption: String,
    #[serde(default)]
    pub tls_hostname: String,
    #[serde(default)]
    pub doh_provider: String,
}

impl From<ovonas_common::rpc::NetworkDnsConfig> for NetworkDnsConfigView {
    fn from(value: ovonas_common::rpc::NetworkDnsConfig) -> Self {
        Self {
            mode: value.mode,
            servers: value.servers,
            search_domains: value.search_domains,
            encryption: value.encryption,
            tls_hostname: value.tls_hostname,
            doh_provider: value.doh_provider,
        }
    }
}

impl From<NetworkDnsConfigView> for ovonas_common::rpc::NetworkDnsConfig {
    fn from(value: NetworkDnsConfigView) -> Self {
        Self {
            mode: value.mode,
            servers: value.servers,
            search_domains: value.search_domains,
            encryption: value.encryption,
            tls_hostname: value.tls_hostname,
            doh_provider: value.doh_provider,
        }
    }
}

/// 完整网络配置（请求体与状态视图共用同一形状）。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct NetworkConfigView {
    pub interfaces: Vec<NetworkInterfaceConfigView>,
    #[serde(default)]
    pub gateways: Vec<NetworkGatewayView>,
    pub dns: NetworkDnsConfigView,
    pub performance_mode: String,
}

impl From<ovonas_common::rpc::NetworkConfig> for NetworkConfigView {
    fn from(value: ovonas_common::rpc::NetworkConfig) -> Self {
        Self {
            interfaces: value
                .interfaces
                .into_iter()
                .map(NetworkInterfaceConfigView::from)
                .collect(),
            gateways: value
                .gateways
                .into_iter()
                .map(NetworkGatewayView::from)
                .collect(),
            dns: value.dns.into(),
            performance_mode: value.performance_mode,
        }
    }
}

impl From<NetworkConfigView> for ovonas_common::rpc::NetworkConfig {
    fn from(value: NetworkConfigView) -> Self {
        Self {
            interfaces: value
                .interfaces
                .into_iter()
                .map(ovonas_common::rpc::NetworkInterfaceConfig::from)
                .collect(),
            gateways: value.gateways.into_iter().map(Into::into).collect(),
            dns: value.dns.into(),
            performance_mode: value.performance_mode,
        }
    }
}

/// 待确认的网络变更。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct NetworkPendingChangeView {
    pub change_id: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub config: NetworkConfigView,
}

/// 网络信息。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct NetworkInfoView {
    pub hostname: String,
    pub interfaces: Vec<NetworkInterfaceView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_gateway: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gateway_interface: Option<String>,
    pub dns_servers: Vec<String>,
    pub search_domains: Vec<String>,
    #[serde(default)]
    pub gateways: Vec<NetworkGatewayView>,
    #[serde(default)]
    pub dns_over_tls: bool,
    #[serde(default)]
    pub dns_encryption: String,
    pub performance_mode: String,
    pub config: NetworkConfigView,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_change: Option<NetworkPendingChangeView>,
}

impl From<ovonas_common::rpc::NetworkInfo> for NetworkInfoView {
    fn from(value: ovonas_common::rpc::NetworkInfo) -> Self {
        Self {
            hostname: value.hostname,
            interfaces: value
                .interfaces
                .into_iter()
                .map(NetworkInterfaceView::from)
                .collect(),
            default_gateway: value.default_gateway,
            gateway_interface: value.gateway_interface,
            dns_servers: value.dns_servers,
            search_domains: value.search_domains,
            gateways: value
                .gateways
                .into_iter()
                .map(NetworkGatewayView::from)
                .collect(),
            dns_over_tls: value.dns_over_tls,
            dns_encryption: value.dns_encryption,
            performance_mode: value.performance_mode,
            config: value.config.into(),
            pending_change: value
                .pending_change
                .map(|pending| NetworkPendingChangeView {
                    change_id: pending.change_id,
                    created_at: pending.created_at,
                    expires_at: pending.expires_at,
                    config: pending.config.into(),
                }),
        }
    }
}

/// 网络配置应用结果。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct NetworkConfigureResultView {
    pub change_id: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub config: NetworkConfigView,
    #[serde(default)]
    pub changed_interfaces: Vec<String>,
}

impl From<ovonas_common::rpc::NetworkConfigureResult> for NetworkConfigureResultView {
    fn from(value: ovonas_common::rpc::NetworkConfigureResult) -> Self {
        Self {
            change_id: value.change_id,
            created_at: value.created_at,
            expires_at: value.expires_at,
            config: value.config.into(),
            changed_interfaces: value.changed_interfaces,
        }
    }
}

/// 确认结果。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct NetworkConfirmResultView {
    pub change_id: String,
    pub confirmed: bool,
}

/// 回滚结果。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct NetworkRollbackResultView {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub change_id: Option<String>,
    pub rolled_back: bool,
}

/// systemd 单元状态。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ServiceStatusView {
    pub unit: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub load_state: String,
    pub active_state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub_state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unit_file_state: Option<String>,
    pub present: bool,
}

/// 服务状态列表。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ServiceStatusListView {
    pub services: Vec<ServiceStatusView>,
}

impl From<ovonas_common::rpc::ServiceStatusList> for ServiceStatusListView {
    fn from(value: ovonas_common::rpc::ServiceStatusList) -> Self {
        Self {
            services: value
                .services
                .into_iter()
                .map(|item| ServiceStatusView {
                    unit: item.unit,
                    description: item.description,
                    load_state: item.load_state,
                    active_state: item.active_state,
                    sub_state: item.sub_state,
                    unit_file_state: item.unit_file_state,
                    present: item.present,
                })
                .collect(),
        }
    }
}

/// 依赖项。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DependencyItemView {
    pub capability: String,
    pub program: String,
    /// `required` / `optional` / `recommended` / `conflict`。
    pub class: String,
    pub present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// 发行版信息。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DistroInfoView {
    pub id: String,
    pub id_like: Vec<String>,
    pub pretty_name: String,
}

/// 依赖检查报告。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DependencyReportView {
    pub distro: DistroInfoView,
    pub items: Vec<DependencyItemView>,
    pub missing_required: Vec<String>,
    pub missing_optional: Vec<String>,
    pub install_packages: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_command: Option<String>,
    pub checked_at: DateTime<Utc>,
}

impl From<ovonas_common::rpc::DependencyReport> for DependencyReportView {
    fn from(value: ovonas_common::rpc::DependencyReport) -> Self {
        Self {
            distro: DistroInfoView {
                id: value.distro.id,
                id_like: value.distro.id_like,
                pretty_name: value.distro.pretty_name,
            },
            items: value
                .items
                .into_iter()
                .map(|item| DependencyItemView {
                    capability: item.capability,
                    program: item.program,
                    class: item.class.as_str().to_owned(),
                    present: item.present,
                    version: item.version,
                    path: item.path,
                    note: item.note,
                })
                .collect(),
            missing_required: value.missing_required,
            missing_optional: value.missing_optional,
            install_packages: value.install_packages,
            install_command: value.install_command,
            checked_at: value.checked_at,
        }
    }
}

// ---------------------------------------------------------------------------
// P1：设置
// ---------------------------------------------------------------------------

/// 设置里的存储段。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SettingsStorageView {
    pub pool_root: String,
    pub strict_pool_root: bool,
}

/// 设置里的认证段（**不含**任何密钥，PAM service 名不是秘密）。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SettingsAuthView {
    pub session_absolute_hours: i64,
    pub session_idle_minutes: i64,
    pub login_max_failures: u32,
    pub lockout_minutes: i64,
    pub pam_service: String,
}

/// 公开的安全配置子集。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SettingsView {
    pub bind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_bind: Option<String>,
    pub hostname: String,
    pub storage: SettingsStorageView,
    pub auth: SettingsAuthView,
    pub version: String,
    /// PATCH 写入 config.toml 后需要重启 Core 才能完全生效。
    pub restart_required: bool,
}

/// 更新设置请求：只允许白名单键。
#[derive(Debug, Default, Deserialize, ToSchema)]
pub struct UpdateSettingsRequest {
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub session_idle_minutes: Option<i64>,
    #[serde(default)]
    pub storage: Option<UpdateSettingsStorage>,
}

/// 可写的存储设置。
#[derive(Debug, Default, Deserialize, ToSchema)]
pub struct UpdateSettingsStorage {
    #[serde(default)]
    pub strict_pool_root: Option<bool>,
}

// ---------------------------------------------------------------------------
// P2 存储（§4 / ADR-0013）
// ---------------------------------------------------------------------------

/// SMART 摘要。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StorageSmartView {
    /// `passed` / `failed` / `unknown`。
    pub health: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temperature_celsius: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub power_on_hours: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// 一块块设备的只读视图（字段与 `ovonas_common::rpc::StorageDeviceInfo` 一致）。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StorageDeviceView {
    pub id: String,
    /// `/dev/sda`（**仅供展示**，不能作为授权目标）。
    pub path: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    pub size_bytes: u64,
    pub kind: String,
    pub transport: String,
    /// 完整稳定路径（`/dev/disk/by-id/...`），直接用作授权目标。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stable_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stable_id_kind: Option<String>,
    /// 设备上现有的文件系统 UUID（用于"显式导入"与创建前的警告）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filesystem_uuid: Option<String>,
    pub smart: StorageSmartView,
    pub system_disk: bool,
    pub locked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lock_reason: Option<String>,
    pub mounted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filesystem: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub in_use_by: Option<String>,
}

impl From<ovonas_common::rpc::StorageDeviceInfo> for StorageDeviceView {
    fn from(value: ovonas_common::rpc::StorageDeviceInfo) -> Self {
        Self {
            id: value.id,
            path: value.path,
            name: value.name,
            model: value.model,
            serial: value.serial,
            vendor: value.vendor,
            size_bytes: value.size_bytes,
            kind: value.kind,
            transport: value.transport,
            stable_id: value.stable_id,
            stable_id_kind: value.stable_id_kind,
            filesystem_uuid: value.filesystem_uuid,
            smart: StorageSmartView {
                health: value.smart.health,
                temperature_celsius: value.smart.temperature_celsius,
                power_on_hours: value.smart.power_on_hours,
                message: value.smart.message,
            },
            system_disk: value.system_disk,
            locked: value.locked,
            lock_reason: value.lock_reason,
            mounted: value.mounted,
            filesystem: value.filesystem,
            in_use_by: value.in_use_by,
        }
    }
}

/// `GET /api/v1/storage/devices`
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StorageDeviceList {
    pub items: Vec<StorageDeviceView>,
}

/// 计划请求（`POST /storage/pools/plan`）。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StoragePlanRequest {
    pub name: String,
    /// `ext4` / `btrfs`。
    pub filesystem: String,
    /// 设备稳定标识（`/dev/disk/by-id/...`），禁止 `/dev/sdX`。
    #[serde(default)]
    pub devices: Vec<String>,
    pub mount_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_profile: Option<String>,
    /// 显式导入时给出；缺省时从设备快照推断。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fs_uuid: Option<String>,
    /// `create`（默认）/ `import`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
}

/// 创建请求：计划字段 + 一次性票据 + 操作摘要。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StorageCreateRequest {
    pub name: String,
    pub filesystem: String,
    #[serde(default)]
    pub devices: Vec<String>,
    pub mount_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_profile: Option<String>,
    /// 一次性授权；缺省时回退到 `X-Ovonas-Ticket` 头（仍然只消费一次）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>, format = Password)]
    pub ticket: Option<SecretString>,
    /// `/storage/pools/plan` 返回的摘要；必须与 Core 重建的计划一致。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_digest: Option<String>,
}

/// 导入请求：与创建相同，额外允许指定已有文件系统 UUID。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StorageImportRequest {
    pub name: String,
    pub filesystem: String,
    #[serde(default)]
    pub devices: Vec<String>,
    pub mount_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fs_uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>, format = Password)]
    pub ticket: Option<SecretString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_digest: Option<String>,
}

/// 池级动作请求（挂载 / 卸载 / scrub / 销毁 / 删除记录）。
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct StorageActionRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>, format = Password)]
    pub ticket: Option<SecretString>,
    /// 可选：客户端自己算的摘要；给出时必须与 Core 一致。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_digest: Option<String>,
}

/// Btrfs 在线扩容请求。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StorageExpandRequest {
    /// 新加入存储池的空白磁盘稳定标识（`/dev/disk/by-id/...`）。
    pub device: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>, format = Password)]
    pub ticket: Option<SecretString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_digest: Option<String>,
}

/// 磁盘清空请求。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StorageWipeRequest {
    /// `signatures` / `full_zero`（`full-zero` 也接受）。
    pub level: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>, format = Password)]
    pub ticket: Option<SecretString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_digest: Option<String>,
}

/// `POST /api/v1/storage/devices/{stable_id}/partition` 请求体。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StoragePartitionRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>, format = Password)]
    pub ticket: Option<SecretString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_digest: Option<String>,
}

/// 计划里的导入建议（创建模式下若设备上已有文件系统）。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StorageImportSuggestion {
    #[schema(value_type = Object)]
    pub plan: Value,
    pub target: String,
    pub operation_digest: String,
    pub fs_uuid: String,
}

/// 计划响应。`blockers` 非空时计划不可执行（Helper 也会独立拒绝）。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StoragePlanResponse {
    #[schema(value_type = Object)]
    pub plan: Value,
    pub target: String,
    pub operation_digest: String,
    pub warnings: Vec<String>,
    pub blockers: Vec<String>,
    pub filesystem: String,
    pub devices: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fs_uuid: Option<String>,
    /// 同一组设备可以直接"显式导入"时的另一份计划（另行授权）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub import: Option<StorageImportSuggestion>,
}

/// `{ "task_id": "..." }`。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TaskAccepted {
    pub task_id: String,
    /// 入队后的任务状态（通常是 `queued`）。
    pub status: String,
}

/// 取消任务的结果。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TaskCancelResult {
    pub task_id: String,
    pub status: String,
    /// `true`：排队任务已直接取消；`false`：运行中，只记录了"请求取消"。
    pub cancelled: bool,
}

/// Btrfs Data / Metadata profile。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PoolProfilesView {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<String>,
}

/// 容量（字节）。未知时三项都是 0（`capacity_source` = `unknown`）。
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct PoolCapacityView {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub free_bytes: u64,
}

/// 存储池视图。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PoolView {
    pub id: String,
    pub name: String,
    pub fs_uuid: String,
    pub mount_path: String,
    pub filesystem: String,
    pub status: String,
    /// 成员稳定标识（`/dev/disk/by-id/...`）。
    pub members: Vec<String>,
    pub profiles: PoolProfilesView,
    pub capacity: PoolCapacityView,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    // ---- 兼容 CLI 的只读别名（同一份数据，不额外查询）----
    #[serde(default)]
    pub devices: Vec<String>,
    #[serde(default)]
    pub size_bytes: u64,
    #[serde(default)]
    pub used_bytes: u64,
    #[serde(default)]
    pub available_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_profile: Option<String>,
    #[serde(default)]
    pub mounted: bool,
    #[serde(default)]
    pub missing_devices: Vec<String>,
}

/// 成员设备详情。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PoolMemberDeviceView {
    pub stable_id: String,
    /// `/dev/sda`；设备当前不在场时为空。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    /// `present` / `mounted` / `missing` / `unknown`。
    pub state: String,
}

/// 存储池详情（视图 + 成员设备）。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PoolDetailView {
    #[serde(flatten)]
    pub pool: PoolView,
    pub member_devices: Vec<PoolMemberDeviceView>,
}

/// 存储池列表。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PoolList {
    pub items: Vec<PoolView>,
}
