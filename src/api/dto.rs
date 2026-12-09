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
}
