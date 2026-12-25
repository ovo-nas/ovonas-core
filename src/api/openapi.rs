//! `GET /api/v1/openapi.json`：由 utoipa 从 handler 标注生成。
//!
//! 生成物是构建产物的一部分：前端 / CLI 直接消费，不在仓库里手写 OpenAPI 文件。

use axum::Json;
use utoipa::OpenApi;

use crate::api::{
    audit, auth, dto, groups, health, settings, shares, storage, system, tasks, users,
};

/// 聚合所有 handler 的 OpenAPI 文档。
#[derive(Debug, OpenApi)]
#[openapi(
    info(
        title = "ovoNAS Core API",
        version = "0.1.0",
        description = "ovoNAS 管理 API。认证方式：登录后使用 HttpOnly 会话 Cookie；\
非安全方法必须携带登录响应里的 CSRF token（请求头 `X-CSRF-Token`）。\
错误统一为 `application/problem+json`，`code` 是稳定机器码。"
    ),
    paths(
        auth::login,
        auth::logout,
        auth::session,
        auth::reauth,
        health::health,
        system::system_info,
        system::metrics,
        system::network,
        system::services,
        system::dependencies,
        users::list_users,
        users::create_user,
        users::get_user,
        users::update_user,
        users::delete_user,
        groups::list_groups,
        groups::create_group,
        groups::add_member,
        groups::remove_member,
        settings::get_settings,
        settings::update_settings,
        shares::list_shares,
        shares::create_share,
        shares::get_share,
        shares::update_share,
        shares::delete_share,
        tasks::list_tasks,
        tasks::get_task,
        tasks::task_events,
        tasks::cancel_task,
        storage::list_devices,
        storage::plan_pool,
        storage::create_pool,
        storage::import_pool,
        storage::list_pools,
        storage::get_pool,
        storage::mount_pool,
        storage::unmount_pool,
        storage::scrub_pool,
        storage::destroy_pool,
        storage::delete_pool,
        storage::wipe_device,
        audit::list_events,
    ),
    components(schemas(
        dto::ProblemDoc,
        dto::TaskView,
        dto::TaskList,
        dto::ProgressView,
        dto::SystemInfoView,
        dto::HealthResponse,
        dto::HelperHealth,
        dto::UserView,
        dto::LoginRequest,
        dto::LoginResponse,
        dto::SessionResponse,
        dto::ReauthRequest,
        dto::ReauthResponse,
        dto::AuditEventView,
        dto::AuditEventList,
        dto::ActorView,
        dto::ManagedUserView,
        dto::DeletionHint,
        dto::UserList,
        dto::CreateUserRequest,
        dto::UpdateUserRequest,
        dto::DeleteUserRequest,
        dto::GroupView,
        dto::GroupList,
        dto::GroupMemberView,
        dto::CreateGroupRequest,
        shares::ShareView,
        shares::ShareList,
        shares::CreateShareRequest,
        shares::UpdateShareRequest,
        dto::SystemMetricsView,
        dto::CpuMetricsView,
        dto::MemoryMetricsView,
        dto::SwapMetricsView,
        dto::NetworkCountersView,
        dto::DiskStatsView,
        dto::NetworkInfoView,
        dto::NetworkInterfaceView,
        dto::InterfaceAddressView,
        dto::ServiceStatusListView,
        dto::ServiceStatusView,
        dto::DependencyReportView,
        dto::DependencyItemView,
        dto::DistroInfoView,
        dto::SettingsView,
        dto::SettingsStorageView,
        dto::SettingsAuthView,
        dto::UpdateSettingsRequest,
        dto::UpdateSettingsStorage,
        dto::StorageDeviceList,
        dto::StorageDeviceView,
        dto::StorageSmartView,
        dto::StoragePlanRequest,
        dto::StoragePlanResponse,
        dto::StorageImportSuggestion,
        dto::StorageCreateRequest,
        dto::StorageImportRequest,
        dto::StorageActionRequest,
        dto::StorageWipeRequest,
        dto::TaskAccepted,
        dto::TaskCancelResult,
        dto::PoolView,
        dto::PoolList,
        dto::PoolDetailView,
        dto::PoolMemberDeviceView,
        dto::PoolProfilesView,
        dto::PoolCapacityView,
    )),
    tags(
        (name = "auth", description = "认证、会话与二次认证"),
        (name = "system", description = "健康检查与系统信息"),
        (name = "tasks", description = "任务查询与进度推送"),
        (name = "audit", description = "审计事件"),
        (name = "users", description = "用户与组"),
        (name = "settings", description = "公开设置与白名单写回"),
        (name = "storage", description = "块设备、存储池计划、存储池与磁盘清空"),
    )
)]
pub struct ApiDoc;

/// `GET /api/v1/openapi.json`
#[utoipa::path(
    get,
    path = "/api/v1/openapi.json",
    tag = "system",
    responses(
        (status = 200, description = "OpenAPI 文档（JSON）", content_type = "application/json"),
    )
)]
pub async fn openapi_json() -> Json<utoipa::openapi::OpenApi> {
    Json(ApiDoc::openapi())
}
