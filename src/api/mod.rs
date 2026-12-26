//! `/api/v1` 路由表。
//!
//! 约定：
//! * 所有业务路由都通过 [`auth::AuthUser`] 提取器完成认证 + CSRF + RBAC；
//! * 只有 `/health` 与 `/openapi.json` 允许匿名访问；
//! * 未知路径返回 problem+json 而不是 axum 默认的空 404。

pub mod alerts;
pub mod apps;
pub mod audit;
pub mod audit_archive;
pub mod auth;
pub mod dto;
pub mod files;
pub mod groups;
pub mod health;
pub mod network;
pub mod openapi;
pub mod runtime;
pub mod settings;
pub mod setup;
pub mod shares;
pub mod storage;
pub mod system;
pub mod tasks;
pub mod users;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::{get, post, put};

use crate::app::AppState;
use crate::error::ApiError;

/// 构造 `/api/v1` 下的全部路由（尚未挂载状态）。
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/health", get(health::health))
        .route("/openapi.json", get(openapi::openapi_json))
        .route("/auth/login", post(auth::login))
        .route("/auth/logout", post(auth::logout))
        .route("/auth/session", get(auth::session))
        .route("/auth/reauth", post(auth::reauth))
        .route("/setup/status", get(setup::status))
        .route("/setup/admin", post(setup::create_admin))
        .route("/apps", get(apps::list_apps))
        .route("/apps/{id}", get(apps::get_app))
        .route("/apps/{id}/install", post(apps::install_app))
        .route("/apps/{id}/update", post(apps::update_app))
        .route("/apps/{id}/uninstall", post(apps::uninstall_app))
        .route("/runtime", get(runtime::get_runtime))
        .route(
            "/runtime/containers",
            get(runtime::list_containers).post(runtime::create_container),
        )
        .route(
            "/runtime/containers/{id}/logs",
            get(runtime::container_logs),
        )
        .route(
            "/runtime/containers/{id}/start",
            post(runtime::start_container),
        )
        .route(
            "/runtime/containers/{id}/stop",
            post(runtime::stop_container),
        )
        .route(
            "/runtime/containers/{id}/restart",
            post(runtime::restart_container),
        )
        .route(
            "/runtime/containers/{id}/remove",
            post(runtime::remove_container),
        )
        .route("/runtime/images", get(runtime::list_images))
        .route("/runtime/images/pull", post(runtime::pull_image))
        .route("/runtime/images/{id}/remove", post(runtime::remove_image))
        .route("/runtime/compose", get(runtime::list_compose))
        .route(
            "/runtime/compose/{project}/{action}",
            post(runtime::compose_action),
        )
        .route(
            "/runtime/networks",
            get(runtime::list_networks).post(runtime::create_network),
        )
        .route(
            "/runtime/networks/{name}",
            axum::routing::delete(runtime::remove_network),
        )
        .route("/runtime/preferences", get(runtime::get_preferences))
        .route(
            "/runtime/preferences/mirrors",
            axum::routing::put(runtime::set_mirrors),
        )
        .route(
            "/runtime/preferences/proxy",
            axum::routing::put(runtime::set_proxy),
        )
        .route(
            "/runtime/preferences/service",
            axum::routing::put(runtime::set_service),
        )
        .route(
            "/runtime/preferences/storage",
            axum::routing::put(runtime::set_storage),
        )
        .route("/runtime/registry/search", get(runtime::registry_search))
        .route("/runtime/install", post(runtime::install_runtime))
        .route("/system/info", get(system::system_info))
        .route("/system/metrics", get(system::metrics))
        .route("/network", get(network::get_network))
        .route("/network/config", put(network::configure_network))
        .route("/network/confirm", post(network::confirm_network))
        .route("/network/rollback", post(network::rollback_network))
        .route("/services", get(system::services))
        .route("/dependencies", get(system::dependencies))
        .route("/users/next-host-ids", get(users::next_host_ids))
        .route("/users", get(users::list_users).post(users::create_user))
        .route(
            "/users/{id}",
            get(users::get_user)
                .patch(users::update_user)
                .delete(users::delete_user),
        )
        .route(
            "/groups",
            get(groups::list_groups).post(groups::create_group),
        )
        .route(
            "/groups/{id}/members/{user_id}",
            post(groups::add_member).delete(groups::remove_member),
        )
        .route(
            "/settings",
            get(settings::get_settings).patch(settings::update_settings),
        )
        .route(
            "/shares",
            get(shares::list_shares).post(shares::create_share),
        )
        .route(
            "/shares/{id}",
            get(shares::get_share)
                .patch(shares::update_share)
                .delete(shares::delete_share),
        )
        .route(
            "/storage/pools/{id}/files",
            get(files::list_files)
                .put(files::upload_file)
                .delete(files::delete_file)
                // 上传是流式的：不能让 axum 的默认 2 MiB 缓冲上限把大文件挡掉。
                .layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/storage/pools/{id}/files/content",
            get(files::download_file),
        )
        .route("/storage/pools/{id}/files/rename", post(files::rename_file))
        .route(
            "/storage/pools/{id}/files/purge",
            axum::routing::delete(files::purge_file),
        )
        .route(
            "/storage/pools/{id}/trash",
            get(files::list_trash).delete(files::purge_trash),
        )
        .route(
            "/storage/pools/{id}/trash/restore",
            post(files::restore_trash),
        )
        .route(
            "/storage/pools/{id}/files/tasks",
            post(files::create_file_task),
        )
        .route("/storage/pools/{id}/dirs", post(files::create_directory))
        .route("/storage/files/purge", post(files::purge_files_batch))
        .route("/storage/alerts", get(alerts::list_storage_alerts))
        .route(
            "/storage/alerts/{id}/dismiss",
            post(alerts::dismiss_storage_alert),
        )
        .route("/storage/devices", get(storage::list_devices))
        .route(
            "/storage/devices/{stable_id}/wipe",
            post(storage::wipe_device),
        )
        .route(
            "/storage/devices/{stable_id}/partition",
            post(storage::partition_device),
        )
        .route("/storage/pools/plan", post(storage::plan_pool))
        .route(
            "/storage/pools",
            get(storage::list_pools).post(storage::create_pool),
        )
        .route("/storage/pools/import", post(storage::import_pool))
        .route(
            "/storage/pools/{id}",
            get(storage::get_pool).delete(storage::delete_pool),
        )
        .route("/storage/pools/{id}/mount", post(storage::mount_pool))
        .route("/storage/pools/{id}/unmount", post(storage::unmount_pool))
        .route("/storage/pools/{id}/scrub", post(storage::scrub_pool))
        .route("/storage/pools/{id}/expand", post(storage::expand_pool))
        .route("/storage/pools/{id}/destroy", post(storage::destroy_pool))
        .route("/tasks", get(tasks::list_tasks))
        .route("/tasks/{id}", get(tasks::get_task))
        .route("/tasks/{id}/events", get(tasks::task_events))
        .route("/tasks/{id}/cancel", post(tasks::cancel_task))
        .route("/audit", get(audit::list_events))
        .route("/audit/events", get(audit::list_events))
        .route("/audit/clear", post(audit::clear_events))
        .route(
            "/audit/archive/policy",
            get(audit_archive::get_policy).put(audit_archive::update_policy),
        )
        .route("/audit/archive/archives", get(audit_archive::list_archives))
        .route("/audit/archive/run", post(audit_archive::run_archive))
        .fallback(unknown_route)
}

/// RPC 结果类型的稳定名字，仅用于日志与错误提示（不含任何载荷）。
pub(crate) fn rpc_result_kind(result: &ovonas_common::rpc::RpcResult) -> &'static str {
    use ovonas_common::rpc::RpcResult;
    match result {
        RpcResult::Pong(_) => "pong",
        RpcResult::SystemInfo(_) => "system_info",
        RpcResult::Reauth(_) => "reauth",
        RpcResult::TicketAccepted(_) => "ticket_accepted",
        RpcResult::SystemMetrics(_) => "system_metrics",
        RpcResult::NetworkInfo(_) => "network_info",
        RpcResult::NetworkConfigured(_) => "network_configured",
        RpcResult::NetworkConfirmed(_) => "network_confirmed",
        RpcResult::NetworkRolledBack(_) => "network_rolled_back",
        RpcResult::ServiceStatus(_) => "service_status",
        RpcResult::Dependencies(_) => "dependencies",
        RpcResult::StorageDevices(_) => "storage_devices",
        RpcResult::StorageOperation(_) => "storage_operation",
        RpcResult::Identity(_) => "identity",
        RpcResult::UserAuthenticated(_) => "user_authenticated",
        RpcResult::UserPasswordChanged(_) => "user_password_changed",
        RpcResult::LinuxUser(_) => "linux_user",
        RpcResult::LinuxUserIds(_) => "linux_user_ids",
        RpcResult::SetupToken(_) => "setup_token",
        RpcResult::Smb(_) => "smb",
        RpcResult::SmbPassword(_) => "smb_password",
        RpcResult::Config(_) => "config",
        RpcResult::Nfs(_) => "nfs",
        RpcResult::RuntimeStatus(_) => "runtime_status",
        RpcResult::RuntimeContainers(_) => "runtime_containers",
        RpcResult::RuntimeLogs(_) => "runtime_logs",
        RpcResult::RuntimeAction(_) => "runtime_action",
        RpcResult::RuntimeImages(_) => "runtime_images",
        RpcResult::RuntimeImageAction(_) => "runtime_image_action",
        RpcResult::RuntimeContainerCreated(_) => "runtime_container_created",
        RpcResult::RuntimeImagePulled(_) => "runtime_image_pulled",
        RpcResult::RuntimeComposeProjects(_) => "runtime_compose_projects",
        RpcResult::RuntimeComposeAction(_) => "runtime_compose_action",
        RpcResult::AppLifecycle(_) => "app_lifecycle",
        RpcResult::RuntimeNetworks(_) => "runtime_networks",
        RpcResult::RuntimeNetworkAction(_) => "runtime_network_action",
        RpcResult::RuntimePreferences(_) => "runtime_preferences",
        RpcResult::RuntimeAutostart(_) => "runtime_autostart",
        RpcResult::File(_) => "file",
        RpcResult::Denied(_) => "denied",
    }
}

async fn unknown_route() -> ApiError {
    ApiError::not_found("未知 API 路径")
}
