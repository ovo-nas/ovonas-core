//! `GET /api/v1/openapi.json`：由 utoipa 从 handler 标注生成。
//!
//! 生成物是构建产物的一部分：前端 / CLI 直接消费，不在仓库里手写 OpenAPI 文件。

use axum::Json;
use utoipa::OpenApi;

use crate::api::{audit, auth, dto, health, system, tasks};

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
        tasks::list_tasks,
        tasks::get_task,
        tasks::task_events,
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
    )),
    tags(
        (name = "auth", description = "认证、会话与二次认证"),
        (name = "system", description = "健康检查与系统信息"),
        (name = "tasks", description = "任务查询与进度推送"),
        (name = "audit", description = "审计事件"),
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
