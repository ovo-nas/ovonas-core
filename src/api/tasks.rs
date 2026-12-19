//! 任务查询与 SSE 进度推送。
//!
//! P0 的推进方式：每 500ms 查一次 SQLite（见 [`POLL_INTERVAL`]）。任务量很小，
//! 这比在进程内维护"任务 → 订阅者"的广播表更简单，也不会有内存泄漏风险。
//! 代价是每次推送都读一次库——P1 换成 `tokio::sync::broadcast` 时对外的 SSE
//! 事件格式不需要改。

use std::convert::Infallible;
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::response::sse::{Event, KeepAlive, Sse};
use futures_util::stream::{self, Stream};
use ovonas_common::auth::{Permission, Role, allows};
use ovonas_common::ids::{TaskId, UserId};
use ovonas_common::task::TaskStatus;
use serde::Deserialize;

use crate::api::auth::AuthUser;
use crate::api::dto::{TaskCancelResult, TaskList, TaskView};
use crate::app::AppState;
use crate::error::ApiError;
use crate::tasks::{TaskFilter, TaskManager};

/// 轮询间隔。
const POLL_INTERVAL: Duration = Duration::from_millis(500);
/// 单个 SSE 连接的最长存活时间，避免浏览器标签页残留导致连接永久占用。
const MAX_STREAM: Duration = Duration::from_secs(30 * 60);

/// `GET /api/v1/tasks` 的查询参数。
#[derive(Debug, Deserialize)]
pub struct ListQuery {
    /// 按状态过滤：`queued` / `running` / `succeeded` / `failed` / `cancelled` / `interrupted`。
    pub status: Option<String>,
    /// 按任务类型过滤，例如 `storage.pool.create`。
    pub kind: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

/// `GET /api/v1/tasks`
#[utoipa::path(
    get,
    path = "/api/v1/tasks",
    tag = "tasks",
    params(
        ("status" = Option<String>, Query, description = "按状态过滤"),
        ("kind" = Option<String>, Query, description = "按任务类型过滤"),
        ("limit" = Option<i64>, Query, description = "返回条数，默认 50，最大 200"),
        ("offset" = Option<i64>, Query, description = "偏移量"),
    ),
    responses(
        (status = 200, description = "任务列表（按创建时间倒序）", body = TaskList),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn list_tasks(
    auth: AuthUser,
    State(state): State<AppState>,
    Query(query): Query<ListQuery>,
) -> Result<Json<TaskList>, ApiError> {
    auth.require(Permission::SystemView)?;

    let status = match query.status.as_deref() {
        Some(text) if !text.is_empty() => Some(
            text.parse::<TaskStatus>()
                .map_err(|error| ApiError::validation("status 不合法", error.to_string()))?,
        ),
        _ => None,
    };

    let filter = TaskFilter {
        status,
        kind: query.kind.filter(|value| !value.is_empty()),
        limit: query.limit,
        offset: query.offset,
    };

    let tasks = state.tasks.list(&filter).await?;
    let can_view_all = matches!(auth.session.user.role, Role::Administrator);
    let owner = UserId::new(auth.session.user.id);
    Ok(Json(TaskList {
        items: tasks
            .iter()
            .filter(|task| can_view_all || task.owner == Some(owner))
            .map(TaskView::from)
            .collect(),
    }))
}

/// `GET /api/v1/tasks/{id}`
#[utoipa::path(
    get,
    path = "/api/v1/tasks/{id}",
    tag = "tasks",
    params(("id" = String, Path, description = "任务 UUID")),
    responses(
        (status = 200, description = "任务详情", body = TaskView),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "任务不存在", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn get_task(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<TaskView>, ApiError> {
    auth.require(Permission::SystemView)?;
    let task_id = id
        .parse::<TaskId>()
        .map_err(|_| ApiError::task_not_found(&id))?;
    let task = state.tasks.get(task_id).await?;
    if !matches!(auth.session.user.role, Role::Administrator)
        && task.owner != Some(UserId::new(auth.session.user.id))
    {
        return Err(ApiError::forbidden(
            "task.owner",
            auth.session.user.role.as_str(),
        ));
    }
    Ok(Json(TaskView::from(&task)))
}

/// `GET /api/v1/tasks/{id}/events`：SSE 进度流。
///
/// 事件类型：`progress`（进行中）、`done`（终态，最后一条）、`error`（查询失败）。
/// 每条事件的 `data` 都是一个完整的 [`TaskView`] JSON。
#[utoipa::path(
    get,
    path = "/api/v1/tasks/{id}/events",
    tag = "tasks",
    params(("id" = String, Path, description = "任务 UUID")),
    responses(
        (status = 200, description = "SSE 事件流（text/event-stream）", content_type = "text/event-stream"),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "任务不存在", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn task_events(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    auth.require(Permission::SystemView)?;

    let task_id = id
        .parse::<TaskId>()
        .map_err(|_| ApiError::task_not_found(&id))?;
    // 先确认任务存在：不存在时直接返回 404，而不是开一个永远发错误的流。
    let task = state.tasks.get(task_id).await?;
    if !matches!(auth.session.user.role, Role::Administrator)
        && task.owner != Some(UserId::new(auth.session.user.id))
    {
        return Err(ApiError::forbidden(
            "task.owner",
            auth.session.user.role.as_str(),
        ));
    }

    let initial = StreamState {
        tasks: state.tasks.clone(),
        id: task_id,
        started: Instant::now(),
        first: true,
        finished: task.status.is_terminal(),
    };

    let stream = stream::unfold(initial, |mut current| async move {
        if current.finished {
            return None;
        }
        if current.first {
            current.first = false;
        } else {
            tokio::time::sleep(POLL_INTERVAL).await;
        }
        if current.started.elapsed() > MAX_STREAM {
            return None;
        }

        let task = match current.tasks.get(current.id).await {
            Ok(task) => task,
            Err(error) => {
                current.finished = true;
                let problem = error.into_problem();
                let data = serde_json::to_string(&problem)
                    .unwrap_or_else(|_| "{\"code\":\"internal.error\"}".to_owned());
                return Some((
                    Ok::<_, Infallible>(Event::default().event("error").data(data)),
                    current,
                ));
            }
        };

        let done = task.status.is_terminal();
        let view = TaskView::from(&task);
        let event = match serde_json::to_string(&view) {
            Ok(data) => Event::default()
                .event(if done { "done" } else { "progress" })
                .data(data),
            Err(error) => {
                tracing::error!(%error, "任务视图序列化失败");
                Event::default()
                    .event("error")
                    .data("{\"code\":\"internal.error\",\"message\":\"任务序列化失败\"}")
            }
        };

        current.finished = done;
        Some((Ok::<_, Infallible>(event), current))
    });

    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

/// SSE 流的状态机。
#[derive(Debug)]
struct StreamState {
    tasks: TaskManager,
    id: TaskId,
    started: Instant,
    first: bool,
    finished: bool,
}

/// `POST /api/v1/tasks/{id}/cancel`
///
/// * `queued`：直接取消；
/// * `running`：只记录"已请求取消"（Helper 已开始的命令不会被中断，ADR-0004）。
///
/// 管理员可以取消任何任务；其他角色只能取消自己创建的任务。
#[utoipa::path(
    post,
    path = "/api/v1/tasks/{id}/cancel",
    tag = "tasks",
    params(("id" = String, Path, description = "任务 UUID")),
    responses(
        (status = 200, description = "取消结果（运行中的任务只会记录请求）", body = TaskCancelResult),
        (status = 401, description = "未认证", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "无权取消该任务", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "任务不存在", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "任务已结束", body = crate::api::dto::ProblemDoc, content_type = "application/problem+json"),
    )
)]
pub async fn cancel_task(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<TaskCancelResult>, ApiError> {
    auth.require(Permission::SystemView)?;
    let task_id = id
        .parse::<TaskId>()
        .map_err(|_| ApiError::task_not_found(&id))?;
    let task = state.tasks.get(task_id).await?;

    let is_admin = allows(auth.session.user.role, Permission::StorageDestructive).is_allowed();
    let is_owner = task.owner == Some(UserId::new(auth.session.user.id));
    if !is_admin && !is_owner {
        return Err(ApiError::forbidden(
            "task.owner",
            auth.session.user.role.as_str(),
        ));
    }
    if matches!(auth.session.user.role, Role::ReadOnly) && !is_admin {
        return Err(ApiError::forbidden(
            "task.cancel",
            auth.session.user.role.as_str(),
        ));
    }

    let outcome = state.tasks.cancel(task_id).await?;
    Ok(Json(TaskCancelResult {
        task_id: outcome.task.id.to_string(),
        status: outcome.task.status.as_str().to_owned(),
        cancelled: outcome.cancelled_now,
    }))
}
