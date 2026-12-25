//! 任务持久化状态机（§2.1 / 审查 §1.3 / ADR-0004）。
//!
//! 设计要点：
//! * 状态迁移**一律**经 [`TaskStatus::can_transition_to`] 校验，非法迁移返回
//!   `resource.conflict`，不静默改写；
//! * 重启恢复把残留 `running` 标为 `interrupted`，并写入结构化错误说明
//!   "不会自动重试"，危险操作必须由用户显式重新发起；
//! * 目标互斥用 DB 部分唯一索引（见迁移文件），而不是进程内 `Mutex<HashSet>`：
//!   后者在重启后丢失、多实例下失效；DB 索引同时覆盖"排队中"和"运行中"两种状态，
//!   天然给出可读的冲突点。代价是每次创建任务多一次写事务，P0 量级完全可以接受。
//! * 更新使用 `WHERE status = <期望值>` 的乐观并发控制，避免两个请求同时迁移。

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use ovonas_common::audit::{Actor, AuditEvent, AuditOutcome, AuditSource};
use ovonas_common::error::{Problem, codes};
use ovonas_common::ids::{AuditId, TaskId, UserId};
use ovonas_common::rpc::TicketToken;
use ovonas_common::task::{Task, TaskProgress, TaskStatus};
use serde_json::Value;
use sqlx::sqlite::SqliteRow;
use sqlx::{Row, SqlitePool};

pub mod runner;

pub use runner::StorageTaskRunner;

use crate::audit::AuditLog;
use crate::error::ApiError;

/// 任务列表过滤条件。
#[derive(Debug, Clone, Default)]
pub struct TaskFilter {
    pub status: Option<TaskStatus>,
    pub kind: Option<String>,
    /// 1..=200，超出会被截断。
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

/// 任务执行器返回的 future；`Ok(None)` 表示任务没有结构化结果。
pub type TaskFuture<'a> = Pin<Box<dyn Future<Output = Result<Option<Value>, Problem>> + Send + 'a>>;

/// 任务执行器：把"任务"翻译成一次 Helper RPC 或本地操作（ADR-0004）。
///
/// 只有 `TaskManager` 的 worker 会调用它；执行器本身不碰任务状态机，
/// 也不写数据库（副作用由具体实现决定，例如创建池成功后写池记录）。
pub trait TaskRunner: std::fmt::Debug + Send + Sync {
    /// 执行任务。`ticket` 是入队时暂存的一次性授权（**不落库**，重启即失效）。
    fn run<'a>(&'a self, task: &'a Task, ticket: Option<&'a TicketToken>) -> TaskFuture<'a>;
}

/// 默认执行器：没有配置执行器时明确失败，而不是静默卡在 queued。
#[derive(Debug, Default)]
pub struct NoopRunner;

impl TaskRunner for NoopRunner {
    fn run<'a>(&'a self, _task: &'a Task, _ticket: Option<&'a TicketToken>) -> TaskFuture<'a> {
        Box::pin(async {
            Err(Problem::new(
                codes::UNAVAILABLE,
                "没有配置任务执行器，任务无法执行",
            ))
        })
    }
}

/// worker 共享状态：执行器、唤醒通知、入队时暂存的一次性票据（只存在内存里）。
#[derive(Debug)]
struct WorkerShared {
    runner: Arc<dyn TaskRunner>,
    notify: tokio::sync::Notify,
    tickets: Mutex<HashMap<TaskId, TicketToken>>,
    audit: AuditLog,
}

/// 任务仓库 / 状态机 / worker。
#[derive(Debug, Clone)]
pub struct TaskManager {
    pool: SqlitePool,
    worker: Arc<WorkerShared>,
}

/// 取消请求的结果。
#[derive(Debug, Clone)]
pub struct CancelOutcome {
    pub task: Task,
    /// `true`：排队中的任务被直接取消；`false`：运行中，只记录了"请求取消"。
    pub cancelled_now: bool,
}

const COLUMNS: &str = "id, kind, status, target, payload, progress, result, error, owner, audit_id, created_at, updated_at";

impl TaskManager {
    #[must_use]
    pub fn new(pool: SqlitePool, runner: Arc<dyn TaskRunner>, audit: AuditLog) -> Self {
        Self {
            pool,
            worker: Arc::new(WorkerShared {
                runner,
                notify: tokio::sync::Notify::new(),
                tickets: Mutex::new(HashMap::new()),
                audit,
            }),
        }
    }

    /// 只写数据库审计的构造器（测试/嵌入式场景）；任务仍需要显式 [`Self::drain`]
    /// 或 [`Self::spawn_worker`] 才会执行。
    #[must_use]
    pub fn with_runner(pool: SqlitePool, runner: Arc<dyn TaskRunner>) -> Self {
        let audit = AuditLog::new(pool.clone());
        Self::new(pool, runner, audit)
    }

    #[must_use]
    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// 创建任务（入队）。
    ///
    /// 同一 `target` 上已有未结束任务时返回 `resource.conflict`，
    /// `detail` 里带上占用者 id，前端可以直接链接过去。
    pub async fn create(&self, task: &Task) -> Result<Task, ApiError> {
        if task.status != TaskStatus::Queued {
            return Err(ApiError::validation(
                "新任务必须以 queued 状态创建",
                format!("收到状态 {}", task.status.as_str()),
            ));
        }

        let sql = format!(
            "INSERT INTO tasks ({COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)"
        );

        let result = sqlx::query(&sql)
            .bind(task.id.to_string())
            .bind(&task.kind)
            .bind(task.status.as_str())
            .bind(&task.target)
            .bind(json_text(&task.payload)?)
            .bind(optional_json_text(task.progress.as_ref())?)
            .bind(optional_json_text(task.result.as_ref())?)
            .bind(optional_json_text(task.error.as_ref())?)
            .bind(task.owner.map(UserId::get))
            .bind(task.audit_id.map(|id| id.to_string()))
            .bind(task.created_at.to_rfc3339())
            .bind(task.updated_at.to_rfc3339())
            .execute(&self.pool)
            .await;

        match result {
            Ok(_) => Ok(task.clone()),
            Err(sqlx::Error::Database(database)) if database.is_unique_violation() => {
                let target = task.target.clone().unwrap_or_default();
                let holder = self.active_task_for_target(&target).await?;
                let detail = match holder {
                    Some(id) => format!("目标 {target} 已被任务 {id} 占用"),
                    None => format!("目标 {target} 已有进行中的任务"),
                };
                Err(ApiError::conflict("目标已有进行中的任务", detail))
            }
            Err(error) => Err(ApiError::from(error)),
        }
    }

    /// 读取单个任务；不存在时返回 `task.not_found`。
    pub async fn get(&self, id: TaskId) -> Result<Task, ApiError> {
        let sql = format!("SELECT {COLUMNS} FROM tasks WHERE id = ?1");
        let row = sqlx::query(&sql)
            .bind(id.to_string())
            .fetch_optional(&self.pool)
            .await
            .map_err(ApiError::from)?
            .ok_or_else(|| ApiError::task_not_found(&id.to_string()))?;
        decode_task(&row)
    }

    /// 列出任务，按创建时间倒序。
    pub async fn list(&self, filter: &TaskFilter) -> Result<Vec<Task>, ApiError> {
        let mut sql = format!("SELECT {COLUMNS} FROM tasks");
        let mut conditions: Vec<String> = Vec::new();
        if filter.status.is_some() {
            conditions.push(format!("status = ?{}", conditions.len() + 1));
        }
        if filter.kind.is_some() {
            conditions.push(format!("kind = ?{}", conditions.len() + 1));
        }
        if !conditions.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(&conditions.join(" AND "));
        }
        let limit_index = conditions.len() + 1;
        let offset_index = conditions.len() + 2;
        sql.push_str(&format!(
            " ORDER BY created_at DESC LIMIT ?{limit_index} OFFSET ?{offset_index}"
        ));

        let mut query = sqlx::query(&sql);
        if let Some(status) = filter.status {
            query = query.bind(status.as_str().to_owned());
        }
        if let Some(kind) = &filter.kind {
            query = query.bind(kind.clone());
        }
        query = query
            .bind(filter.limit.unwrap_or(50).clamp(1, 200))
            .bind(filter.offset.unwrap_or(0).max(0));

        let rows = query.fetch_all(&self.pool).await.map_err(ApiError::from)?;
        rows.iter().map(decode_task).collect()
    }

    /// 更新进度（queued / running 两个状态允许）。
    pub async fn update_progress(
        &self,
        id: TaskId,
        progress: &TaskProgress,
    ) -> Result<Task, ApiError> {
        let task = self.get(id).await?;
        if task.status.is_terminal() {
            return Err(ApiError::conflict(
                "任务已结束，不能再上报进度",
                format!("任务 {} 当前状态 {}", id, task.status.as_str()),
            ));
        }

        let affected = sqlx::query(
            "UPDATE tasks SET progress = ?1, updated_at = ?2 \
             WHERE id = ?3 AND status IN ('queued', 'running')",
        )
        .bind(
            serde_json::to_string(progress)
                .map_err(|error| ApiError::internal(format!("进度序列化失败：{error}")))?,
        )
        .bind(Utc::now().to_rfc3339())
        .bind(id.to_string())
        .execute(&self.pool)
        .await
        .map_err(ApiError::from)?
        .rows_affected();

        if affected == 0 {
            return Err(ApiError::conflict(
                "任务状态已变化",
                format!("任务 {id} 在更新进度时已结束"),
            ));
        }
        self.get(id).await
    }

    /// `queued → running`。
    pub async fn start(&self, id: TaskId) -> Result<Task, ApiError> {
        self.transition(id, TaskStatus::Running, None, None).await
    }

    /// 迁移到终态，同时写入结果或结构化错误。
    ///
    /// 只接受终态；`succeeded` 应带 `result`，`failed` 应带 `error`。
    pub async fn transition_to_terminal(
        &self,
        id: TaskId,
        next: TaskStatus,
        result: Option<Value>,
        error: Option<Problem>,
    ) -> Result<Task, ApiError> {
        if !next.is_terminal() {
            return Err(ApiError::validation(
                "该接口只接受终态",
                format!("{} 不是终态", next.as_str()),
            ));
        }
        self.transition(id, next, result, error).await
    }

    /// 通用迁移入口（内部使用）。
    async fn transition(
        &self,
        id: TaskId,
        next: TaskStatus,
        result: Option<Value>,
        error: Option<Problem>,
    ) -> Result<Task, ApiError> {
        let task = self.get(id).await?;
        let current = task.status;
        if current.is_terminal() {
            return Err(ApiError::conflict(
                "任务已结束",
                format!("任务 {id} 当前状态 {} 是终态", current.as_str()),
            ));
        }
        if !current.can_transition_to(next) {
            return Err(ApiError::conflict(
                "非法状态迁移",
                format!("{} → {} 不被状态机允许", current.as_str(), next.as_str()),
            ));
        }

        let affected = sqlx::query(
            "UPDATE tasks SET status = ?1, result = ?2, error = ?3, updated_at = ?4 \
             WHERE id = ?5 AND status = ?6",
        )
        .bind(next.as_str())
        .bind(optional_json_text(result.as_ref())?)
        .bind(optional_json_text(error.as_ref())?)
        .bind(Utc::now().to_rfc3339())
        .bind(id.to_string())
        .bind(current.as_str())
        .execute(&self.pool)
        .await
        .map_err(ApiError::from)?
        .rows_affected();

        if affected == 0 {
            // 乐观并发：另一个请求先完成了迁移。
            return Err(ApiError::conflict(
                "任务状态已被并发修改",
                format!("任务 {id} 的状态不再是 {}", current.as_str()),
            ));
        }

        self.get(id).await
    }

    /// 重启恢复：把残留 `running` 标为 `interrupted`。
    ///
    /// **不自动重试任何任务**（规格 §2.1 / ADR-0004）：危险操作只能由用户显式重新发起。
    /// `queued` 任务保持原样，等待重新排队或用户取消。
    ///
    /// 返回被标记的任务数。
    pub async fn recover_interrupted(&self) -> Result<u64, ApiError> {
        let problem = Problem::new(
            codes::TASK_INTERRUPTED,
            "Core 重启导致任务中断；不会自动重试，请确认现场后重新发起",
        );
        let affected = sqlx::query(
            "UPDATE tasks SET status = 'interrupted', error = ?1, updated_at = ?2 \
             WHERE status = 'running'",
        )
        .bind(json_text(&problem)?)
        .bind(Utc::now().to_rfc3339())
        .execute(&self.pool)
        .await
        .map_err(ApiError::from)?
        .rows_affected();
        Ok(affected)
    }

    /// 某个 target 上未结束（queued / running）的任务。
    pub async fn active_task_for_target(&self, target: &str) -> Result<Option<TaskId>, ApiError> {
        let row = sqlx::query(
            "SELECT id FROM tasks WHERE target = ?1 AND status IN ('queued', 'running') LIMIT 1",
        )
        .bind(target)
        .fetch_optional(&self.pool)
        .await
        .map_err(ApiError::from)?;

        match row {
            Some(row) => {
                let id: String = row.try_get("id").map_err(ApiError::from)?;
                Ok(id.parse::<TaskId>().ok())
            }
            None => Ok(None),
        }
    }

    // -----------------------------------------------------------------------
    // 执行器（ADR-0004）
    // -----------------------------------------------------------------------

    /// 入队并唤醒 worker。`ticket` 只暂存在内存里，**不写库**：
    /// Core 重启后票据自然失效，任务不会带着过期授权被"自动重试"。
    pub async fn enqueue(
        &self,
        task: &Task,
        ticket: Option<TicketToken>,
    ) -> Result<Task, ApiError> {
        // 先暂存票据再写任务行：worker 一旦看到 queued 任务就必须能取到票据，
        // 避免“已领取但还没 remember_ticket”导致高危任务随机失败。
        let has_ticket = ticket.is_some();
        if let Some(ticket) = ticket {
            self.remember_ticket(task.id, ticket);
        }
        let created = match self.create(task).await {
            Ok(created) => created,
            Err(error) => {
                if has_ticket {
                    self.forget_ticket(task.id);
                }
                return Err(error);
            }
        };
        self.worker.notify.notify_one();
        Ok(created)
    }

    /// 暂存一次性授权（仅供 worker 取用一次）。
    pub fn remember_ticket(&self, id: TaskId, ticket: TicketToken) {
        let Ok(mut tickets) = self.worker.tickets.lock() else {
            return;
        };
        tickets.insert(id, ticket);
    }

    fn forget_ticket(&self, id: TaskId) {
        if let Ok(mut tickets) = self.worker.tickets.lock() {
            tickets.remove(&id);
        }
    }

    fn take_ticket(&self, id: TaskId) -> Option<TicketToken> {
        self.worker
            .tickets
            .lock()
            .ok()
            .and_then(|mut tickets| tickets.remove(&id))
    }

    /// 启动后台 worker（生产环境在 Core 启动恢复之后调用）。
    ///
    /// 返回的 `JoinHandle` 可以直接丢弃（detach）；测试里用 [`Self::drain`] 更好控制。
    #[must_use]
    pub fn spawn_worker(&self) -> tokio::task::JoinHandle<()> {
        let manager = self.clone();
        tokio::spawn(async move { manager.worker_loop().await })
    }

    /// worker 主循环：收到通知后并发执行排队任务。
    ///
    /// 不同目标的存储/文件任务互不阻塞；同一目标仍由数据库唯一索引保证互斥
    /// （同一 target 不允许同时存在两个未结束任务）。长任务（整盘写零、大目录
    /// 复制）因此不会阻塞其它后台任务或任务取消/进度查询。
    pub async fn worker_loop(&self) {
        loop {
            self.worker.notify.notified().await;
            loop {
                match self.claim_next_queued().await {
                    Ok(Some((task, ticket))) => {
                        let manager = self.clone();
                        tokio::spawn(async move {
                            if let Err(error) = manager.execute_claimed(task, ticket).await {
                                tracing::error!(error = %error, "任务执行出现内部错误");
                            }
                            manager.worker.notify.notify_one();
                        });
                    }
                    Ok(None) => break,
                    Err(error) => {
                        tracing::error!(error = %error, "任务执行出现内部错误");
                        break;
                    }
                }
            }
        }
    }

    /// 同步执行完当前所有排队任务（测试与嵌入场景用，不启动后台循环）。
    pub async fn drain(&self) -> Result<usize, ApiError> {
        let mut executed = 0usize;
        while let Some((task, ticket)) = self.claim_next_queued().await? {
            self.execute_claimed(task, ticket).await?;
            executed += 1;
        }
        Ok(executed)
    }

    /// 原子领取一个 queued 任务（`queued → running`）及其内存票据。
    async fn claim_next_queued(&self) -> Result<Option<(Task, Option<TicketToken>)>, ApiError> {
        loop {
            let Some(id) = self.next_queued_id().await? else {
                return Ok(None);
            };
            // 乐观迁移：任务可能刚被用户取消（conflict），跳过继续下一个；
            // 其它错误（例如 payload JSON 损坏）直接把该任务标为 failed，避免空转死循环。
            match self.start(id).await {
                Ok(task) => {
                    let ticket = self.take_ticket(id);
                    return Ok(Some((task, ticket)));
                }
                Err(error) if error.problem().code == codes::CONFLICT => continue,
                Err(error) => {
                    let problem = error.problem().clone();
                    tracing::error!(%error, task = %id, "领取排队任务失败，标记为失败");
                    let problem_json =
                        serde_json::to_string(&problem).unwrap_or_else(|_| "{}".to_owned());
                    let result = sqlx::query(
                        "UPDATE tasks SET status = 'failed', error = ?1, updated_at = ?2 \
                         WHERE id = ?3 AND status = 'queued'",
                    )
                    .bind(problem_json)
                    .bind(Utc::now().to_rfc3339())
                    .bind(id.to_string())
                    .execute(&self.pool)
                    .await;
                    if let Err(db_error) = result {
                        return Err(ApiError::from(db_error));
                    }
                    continue;
                }
            }
        }
    }

    /// 执行一个已领取（running）的任务并写终态/审计。
    async fn execute_claimed(
        &self,
        task: Task,
        ticket: Option<TicketToken>,
    ) -> Result<(), ApiError> {
        let id = task.id;
        let outcome = self.worker.runner.run(&task, ticket.as_ref()).await;

        match outcome {
            Ok(result) => {
                let cancel_requested = self.cancel_requested(id).await.unwrap_or(false);
                let mut result = result.unwrap_or_else(|| serde_json::json!({}));
                if cancel_requested {
                    if let Some(object) = result.as_object_mut() {
                        object.insert("cancel_requested".to_owned(), Value::Bool(true));
                    }
                }
                self.transition_to_terminal(id, TaskStatus::Succeeded, Some(result), None)
                    .await?;
                self.audit_task(&task, AuditOutcome::Success, None).await;
            }
            Err(problem) => {
                self.transition_to_terminal(id, TaskStatus::Failed, None, Some(problem.clone()))
                    .await?;
                self.audit_task(&task, AuditOutcome::Failure, Some(&problem))
                    .await;
            }
        }
        Ok(())
    }

    async fn next_queued_id(&self) -> Result<Option<TaskId>, ApiError> {
        let row = sqlx::query(
            "SELECT id FROM tasks WHERE status = 'queued' ORDER BY created_at ASC LIMIT 1",
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(ApiError::from)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let id: String = row.try_get("id").map_err(ApiError::from)?;
        Ok(id.parse::<TaskId>().ok())
    }

    /// 是否已请求取消。
    pub async fn cancel_requested(&self, id: TaskId) -> Result<bool, ApiError> {
        let value: Option<i64> =
            sqlx::query_scalar("SELECT cancel_requested FROM tasks WHERE id = ?1")
                .bind(id.to_string())
                .fetch_optional(&self.pool)
                .await
                .map_err(ApiError::from)?;
        Ok(value.unwrap_or(0) != 0)
    }

    /// 取消任务：queued 直接取消；running 只记录"已请求取消"。
    ///
    /// Helper 一旦开始执行命令就无法安全打断（`mkfs` 不能中途停），
    /// 因此运行中的任务不会被伪装成 `cancelled`（ADR-0004）。
    pub async fn cancel(&self, id: TaskId) -> Result<CancelOutcome, ApiError> {
        let task = self.get(id).await?;
        match task.status {
            TaskStatus::Queued => {
                let task = self
                    .transition_to_terminal(id, TaskStatus::Cancelled, None, None)
                    .await?;
                self.audit_task(&task, AuditOutcome::Success, None).await;
                Ok(CancelOutcome {
                    task,
                    cancelled_now: true,
                })
            }
            TaskStatus::Running => {
                let progress = TaskProgress {
                    percent: task.progress.as_ref().and_then(|progress| progress.percent),
                    message: Some(
                        "已请求取消；Helper 已开始的命令不会被中断，结果仍以实际执行情况为准"
                            .to_owned(),
                    ),
                    stage: Some("cancel_requested".to_owned()),
                };
                sqlx::query(
                    "UPDATE tasks SET cancel_requested = 1, progress = ?1, updated_at = ?2 \
                     WHERE id = ?3 AND status = 'running'",
                )
                .bind(
                    serde_json::to_string(&progress)
                        .map_err(|error| ApiError::internal(format!("进度序列化失败：{error}")))?,
                )
                .bind(Utc::now().to_rfc3339())
                .bind(id.to_string())
                .execute(&self.pool)
                .await
                .map_err(ApiError::from)?;
                let task = self.get(id).await?;
                self.audit_task(&task, AuditOutcome::Success, None).await;
                Ok(CancelOutcome {
                    task,
                    cancelled_now: false,
                })
            }
            _ => Err(ApiError::conflict(
                "任务已结束，无法取消",
                format!("任务 {id} 状态 {}", task.status.as_str()),
            )),
        }
    }

    async fn audit_task(&self, task: &Task, outcome: AuditOutcome, problem: Option<&Problem>) {
        let mut event = AuditEvent::new(
            AuditSource::Core,
            Actor::system(),
            format!("task.{}", task.kind),
        )
        .with_outcome(outcome)
        .with_detail(serde_json::json!({
            "task_id": task.id.to_string(),
            "status": task.status.as_str(),
            "code": problem.map(|problem| problem.code.clone()),
        }));
        if let Some(target) = &task.target {
            event = event.with_target(target.clone());
        }
        if let Some(audit_id) = task.audit_id {
            event = event.with_request_id(audit_id.to_string());
        }
        self.worker.audit.record_lossy(&event).await;
    }
}

fn json_text<T: serde::Serialize>(value: &T) -> Result<String, ApiError> {
    serde_json::to_string(value)
        .map_err(|error| ApiError::internal(format!("JSON 序列化失败：{error}")))
}

fn optional_json_text<T: serde::Serialize>(value: Option<&T>) -> Result<Option<String>, ApiError> {
    match value {
        Some(value) => json_text(value).map(Some),
        None => Ok(None),
    }
}

fn decode_task(row: &SqliteRow) -> Result<Task, ApiError> {
    let id: String = row.try_get("id").map_err(ApiError::from)?;
    let status: String = row.try_get("status").map_err(ApiError::from)?;
    let payload: String = row.try_get("payload").map_err(ApiError::from)?;
    let progress: Option<String> = row.try_get("progress").map_err(ApiError::from)?;
    let result: Option<String> = row.try_get("result").map_err(ApiError::from)?;
    let error: Option<String> = row.try_get("error").map_err(ApiError::from)?;
    let owner: Option<i64> = row.try_get("owner").map_err(ApiError::from)?;
    let audit_id: Option<String> = row.try_get("audit_id").map_err(ApiError::from)?;
    let created_at: String = row.try_get("created_at").map_err(ApiError::from)?;
    let updated_at: String = row.try_get("updated_at").map_err(ApiError::from)?;

    Ok(Task {
        id: id
            .parse::<TaskId>()
            .map_err(|error| ApiError::internal(format!("任务 id 不是 UUID：{error}")))?,
        kind: row.try_get("kind").map_err(ApiError::from)?,
        status: status
            .parse::<TaskStatus>()
            .map_err(|error| ApiError::internal(format!("任务状态不合法：{error}")))?,
        target: row.try_get("target").map_err(ApiError::from)?,
        payload: serde_json::from_str(&payload)
            .map_err(|error| ApiError::internal(format!("任务 payload 不是合法 JSON：{error}")))?,
        progress: decode_optional_json(progress)?,
        result: decode_optional_json(result)?,
        error: decode_optional_json(error)?,
        owner: owner.map(UserId::new),
        audit_id: match audit_id {
            Some(text) => Some(
                text.parse::<AuditId>()
                    .map_err(|error| ApiError::internal(format!("审计 id 不合法：{error}")))?,
            ),
            None => None,
        },
        created_at: crate::audit::parse_rfc3339(&created_at).map_err(ApiError::from)?,
        updated_at: crate::audit::parse_rfc3339(&updated_at).map_err(ApiError::from)?,
    })
}

fn decode_optional_json<T: serde::de::DeserializeOwned>(
    value: Option<String>,
) -> Result<Option<T>, ApiError> {
    match value {
        Some(text) => serde_json::from_str(&text)
            .map(Some)
            .map_err(|error| ApiError::internal(format!("任务字段不是合法 JSON：{error}"))),
        None => Ok(None),
    }
}
