//! 任务状态机、目标互斥与重启恢复的集成测试。

// 测试代码允许 unwrap/expect（业务代码禁止）。
#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use common::TestApp;
use ovonas_common::error::codes;
use ovonas_common::task::{Task, TaskProgress, TaskStatus};

#[tokio::test]
async fn task_state_machine_persists_and_rejects_illegal_transitions() {
    let app = TestApp::new().await;

    let task = Task::new("storage.pool.create", serde_json::json!({"name": "tank"}))
        .with_target("/dev/disk/by-id/ata-TEST");
    let created = app.state.tasks.create(&task).await.expect("创建任务");
    assert_eq!(created.status, TaskStatus::Queued);

    // 已落库，重新读取仍然一致。
    let loaded = app.state.tasks.get(task.id).await.expect("读取任务");
    assert_eq!(loaded.id, task.id);
    assert_eq!(loaded.status, TaskStatus::Queued);

    // queued → succeeded 非法。
    let error = app
        .state
        .tasks
        .transition_to_terminal(task.id, TaskStatus::Succeeded, None, None)
        .await
        .expect_err("非法迁移必须被拒绝");
    assert_eq!(error.problem().code, codes::CONFLICT);

    // queued → running → 终态。
    let running = app.state.tasks.start(task.id).await.expect("开始任务");
    assert_eq!(running.status, TaskStatus::Running);

    let updated = app
        .state
        .tasks
        .update_progress(task.id, &TaskProgress::percent(42))
        .await
        .expect("上报进度");
    assert_eq!(updated.progress.as_ref().and_then(|p| p.percent), Some(42));

    let failure = ovonas_common::error::Problem::new(codes::STORAGE_DEVICE_BUSY, "设备忙");
    let failed = app
        .state
        .tasks
        .transition_to_terminal(task.id, TaskStatus::Failed, None, Some(failure.clone()))
        .await
        .expect("迁移到 failed");
    assert_eq!(failed.status, TaskStatus::Failed);
    assert_eq!(
        failed.error.as_ref().map(|e| e.code.as_str()),
        Some(codes::STORAGE_DEVICE_BUSY)
    );

    // 终态之后任何迁移都不允许。
    let error = app
        .state
        .tasks
        .transition_to_terminal(task.id, TaskStatus::Succeeded, None, None)
        .await
        .expect_err("终态不可再迁移");
    assert_eq!(error.problem().code, codes::CONFLICT);
}

#[tokio::test]
async fn same_target_is_mutually_exclusive() {
    let app = TestApp::new().await;
    let target = "/dev/disk/by-id/ata-MUTEX";

    let first = Task::new("storage.pool.create", serde_json::json!({})).with_target(target);
    app.state.tasks.create(&first).await.expect("第一个任务");

    let second = Task::new("storage.disk.wipe", serde_json::json!({})).with_target(target);
    let error = app
        .state
        .tasks
        .create(&second)
        .await
        .expect_err("同一目标必须互斥");
    assert_eq!(error.problem().code, codes::CONFLICT);
    assert!(
        error
            .problem()
            .detail
            .as_deref()
            .unwrap_or_default()
            .contains(&first.id.to_string()),
        "冲突详情里应指出占用者：{:?}",
        error.problem().detail
    );

    // 第一个任务结束后目标释放。
    app.state
        .tasks
        .transition_to_terminal(first.id, TaskStatus::Cancelled, None, None)
        .await
        .expect("取消第一个任务");
    app.state.tasks.create(&second).await.expect("目标已释放");

    // 没有 target 的任务不受互斥影响。
    let third = Task::new("system.info", serde_json::json!({}));
    app.state
        .tasks
        .create(&third)
        .await
        .expect("无 target 可并行");
}

#[tokio::test]
async fn restart_marks_running_interrupted_and_does_not_retry() {
    let mut app = TestApp::new().await;

    let running = Task::new("storage.disk.wipe", serde_json::json!({}))
        .with_target("/dev/disk/by-id/ata-RUNNING");
    app.state.tasks.create(&running).await.expect("创建任务");
    app.state.tasks.start(running.id).await.expect("开始任务");

    let queued = Task::new("storage.pool.create", serde_json::json!({}))
        .with_target("/dev/disk/by-id/ata-QUEUED");
    app.state.tasks.create(&queued).await.expect("创建排队任务");

    // 模拟进程退出再启动。
    app.restart().await;
    let interrupted = app.state.tasks.recover_interrupted().await.expect("恢复");
    assert_eq!(interrupted, 1, "只应影响 running 任务");

    let recovered = app.state.tasks.get(running.id).await.expect("读取");
    assert_eq!(recovered.status, TaskStatus::Interrupted);
    assert_eq!(
        recovered.error.as_ref().map(|e| e.code.as_str()),
        Some(codes::TASK_INTERRUPTED)
    );

    // queued 任务保持原样：没有自动执行，也没有被改写。
    let still_queued = app.state.tasks.get(queued.id).await.expect("读取");
    assert_eq!(still_queued.status, TaskStatus::Queued);

    // 再次恢复不产生副作用（不重试、不重复标记）。
    let again = app
        .state
        .tasks
        .recover_interrupted()
        .await
        .expect("再次恢复");
    assert_eq!(again, 0);

    // 重启后仍能通过 API 看到之前的任务状态。
    let (cookie, _csrf) = app.login_admin().await;
    let response = app
        .get_with(&format!("/api/v1/tasks/{}", running.id), Some(&cookie), &[])
        .await;
    assert_eq!(response.status, reqwest_status_ok());
    assert_eq!(response.body["status"], "interrupted");
}

fn reqwest_status_ok() -> axum::http::StatusCode {
    axum::http::StatusCode::OK
}
