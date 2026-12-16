//! P2 存储：计划、提交（任务）、池记录 CRUD、权限与参数校验、任务执行器。
//!
//! 这些测试全部跑在真实 Router + 真实 SQLite 上，但**不启动 Helper**：
//! 计划端点在 Helper 不可用时仍返回计划（并写入 blockers），提交端点只负责入队，
//! 设备侧的安全判定由 Helper 的测试覆盖。

// 测试代码允许 unwrap/expect（业务代码禁止）。
#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use chrono::Utc;
use common::TestApp;
use ovonas_common::error::{Problem, codes};
use ovonas_common::ids::PoolId;
use ovonas_common::rpc::{
    OperationKind, TicketToken, operation_digest, storage_pool_action_digest,
    storage_pool_destroy_digest, storage_wipe_digest,
};
use ovonas_common::task::{Task, TaskStatus};
use ovonas_core::storage::{PoolMember, PoolRecord};
use ovonas_core::tasks::{TaskFuture, TaskRunner};
use ovonas_storage::filesystem::FilesystemKind;
use ovonas_storage::pool::{PoolOrigin, PoolStatus};
use serde_json::{Value, json};

const DEVICE_A: &str = "/dev/disk/by-id/ata-DATA1";
const DEVICE_B: &str = "/dev/disk/by-id/ata-DATA2";

fn pool_id() -> PoolId {
    "22222222-2222-3333-4444-555555555555"
        .parse()
        .expect("uuid")
}

fn record(name: &str, filesystem: FilesystemKind) -> PoolRecord {
    let members = vec![PoolMember {
        stable_id: DEVICE_A.to_owned(),
        stable_id_kind: "by_id".to_owned(),
        role: "data".to_owned(),
    }];
    PoolRecord {
        id: pool_id(),
        name: name.to_owned(),
        filesystem,
        fs_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
        mount_path: "/mnt/tank".to_owned(),
        data_profile: (filesystem == FilesystemKind::Btrfs).then(|| "single".to_owned()),
        metadata_profile: (filesystem == FilesystemKind::Btrfs).then(|| "single".to_owned()),
        status: PoolStatus::Unmounted,
        origin: PoolOrigin::Created,
        created_at: Utc::now(),
        updated_at: Utc::now(),
        members,
    }
}

fn plan_body(name: &str) -> Value {
    json!({
        "name": name,
        "filesystem": "btrfs",
        "devices": [DEVICE_A],
        "mount_path": "/mnt/tank",
        "data_profile": "single",
        "metadata_profile": "single",
    })
}

// ---------------------------------------------------------------------------
// 权限与认证
// ---------------------------------------------------------------------------

#[tokio::test]
async fn storage_endpoints_require_a_session() {
    let app = TestApp::new().await;
    for path in ["/api/v1/storage/pools", "/api/v1/storage/devices"] {
        let response = app.get(path).await;
        assert_eq!(response.status, StatusCode::UNAUTHORIZED, "{path}");
    }
    let plan = app
        .post_json("/api/v1/storage/pools/plan", plan_body("tank"), None, None)
        .await;
    assert_eq!(plan.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn readonly_role_can_plan_but_not_write() {
    let app = TestApp::new().await;
    let (viewer, csrf) = app.login_viewer().await;

    // 列表：只读角色允许（Helper 不在线时设备列表返回 503，但不能是 403）。
    let pools = app
        .get_with("/api/v1/storage/pools", Some(&viewer), &[])
        .await;
    assert_eq!(pools.status, StatusCode::OK);
    let devices = app
        .get_with("/api/v1/storage/devices", Some(&viewer), &[])
        .await;
    assert_eq!(devices.status, StatusCode::SERVICE_UNAVAILABLE);

    // 计划：只读角色允许。
    let plan = app
        .post_json(
            "/api/v1/storage/pools/plan",
            plan_body("tank"),
            Some(&viewer),
            Some(&csrf),
        )
        .await;
    assert_eq!(plan.status, StatusCode::OK, "{}", plan.raw_body);

    // 写操作：需要 Administrator。
    for path in ["/api/v1/storage/pools", "/api/v1/storage/pools/import"] {
        let response = app
            .post_json(path, plan_body("tank"), Some(&viewer), Some(&csrf))
            .await;
        assert_eq!(response.status, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(response.code(), codes::FORBIDDEN);
    }

    let delete = app
        .delete_json(
            &format!("/api/v1/storage/pools/{}", pool_id()),
            json!({}),
            Some(&viewer),
            Some(&csrf),
        )
        .await;
    assert_eq!(delete.status, StatusCode::FORBIDDEN);
}

// ---------------------------------------------------------------------------
// 计划
// ---------------------------------------------------------------------------

#[tokio::test]
async fn plan_returns_target_digest_and_blockers_without_helper() {
    let app = TestApp::new().await;
    let (cookie, csrf) = app.login_admin().await;

    let response = app
        .post_json(
            "/api/v1/storage/pools/plan",
            plan_body("tank"),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.raw_body);

    let target = response.body["target"].as_str().expect("target");
    assert_eq!(target, "pool/tank");
    let digest = response.body["operation_digest"].as_str().expect("digest");
    let plan = response.body["plan"].clone();
    assert_eq!(plan["kind"], json!("create_pool"));
    assert_eq!(
        digest,
        operation_digest(OperationKind::StoragePoolCreate, target, &plan),
        "摘要必须与共享规则一致"
    );
    // Helper 不在线：计划仍可生成，但必须给出 blocker。
    let blockers = response.body["blockers"].as_array().expect("blockers");
    assert!(
        blockers
            .iter()
            .any(|item| item.as_str().unwrap_or_default().contains("设备列表")),
        "{blockers:?}"
    );
    // 单盘 single profile：明确提示没有冗余。
    let warnings = response.body["warnings"].as_array().expect("warnings");
    assert!(
        warnings
            .iter()
            .any(|item| item.as_str().unwrap_or_default().contains("没有冗余")),
        "{warnings:?}"
    );
    assert_eq!(response.body["filesystem"], json!("btrfs"));
    assert_eq!(response.body["devices"], json!([DEVICE_A]));

    // 同一规格两次计划必须得到相同摘要（Core/Helper/CLI 都依赖这个不变量）。
    let again = app
        .post_json(
            "/api/v1/storage/pools/plan",
            plan_body("tank"),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(again.status, StatusCode::OK);
    assert_eq!(
        again.body["operation_digest"],
        response.body["operation_digest"]
    );
    assert_eq!(again.body["plan"], response.body["plan"]);
}

#[tokio::test]
async fn plan_validates_devices_mount_points_and_profiles() {
    let app = TestApp::new().await;
    let (cookie, csrf) = app.login_admin().await;

    // 内核名不能作为授权目标。
    let mut body = plan_body("tank");
    body["devices"] = json!(["/dev/sda"]);
    let response = app
        .post_json(
            "/api/v1/storage/pools/plan",
            body,
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_eq!(response.code(), codes::VALIDATION);

    // 挂载到 / 不允许。
    let mut body = plan_body("tank");
    body["mount_path"] = json!("/");
    let response = app
        .post_json(
            "/api/v1/storage/pools/plan",
            body,
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);

    // ext4 多设备。
    let mut body = plan_body("tank");
    body["filesystem"] = json!("ext4");
    body["devices"] = json!([DEVICE_A, DEVICE_B]);
    body["data_profile"] = Value::Null;
    body["metadata_profile"] = Value::Null;
    let response = app
        .post_json(
            "/api/v1/storage/pools/plan",
            body,
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);

    // RAID5 在第一阶段禁用。
    let mut body = plan_body("tank");
    body["data_profile"] = json!("raid5");
    let response = app
        .post_json(
            "/api/v1/storage/pools/plan",
            body,
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);

    // 导入模式没有 fs_uuid。
    let mut body = plan_body("tank");
    body["mode"] = json!("import");
    let response = app
        .post_json(
            "/api/v1/storage/pools/plan",
            body,
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
}

// ---------------------------------------------------------------------------
// 提交（任务）
// ---------------------------------------------------------------------------

async fn planned(app: &TestApp, cookie: &str, csrf: &str, name: &str) -> (String, String) {
    let response = app
        .post_json(
            "/api/v1/storage/pools/plan",
            plan_body(name),
            Some(cookie),
            Some(csrf),
        )
        .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.raw_body);
    (
        response.body["target"].as_str().expect("target").to_owned(),
        response.body["operation_digest"]
            .as_str()
            .expect("digest")
            .to_owned(),
    )
}

#[tokio::test]
async fn create_enqueues_a_task_without_persisting_the_ticket() {
    let app = TestApp::new().await;
    let (cookie, csrf) = app.login_admin().await;
    let (_target, digest) = planned(&app, &cookie, &csrf, "tank").await;

    let mut body = plan_body("tank");
    body["ticket"] = json!("ticket-abcdef");
    body["operation_digest"] = json!(digest);
    let response = app
        .post_json("/api/v1/storage/pools", body, Some(&cookie), Some(&csrf))
        .await;
    assert_eq!(
        response.status,
        StatusCode::ACCEPTED,
        "{}",
        response.raw_body
    );
    let task_id = response.body["task_id"].as_str().expect("task_id");
    assert_eq!(response.body["status"], json!("queued"));

    // 任务已落库，目标 = pool/<name>，载荷里没有票据。
    let task = sqlx::query("SELECT kind, status, target, payload FROM tasks WHERE id = ?1")
        .bind(task_id)
        .fetch_one(&app.state.db)
        .await
        .expect("任务应存在");
    use sqlx::Row;
    assert_eq!(task.get::<String, _>("kind"), "storage.pool.create");
    assert_eq!(task.get::<String, _>("status"), "queued");
    assert_eq!(task.get::<String, _>("target"), "pool/tank");
    let payload: String = task.get("payload");
    assert!(
        !payload.contains("ticket-abcdef"),
        "票据不得入库：{payload}"
    );
    let payload: Value = serde_json::from_str(&payload).expect("payload json");
    assert_eq!(payload["authorization"]["op"], json!("storage_pool_create"));
    assert_eq!(payload["authorization"]["operation_digest"], json!(digest));
    assert_eq!(payload["spec"]["devices"], json!([DEVICE_A]));

    // 同一目标已有未结束任务：再提交必须冲突（ADR-0004 设备级互斥）。
    let mut body = plan_body("tank");
    body["ticket"] = json!("ticket-abcdef");
    body["operation_digest"] = json!(digest);
    let conflict = app
        .post_json("/api/v1/storage/pools", body, Some(&cookie), Some(&csrf))
        .await;
    assert_eq!(conflict.status, StatusCode::CONFLICT);
    assert_eq!(conflict.code(), codes::CONFLICT);

    // 同名的池记录不能重复创建（记录层冲突，在提交前就拒绝）。
    let mut stored = record("tank", FilesystemKind::Btrfs);
    stored.id = PoolId::new();
    app.state.storage.insert(&stored).await.expect("写入记录");
    let mut body = plan_body("other");
    body["ticket"] = json!("ticket-xyz");
    // 先把上面那个任务取消，释放 target。
    let _ = app
        .post_json(
            &format!("/api/v1/tasks/{task_id}/cancel"),
            json!({}),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    let other_plan = app
        .post_json(
            "/api/v1/storage/pools/plan",
            plan_body("other"),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    let digest = other_plan.body["operation_digest"]
        .as_str()
        .expect("digest")
        .to_owned();
    body["operation_digest"] = json!(digest);
    body["mount_path"] = json!("/mnt/tank");
    let conflict = app
        .post_json("/api/v1/storage/pools", body, Some(&cookie), Some(&csrf))
        .await;
    assert_eq!(
        conflict.status,
        StatusCode::CONFLICT,
        "{}",
        conflict.raw_body
    );
    assert!(conflict.raw_body.contains("挂载点"));
}

#[tokio::test]
async fn create_requires_ticket_and_matching_digest() {
    let app = TestApp::new().await;
    let (cookie, csrf) = app.login_admin().await;
    let (_target, digest) = planned(&app, &cookie, &csrf, "tank").await;

    // 缺少票据。
    let mut body = plan_body("tank");
    body["operation_digest"] = json!(digest);
    let response = app
        .post_json("/api/v1/storage/pools", body, Some(&cookie), Some(&csrf))
        .await;
    assert_eq!(response.status, StatusCode::FORBIDDEN);
    assert_eq!(response.code(), codes::REAUTH_REQUIRED);

    // 票据存在但摘要不符。
    let mut body = plan_body("tank");
    body["ticket"] = json!("ticket-abc");
    body["operation_digest"] = json!("0".repeat(64));
    let response = app
        .post_json("/api/v1/storage/pools", body, Some(&cookie), Some(&csrf))
        .await;
    assert_eq!(response.status, StatusCode::FORBIDDEN);
    assert_eq!(response.code(), codes::RPC_TARGET_MISMATCH);
}

#[tokio::test]
async fn import_accepts_import_and_create_digests_and_requires_fs_uuid() {
    let app = TestApp::new().await;
    let (cookie, csrf) = app.login_admin().await;

    // 没有 fs_uuid 且 Helper 不在线：无法推断，明确失败（503 来自设备列表）。
    let mut body = plan_body("old");
    body["filesystem"] = json!("ext4");
    body["data_profile"] = Value::Null;
    body["metadata_profile"] = Value::Null;
    body["ticket"] = json!("ticket-abc");
    let response = app
        .post_json(
            "/api/v1/storage/pools/import",
            body,
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(response.status, StatusCode::SERVICE_UNAVAILABLE);

    // 显式给出 fs_uuid：入队成功。
    let fs_uuid = "11111111-2222-3333-4444-555555555555";
    let mut body = json!({
        "name": "old",
        "filesystem": "ext4",
        "devices": [DEVICE_A],
        "mount_path": "/mnt/old",
        "fs_uuid": fs_uuid,
        "ticket": "ticket-abc",
    });
    // 先用导入计划摘要。
    let import_plan = app
        .post_json(
            "/api/v1/storage/pools/plan",
            json!({
                "name": "old",
                "filesystem": "ext4",
                "devices": [DEVICE_A],
                "mount_path": "/mnt/old",
                "fs_uuid": fs_uuid,
                "mode": "import",
            }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(
        import_plan.status,
        StatusCode::OK,
        "{}",
        import_plan.raw_body
    );
    let import_digest = import_plan.body["operation_digest"]
        .as_str()
        .expect("digest")
        .to_owned();
    assert_eq!(import_plan.body["target"], json!("pool/old"));
    body["operation_digest"] = json!(import_digest);
    let response = app
        .post_json(
            "/api/v1/storage/pools/import",
            body,
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(
        response.status,
        StatusCode::ACCEPTED,
        "{}",
        response.raw_body
    );

    let task_id = response.body["task_id"].as_str().expect("task_id");
    let kind: String = sqlx::query_scalar("SELECT kind FROM tasks WHERE id = ?1")
        .bind(task_id)
        .fetch_one(&app.state.db)
        .await
        .expect("任务");
    assert_eq!(kind, "storage.pool.import");

    // CLI 兼容路径：用"创建计划摘要"提交导入。
    let create_plan = app
        .post_json(
            "/api/v1/storage/pools/plan",
            json!({
                "name": "legacy",
                "filesystem": "ext4",
                "devices": [DEVICE_A],
                "mount_path": "/mnt/legacy",
            }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(
        create_plan.status,
        StatusCode::OK,
        "{}",
        create_plan.raw_body
    );
    let create_digest = create_plan.body["operation_digest"]
        .as_str()
        .expect("digest")
        .to_owned();
    let response = app
        .post_json(
            "/api/v1/storage/pools/import",
            json!({
                "name": "legacy",
                "filesystem": "ext4",
                "devices": [DEVICE_A],
                "mount_path": "/mnt/legacy",
                "fs_uuid": fs_uuid,
                "ticket": "ticket-abc",
                "operation_digest": create_digest,
            }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(
        response.status,
        StatusCode::ACCEPTED,
        "{}",
        response.raw_body
    );
    let task_id = response.body["task_id"]
        .as_str()
        .expect("task_id")
        .to_owned();
    let payload: String = sqlx::query_scalar("SELECT payload FROM tasks WHERE id = ?1")
        .bind(&task_id)
        .fetch_one(&app.state.db)
        .await
        .expect("任务");
    let payload: Value = serde_json::from_str(&payload).expect("json");
    assert_eq!(
        payload["authorization"]["op"],
        json!("storage_pool_create"),
        "兼容路径应记录用户实际授权的操作类型"
    );
}

// ---------------------------------------------------------------------------
// 池记录与视图
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pool_records_crud_and_views() {
    let app = TestApp::new().await;
    let (cookie, _csrf) = app.login_admin().await;

    // 空列表。
    let list = app
        .get_with("/api/v1/storage/pools", Some(&cookie), &[])
        .await;
    assert_eq!(list.status, StatusCode::OK);
    assert_eq!(list.body["items"], json!([]));

    // 写入一条记录。
    let stored = record("tank", FilesystemKind::Btrfs);
    app.state.storage.insert(&stored).await.expect("插入");

    let list = app
        .get_with("/api/v1/storage/pools", Some(&cookie), &[])
        .await;
    assert_eq!(list.status, StatusCode::OK);
    let item = &list.body["items"][0];
    assert_eq!(item["id"], json!(pool_id().to_string()));
    assert_eq!(item["name"], json!("tank"));
    assert_eq!(
        item["fs_uuid"],
        json!("11111111-2222-3333-4444-555555555555")
    );
    assert_eq!(item["mount_path"], json!("/mnt/tank"));
    assert_eq!(item["filesystem"], json!("btrfs"));
    assert_eq!(item["status"], json!("unmounted"));
    assert_eq!(item["members"], json!([DEVICE_A]));
    assert_eq!(item["profiles"]["data"], json!("single"));
    assert_eq!(item["profiles"]["metadata"], json!("single"));
    assert!(item["capacity"]["total_bytes"].is_number());
    assert!(item["created_at"].is_string());
    // CLI 兼容别名。
    assert_eq!(item["devices"], json!([DEVICE_A]));
    assert_eq!(item["data_profile"], json!("single"));

    // 详情：Helper 不在线时成员状态是 unknown，但记录本身仍然完整。
    let detail = app
        .get_with(
            &format!("/api/v1/storage/pools/{}", pool_id()),
            Some(&cookie),
            &[],
        )
        .await;
    assert_eq!(detail.status, StatusCode::OK, "{}", detail.raw_body);
    assert_eq!(detail.body["name"], json!("tank"));
    let members = detail.body["member_devices"].as_array().expect("members");
    assert_eq!(members.len(), 1);
    assert_eq!(members[0]["stable_id"], json!(DEVICE_A));
    assert_eq!(members[0]["state"], json!("unknown"));

    // 状态写回。
    app.state
        .storage
        .update_status(pool_id(), PoolStatus::Online)
        .await
        .expect("更新状态");
    let detail = app
        .get_with(
            &format!("/api/v1/storage/pools/{}", pool_id()),
            Some(&cookie),
            &[],
        )
        .await;
    assert_eq!(detail.body["status"], json!("online"));
    assert_eq!(detail.body["mounted"], json!(true));

    // 重名/重挂载点必须冲突。
    let mut duplicate = record("tank", FilesystemKind::Ext4);
    duplicate.id = PoolId::new();
    let error = app
        .state
        .storage
        .insert(&duplicate)
        .await
        .expect_err("重名");
    assert_eq!(error.problem().code, codes::CONFLICT);

    // 未知 id。
    let unknown = app
        .get_with(
            "/api/v1/storage/pools/99999999-9999-9999-9999-999999999999",
            Some(&cookie),
            &[],
        )
        .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert_eq!(unknown.code(), codes::STORAGE_POOL_NOT_FOUND);
}

#[tokio::test]
async fn delete_record_requires_ticket_and_unknown_pool_is_404() {
    let app = TestApp::new().await;
    let (cookie, csrf) = app.login_admin().await;
    app.state
        .storage
        .insert(&record("tank", FilesystemKind::Btrfs))
        .await
        .expect("插入");

    let path = format!("/api/v1/storage/pools/{}", pool_id());
    // 缺少票据。
    let response = app
        .delete_json(&path, json!({}), Some(&cookie), Some(&csrf))
        .await;
    assert_eq!(response.status, StatusCode::FORBIDDEN);
    assert_eq!(response.code(), codes::REAUTH_REQUIRED);

    // 有票据但 Helper 不在线：不能删记录（先消费票据）。
    let response = app
        .delete_json(
            &path,
            json!({ "ticket": "ticket-abc" }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(response.status, StatusCode::SERVICE_UNAVAILABLE);

    // 未知池：404（在消费票据之前就返回）。
    let unknown = app
        .delete_json(
            "/api/v1/storage/pools/99999999-9999-9999-9999-999999999999",
            json!({ "ticket": "ticket-abc" }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
}

// ---------------------------------------------------------------------------
// 池级动作与磁盘清空
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pool_actions_enqueue_tasks_using_pool_id_targets() {
    let app = TestApp::new().await;
    app.state
        .storage
        .insert(&record("tank", FilesystemKind::Btrfs))
        .await
        .expect("插入");
    let (operator, csrf) = app.login_operator().await;
    let base = format!("/api/v1/storage/pools/{}", pool_id());

    // 挂载：Operator 允许；票据只放请求头（CLI 就是这么发的），空体也要能解析。
    let header = ovonas_core::api::storage::TICKET_HEADER;
    let response = app
        .post_json(
            &format!("{base}/mount"),
            json!({}),
            Some(&operator),
            Some(&csrf),
        )
        .await;
    assert_eq!(response.status, StatusCode::FORBIDDEN);
    assert_eq!(response.code(), codes::REAUTH_REQUIRED);

    let response = app
        .get_with(&format!("{base}/mount"), Some(&operator), &[])
        .await;
    assert_eq!(response.status, StatusCode::METHOD_NOT_ALLOWED);

    // 用请求头携带票据。
    let payload = serde_json::to_vec(&json!({})).expect("json");
    let request = axum::http::Request::builder()
        .method("POST")
        .uri(format!("{base}/mount"))
        .header(axum::http::header::CONTENT_TYPE, "application/json")
        .header(axum::http::header::COOKIE, &operator)
        .header("x-csrf-token", &csrf)
        .header(header, "header-ticket")
        .body(axum::body::Body::from(payload))
        .expect("请求");
    let response = app.send(request).await;
    assert_eq!(
        response.status,
        StatusCode::ACCEPTED,
        "{}",
        response.raw_body
    );

    let task_id = response.body["task_id"]
        .as_str()
        .expect("task_id")
        .to_owned();
    let row = sqlx::query("SELECT kind, target, payload FROM tasks WHERE id = ?1")
        .bind(&task_id)
        .fetch_one(&app.state.db)
        .await
        .expect("任务");
    use sqlx::Row;
    assert_eq!(row.get::<String, _>("kind"), "storage.mount");
    assert_eq!(row.get::<String, _>("target"), pool_id().to_string());
    let payload: Value = serde_json::from_str(&row.get::<String, _>("payload")).expect("payload");
    assert_eq!(
        payload["authorization"]["target"],
        json!(pool_id().to_string())
    );
    assert_eq!(
        payload["authorization"]["operation_digest"],
        json!(storage_pool_action_digest(
            OperationKind::Mount,
            &pool_id().to_string()
        ))
    );

    // 同一池的第二个动作会被 ADR-0004 的目标互斥挡住（排队中即占位）。
    let response = app
        .post_json(
            &format!("{base}/unmount"),
            json!({ "ticket": "ticket-abc" }),
            Some(&operator),
            Some(&csrf),
        )
        .await;
    assert_eq!(
        response.status,
        StatusCode::CONFLICT,
        "{}",
        response.raw_body
    );

    // 另一个池：卸载 / 销毁各自入队。
    let mut second = record("tank2", FilesystemKind::Btrfs);
    second.id = "33333333-2222-3333-4444-555555555555"
        .parse()
        .expect("uuid");
    second.mount_path = "/mnt/tank2".to_owned();
    second.fs_uuid = "33333333-2222-3333-4444-555555555555".to_owned();
    app.state
        .storage
        .insert(&second)
        .await
        .expect("插入第二个池");
    let base2 = format!("/api/v1/storage/pools/{}", second.id);

    let response = app
        .post_json(
            &format!("{base2}/unmount"),
            json!({ "ticket": "ticket-abc" }),
            Some(&operator),
            Some(&csrf),
        )
        .await;
    assert_eq!(
        response.status,
        StatusCode::ACCEPTED,
        "{}",
        response.raw_body
    );
    let unmount_id = response.body["task_id"]
        .as_str()
        .expect("task_id")
        .to_owned();
    // 释放目标（排队任务可直接取消），否则下一个池级动作会被互斥挡住。
    let cancel = app
        .post_json(
            &format!("/api/v1/tasks/{unmount_id}/cancel"),
            json!({}),
            Some(&operator),
            Some(&csrf),
        )
        .await;
    assert_eq!(cancel.status, StatusCode::OK, "{}", cancel.raw_body);

    // 销毁：Operator 无权。
    let response = app
        .post_json(
            &format!("{base2}/destroy"),
            json!({ "ticket": "ticket-abc" }),
            Some(&operator),
            Some(&csrf),
        )
        .await;
    assert_eq!(response.status, StatusCode::FORBIDDEN);

    // 销毁：Administrator 允许，摘要绑定 pool_id + name。
    let (admin, admin_csrf) = app.login_admin().await;
    let response = app
        .post_json(
            &format!("{base2}/destroy"),
            json!({ "ticket": "ticket-abc" }),
            Some(&admin),
            Some(&admin_csrf),
        )
        .await;
    assert_eq!(
        response.status,
        StatusCode::ACCEPTED,
        "{}",
        response.raw_body
    );
    let task_id = response.body["task_id"]
        .as_str()
        .expect("task_id")
        .to_owned();
    let row = sqlx::query("SELECT kind, payload FROM tasks WHERE id = ?1")
        .bind(&task_id)
        .fetch_one(&app.state.db)
        .await
        .expect("任务");
    assert_eq!(row.get::<String, _>("kind"), "storage.pool.destroy");
    let payload: Value = serde_json::from_str(&row.get::<String, _>("payload")).expect("payload");
    assert_eq!(
        payload["authorization"]["operation_digest"],
        json!(storage_pool_destroy_digest(&second.id.to_string(), "tank2"))
    );
}

#[tokio::test]
async fn scrub_requires_btrfs_and_wipe_validates_level_and_target() {
    let app = TestApp::new().await;
    let (cookie, csrf) = app.login_admin().await;
    // ext4 池不能 scrub。
    let mut ext4 = record("data", FilesystemKind::Ext4);
    ext4.mount_path = "/mnt/data".to_owned();
    app.state.storage.insert(&ext4).await.expect("插入");

    let response = app
        .post_json(
            &format!("/api/v1/storage/pools/{}/scrub", ext4.id),
            json!({ "ticket": "ticket-abc" }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(
        response.status,
        StatusCode::BAD_REQUEST,
        "{}",
        response.raw_body
    );

    // 清空：内核名被拒绝；full_zero 现在作为后台任务入队；合法签名擦除入队。
    let response = app
        .post_json(
            "/api/v1/storage/devices/%2Fdev%2Fsda/wipe",
            json!({ "level": "signatures", "ticket": "ticket-abc" }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);

    let encoded = DEVICE_B.replace('/', "%2F");
    let digest = storage_wipe_digest(DEVICE_B, "full-zero");
    let response = app
        .post_json(
            &format!("/api/v1/storage/devices/{encoded}/wipe"),
            json!({ "level": "full-zero", "ticket": "ticket-abc", "operation_digest": digest }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(
        response.status,
        StatusCode::ACCEPTED,
        "{}",
        response.raw_body
    );
    // 清理已入队的 full_zero 任务，避免占用同一设备目标影响后续签名擦除请求。
    let full_task = response.body["task_id"]
        .as_str()
        .expect("task_id")
        .to_owned();
    sqlx::query("DELETE FROM tasks WHERE id = ?1")
        .bind(full_task)
        .execute(&app.state.db)
        .await
        .expect("清理任务");

    let digest = storage_wipe_digest(DEVICE_B, "signatures");
    let response = app
        .post_json(
            &format!("/api/v1/storage/devices/{encoded}/wipe"),
            json!({ "level": "signatures", "ticket": "ticket-abc", "operation_digest": digest }),
            Some(&cookie),
            Some(&csrf),
        )
        .await;
    assert_eq!(
        response.status,
        StatusCode::ACCEPTED,
        "{}",
        response.raw_body
    );
    let task_id = response.body["task_id"]
        .as_str()
        .expect("task_id")
        .to_owned();
    let kind: String = sqlx::query_scalar("SELECT kind FROM tasks WHERE id = ?1")
        .bind(task_id)
        .fetch_one(&app.state.db)
        .await
        .expect("任务");
    assert_eq!(kind, "storage.disk.wipe");
}

// ---------------------------------------------------------------------------
// 任务执行器（用假的 runner 驱动真实状态机）
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct FakeRunner {
    outcomes: Mutex<Vec<Result<Option<Value>, Problem>>>,
    seen: Mutex<Vec<(String, bool)>>,
}

impl FakeRunner {
    fn with_outcomes(outcomes: Vec<Result<Option<Value>, Problem>>) -> Arc<Self> {
        Arc::new(Self {
            outcomes: Mutex::new(outcomes),
            seen: Mutex::new(Vec::new()),
        })
    }
}

impl TaskRunner for FakeRunner {
    fn run<'a>(&'a self, task: &'a Task, ticket: Option<&'a TicketToken>) -> TaskFuture<'a> {
        Box::pin(async move {
            self.seen
                .lock()
                .unwrap()
                .push((task.kind.clone(), ticket.is_some()));
            let mut outcomes = self.outcomes.lock().unwrap();
            if outcomes.is_empty() {
                Ok(None)
            } else {
                outcomes.remove(0)
            }
        })
    }
}

#[tokio::test]
async fn task_worker_executes_queued_tasks_and_keeps_tickets_in_memory() {
    let app = TestApp::new().await;
    let runner = FakeRunner::with_outcomes(vec![
        Ok(Some(json!({ "pool_id": "p" }))),
        Err(Problem::new(codes::STORAGE_DEVICE_PROTECTED, "系统盘")),
    ]);
    let tasks = ovonas_core::tasks::TaskManager::new(
        app.state.db.clone(),
        runner.clone(),
        app.state.audit.clone(),
    );

    let first = Task::new("storage.pool.create", json!({ "a": 1 }))
        .with_target("pool/tank")
        .with_owner(ovonas_common::ids::UserId::new(1));
    let second = Task::new("storage.mount", json!({ "b": 2 })).with_target("pool-id-2");
    tasks
        .enqueue(&first, Some(TicketToken::new("ticket-one")))
        .await
        .expect("入队 1");
    tasks.enqueue(&second, None).await.expect("入队 2");

    let executed = tasks.drain().await.expect("执行");
    assert_eq!(executed, 2);

    let first = tasks.get(first.id).await.expect("读取");
    assert_eq!(first.status, TaskStatus::Succeeded);
    assert_eq!(first.result, Some(json!({ "pool_id": "p" })));

    let second = tasks.get(second.id).await.expect("读取");
    assert_eq!(second.status, TaskStatus::Failed);
    assert_eq!(
        second.error.as_ref().map(|error| error.code.as_str()),
        Some(codes::STORAGE_DEVICE_PROTECTED)
    );

    // 票据只在入队时暂存，执行器拿到了一次；第二次执行不会再有任务。
    let seen = runner.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    assert!(
        seen.iter()
            .any(|(kind, has_ticket)| { kind == "storage.pool.create" && *has_ticket })
    );
    assert!(
        seen.iter()
            .any(|(kind, has_ticket)| kind == "storage.mount" && !*has_ticket),
        "没有票据的任务也要被执行（由执行器返回明确错误）"
    );
    assert_eq!(tasks.drain().await.expect("再次执行"), 0);

    // 审计：task.<kind> 事件写入数据库。
    let events = app.state.audit.recent(100).await.expect("审计");
    assert!(
        events
            .iter()
            .any(|event| event.action == "task.storage.pool.create"),
        "任务结束必须写审计"
    );
}

#[tokio::test]
async fn task_cancel_only_interrupts_queued_tasks() {
    let app = TestApp::new().await;
    let tasks = ovonas_core::tasks::TaskManager::with_runner(
        app.state.db.clone(),
        FakeRunner::with_outcomes(Vec::new()),
    );

    // queued：直接取消。
    let queued = Task::new("storage.pool.create", json!({})).with_target("pool/a");
    tasks.enqueue(&queued, None).await.expect("入队");
    let outcome = tasks.cancel(queued.id).await.expect("取消");
    assert!(outcome.cancelled_now);
    assert_eq!(outcome.task.status, TaskStatus::Cancelled);

    // running：只记录请求，状态不变。
    let running = Task::new("storage.disk.wipe", json!({})).with_target("pool/b");
    tasks.enqueue(&running, None).await.expect("入队");
    tasks.start(running.id).await.expect("开始");
    let outcome = tasks.cancel(running.id).await.expect("请求取消");
    assert!(!outcome.cancelled_now);
    assert_eq!(outcome.task.status, TaskStatus::Running);
    assert!(tasks.cancel_requested(running.id).await.expect("标记"));
    let message = outcome
        .task
        .progress
        .as_ref()
        .and_then(|progress| progress.message.clone())
        .unwrap_or_default();
    assert!(message.contains("请求取消"), "{message}");

    // 终态：不能取消。
    tasks
        .transition_to_terminal(running.id, TaskStatus::Cancelled, None, None)
        .await
        .expect("结束");
    let error = tasks.cancel(running.id).await.expect_err("终态");
    assert_eq!(error.problem().code, codes::CONFLICT);
}

#[tokio::test]
async fn cancel_api_allows_owner_and_administrator_only() {
    let app = TestApp::new().await;
    let (admin, admin_csrf) = app.login_admin().await;
    let task = Task::new("storage.pool.create", json!({}))
        .with_target("pool/tank")
        .with_owner(ovonas_common::ids::UserId::new(1));
    let created = app.state.tasks.enqueue(&task, None).await.expect("入队");

    // 只读角色既不是管理员也不是 owner。
    let (viewer, viewer_csrf) = app.login_viewer().await;
    let response = app
        .post_json(
            &format!("/api/v1/tasks/{}/cancel", created.id),
            json!({}),
            Some(&viewer),
            Some(&viewer_csrf),
        )
        .await;
    assert_eq!(response.status, StatusCode::FORBIDDEN);

    let response = app
        .post_json(
            &format!("/api/v1/tasks/{}/cancel", created.id),
            json!({}),
            Some(&admin),
            Some(&admin_csrf),
        )
        .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.raw_body);
    assert_eq!(response.body["cancelled"], json!(true));
    assert_eq!(response.body["status"], json!("cancelled"));

    // 再次取消：任务已结束 → 409。
    let response = app
        .post_json(
            &format!("/api/v1/tasks/{}/cancel", created.id),
            json!({}),
            Some(&admin),
            Some(&admin_csrf),
        )
        .await;
    assert_eq!(response.status, StatusCode::CONFLICT);
}
