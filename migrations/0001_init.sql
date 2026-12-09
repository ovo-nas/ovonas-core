-- ovoNAS Core 初始 schema（P0）。
--
-- 约定（与 `src/tasks`、`src/audit` 的查询代码保持一致）：
-- * 时间统一存 RFC3339（UTC）文本，例如 `2026-12-09T10:00:00.123456789+00:00`；
-- * `payload` / `progress` / `result` / `error` / `detail` 存 JSON 文本；
-- * 迁移文件一旦发布不得修改，只追加新文件（§19-1）。

CREATE TABLE tasks (
    id         TEXT PRIMARY KEY NOT NULL,
    kind       TEXT NOT NULL,
    status     TEXT NOT NULL CHECK (
        status IN ('queued', 'running', 'succeeded', 'failed', 'cancelled', 'interrupted')
    ),
    -- 互斥目标；存储操作按 target 串行（ADR-0004）。
    target     TEXT,
    payload    TEXT NOT NULL,
    progress   TEXT,
    result     TEXT,
    -- 结构化错误（Problem 的 JSON），不是自由文本。
    error      TEXT,
    owner      INTEGER,
    audit_id   TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX idx_tasks_status ON tasks (status);
CREATE INDEX idx_tasks_created_at ON tasks (created_at DESC);

-- 同一 target 同时最多只能有一个未结束任务。
-- 用 DB 层部分唯一索引而不是进程内 Mutex：重启后仍然有效，多进程/多实例也成立；
-- 代价是"排队"语义要由调用方轮询或用前置查询实现（P0 用前置查询给出可读的冲突详情）。
CREATE UNIQUE INDEX idx_tasks_active_target
    ON tasks (target)
    WHERE target IS NOT NULL AND status IN ('queued', 'running');

-- 审计事件只追加：不提供 UPDATE / DELETE 路径（§2.1）。
CREATE TABLE audit_events (
    id         TEXT PRIMARY KEY NOT NULL,
    at         TEXT NOT NULL,
    source     TEXT NOT NULL CHECK (source IN ('core', 'helper')),
    actor_kind TEXT NOT NULL,
    actor_name TEXT NOT NULL,
    actor_uid  INTEGER,
    action     TEXT NOT NULL,
    target     TEXT,
    outcome    TEXT NOT NULL CHECK (outcome IN ('success', 'failure', 'denied')),
    request_id TEXT,
    detail     TEXT
);

CREATE INDEX idx_audit_events_at ON audit_events (at DESC);
CREATE INDEX idx_audit_events_action ON audit_events (action);

-- 管理员账号；`password_hash` 为 Argon2id PHC 字符串（§21.1 / 审查 §2.5）。
-- `host_uid` 是同一个人的宿主机 sudo 用户 uid，用于二次认证时展示与审计。
CREATE TABLE admin_users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'administrator' CHECK (
        role IN ('administrator', 'operator', 'user', 'readonly')
    ),
    host_uid      INTEGER,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL
);

-- 会话表：P0 的活跃会话放在进程内存（见 `src/session/mod.rs` 的取舍说明），
-- 这张表先建好，供 P1 切换为持久化会话 / 多实例部署时使用。
CREATE TABLE sessions (
    -- 只存会话令牌的 SHA-256，泄露数据库也无法直接冒用会话。
    token_hash          TEXT PRIMARY KEY NOT NULL,
    user_id             INTEGER NOT NULL REFERENCES admin_users (id) ON DELETE CASCADE,
    username            TEXT NOT NULL,
    role                TEXT NOT NULL,
    csrf_token          TEXT NOT NULL,
    created_at          TEXT NOT NULL,
    last_seen_at        TEXT NOT NULL,
    absolute_expires_at TEXT NOT NULL,
    idle_expires_at     TEXT NOT NULL
);

CREATE INDEX idx_sessions_user ON sessions (user_id);
