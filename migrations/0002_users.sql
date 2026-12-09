-- P1 用户与组。
--
-- `users` 接替 `admin_users` 成为唯一身份来源（P0 的 `admin_users` 表保留但不再写入，
-- 便于旧安装回滚；`sessions.user_id` 的外键因此仍然指向旧表，但 P0 的会话在内存里）。
-- 迁移把已有管理员复制过来，安装后的第一次升级不会丢失登录能力。
--
-- 约定与 0001 一致：时间存 RFC3339 文本；密码为 Argon2id PHC 字符串；布尔用 0/1。

CREATE TABLE users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE,
    display_name  TEXT,
    role          TEXT NOT NULL DEFAULT 'user' CHECK (
        role IN ('administrator', 'operator', 'user', 'readonly')
    ),
    -- ovoNAS 身份与宿主机 UID/GID 分离，按需映射给 SMB/NFS（§3.2）。
    host_uid      INTEGER,
    host_gid      INTEGER,
    password_hash TEXT NOT NULL,
    disabled      INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1)),
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL
);

-- 同一宿主机 UID 只能映射给一个用户；NULL 不参与唯一性。
CREATE UNIQUE INDEX idx_users_host_uid ON users (host_uid) WHERE host_uid IS NOT NULL;
CREATE INDEX idx_users_role ON users (role);

CREATE TABLE groups (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT NOT NULL UNIQUE,
    gid        INTEGER NOT NULL UNIQUE,
    created_at TEXT NOT NULL
);

CREATE TABLE group_members (
    group_id INTEGER NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    user_id  INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, user_id)
);

CREATE INDEX idx_group_members_user ON group_members (user_id);

-- 迁移 P0 的管理员账号。显式 id 会同步 sqlite_sequence，后续自增不会撞号。
INSERT INTO users (
    id, username, display_name, role, host_uid, host_gid, password_hash, disabled, created_at, updated_at
)
SELECT
    id, username, NULL, role, host_uid, NULL, password_hash, 0, created_at, updated_at
FROM admin_users;

-- 默认用户组：与宿主机上 `users` 组无关，仅作为 ovoNAS 的分组起点。
INSERT INTO groups (name, gid, created_at)
SELECT 'nas-users', 10000, strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
WHERE NOT EXISTS (SELECT 1 FROM groups WHERE name = 'nas-users');
