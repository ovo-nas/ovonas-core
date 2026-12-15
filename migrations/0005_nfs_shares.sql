-- 共享协议扩展：允许 nfs，并为每个共享增加 NFS 客户端列表。
--
-- SQLite 不能修改 CHECK 约束，只能重建 shares 表；没有其它表引用 shares，
-- 因此按“建新表 → 复制 → 删旧表 → 重命名”执行。

CREATE TABLE shares_new (
    id            TEXT PRIMARY KEY NOT NULL,
    name          TEXT NOT NULL UNIQUE,
    protocol      TEXT NOT NULL CHECK (protocol IN ('smb', 'webdav', 'ftp', 'nfs')),
    pool_id       TEXT NOT NULL REFERENCES pools (id) ON DELETE CASCADE,
    path          TEXT NOT NULL DEFAULT '',
    read_only     INTEGER NOT NULL DEFAULT 0 CHECK (read_only IN (0, 1)),
    guest_ok      INTEGER NOT NULL DEFAULT 0 CHECK (guest_ok IN (0, 1)),
    enabled       INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    comment       TEXT,
    allowed_users  TEXT NOT NULL DEFAULT '[]',
    allowed_groups TEXT NOT NULL DEFAULT '[]',
    nfs_clients   TEXT NOT NULL DEFAULT '*',
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL
);

INSERT INTO shares_new (
    id, name, protocol, pool_id, path, read_only, guest_ok, enabled, comment,
    allowed_users, allowed_groups, nfs_clients, created_at, updated_at
)
SELECT
    id, name, protocol, pool_id, path, read_only, guest_ok, enabled, comment,
    allowed_users, allowed_groups, '*', created_at, updated_at
FROM shares;

DROP TABLE shares;
ALTER TABLE shares_new RENAME TO shares;

CREATE INDEX idx_shares_protocol ON shares (protocol);
CREATE INDEX idx_shares_pool ON shares (pool_id);
