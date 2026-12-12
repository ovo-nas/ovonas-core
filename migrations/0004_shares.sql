-- P3 文件共享：SMB / WebDAV / FTP 的共享定义（§6）。
--
-- 约定与 0001-0003 一致：时间存 RFC3339；枚举用文本 + CHECK；
-- 迁移一旦发布不得修改，只追加新文件。
--
-- 设计要点：
-- * 一个共享只属于一个存储池，`path` 是相对池根的目录（空字符串 = 池根）；
-- * 同一目录可以同时以 SMB / WebDAV / FTP 暴露，但 `name` 全局唯一，
--   避免三种协议对同一共享给出不同名字；
-- * `allowed_users` / `allowed_groups` 存 JSON 数组（ovoNAS 用户/组 id），
--   空数组表示“所有已映射用户”；
-- * 删除共享只删除配置，不触碰文件数据。

CREATE TABLE shares (
    id            TEXT PRIMARY KEY NOT NULL,
    name          TEXT NOT NULL UNIQUE,
    protocol      TEXT NOT NULL CHECK (protocol IN ('smb', 'webdav', 'ftp')),
    pool_id       TEXT NOT NULL REFERENCES pools (id) ON DELETE CASCADE,
    path          TEXT NOT NULL DEFAULT '',
    read_only     INTEGER NOT NULL DEFAULT 0 CHECK (read_only IN (0, 1)),
    guest_ok      INTEGER NOT NULL DEFAULT 0 CHECK (guest_ok IN (0, 1)),
    enabled       INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    comment       TEXT,
    allowed_users TEXT NOT NULL DEFAULT '[]',
    allowed_groups TEXT NOT NULL DEFAULT '[]',
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL
);

CREATE INDEX idx_shares_protocol ON shares (protocol);
CREATE INDEX idx_shares_pool ON shares (pool_id);
