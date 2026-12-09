-- P2 存储：存储池记录与管理记录（§4 / ADR-0013）。
--
-- 约定与 0001/0002 一致：时间存 RFC3339 文本；枚举用文本 + CHECK；
-- 迁移一旦发布不得修改，只追加新文件。
--
-- 关键设计：
-- * `pools.id` 是 ovoNAS 自己的稳定标识（UUID），与文件系统 UUID（`fs_uuid`）分离：
--   池改名/改挂载点不影响 fs_uuid，导入的池也沿用已有 UUID（§4.4 / §21.3）；
-- * 成员一律使用稳定标识（`/dev/disk/by-id/...`），绝不允许 `/dev/sdX`；
-- * 设备消失只改 `status`，**不自动改写成员列表**（§21.3）。

CREATE TABLE pools (
    -- ovoNAS 池标识（UUID）。
    id                TEXT PRIMARY KEY NOT NULL,
    -- 用户自定义显示名；与 fs_uuid、挂载路径三者分离。
    name              TEXT NOT NULL UNIQUE,
    -- 'ext4' / 'btrfs'
    fs_type           TEXT NOT NULL CHECK (fs_type IN ('ext4', 'btrfs')),
    -- 底层文件系统 UUID，池的稳定标识。
    fs_uuid           TEXT NOT NULL,
    mount_path        TEXT NOT NULL,
    -- 仅 Btrfs 使用；ext4 为 NULL。
    data_profile      TEXT,
    metadata_profile  TEXT,
    -- 'online' / 'degraded' / 'missing' / 'unmounted'
    status            TEXT NOT NULL DEFAULT 'unmounted' CHECK (
        status IN ('online', 'degraded', 'missing', 'unmounted')
    ),
    -- 'created' / 'imported'：显式导入的池必须与新建的池可区分（§2.2 / ADR-0013）。
    origin            TEXT NOT NULL DEFAULT 'created' CHECK (origin IN ('created', 'imported')),
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL
);

CREATE UNIQUE INDEX idx_pools_fs_uuid ON pools (fs_uuid);
CREATE INDEX idx_pools_status ON pools (status);
CREATE INDEX idx_pools_mount_path ON pools (mount_path);

-- 成员设备：一个池可以有多个成员（Btrfs），ext4 只有 1 个。
CREATE TABLE pool_members (
    pool_id        TEXT NOT NULL REFERENCES pools (id) ON DELETE CASCADE,
    -- 稳定标识（`/dev/disk/by-id/...`），不是内核名。
    stable_id      TEXT NOT NULL,
    -- 'by_id' / 'partuuid' / 'uuid'
    stable_id_kind TEXT NOT NULL DEFAULT 'by_id',
    -- 'data' / 'metadata'（第一阶段两者同盘，保留字段以便展示）。
    role           TEXT NOT NULL DEFAULT 'data' CHECK (role IN ('data', 'metadata')),
    added_at       TEXT NOT NULL,
    PRIMARY KEY (pool_id, stable_id)
);

CREATE INDEX idx_pool_members_stable ON pool_members (stable_id);

-- 运行中的任务只能"请求取消"（Helper 一旦开始执行命令就无法安全打断），
-- 因此单独记录标记，而不是把半完成的任务伪装成 cancelled（ADR-0004）。
ALTER TABLE tasks ADD COLUMN cancel_requested INTEGER NOT NULL DEFAULT 0
    CHECK (cancel_requested IN (0, 1));
