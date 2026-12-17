-- 存储池成员离线告警（主页展示，可手动忽略）。
--
-- 同一池同一设备只保留一条记录：用户关闭后记录继续存在（dismissed_at 非空）
-- 用于抑制重复告警；设备恢复在线后由监控删除该记录，下次再掉线会重新告警。

CREATE TABLE storage_alerts (
    id           TEXT PRIMARY KEY NOT NULL,
    pool_id      TEXT NOT NULL REFERENCES pools (id) ON DELETE CASCADE,
    device       TEXT NOT NULL,
    message      TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    dismissed_at TEXT
);

CREATE INDEX idx_storage_alerts_pool ON storage_alerts (pool_id);
CREATE INDEX idx_storage_alerts_pool_device ON storage_alerts (pool_id, device);
