-- WebDAV 死属性持久化（PROPPATCH / PROPFIND）
-- 属性按 (pool_id, 规范化共享内路径, 属性名, 命名空间) 唯一保存；只存 XML 片段与元数据。
CREATE TABLE IF NOT EXISTS webdav_properties (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    pool_id TEXT NOT NULL,
    path TEXT NOT NULL,
    name TEXT NOT NULL,
    namespace TEXT NOT NULL DEFAULT '',
    prefix TEXT,
    xml BLOB,
    updated_at TEXT NOT NULL,
    UNIQUE (pool_id, path, name, namespace)
);

CREATE INDEX IF NOT EXISTS idx_webdav_properties_lookup
    ON webdav_properties (pool_id, path);
