-- 文件共享改为 4 个协议开关（SMB / WebDAV / FTP / NFS），不再逐条创建共享记录。
-- 每个协议启用后自动暴露所有在线存储池；用户按系统权限与个人 UUID 目录隔离访问。
CREATE TABLE share_protocols (
    protocol    TEXT PRIMARY KEY CHECK (protocol IN ('smb', 'webdav', 'ftp', 'nfs')),
    enabled     INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    nfs_clients TEXT NOT NULL DEFAULT ''
);
INSERT INTO share_protocols (protocol, enabled, nfs_clients) VALUES
    ('smb', 0, ''),
    ('webdav', 0, ''),
    ('ftp', 0, ''),
    ('nfs', 0, '127.0.0.1/32');

-- 首次启动时把 config.toml 中的 *_enabled 作为协议开关初值（只执行一次）。
CREATE TABLE share_meta (
    id     INTEGER PRIMARY KEY CHECK (id = 1),
    seeded INTEGER NOT NULL DEFAULT 0
);
INSERT INTO share_meta (id, seeded) VALUES (1, 0);
