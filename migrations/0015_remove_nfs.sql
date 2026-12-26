-- 精简文件共享：移除 NFS 协议，只保留 SMB / WebDAV / FTP 三个开关。
CREATE TABLE share_protocols_new (
    protocol TEXT PRIMARY KEY CHECK (protocol IN ('smb', 'webdav', 'ftp')),
    enabled  INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1))
);
INSERT INTO share_protocols_new (protocol, enabled)
SELECT protocol, enabled FROM share_protocols
WHERE protocol IN ('smb', 'webdav', 'ftp');
DROP TABLE share_protocols;
ALTER TABLE share_protocols_new RENAME TO share_protocols;
DELETE FROM shares WHERE protocol = 'nfs';
