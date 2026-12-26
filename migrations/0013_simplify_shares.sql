-- 文件共享简化：SMB / WebDAV / FTP 不再使用共享级用户/组/目录/guest 限制，
-- 登录用户按系统权限与个人 UUID 目录访问；旧记录中的限制字段归零。
UPDATE shares
SET path = '',
    guest_ok = 0,
    allowed_users = '[]',
    allowed_groups = '[]'
WHERE protocol IN ('smb', 'webdav', 'ftp');
