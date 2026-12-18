-- 认证统一走映射的宿主机 Linux 账号（PAM）；Core 不再保存独立密码哈希。
ALTER TABLE users DROP COLUMN password_hash;
