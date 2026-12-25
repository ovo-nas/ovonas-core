-- 每个用户一个稳定 UUID，用于存储池内的个人目录隔离。
ALTER TABLE users ADD COLUMN uuid TEXT;

UPDATE users
SET uuid = lower(hex(randomblob(4))) || '-' ||
           lower(hex(randomblob(2))) || '-4' ||
           substr(lower(hex(randomblob(2))), 2) || '-' ||
           substr('89ab', abs(random()) % 4 + 1, 1) ||
           substr(lower(hex(randomblob(2))), 2) || '-' ||
           lower(hex(randomblob(6)))
WHERE uuid IS NULL OR uuid = '';

CREATE UNIQUE INDEX idx_users_uuid ON users (uuid);
