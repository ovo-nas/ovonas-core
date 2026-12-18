-- 首个管理员作为受保护的超级管理员：不可禁用、删除或降级。
ALTER TABLE users ADD COLUMN is_super_admin INTEGER NOT NULL DEFAULT 0 CHECK (is_super_admin IN (0, 1));

-- 已有安装：把最早启用的管理员提升为超级管理员；若没有启用的管理员则选最早的管理员。
UPDATE users SET is_super_admin = 1
WHERE id = (
    SELECT id FROM users
    WHERE role = 'administrator' AND disabled = 0
    ORDER BY id LIMIT 1
);
UPDATE users SET is_super_admin = 1
WHERE NOT EXISTS (SELECT 1 FROM users WHERE is_super_admin = 1)
  AND id = (
    SELECT id FROM users
    WHERE role = 'administrator'
    ORDER BY id LIMIT 1
);

-- 全局最多一个超级管理员。
CREATE UNIQUE INDEX idx_users_single_super_admin ON users (is_super_admin)
WHERE is_super_admin = 1;
