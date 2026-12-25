-- 按用户隔离的商店应用安装状态与最终生效 Compose 副本。
CREATE TABLE installed_apps (
    user_id        INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    app_id         TEXT NOT NULL,
    project        TEXT NOT NULL,
    version        TEXT,
    repository     TEXT,
    commit_sha     TEXT,
    compose_sha256 TEXT NOT NULL,
    compose        TEXT NOT NULL,
    status         TEXT NOT NULL DEFAULT 'installed',
    installed_at   TEXT NOT NULL,
    updated_at     TEXT NOT NULL,
    PRIMARY KEY (user_id, app_id),
    UNIQUE (user_id, project)
);
