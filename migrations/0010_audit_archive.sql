-- 审计归档策略（单行表）与归档记录。
CREATE TABLE audit_archive_policy (
    id                  INTEGER PRIMARY KEY CHECK (id = 1),
    enabled             INTEGER NOT NULL DEFAULT 0,
    by_size             INTEGER NOT NULL DEFAULT 1,
    size_threshold_mb   INTEGER NOT NULL DEFAULT 100,
    by_age              INTEGER NOT NULL DEFAULT 0,
    age_threshold_days  INTEGER NOT NULL DEFAULT 30,
    keep_archives       INTEGER NOT NULL DEFAULT 7,
    archived_through    TEXT,
    updated_at          TEXT NOT NULL
);

CREATE TABLE audit_archives (
    id         TEXT PRIMARY KEY NOT NULL,
    created_at TEXT NOT NULL,
    file_name  TEXT NOT NULL UNIQUE,
    from_at    TEXT,
    to_at      TEXT NOT NULL,
    rows_count INTEGER NOT NULL,
    bytes      INTEGER NOT NULL,
    sha256     TEXT NOT NULL,
    trigger    TEXT NOT NULL CHECK (trigger IN ('manual', 'age', 'size'))
);

CREATE INDEX idx_audit_archives_created_at ON audit_archives (created_at DESC);
