-- Phase 3 incremental migration: cold archiving & proactive alert channels.

-- 1. 冷归档配置表（单行配置 id = 1；S3 Secret 采用 AES-256-GCM 加密落盘）
CREATE TABLE IF NOT EXISTS archive_settings (
    id                   INTEGER PRIMARY KEY CHECK (id = 1),
    enabled              INTEGER NOT NULL DEFAULT 0,
    retention_days       INTEGER NOT NULL DEFAULT 30,
    schedule_time        TEXT NOT NULL DEFAULT '03:30',
    archive_logs_enabled INTEGER NOT NULL DEFAULT 1,
    target_type          TEXT NOT NULL DEFAULT 'local',
    local_dir            TEXT NOT NULL DEFAULT './data/archive',
    s3_endpoint          TEXT NOT NULL DEFAULT '',
    s3_region            TEXT NOT NULL DEFAULT 'auto',
    s3_bucket            TEXT NOT NULL DEFAULT '',
    s3_prefix            TEXT NOT NULL DEFAULT 'nosignal-token-port',
    s3_access_key_id     TEXT NOT NULL DEFAULT '',
    s3_secret_ciphertext BLOB,
    s3_secret_nonce      BLOB,
    s3_force_path_style  INTEGER NOT NULL DEFAULT 1,
    updated_at           TEXT NOT NULL
);

-- 2. 冷归档任务运行与校验审计表
CREATE TABLE IF NOT EXISTS archive_runs (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    trigger_mode     TEXT NOT NULL,
    scope            TEXT NOT NULL,
    target_type      TEXT NOT NULL,
    status           TEXT NOT NULL,
    target_day       TEXT NOT NULL DEFAULT '',
    rows_archived    INTEGER NOT NULL DEFAULT 0,
    rows_deleted     INTEGER NOT NULL DEFAULT 0,
    files_archived   INTEGER NOT NULL DEFAULT 0,
    raw_bytes        INTEGER NOT NULL DEFAULT 0,
    compressed_bytes INTEGER NOT NULL DEFAULT 0,
    sha256           TEXT NOT NULL DEFAULT '',
    artifact_path    TEXT NOT NULL DEFAULT '',
    error_message    TEXT NOT NULL DEFAULT '',
    started_at       TEXT NOT NULL,
    finished_at      TEXT NOT NULL DEFAULT '',
    duration_ms      INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_archive_runs_started ON archive_runs(started_at DESC);

-- 3. 主动告警通道配置表（敏感配置 JSON 整体 AES-256-GCM 加密落盘）
CREATE TABLE IF NOT EXISTS alert_channels (
    id                TEXT PRIMARY KEY,
    name              TEXT NOT NULL UNIQUE,
    type              TEXT NOT NULL,
    enabled           INTEGER NOT NULL DEFAULT 1,
    events_json       TEXT NOT NULL DEFAULT '[]',
    cooldown_sec      INTEGER NOT NULL DEFAULT 900,
    config_ciphertext BLOB NOT NULL,
    config_nonce      BLOB NOT NULL,
    config_summary    TEXT NOT NULL DEFAULT '',
    updated_at        TEXT NOT NULL
);

-- 4. 最近告警投递历史表（自动滚动修剪保留最近 500 条）
CREATE TABLE IF NOT EXISTS alert_deliveries (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    channel_id    TEXT NOT NULL,
    channel_name  TEXT NOT NULL,
    channel_type  TEXT NOT NULL,
    event_type    TEXT NOT NULL,
    severity      TEXT NOT NULL,
    dedup_key     TEXT NOT NULL,
    title         TEXT NOT NULL,
    status        TEXT NOT NULL,
    http_status   INTEGER NOT NULL DEFAULT 0,
    error_message TEXT NOT NULL DEFAULT '',
    is_test       INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alert_deliveries_created ON alert_deliveries(created_at DESC);
