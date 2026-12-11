-- 1. 上游渠道表
CREATE TABLE IF NOT EXISTS channels (
    id                 TEXT PRIMARY KEY,
    name               TEXT NOT NULL UNIQUE,
    dialect_name       TEXT NOT NULL,
    base_url           TEXT NOT NULL,
    models_json        TEXT NOT NULL DEFAULT '[]',
    model_mapping_json TEXT NOT NULL DEFAULT '{}',
    priority           INTEGER NOT NULL DEFAULT 1,
    weight             INTEGER NOT NULL DEFAULT 1,
    enabled            INTEGER NOT NULL DEFAULT 1,
    updated_at         TEXT NOT NULL
);

-- 2. 上游合规凭据表（AES-256-GCM 加密落盘）
CREATE TABLE IF NOT EXISTS credentials (
    id                TEXT PRIMARY KEY,
    channel_id        TEXT NOT NULL REFERENCES channels(id),
    name              TEXT NOT NULL,
    auth_type         TEXT NOT NULL DEFAULT 'api_key',
    auth_header       TEXT NOT NULL DEFAULT '',
    secret_ciphertext BLOB NOT NULL,
    secret_nonce      BLOB NOT NULL,
    proxy_url         TEXT NOT NULL DEFAULT '',
    priority          INTEGER NOT NULL DEFAULT 1,
    max_concurrency   INTEGER NOT NULL DEFAULT 0,
    health_state      TEXT NOT NULL DEFAULT 'HEALTHY',
    cooldown_until    TEXT,
    enabled           INTEGER NOT NULL DEFAULT 1,
    updated_at        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_credentials_channel ON credentials(channel_id);

-- 3. 路由规则表（MVP 预留，Phase 2 启用 Sticky 与场景分流）
CREATE TABLE IF NOT EXISTS routing_rules (
    id                      TEXT PRIMARY KEY,
    name                    TEXT NOT NULL UNIQUE,
    match_model_pattern     TEXT NOT NULL,
    condition_json          TEXT NOT NULL DEFAULT '{}',
    target_channel_ids_json TEXT NOT NULL DEFAULT '[]',
    enable_sticky           INTEGER NOT NULL DEFAULT 0,
    sticky_ttl_sec          INTEGER NOT NULL DEFAULT 0,
    enabled                 INTEGER NOT NULL DEFAULT 1,
    updated_at              TEXT NOT NULL
);

-- 4. 成员访问密钥表（HMAC-SHA256 摘要落盘，不存明文）
CREATE TABLE IF NOT EXISTS access_keys (
    id                  TEXT PRIMARY KEY,
    name                TEXT NOT NULL UNIQUE,
    owner_label         TEXT NOT NULL DEFAULT '',
    key_prefix          TEXT NOT NULL,
    key_hmac_sha256     TEXT NOT NULL UNIQUE,
    allowed_models_json TEXT NOT NULL DEFAULT '[]',
    max_concurrency     INTEGER NOT NULL DEFAULT 0,
    daily_budget_nano   INTEGER NOT NULL DEFAULT 0,
    monthly_budget_nano INTEGER NOT NULL DEFAULT 0,
    budget_action       TEXT NOT NULL DEFAULT 'warn_only',
    enabled             INTEGER NOT NULL DEFAULT 1,
    updated_at          TEXT NOT NULL
);

-- 5. 模型单价表（MVP 预留，Phase 2 启用计费）
CREATE TABLE IF NOT EXISTS model_prices (
    model_id                 TEXT PRIMARY KEY,
    input_nano_per_1m        INTEGER NOT NULL DEFAULT 0,
    cache_read_nano_per_1m   INTEGER NOT NULL DEFAULT 0,
    cache_write_nano_per_1m  INTEGER NOT NULL DEFAULT 0,
    output_nano_per_1m       INTEGER NOT NULL DEFAULT 0,
    reasoning_nano_per_1m    INTEGER NOT NULL DEFAULT 0,
    source                   TEXT NOT NULL DEFAULT 'manual',
    updated_at               TEXT NOT NULL
);

-- 6. 调用明细热表（五维 Token + 断流估算标记，零 Prompt 正文）
CREATE TABLE IF NOT EXISTS usage_logs (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id         TEXT NOT NULL,
    access_key_id      TEXT NOT NULL REFERENCES access_keys(id),
    channel_id         TEXT NOT NULL REFERENCES channels(id),
    credential_id      TEXT NOT NULL REFERENCES credentials(id),
    dialect_name       TEXT NOT NULL,
    model_requested    TEXT NOT NULL,
    model_actual       TEXT NOT NULL,
    input_tokens       INTEGER NOT NULL DEFAULT 0,
    cache_read_tokens  INTEGER NOT NULL DEFAULT 0,
    cache_write_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens      INTEGER NOT NULL DEFAULT 0,
    reasoning_tokens   INTEGER NOT NULL DEFAULT 0,
    is_estimated       INTEGER NOT NULL DEFAULT 0,
    cost_nano_usd      INTEGER NOT NULL DEFAULT 0,
    ttft_ms            INTEGER NOT NULL DEFAULT 0,
    total_ms           INTEGER NOT NULL DEFAULT 0,
    http_status        INTEGER NOT NULL,
    created_at         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_usage_logs_created_at ON usage_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_usage_logs_key_time   ON usage_logs(access_key_id, created_at DESC);

-- 7. 按自然日预聚合统计表（day 按 server.timezone 格式化为 YYYY-MM-DD）
CREATE TABLE IF NOT EXISTS daily_usage_rollups (
    day                      TEXT NOT NULL,
    access_key_id            TEXT NOT NULL REFERENCES access_keys(id),
    model_actual             TEXT NOT NULL,
    total_requests           INTEGER NOT NULL DEFAULT 0,
    total_input_tokens       INTEGER NOT NULL DEFAULT 0,
    total_cache_read_tokens  INTEGER NOT NULL DEFAULT 0,
    total_cache_write_tokens INTEGER NOT NULL DEFAULT 0,
    total_output_tokens      INTEGER NOT NULL DEFAULT 0,
    total_reasoning_tokens   INTEGER NOT NULL DEFAULT 0,
    total_cost_nano_usd      INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, access_key_id, model_actual)
);
