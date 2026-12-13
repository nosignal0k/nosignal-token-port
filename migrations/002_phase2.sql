-- Phase 2: 动态系统设置表（存储全局单日熔断总闸、客户端接入展示域名等，由 SQLite 作为唯一业务主源）
CREATE TABLE IF NOT EXISTS system_settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

-- 加速按实际模型检索调用日志与未定价模型排查
CREATE INDEX IF NOT EXISTS idx_usage_logs_model_actual ON usage_logs(model_actual, created_at DESC);
