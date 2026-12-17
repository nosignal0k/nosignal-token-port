export const NANO_PER_USD = 1_000_000_000;

export function nanoToUsd(nano: number): number {
  return (nano || 0) / NANO_PER_USD;
}

export function formatUsd(nano: number, decimals = 2): string {
  return "$" + nanoToUsd(nano).toFixed(decimals);
}

export function formatCompactTokens(n: number): string {
  if (n >= 1_000_000) return (n / 1_000_000).toFixed(2) + "M";
  if (n >= 1_000) return (n / 1_000).toFixed(1) + "K";
  return String(n || 0);
}

export class UnauthorizedError extends Error {
  constructor() {
    super("unauthorized");
  }
}

export interface ModelLockoutView {
  model: string;
  remaining_sec: number;
  reason?: string;
}

export interface CredentialHealthView {
  state: string;
  cooldown_remaining_sec: number;
  last_reason?: string;
}

export interface ChannelHealthView {
  state: string;
  consecutive_failures: number;
  open_remaining_sec: number;
  last_reason?: string;
}

export interface CredentialDetail {
  id: string;
  channel_id: string;
  name: string;
  auth_type: string;
  auth_header?: string;
  key_masked: string;
  proxy_url?: string;
  priority: number;
  max_concurrency: number;
  health_state: string;
  enabled: boolean;
  updated_at: string;
  inflight: number;
  health: CredentialHealthView;
  model_lockouts: ModelLockoutView[];
}

export interface ChannelDetail {
  id: string;
  name: string;
  dialect: string;
  base_url: string;
  models: string[];
  model_mapping: Record<string, string>;
  priority: number;
  weight: number;
  enabled: boolean;
  updated_at: string;
  health: ChannelHealthView;
  credentials: CredentialDetail[];
}

export interface TapStatus {
  enabled: boolean;
  access_key_id: string;
  remaining_sec: number;
  entry_count: number;
  capacity: number;
}

export interface StatusResponse {
  version: string;
  uptime_sec: number;
  snapshot_version: number;
  loaded_at: string;
  timezone: string;
  data_listen: string;
  admin_listen: string;
  global_daily_budget_nano: number;
  global_daily_budget_usd: number;
  global_today_spend_nano: number;
  global_today_spend_usd: number;
  gateway_public_base_url: string;
  channels: {
    id: string;
    name: string;
    dialect: string;
    priority: number;
    enabled: boolean;
    health: ChannelHealthView;
    credentials: {
      id: string;
      name: string;
      priority: number;
      enabled: boolean;
      max_concurrency: number;
      inflight: number;
      key_masked: string;
      health: CredentialHealthView;
      model_lockouts: ModelLockoutView[];
    }[];
  }[];
  debug_tap?: TapStatus;
}

export interface KeyUsageTotals {
  requests: number;
  input_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  output_tokens: number;
  reasoning_tokens: number;
  cost_nano_usd: number;
}

export interface AccessKeyItem {
  id: string;
  name: string;
  owner_label: string;
  key_prefix: string;
  allowed_models: string[];
  max_concurrency: number;
  daily_budget_nano: number;
  monthly_budget_nano: number;
  budget_action: "warn_only" | "block";
  enabled: boolean;
  updated_at: string;
  inflight: number;
  today: KeyUsageTotals;
  month: KeyUsageTotals;
}

export interface UsageSummaryRow {
  day: string;
  access_key_id: string;
  access_key_name: string;
  owner_label: string;
  model_actual: string;
  total_requests: number;
  total_input_tokens: number;
  total_cache_read_tokens: number;
  total_cache_write_tokens: number;
  total_output_tokens: number;
  total_reasoning_tokens: number;
  total_cost_nano_usd: number;
  cache_saved_nano_usd: number;
}

export interface UsageLogRow {
  id: number;
  request_id: string;
  access_key_id: string;
  access_key_name?: string;
  owner_label?: string;
  channel_id: string;
  credential_id: string;
  dialect_name: string;
  model_requested: string;
  model_actual: string;
  input_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  output_tokens: number;
  reasoning_tokens: number;
  is_estimated: boolean;
  cost_nano_usd: number;
  ttft_ms: number;
  total_ms: number;
  http_status: number;
  created_at: string;
}

export interface ModelPriceItem {
  model_id: string;
  input_nano_per_1m: number;
  cache_read_nano_per_1m: number;
  cache_write_nano_per_1m: number;
  output_nano_per_1m: number;
  reasoning_nano_per_1m: number;
  input_usd_per_1m: number;
  cache_read_usd_per_1m: number;
  cache_write_usd_per_1m: number;
  output_usd_per_1m: number;
  reasoning_usd_per_1m: number;
  source: string;
  updated_at: string;
}

export interface SettingsResponse {
  global_daily_budget_nano: number;
  global_daily_budget_usd: number;
  global_today_spend_nano: number;
  global_today_spend_usd: number;
  gateway_public_base_url: string;
}

export interface FailoverAttempt {
  channel_name: string;
  credential_name: string;
  target_model: string;
  status_code: number;
  action: string;
  reason?: string;
  duration_ms: number;
}

export interface CapturedEntry {
  id: string;
  timestamp: string;
  request_id: string;
  method: string;
  path: string;
  access_key_id: string;
  access_key_name: string;
  owner_label: string;
  dialect_name: string;
  model_requested: string;
  model_actual: string;
  http_status: number;
  duration_ms: number;
  headers_redacted: string;
  request_preview: string;
  response_preview: string;
  failover_trace: FailoverAttempt[];
}

export interface ArchiveSettings {
  enabled: boolean;
  retention_days: number;
  schedule_time: string;
  archive_logs_enabled: boolean;
  target_type: "local" | "s3";
  local_dir: string;
  s3_endpoint: string;
  s3_region: string;
  s3_bucket: string;
  s3_prefix: string;
  s3_access_key_id: string;
  has_s3_secret: boolean;
  s3_force_path_style: boolean;
  updated_at: string;
}

export interface UsageHotStats {
  total_rows: number;
  eligible_rows: number;
  oldest_created_at?: string;
  total_archived_rows: number;
  total_raw_bytes: number;
  total_compressed_bytes: number;
  total_completed_runs: number;
  last_run_at?: string;
}

export interface ArchiveStatusResponse {
  settings: ArchiveSettings;
  running: boolean;
  log_dir_enabled: boolean;
  next_scheduled_run: string;
  cutoff_bound: string;
  hot_stats: UsageHotStats;
}

export interface ArchiveRunItem {
  id: number;
  trigger_mode: string;
  scope: string;
  target_type: string;
  status: string;
  target_day: string;
  rows_archived: number;
  rows_deleted: number;
  files_archived: number;
  raw_bytes: number;
  compressed_bytes: number;
  sha256: string;
  artifact_path: string;
  error_message?: string;
  started_at: string;
  finished_at?: string;
  duration_ms: number;
}

export interface AlertChannelItem {
  id: string;
  name: string;
  type: "telegram" | "webhook";
  enabled: boolean;
  events: string[];
  cooldown_sec: number;
  config_summary: string;
  has_secret: boolean;
  updated_at: string;
}

export interface AlertDeliveryItem {
  id: number;
  channel_id: string;
  channel_name: string;
  channel_type: string;
  event_type: string;
  severity: string;
  dedup_key: string;
  title: string;
  status: string;
  http_status: number;
  error_message?: string;
  is_test: boolean;
  created_at: string;
}

export function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let v = bytes;
  let idx = 0;
  while (v >= 1024 && idx < units.length - 1) {
    v /= 1024;
    idx++;
  }
  return `${v >= 100 || idx === 0 ? v.toFixed(0) : v.toFixed(1)} ${units[idx]}`;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    credentials: "same-origin",
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers || {}),
    },
    ...init,
  });
  if (res.status === 401) {
    throw new UnauthorizedError();
  }
  const text = await res.text();
  const data = text ? JSON.parse(text) : {};
  if (!res.ok) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data as T;
}

export const api = {
  session: () => request<{ authenticated: boolean }>("/admin/v1/auth/session"),
  login: (token: string) =>
    request<{ authenticated: boolean }>("/admin/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ token }),
    }),
  logout: () => request<{ authenticated: boolean }>("/admin/v1/auth/logout", { method: "POST" }),

  status: () => request<StatusResponse>("/admin/v1/status"),
  reload: () => request<{ status: string; snapshot_version: number }>("/admin/v1/reload", { method: "POST" }),

  listChannels: () => request<{ data: ChannelDetail[] }>("/admin/v1/channels"),
  createChannel: (payload: Record<string, unknown>) =>
    request<{ data: ChannelDetail; snapshot_version: number }>("/admin/v1/channels", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateChannel: (id: string, payload: Record<string, unknown>) =>
    request<{ data: ChannelDetail; snapshot_version: number }>(`/admin/v1/channels/${encodeURIComponent(id)}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  disableChannel: (id: string) =>
    request<{ status: string }>(`/admin/v1/channels/${encodeURIComponent(id)}`, { method: "DELETE" }),

  createCredential: (channelId: string, payload: Record<string, unknown>) =>
    request<{ data: CredentialDetail; snapshot_version: number }>(
      `/admin/v1/channels/${encodeURIComponent(channelId)}/credentials`,
      { method: "POST", body: JSON.stringify(payload) }
    ),
  updateCredential: (credId: string, payload: Record<string, unknown>) =>
    request<{ data: CredentialDetail; key_rotated: boolean; snapshot_version: number }>(
      `/admin/v1/credentials/${encodeURIComponent(credId)}`,
      { method: "PUT", body: JSON.stringify(payload) }
    ),
  disableCredential: (credId: string) =>
    request<{ status: string }>(`/admin/v1/credentials/${encodeURIComponent(credId)}`, { method: "DELETE" }),
  resetCredential: (credId: string) =>
    request<{ status: string }>(`/admin/v1/credentials/${encodeURIComponent(credId)}/reset`, { method: "POST" }),
  unlockModel: (credId: string, model: string) =>
    request<{ status: string }>(
      `/admin/v1/credentials/${encodeURIComponent(credId)}/models/unlock?model=${encodeURIComponent(model)}`,
      { method: "POST" }
    ),

  listAccessKeys: () => request<{ day: string; month: string; data: AccessKeyItem[] }>("/admin/v1/access-keys"),
  createAccessKey: (payload: Record<string, unknown>) =>
    request<{ data: AccessKeyItem; raw_key: string; snapshot_version: number }>("/admin/v1/access-keys", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateAccessKey: (id: string, payload: Record<string, unknown>) =>
    request<{ data: AccessKeyItem; snapshot_version: number }>(`/admin/v1/access-keys/${encodeURIComponent(id)}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),

  listModelPrices: () =>
    request<{ data: ModelPriceItem[]; unpriced_models: string[] }>("/admin/v1/model-prices"),
  upsertModelPrice: (payload: Record<string, unknown>) =>
    request<{ data: ModelPriceItem; snapshot_version: number }>("/admin/v1/model-prices", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  deleteModelPrice: (modelId: string) =>
    request<{ status: string }>(`/admin/v1/model-prices?model_id=${encodeURIComponent(modelId)}`, {
      method: "DELETE",
    }),

  getSettings: () => request<SettingsResponse>("/admin/v1/settings"),
  updateSettings: (payload: Record<string, unknown>) =>
    request<SettingsResponse & { snapshot_version: number }>("/admin/v1/settings", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),

  usageSummary: (params?: { from?: string; to?: string; access_key_id?: string; model?: string }) => {
    const q = new URLSearchParams();
    if (params?.from) q.set("from", params.from);
    if (params?.to) q.set("to", params.to);
    if (params?.access_key_id) q.set("access_key_id", params.access_key_id);
    if (params?.model) q.set("model", params.model);
    const qs = q.toString();
    return request<{ data: UsageSummaryRow[] }>("/admin/v1/usage/summary" + (qs ? "?" + qs : ""));
  },
  usageLogs: (params?: { limit?: number; offset?: number; access_key_id?: string; model?: string; status?: number }) => {
    const q = new URLSearchParams();
    if (params?.limit) q.set("limit", String(params.limit));
    if (params?.offset) q.set("offset", String(params.offset));
    if (params?.access_key_id) q.set("access_key_id", params.access_key_id);
    if (params?.model) q.set("model", params.model);
    if (params?.status) q.set("status", String(params.status));
    const qs = q.toString();
    return request<{ data: UsageLogRow[] }>("/admin/v1/usage/logs" + (qs ? "?" + qs : ""));
  },

  debugTapEntries: () => request<{ status: TapStatus; data: CapturedEntry[] }>("/admin/v1/debug-tap/entries"),
  debugTapConfig: (enabled: boolean, accessKeyId: string, ttlMinutes = 30) =>
    request<TapStatus>("/admin/v1/debug-tap/config", {
      method: "POST",
      body: JSON.stringify({ enabled, access_key_id: accessKeyId, ttl_minutes: ttlMinutes }),
    }),
  debugTapClear: () => request<{ status: string }>("/admin/v1/debug-tap/entries", { method: "DELETE" }),

  archiveStatus: () => request<ArchiveStatusResponse>("/admin/v1/archive/status"),
  archiveUpdateConfig: (payload: Record<string, unknown>) =>
    request<{ settings: ArchiveSettings; next_scheduled_run: string }>("/admin/v1/archive/config", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  archiveTestS3: (payload: Record<string, unknown>) =>
    request<{ ok: boolean; latency_ms: number; error?: string }>("/admin/v1/archive/test-s3", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  archiveRunNow: () =>
    request<{ ok: boolean; error?: string; summary: { status: string; rows_archived: number; rows_deleted: number; files_archived: number } }>(
      "/admin/v1/archive/run",
      { method: "POST" }
    ),
  archiveListRuns: (limit = 50) =>
    request<{ data: ArchiveRunItem[] }>(`/admin/v1/archive/runs?limit=${limit}`),

  listAlertChannels: () =>
    request<{ data: AlertChannelItem[]; available_events: string[] }>("/admin/v1/alerts/channels"),
  createAlertChannel: (payload: Record<string, unknown>) =>
    request<{ channel: AlertChannelItem }>("/admin/v1/alerts/channels", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateAlertChannel: (id: string, payload: Record<string, unknown>) =>
    request<{ channel: AlertChannelItem }>(`/admin/v1/alerts/channels/${encodeURIComponent(id)}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  deleteAlertChannel: (id: string) =>
    request<{ status: string; id: string }>(`/admin/v1/alerts/channels/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),
  testAlertChannel: (id: string) =>
    request<{ ok: boolean; latency_ms: number; delivery: AlertDeliveryItem }>(
      `/admin/v1/alerts/channels/${encodeURIComponent(id)}/test`,
      { method: "POST" }
    ),
  listAlertDeliveries: (params?: { limit?: number; channel_id?: string; status?: string }) => {
    const q = new URLSearchParams();
    if (params?.limit) q.set("limit", String(params.limit));
    if (params?.channel_id) q.set("channel_id", params.channel_id);
    if (params?.status) q.set("status", params.status);
    const qs = q.toString();
    return request<{ data: AlertDeliveryItem[] }>("/admin/v1/alerts/deliveries" + (qs ? "?" + qs : ""));
  },
};
