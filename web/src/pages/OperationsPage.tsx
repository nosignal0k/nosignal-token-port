import { useCallback, useEffect, useState } from "react";
import {
  api,
  formatBytes,
  UnauthorizedError,
  type AlertChannelItem,
  type AlertDeliveryItem,
  type ArchiveRunItem,
  type ArchiveStatusResponse,
} from "../api/client";
import { Modal, SegmentedControl, ToggleSwitch } from "../components/Primitives";
import type { Dict } from "../i18n";

type OpsTab = "archive" | "alerts";

const DEFAULT_EVENTS = [
  "budget_warn_80",
  "budget_exceeded",
  "cred_quarantined",
  "channel_open",
  "channel_recovered",
  "archive_failed",
];

function shortTime(raw?: string): string {
  if (!raw) return "-";
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) return raw;
  return d.toLocaleString(undefined, {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

export function OperationsPage({
  dict,
  onNotify,
  onUnauthorized,
}: {
  dict: Dict;
  onNotify: (msg: string) => void;
  onUnauthorized: () => void;
}) {
  const [subTab, setSubTab] = useState<OpsTab>("archive");
  const [loading, setLoading] = useState(true);

  // Archive state.
  const [archStatus, setArchStatus] = useState<ArchiveStatusResponse | null>(null);
  const [runs, setRuns] = useState<ArchiveRunItem[]>([]);
  const [togglingSchedule, setTogglingSchedule] = useState(false);
  const [fRetention, setFRetention] = useState("30");
  const [fSchedule, setFSchedule] = useState("03:30");
  const [fArchLogs, setFArchLogs] = useState(true);
  const [fTargetType, setFTargetType] = useState<"local" | "s3">("local");
  const [fLocalDir, setFLocalDir] = useState("./data/archive");
  const [fS3Endpoint, setFS3Endpoint] = useState("");
  const [fS3Region, setFS3Region] = useState("auto");
  const [fS3Bucket, setFS3Bucket] = useState("");
  const [fS3Prefix, setFS3Prefix] = useState("nosignal-token-port");
  const [fS3AK, setFS3AK] = useState("");
  const [fS3SK, setFS3SK] = useState("");
  const [fS3PathStyle, setFS3PathStyle] = useState(true);
  const [savingArch, setSavingArch] = useState(false);
  const [testingS3, setTestingS3] = useState(false);
  const [runningNow, setRunningNow] = useState(false);

  // Alerts state.
  const [channels, setChannels] = useState<AlertChannelItem[]>([]);
  const [availableEvents, setAvailableEvents] = useState<string[]>(DEFAULT_EVENTS);
  const [deliveries, setDeliveries] = useState<AlertDeliveryItem[]>([]);
  const [testingChId, setTestingChId] = useState<string | null>(null);

  // Alert channel modal state.
  const [chModalOpen, setChModalOpen] = useState(false);
  const [editingCh, setEditingCh] = useState<AlertChannelItem | null>(null);
  const [cType, setCType] = useState<"telegram" | "webhook">("telegram");
  const [cName, setCName] = useState("");
  const [cCooldown, setCCooldown] = useState("900");
  const [cEvents, setCEvents] = useState<string[]>([
    "budget_warn_80",
    "budget_exceeded",
    "cred_quarantined",
    "channel_open",
    "archive_failed",
  ]);
  const [cTgToken, setCTgToken] = useState("");
  const [cTgChat, setCTgChat] = useState("");
  const [cTgBase, setCTgBase] = useState("");
  const [cWhUrl, setCWhUrl] = useState("");
  const [cWhSecret, setCWhSecret] = useState("");
  const [cWhHeaders, setCWhHeaders] = useState("");
  const [cProxy, setCProxy] = useState("");
  const [savingCh, setSavingCh] = useState(false);

  const hydrateArchiveForm = useCallback((s: ArchiveStatusResponse["settings"]) => {
    setFRetention(String(s.retention_days || 30));
    setFSchedule(s.schedule_time || "03:30");
    setFArchLogs(s.archive_logs_enabled);
    setFTargetType(s.target_type === "s3" ? "s3" : "local");
    setFLocalDir(s.local_dir || "./data/archive");
    setFS3Endpoint(s.s3_endpoint || "");
    setFS3Region(s.s3_region || "auto");
    setFS3Bucket(s.s3_bucket || "");
    setFS3Prefix(s.s3_prefix || "nosignal-token-port");
    setFS3AK(s.s3_access_key_id || "");
    setFS3SK("");
    setFS3PathStyle(s.s3_force_path_style);
  }, []);

  const loadArchive = useCallback(async () => {
    const [st, runList] = await Promise.all([api.archiveStatus(), api.archiveListRuns(50)]);
    setArchStatus(st);
    setRuns(runList.data || []);
    hydrateArchiveForm(st.settings);
  }, [hydrateArchiveForm]);

  const loadAlerts = useCallback(async () => {
    const [chRes, delRes] = await Promise.all([
      api.listAlertChannels(),
      api.listAlertDeliveries({ limit: 50 }),
    ]);
    setChannels(chRes.data || []);
    if (chRes.available_events?.length) {
      setAvailableEvents(chRes.available_events);
    }
    setDeliveries(delRes.data || []);
  }, []);

  const loadAll = useCallback(async () => {
    try {
      await Promise.all([loadArchive(), loadAlerts()]);
    } catch (err) {
      if (err instanceof UnauthorizedError) onUnauthorized();
    } finally {
      setLoading(false);
    }
  }, [loadArchive, loadAlerts, onUnauthorized]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  // Independent instant toggle on the top KPI card: only flips enabled using persisted settings,
  // never submits unsaved draft edits from the policy form below.
  async function handleToggleSchedule(next: boolean) {
    if (!archStatus || togglingSchedule) return;
    const saved = archStatus.settings;
    setTogglingSchedule(true);
    setArchStatus((prev) => (prev ? { ...prev, settings: { ...prev.settings, enabled: next } } : prev));
    try {
      const res = await api.archiveUpdateConfig({
        enabled: next,
        retention_days: saved.retention_days || 30,
        schedule_time: saved.schedule_time || "03:30",
        archive_logs_enabled: saved.archive_logs_enabled,
        target_type: saved.target_type,
        local_dir: saved.local_dir || "./data/archive",
        s3_endpoint: saved.s3_endpoint,
        s3_region: saved.s3_region || "auto",
        s3_bucket: saved.s3_bucket,
        s3_prefix: saved.s3_prefix,
        s3_access_key_id: saved.s3_access_key_id,
        s3_secret_access_key: "",
        s3_force_path_style: saved.s3_force_path_style,
      });
      setArchStatus((prev) =>
        prev
          ? {
              ...prev,
              settings: res.settings,
              next_scheduled_run: res.next_scheduled_run,
            }
          : prev
      );
      onNotify(next ? dict.ops.toastScheduleOn : dict.ops.toastScheduleOff);
    } catch (err) {
      setArchStatus((prev) => (prev ? { ...prev, settings: { ...prev.settings, enabled: saved.enabled } } : prev));
      if (err instanceof UnauthorizedError) onUnauthorized();
      else onNotify(dict.toast.errPrefix + (err as Error).message);
    } finally {
      setTogglingSchedule(false);
    }
  }

  // Explicit form submission for all policy fields inside the lower card.
  async function handleSaveArchive() {
    setSavingArch(true);
    try {
      await api.archiveUpdateConfig({
        enabled: Boolean(archStatus?.settings.enabled),
        retention_days: Math.max(1, parseInt(fRetention, 10) || 30),
        schedule_time: fSchedule.trim() || "03:30",
        archive_logs_enabled: fArchLogs,
        target_type: fTargetType,
        local_dir: fLocalDir.trim() || "./data/archive",
        s3_endpoint: fS3Endpoint.trim(),
        s3_region: fS3Region.trim() || "auto",
        s3_bucket: fS3Bucket.trim(),
        s3_prefix: fS3Prefix.trim(),
        s3_access_key_id: fS3AK.trim(),
        s3_secret_access_key: fS3SK.trim(),
        s3_force_path_style: fS3PathStyle,
      });
      await loadArchive();
      onNotify(dict.ops.toastArchiveSaved);
    } catch (err) {
      if (err instanceof UnauthorizedError) onUnauthorized();
      else onNotify(dict.toast.errPrefix + (err as Error).message);
    } finally {
      setSavingArch(false);
    }
  }

  async function handleTestS3() {
    setTestingS3(true);
    try {
      const res = await api.archiveTestS3({
        s3_endpoint: fS3Endpoint.trim(),
        s3_region: fS3Region.trim() || "auto",
        s3_bucket: fS3Bucket.trim(),
        s3_prefix: fS3Prefix.trim(),
        s3_access_key_id: fS3AK.trim(),
        s3_secret_access_key: fS3SK.trim(),
        s3_force_path_style: fS3PathStyle,
      });
      if (res.ok) {
        onNotify(`${dict.ops.toastS3Ok} (${res.latency_ms} ms)`);
      } else {
        onNotify(dict.toast.errPrefix + (res.error || "S3 probe failed"));
      }
    } catch (err) {
      if (err instanceof UnauthorizedError) onUnauthorized();
      else onNotify(dict.toast.errPrefix + (err as Error).message);
    } finally {
      setTestingS3(false);
    }
  }

  async function handleRunArchiveNow() {
    setRunningNow(true);
    try {
      const res = await api.archiveRunNow();
      await loadArchive();
      if (res.summary?.status === "noop") {
        onNotify(dict.ops.toastArchiveNoop);
      } else {
        onNotify(
          `${dict.ops.toastArchiveDone} (${res.summary?.rows_archived ?? 0} rows / ${res.summary?.files_archived ?? 0} files)`
        );
      }
    } catch (err) {
      await loadArchive().catch(() => {});
      if (err instanceof UnauthorizedError) onUnauthorized();
      else onNotify(dict.toast.errPrefix + (err as Error).message);
    } finally {
      setRunningNow(false);
    }
  }

  function openAddChannel() {
    setEditingCh(null);
    setCType("telegram");
    setCName("");
    setCCooldown("900");
    setCEvents([
      "budget_warn_80",
      "budget_exceeded",
      "cred_quarantined",
      "channel_open",
      "archive_failed",
    ]);
    setCTgToken("");
    setCTgChat("");
    setCTgBase("");
    setCWhUrl("");
    setCWhSecret("");
    setCWhHeaders("");
    setCProxy("");
    setChModalOpen(true);
  }

  function openEditChannel(ch: AlertChannelItem) {
    setEditingCh(ch);
    setCType(ch.type);
    setCName(ch.name);
    setCCooldown(String(ch.cooldown_sec || 900));
    setCEvents(ch.events || []);
    setCTgToken("");
    setCTgChat("");
    setCTgBase("");
    setCWhUrl("");
    setCWhSecret("");
    setCWhHeaders("");
    setCProxy("");
    setChModalOpen(true);
  }

  function toggleEvent(ev: string) {
    setCEvents((prev) => (prev.includes(ev) ? prev.filter((x) => x !== ev) : [...prev, ev]));
  }

  async function handleSaveChannel() {
    if (!cName.trim() || cEvents.length === 0) return;
    setSavingCh(true);
    try {
      const config: Record<string, unknown> = {};
      if (cProxy.trim()) config.proxy_url = cProxy.trim();
      if (cType === "telegram") {
        if (cTgToken.trim()) config.bot_token = cTgToken.trim();
        if (cTgChat.trim()) config.chat_id = cTgChat.trim();
        if (cTgBase.trim()) config.api_base_url = cTgBase.trim();
      } else {
        if (cWhUrl.trim()) config.url = cWhUrl.trim();
        if (cWhSecret.trim()) config.signing_secret = cWhSecret.trim();
        if (cWhHeaders.trim()) {
          const hdrs: Record<string, string> = {};
          for (const line of cWhHeaders.split("\n")) {
            const idx = line.indexOf(":");
            if (idx > 0) {
              const k = line.slice(0, idx).trim();
              const v = line.slice(idx + 1).trim();
              if (k) hdrs[k] = v;
            }
          }
          config.headers = hdrs;
        }
      }

      const payload = {
        name: cName.trim(),
        type: cType,
        events: cEvents,
        cooldown_sec: Math.max(10, parseInt(cCooldown, 10) || 900),
        config,
      };
      if (editingCh) {
        await api.updateAlertChannel(editingCh.id, payload);
      } else {
        await api.createAlertChannel(payload);
      }
      setChModalOpen(false);
      await loadAlerts();
      onNotify(dict.toast.saved);
    } catch (err) {
      if (err instanceof UnauthorizedError) onUnauthorized();
      else onNotify(dict.toast.errPrefix + (err as Error).message);
    } finally {
      setSavingCh(false);
    }
  }

  async function handleToggleChannel(ch: AlertChannelItem, enabled: boolean) {
    try {
      await api.updateAlertChannel(ch.id, { enabled });
      await loadAlerts();
      onNotify(dict.toast.saved);
    } catch (err) {
      if (err instanceof UnauthorizedError) onUnauthorized();
      else onNotify(dict.toast.errPrefix + (err as Error).message);
    }
  }

  async function handleDeleteChannel(ch: AlertChannelItem) {
    try {
      await api.deleteAlertChannel(ch.id);
      await loadAlerts();
      onNotify(dict.ops.toastChannelDeleted);
    } catch (err) {
      if (err instanceof UnauthorizedError) onUnauthorized();
      else onNotify(dict.toast.errPrefix + (err as Error).message);
    }
  }

  async function handleTestChannel(ch: AlertChannelItem) {
    setTestingChId(ch.id);
    try {
      const res = await api.testAlertChannel(ch.id);
      await loadAlerts();
      if (res.ok) {
        onNotify(`${dict.ops.toastTestSent} (HTTP ${res.delivery.http_status}, ${res.latency_ms} ms)`);
      } else {
        onNotify(dict.ops.toastTestFail + (res.delivery.error_message || `HTTP ${res.delivery.http_status}`));
      }
    } catch (err) {
      if (err instanceof UnauthorizedError) onUnauthorized();
      else onNotify(dict.toast.errPrefix + (err as Error).message);
    } finally {
      setTestingChId(null);
    }
  }

  const o = dict.ops;
  const nav = dict.nav.ops;
  const hot = archStatus?.hot_stats;
  const savedArch = archStatus?.settings;
  const archiveDirty = Boolean(
    savedArch &&
      (String(savedArch.retention_days || 30) !== fRetention.trim() ||
        (savedArch.schedule_time || "03:30") !== fSchedule.trim() ||
        savedArch.archive_logs_enabled !== fArchLogs ||
        (savedArch.target_type === "s3" ? "s3" : "local") !== fTargetType ||
        (savedArch.local_dir || "./data/archive") !== fLocalDir.trim() ||
        (savedArch.s3_endpoint || "") !== fS3Endpoint.trim() ||
        (savedArch.s3_region || "auto") !== fS3Region.trim() ||
        (savedArch.s3_bucket || "") !== fS3Bucket.trim() ||
        (savedArch.s3_prefix || "nosignal-token-port") !== fS3Prefix.trim() ||
        (savedArch.s3_access_key_id || "") !== fS3AK.trim() ||
        fS3SK.trim() !== "" ||
        savedArch.s3_force_path_style !== fS3PathStyle)
  );
  const ratio =
    hot && hot.total_raw_bytes > 0 && hot.total_compressed_bytes > 0
      ? `${(hot.total_raw_bytes / hot.total_compressed_bytes).toFixed(1)}x`
      : "-";

  function renderRunStatus(status: string) {
    switch (status) {
      case "completed":
        return <span className="tag ok">{o.statusCompleted}</span>;
      case "noop":
        return <span className="tag subtle">{o.statusNoop}</span>;
      case "failed":
        return <span className="tag danger">{o.statusFailed}</span>;
      case "partial":
        return <span className="tag warn">{o.statusPartial}</span>;
      default:
        return <span className="tag blue">{o.statusRunning}</span>;
    }
  }

  function renderDeliveryStatus(d: AlertDeliveryItem) {
    if (d.status === "sent") {
      return (
        <span className="status-text ok">
          <span className="status-dot ok" />
          {o.resSent} {d.http_status > 0 ? `(${d.http_status})` : ""}
        </span>
      );
    }
    if (d.status === "suppressed") {
      return (
        <span className="status-text muted">
          <span className="status-dot muted" />
          {o.resSuppressed}
        </span>
      );
    }
    return (
      <span className="status-text danger">
        <span className="status-dot danger" />
        {o.resFailed} {d.http_status > 0 ? `(${d.http_status})` : ""}
      </span>
    );
  }

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">{nav.title}</h1>
          <p className="page-subtitle">{nav.sub}</p>
        </div>
        <SegmentedControl<OpsTab>
          value={subTab}
          onChange={setSubTab}
          options={[
            { value: "archive", label: o.tabArchive },
            { value: "alerts", label: o.tabAlerts },
          ]}
        />
      </div>

      {subTab === "archive" ? (
        <>
          <section className="kpi-grid">
            <div className="kpi-card">
              <div>
                <div className="kpi-label">{o.hotRows}</div>
                <div className="kpi-value num">{loading ? "—" : (hot?.total_rows ?? 0).toLocaleString()}</div>
              </div>
              <div className="kpi-foot num">
                <span>
                  {o.eligiblePrefix}
                  <strong>{(hot?.eligible_rows ?? 0).toLocaleString()}</strong>
                </span>
                <span>
                  {o.oldestPrefix}
                  {hot?.oldest_created_at ? hot.oldest_created_at.slice(0, 10) : o.noRecords}
                </span>
              </div>
            </div>

            <div className="kpi-card">
              <div>
                <div className="kpi-label">{o.scheduleCard}</div>
                <div className="kpi-switch-slot">
                  <ToggleSwitch
                    checked={Boolean(archStatus?.settings.enabled)}
                    onChange={handleToggleSchedule}
                    ariaLabel={o.enableLabel}
                  />
                  {archStatus?.running && <span className="tag blue">{o.runningNow}</span>}
                </div>
              </div>
              <div className="kpi-foot num">
                <span>
                  {archStatus?.settings.enabled
                    ? `${o.nextRunPrefix}${archStatus.next_scheduled_run ? shortTime(archStatus.next_scheduled_run) : "—"}`
                    : o.schedulePausedHint}
                </span>
                <span className="tag subtle">{archStatus?.settings.target_type === "s3" ? "S3" : "Local"}</span>
              </div>
            </div>

            <div className="kpi-card">
              <div>
                <div className="kpi-label">{o.archivedCard}</div>
                <div className="kpi-value savings num">
                  {loading ? "—" : (hot?.total_archived_rows ?? 0).toLocaleString()}
                </div>
              </div>
              <div className="kpi-foot num">
                <span>
                  {o.ratioPrefix}
                  <strong>{formatBytes(hot?.total_compressed_bytes ?? 0)}</strong> ({ratio})
                </span>
                <span>
                  {o.runsPrefix}
                  {hot?.total_completed_runs ?? 0}
                </span>
              </div>
            </div>
          </section>

          <section className="card">
            <div className="section-head">
              <div>
                <h2 className="section-title">{o.cfgTitle}</h2>
                <p className="section-desc">{o.cfgDesc}</p>
              </div>
              {archiveDirty && (
                <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
                  <span className="unsaved-hint">
                    <span className="status-dot warn" />
                    {o.unsavedChanges}
                  </span>
                  <button
                    type="button"
                    className="btn-link"
                    onClick={() => savedArch && hydrateArchiveForm(savedArch)}
                  >
                    {o.resetDraft}
                  </button>
                </div>
              )}
            </div>

            <div className="form-grid" style={{ marginBottom: 18 }}>
              <div className="field">
                <label>{o.retentionLabel}</label>
                <input
                  className="input num"
                  type="number"
                  min={1}
                  max={3650}
                  value={fRetention}
                  onChange={(e) => setFRetention(e.target.value)}
                />
              </div>
              <div className="field">
                <label>{o.scheduleLabel}</label>
                <input
                  className="input mono"
                  value={fSchedule}
                  onChange={(e) => setFSchedule(e.target.value)}
                  placeholder="03:30"
                />
              </div>

              <div className="field full">
                <div className="inset-group">
                  <div className="inset-row">
                    <div>
                      <div style={{ fontSize: 14, fontWeight: 500 }}>{o.archiveLogsLabel}</div>
                      <div className="cell-sub">
                        {archStatus?.log_dir_enabled ? o.logDirReady : o.logDirUnset}
                      </div>
                    </div>
                    <ToggleSwitch checked={fArchLogs} onChange={setFArchLogs} ariaLabel={o.archiveLogsLabel} />
                  </div>
                </div>
              </div>

              <div className="field full">
                <label>{o.targetLabel}</label>
                <div>
                  <SegmentedControl<"local" | "s3">
                    value={fTargetType}
                    onChange={setFTargetType}
                    options={[
                      { value: "local", label: o.targetLocal },
                      { value: "s3", label: o.targetS3 },
                    ]}
                  />
                </div>
              </div>

              {fTargetType === "local" ? (
                <div className="field full">
                  <label>{o.localDirLabel}</label>
                  <input
                    className="input mono"
                    value={fLocalDir}
                    onChange={(e) => setFLocalDir(e.target.value)}
                    placeholder="./data/archive"
                  />
                </div>
              ) : (
                <>
                  <div className="field">
                    <label>{o.s3Endpoint}</label>
                    <input
                      className="input mono"
                      value={fS3Endpoint}
                      onChange={(e) => setFS3Endpoint(e.target.value)}
                      placeholder="https://<account>.r2.cloudflarestorage.com"
                    />
                  </div>
                  <div className="field">
                    <label>{o.s3Region}</label>
                    <input
                      className="input mono"
                      value={fS3Region}
                      onChange={(e) => setFS3Region(e.target.value)}
                      placeholder="auto"
                    />
                  </div>
                  <div className="field">
                    <label>{o.s3Bucket}</label>
                    <input
                      className="input mono"
                      value={fS3Bucket}
                      onChange={(e) => setFS3Bucket(e.target.value)}
                      placeholder="nosignal-archive"
                    />
                  </div>
                  <div className="field">
                    <label>{o.s3Prefix}</label>
                    <input
                      className="input mono"
                      value={fS3Prefix}
                      onChange={(e) => setFS3Prefix(e.target.value)}
                      placeholder="nosignal-token-port"
                    />
                  </div>
                  <div className="field">
                    <label>{o.s3AccessKey}</label>
                    <input
                      className="input mono"
                      value={fS3AK}
                      onChange={(e) => setFS3AK(e.target.value)}
                      placeholder="AKIA..."
                    />
                  </div>
                  <div className="field">
                    <label>{o.s3Secret}</label>
                    <input
                      className="input mono"
                      type="password"
                      value={fS3SK}
                      onChange={(e) => setFS3SK(e.target.value)}
                      placeholder={archStatus?.settings.has_s3_secret ? o.s3SecretKeepHint : "••••••••"}
                    />
                  </div>
                  <div className="field full">
                    <div className="inset-group">
                      <div className="inset-row">
                        <span style={{ fontSize: 13.5, fontWeight: 500 }}>{o.s3PathStyle}</span>
                        <ToggleSwitch
                          checked={fS3PathStyle}
                          onChange={setFS3PathStyle}
                          ariaLabel={o.s3PathStyle}
                        />
                      </div>
                    </div>
                  </div>
                </>
              )}
            </div>

            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, flexWrap: "wrap" }}>
              <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
                <button
                  type="button"
                  className="btn-apple"
                  disabled={savingArch || !archiveDirty}
                  onClick={handleSaveArchive}
                >
                  {o.btnSaveCfg}
                </button>
                {fTargetType === "s3" && (
                  <button type="button" className="btn-soft" disabled={testingS3} onClick={handleTestS3}>
                    {o.btnTestS3}
                  </button>
                )}
              </div>
              <button
                type="button"
                className="btn-soft"
                disabled={runningNow || Boolean(archStatus?.running)}
                onClick={handleRunArchiveNow}
              >
                {runningNow || archStatus?.running ? o.runningBtn : o.btnRunNow}
              </button>
            </div>
          </section>

          <section className="card-flush">
            <div style={{ padding: "24px 28px 16px" }}>
              <h2 className="section-title">{o.runsTitle}</h2>
              <p className="section-desc">{o.runsDesc}</p>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>{o.colTime}</th>
                    <th>{o.colScope}</th>
                    <th>{o.colRows}</th>
                    <th>{o.colSize}</th>
                    <th>{o.colDigest}</th>
                    <th>{o.colStatus}</th>
                  </tr>
                </thead>
                <tbody>
                  {runs.length === 0 ? (
                    <tr>
                      <td colSpan={6} style={{ textAlign: "center", color: "var(--ink-secondary)", padding: 36 }}>
                        {o.runsEmpty}
                      </td>
                    </tr>
                  ) : (
                    runs.map((r) => (
                      <tr key={r.id}>
                        <td className="num">
                          <div>{shortTime(r.started_at)}</div>
                          <div className="cell-sub">
                            {r.trigger_mode} · {r.duration_ms} ms
                          </div>
                        </td>
                        <td>
                          <span className="tag subtle">{r.scope}</span>{" "}
                          <span className="mono">{r.target_day || "-"}</span>
                        </td>
                        <td className="num">
                          {r.rows_archived.toLocaleString()} / {r.rows_deleted.toLocaleString()}
                          {r.files_archived > 0 && <div className="cell-sub">{r.files_archived} file(s)</div>}
                        </td>
                        <td className="num">
                          {formatBytes(r.raw_bytes)} → <strong>{formatBytes(r.compressed_bytes)}</strong>
                        </td>
                        <td className="mono" style={{ maxWidth: 260 }}>
                          <div title={r.sha256}>{r.sha256 ? r.sha256.slice(0, 12) : "—"}</div>
                          {r.artifact_path && (
                            <div className="cell-sub" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={r.artifact_path}>
                              {r.artifact_path}
                            </div>
                          )}
                          {r.error_message && (
                            <div className="cell-sub" style={{ color: "var(--red)" }}>
                              {r.error_message}
                            </div>
                          )}
                        </td>
                        <td>{renderRunStatus(r.status)}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </>
      ) : (
        <>
          <section className="card">
            <div className="section-head" style={{ alignItems: "center" }}>
              <h2 className="section-title">{o.alertsTitle}</h2>
              <button type="button" className="btn-apple" onClick={openAddChannel}>
                + {o.addChannelBtn}
              </button>
            </div>

            {channels.length === 0 ? (
              <div style={{ textAlign: "center", color: "var(--ink-secondary)", padding: "28px 16px" }}>
                {o.emptyChannels}
              </div>
            ) : (
              <div className="inset-group">
                {channels.map((ch) => (
                  <div className="inset-row" key={ch.id}>
                    <div style={{ flex: "1 1 320px" }}>
                      <div className="channel-title-row" style={{ marginBottom: 6 }}>
                        <span className="channel-name" style={{ fontSize: 15.5 }}>{ch.name}</span>
                        <span className={`tag ${ch.type === "telegram" ? "blue" : "subtle"}`}>
                          {ch.type === "telegram" ? "Telegram" : "Webhook"}
                        </span>
                        <span className="mono" style={{ fontSize: 12.5, color: "var(--ink-secondary)" }}>
                          {ch.config_summary}
                        </span>
                        <span className="cell-sub" style={{ marginTop: 0 }}>
                          · {o.cooldownPrefix} {ch.cooldown_sec}
                          {o.secUnit}
                        </span>
                      </div>
                      <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                        {(ch.events || []).map((ev) => (
                          <span key={ev} className="tag subtle">
                            {o.eventNames[ev] || ev}
                          </span>
                        ))}
                      </div>
                    </div>

                    <div style={{ display: "flex", alignItems: "center", gap: 14, flexWrap: "wrap" }}>
                      <ToggleSwitch
                        checked={ch.enabled}
                        onChange={(next) => handleToggleChannel(ch, next)}
                        ariaLabel={ch.name}
                      />
                      <button
                        type="button"
                        className="btn-soft btn-sm"
                        disabled={testingChId === ch.id}
                        onClick={() => handleTestChannel(ch)}
                      >
                        {o.btnTestSend}
                      </button>
                      <button type="button" className="btn-link" onClick={() => openEditChannel(ch)}>
                        {o.btnEdit}
                      </button>
                      <button type="button" className="btn-link-danger" onClick={() => handleDeleteChannel(ch)}>
                        {o.btnDelete}
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          <section className="card-flush">
            <div style={{ padding: "24px 28px 16px" }}>
              <h2 className="section-title">{o.delivTitle}</h2>
              <p className="section-desc">{o.delivDesc}</p>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>{o.colTime}</th>
                    <th>{o.colChannel}</th>
                    <th>{o.colEvent}</th>
                    <th>{o.colResult}</th>
                  </tr>
                </thead>
                <tbody>
                  {deliveries.length === 0 ? (
                    <tr>
                      <td colSpan={4} style={{ textAlign: "center", color: "var(--ink-secondary)", padding: 36 }}>
                        {o.delivEmpty}
                      </td>
                    </tr>
                  ) : (
                    deliveries.map((d) => (
                      <tr key={d.id}>
                        <td className="num">{shortTime(d.created_at)}</td>
                        <td>
                          <div style={{ fontWeight: 500 }}>{d.channel_name}</div>
                          <div className="cell-sub">{d.channel_type}</div>
                        </td>
                        <td>
                          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                            <span className="tag subtle">{o.eventNames[d.event_type] || d.event_type}</span>
                            {d.is_test && <span className="tag blue">{o.testBadge}</span>}
                            <span>{d.title}</span>
                          </div>
                          {d.error_message && (
                            <div className="cell-sub" style={{ color: "var(--red)" }}>
                              {d.error_message}
                            </div>
                          )}
                        </td>
                        <td>{renderDeliveryStatus(d)}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}

      {chModalOpen && (
        <Modal
          title={editingCh ? o.modalEditTitle : o.modalAddTitle}
          onClose={() => setChModalOpen(false)}
          footer={
            <>
              <button type="button" className="btn-soft" onClick={() => setChModalOpen(false)}>
                {o.cancel}
              </button>
              <button type="button" className="btn-apple" disabled={savingCh} onClick={handleSaveChannel}>
                {o.save}
              </button>
            </>
          }
        >
          <div className="form-grid">
            {!editingCh && (
              <div className="field full">
                <label>{o.chTypeLabel}</label>
                <div>
                  <SegmentedControl<"telegram" | "webhook">
                    value={cType}
                    onChange={setCType}
                    options={[
                      { value: "telegram", label: o.typeTelegram },
                      { value: "webhook", label: o.typeWebhook },
                    ]}
                  />
                </div>
              </div>
            )}

            <div className="field">
              <label>{o.chNameLabel}</label>
              <input
                className="input"
                value={cName}
                onChange={(e) => setCName(e.target.value)}
                placeholder={cType === "telegram" ? "Ops Telegram" : "Ops Webhook"}
              />
            </div>

            <div className="field">
              <label>{o.cooldownLabel}</label>
              <input
                className="input num"
                type="number"
                min={10}
                value={cCooldown}
                onChange={(e) => setCCooldown(e.target.value)}
              />
            </div>

            {cType === "telegram" ? (
              <>
                <div className="field full">
                  <label>{o.tgTokenLabel}</label>
                  <input
                    className="input mono"
                    type="password"
                    value={cTgToken}
                    onChange={(e) => setCTgToken(e.target.value)}
                    placeholder={editingCh ? o.secretKeepHint : "123456789:AA..."}
                  />
                </div>
                <div className="field">
                  <label>{o.tgChatLabel}</label>
                  <input
                    className="input mono"
                    value={cTgChat}
                    onChange={(e) => setCTgChat(e.target.value)}
                    placeholder={editingCh ? o.secretKeepHint : "-1001234567890"}
                  />
                </div>
                <div className="field">
                  <label>{o.tgBaseLabel}</label>
                  <input
                    className="input mono"
                    value={cTgBase}
                    onChange={(e) => setCTgBase(e.target.value)}
                    placeholder="https://api.telegram.org"
                  />
                </div>
              </>
            ) : (
              <>
                <div className="field full">
                  <label>{o.whUrlLabel}</label>
                  <input
                    className="input mono"
                    value={cWhUrl}
                    onChange={(e) => setCWhUrl(e.target.value)}
                    placeholder={editingCh ? o.secretKeepHint : "https://hooks.example.com/alerts"}
                  />
                </div>
                <div className="field full">
                  <label>{o.whSecretLabel}</label>
                  <input
                    className="input mono"
                    type="password"
                    value={cWhSecret}
                    onChange={(e) => setCWhSecret(e.target.value)}
                    placeholder={editingCh ? o.secretKeepHint : "whsec_..."}
                  />
                </div>
                <div className="field full">
                  <label>{o.whHeadersLabel}</label>
                  <textarea
                    className="input mono"
                    rows={3}
                    value={cWhHeaders}
                    onChange={(e) => setCWhHeaders(e.target.value)}
                    placeholder={"X-Env: prod\nX-Team: core"}
                  />
                </div>
              </>
            )}

            <div className="field full">
              <label>{o.proxyLabel}</label>
              <input
                className="input mono"
                value={cProxy}
                onChange={(e) => setCProxy(e.target.value)}
                placeholder="http://127.0.0.1:7890"
              />
            </div>

            <div className="field full">
              <label>{o.eventsLabel}</label>
              <div className="event-chip-grid">
                {availableEvents.map((ev) => {
                  const active = cEvents.includes(ev);
                  return (
                    <button
                      key={ev}
                      type="button"
                      className={`event-chip ${active ? "active" : ""}`}
                      onClick={() => toggleEvent(ev)}
                    >
                      {active ? "✓ " : ""}
                      {o.eventNames[ev] || ev}
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
        </Modal>
      )}
    </>
  );
}
