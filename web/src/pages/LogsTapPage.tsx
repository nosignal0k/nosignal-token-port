import { useCallback, useEffect, useState } from "react";
import {
  api,
  formatUsd,
  UnauthorizedError,
  type AccessKeyItem,
  type CapturedEntry,
  type TapStatus,
  type UsageLogRow,
} from "../api/client";
import { SegmentedControl, Sheet } from "../components/Primitives";
import type { Dict } from "../i18n";

function fmtTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function fmtMMSS(sec: number): string {
  const s = Math.max(0, sec);
  return `${String(Math.floor(s / 60)).padStart(2, "0")}:${String(s % 60).padStart(2, "0")}`;
}

export function LogsTapPage({
  dict,
  onNotify,
  onDataChanged,
  onUnauthorized,
}: {
  dict: Dict;
  onNotify: (msg: string) => void;
  onDataChanged: () => void;
  onUnauthorized: () => void;
}) {
  const [tab, setTab] = useState<"logs" | "tap">("logs");
  const [keys, setKeys] = useState<AccessKeyItem[]>([]);

  // Usage logs state
  const [logs, setLogs] = useState<UsageLogRow[]>([]);
  const [filterKey, setFilterKey] = useState("");
  const [filterModel, setFilterModel] = useState("");
  const [loadingLogs, setLoadingLogs] = useState(true);

  // Debug tap state
  const [tapStatus, setTapStatus] = useState<TapStatus | null>(null);
  const [tapEntries, setTapEntries] = useState<CapturedEntry[]>([]);
  const [tapScopeKey, setTapScopeKey] = useState("");
  const [remainingSec, setRemainingSec] = useState(0);
  const [inspectItem, setInspectItem] = useState<CapturedEntry | null>(null);

  const loadKeys = useCallback(async () => {
    try {
      const res = await api.listAccessKeys();
      setKeys(res.data || []);
    } catch (err) {
      if (err instanceof UnauthorizedError) onUnauthorized();
    }
  }, [onUnauthorized]);

  const loadLogs = useCallback(async () => {
    setLoadingLogs(true);
    try {
      const res = await api.usageLogs({
        limit: 80,
        access_key_id: filterKey || undefined,
        model: filterModel.trim() || undefined,
      });
      setLogs(res.data || []);
    } catch (err) {
      if (err instanceof UnauthorizedError) onUnauthorized();
    } finally {
      setLoadingLogs(false);
    }
  }, [filterKey, filterModel, onUnauthorized]);

  const loadTap = useCallback(async () => {
    try {
      const res = await api.debugTapEntries();
      setTapStatus(res.status);
      setRemainingSec(res.status.remaining_sec);
      setTapScopeKey(res.status.access_key_id || "");
      setTapEntries(res.data || []);
    } catch (err) {
      if (err instanceof UnauthorizedError) onUnauthorized();
    }
  }, [onUnauthorized]);

  useEffect(() => {
    loadKeys();
  }, [loadKeys]);

  useEffect(() => {
    if (tab === "logs") loadLogs();
    else loadTap();
  }, [tab, loadLogs, loadTap]);

  useEffect(() => {
    if (!tapStatus?.enabled) return;
    const id = window.setInterval(() => {
      setRemainingSec((prev) => (prev > 0 ? prev - 1 : 0));
    }, 1000);
    return () => window.clearInterval(id);
  }, [tapStatus?.enabled]);

  async function toggleTap() {
    const next = !tapStatus?.enabled;
    try {
      const st = await api.debugTapConfig(next, tapScopeKey, 30);
      setTapStatus(st);
      setRemainingSec(st.remaining_sec);
      onDataChanged();
      onNotify(next ? dict.toast.tapOn : dict.toast.tapOff);
      await loadTap();
    } catch (err) {
      if (err instanceof UnauthorizedError) onUnauthorized();
      else onNotify(dict.toast.errPrefix + (err as Error).message);
    }
  }

  async function handleScopeChange(nextKey: string) {
    setTapScopeKey(nextKey);
    if (tapStatus?.enabled) {
      try {
        const st = await api.debugTapConfig(true, nextKey, 30);
        setTapStatus(st);
        setRemainingSec(st.remaining_sec);
      } catch (err) {
        if (err instanceof UnauthorizedError) onUnauthorized();
      }
    }
  }

  async function clearTap() {
    try {
      await api.debugTapClear();
      setTapEntries([]);
      onNotify(dict.toast.tapCleared);
      await loadTap();
    } catch (err) {
      if (err instanceof UnauthorizedError) onUnauthorized();
      else onNotify(dict.toast.errPrefix + (err as Error).message);
    }
  }

  const l = dict.logs;
  const nav = dict.nav.logs;

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">{nav.title}</h1>
          <p className="page-subtitle">{nav.sub}</p>
        </div>
        <SegmentedControl
          value={tab}
          onChange={setTab}
          options={[
            { value: "logs", label: l.tabLogs },
            { value: "tap", label: l.tabTap },
          ]}
        />
      </div>

      {tab === "logs" ? (
        <>
          <div style={{ display: "flex", gap: 12, flexWrap: "wrap", alignItems: "center" }}>
            <select
              className="input"
              style={{ width: 200, padding: "8px 12px" }}
              value={filterKey}
              onChange={(e) => setFilterKey(e.target.value)}
            >
              <option value="">{l.filterAll}</option>
              {keys.map((ak) => (
                <option key={ak.id} value={ak.id}>{ak.name}</option>
              ))}
            </select>
            <input
              className="input mono"
              style={{ width: 220, padding: "8px 12px" }}
              value={filterModel}
              onChange={(e) => setFilterModel(e.target.value)}
              placeholder={l.filterModelPlaceholder}
            />
            <button type="button" className="btn-soft btn-sm" onClick={loadLogs}>
              {l.refresh}
            </button>
          </div>

          <section className="card-flush">
            {loadingLogs ? (
              <div className="empty-state">{dict.loading}</div>
            ) : logs.length === 0 ? (
              <div className="empty-state">{l.emptyLogs}</div>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>{l.colTime}</th>
                      <th>{l.colMember}</th>
                      <th>{l.colModel}</th>
                      <th>{l.colTokens}</th>
                      <th>{l.colCost}</th>
                      <th>{l.colLatency}</th>
                      <th>{l.colStatus}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {logs.map((row) => (
                      <tr key={row.id}>
                        <td className="mono num" style={{ color: "var(--ink-secondary)" }}>{fmtTime(row.created_at)}</td>
                        <td>
                          <div style={{ fontWeight: 550 }}>{row.owner_label || row.access_key_name || row.access_key_id}</div>
                          <div className="mono cell-sub">{row.request_id}</div>
                        </td>
                        <td className="mono">
                          {row.model_requested}
                          {row.model_actual && row.model_actual !== row.model_requested && (
                            <div className="cell-sub" style={{ color: "var(--blue)" }}>{row.model_actual}</div>
                          )}
                        </td>
                        <td className="num" style={{ fontSize: 13, color: "var(--ink-secondary)" }}>
                          in {row.input_tokens}  cr {row.cache_read_tokens}  out {row.output_tokens}
                          {row.reasoning_tokens > 0 ? `  rs ${row.reasoning_tokens}` : ""}
                          {row.is_estimated && (
                            <span className="tag warn" style={{ marginLeft: 8 }}>{l.estimated}</span>
                          )}
                        </td>
                        <td className="num" style={{ fontWeight: 550 }}>{formatUsd(row.cost_nano_usd, 4)}</td>
                        <td className="num" style={{ color: "var(--ink-secondary)" }}>
                          {row.ttft_ms}ms / {(row.total_ms / 1000).toFixed(2)}s
                        </td>
                        <td>
                          <span className={`tag ${row.http_status < 300 ? "ok" : "danger"} num`}>{row.http_status}</span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      ) : (
        <>
          <section className="card" style={{ padding: "20px 24px" }}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 14, flexWrap: "wrap" }}>
              <div style={{ display: "flex", alignItems: "center", gap: 14, flexWrap: "wrap" }}>
                <span className={`status-text ${tapStatus?.enabled ? "danger" : "muted"}`}>
                  <span className={`status-dot ${tapStatus?.enabled ? "danger" : "muted"}`} />
                  {tapStatus?.enabled ? `${l.tapOn} ${fmtMMSS(remainingSec)}` : l.tapOff}
                </span>
                <select
                  className="input"
                  style={{ width: "auto", padding: "7px 12px", fontSize: 13 }}
                  value={tapScopeKey}
                  onChange={(e) => handleScopeChange(e.target.value)}
                >
                  <option value="">{l.tapAll}</option>
                  {keys.map((ak) => (
                    <option key={ak.id} value={ak.id}>{ak.name}</option>
                  ))}
                </select>
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: 14 }}>
                <button type="button" className="btn-soft btn-sm" onClick={loadTap}>{l.refresh}</button>
                <button
                  type="button"
                  className={`${tapStatus?.enabled ? "btn-soft" : "btn-apple"} btn-sm`}
                  onClick={toggleTap}
                >
                  {tapStatus?.enabled ? l.tapStop : l.tapStart}
                </button>
                <button type="button" className="btn-link-danger" onClick={clearTap}>{l.tapClear}</button>
              </div>
            </div>
            <p style={{ margin: "12px 0 0", fontSize: 13, color: "var(--ink-secondary)" }}>{l.tapNote}</p>
          </section>

          <section className="card-flush">
            {tapEntries.length === 0 ? (
              <div className="empty-state">{l.tapEmpty}</div>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>{l.colTime}</th>
                      <th>{l.colMember}</th>
                      <th>{l.colModel}</th>
                      <th>{l.colLatency}</th>
                      <th>{l.colStatus}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {tapEntries.map((item) => (
                      <tr key={item.id} className="clickable" onClick={() => setInspectItem(item)}>
                        <td className="mono num" style={{ color: "var(--ink-secondary)" }}>{fmtTime(item.timestamp)}</td>
                        <td>
                          <div style={{ fontWeight: 550 }}>{item.access_key_name || item.access_key_id}</div>
                          <div className="mono cell-sub">{item.request_id}</div>
                        </td>
                        <td>
                          <span className="tag subtle" style={{ marginRight: 8 }}>{item.dialect_name}</span>
                          <span className="mono">{item.model_requested}</span>
                          {item.model_actual && item.model_actual !== item.model_requested && (
                            <span className="mono" style={{ color: "var(--blue)", marginLeft: 6 }}>({item.model_actual})</span>
                          )}
                        </td>
                        <td className="num" style={{ color: "var(--ink-secondary)" }}>{item.duration_ms} ms</td>
                        <td>
                          <span className={`tag ${item.http_status < 300 ? "ok" : "warn"} num`}>{item.http_status}</span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      )}

      {inspectItem && (
        <Sheet
          title={l.sheetTitle}
          subtitle={`${inspectItem.request_id} (${inspectItem.dialect_name})`}
          onClose={() => setInspectItem(null)}
        >
          {inspectItem.failover_trace && inspectItem.failover_trace.length > 0 && (
            <div className="field">
              <label>{l.traceLabel}</label>
              <div className="trace-list">
                {inspectItem.failover_trace.map((st, idx) => (
                  <div className="trace-step" key={idx}>
                    <span className={`status-dot ${st.status_code >= 200 && st.status_code < 300 ? "ok" : "warn"}`} style={{ marginTop: 6 }} />
                    <span className="mono" style={{ lineHeight: 1.5 }}>
                      {st.channel_name} / {st.credential_name} ({st.target_model || "-"}) HTTP {st.status_code} [{st.action}] {st.duration_ms}ms
                      {st.reason ? ` - ${st.reason}` : ""}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}

          <div className="field">
            <label>{l.headersLabel}</label>
            <pre className="code-well">{inspectItem.headers_redacted || l.noPayload}</pre>
          </div>
          <div className="field">
            <label>{l.reqLabel}</label>
            <pre className="code-well">{inspectItem.request_preview || l.noPayload}</pre>
          </div>
          <div className="field">
            <label>{l.respLabel}</label>
            <pre className="code-well">{inspectItem.response_preview || l.noPayload}</pre>
          </div>
        </Sheet>
      )}
    </>
  );
}
