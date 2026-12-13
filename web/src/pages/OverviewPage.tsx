import { useEffect, useState } from "react";
import {
  api,
  formatCompactTokens,
  formatUsd,
  UnauthorizedError,
  type AccessKeyItem,
  type StatusResponse,
  type UsageSummaryRow,
} from "../api/client";
import type { Dict } from "../i18n";

export function OverviewPage({
  dict,
  status,
  onNavigate,
  onUnauthorized,
}: {
  dict: Dict;
  status: StatusResponse | null;
  onNavigate: (page: "channels") => void;
  onUnauthorized: () => void;
}) {
  const [keys, setKeys] = useState<AccessKeyItem[]>([]);
  const [todayRows, setTodayRows] = useState<UsageSummaryRow[]>([]);
  const [monthRows, setMonthRows] = useState<UsageSummaryRow[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;
    async function load() {
      try {
        const keyRes = await api.listAccessKeys();
        const today = keyRes.day;
        const monthStart = keyRes.month + "-01";
        const [tSum, mSum] = await Promise.all([
          api.usageSummary({ from: today, to: today }),
          api.usageSummary({ from: monthStart, to: today }),
        ]);
        if (!active) return;
        setKeys(keyRes.data || []);
        setTodayRows(tSum.data || []);
        setMonthRows(mSum.data || []);
      } catch (err) {
        if (err instanceof UnauthorizedError) onUnauthorized();
      } finally {
        if (active) setLoading(false);
      }
    }
    load();
    return () => {
      active = false;
    };
  }, [status?.snapshot_version, onUnauthorized]);

  const o = dict.overview;
  const nav = dict.nav.overview;

  let todayReqs = 0;
  let inTok = 0;
  let crTok = 0;
  let cwTok = 0;
  let outTok = 0;
  let rsTok = 0;
  let todaySavedNano = 0;
  let dbTodaySpendNano = 0;
  for (const r of todayRows) {
    todayReqs += r.total_requests;
    inTok += r.total_input_tokens;
    crTok += r.total_cache_read_tokens;
    cwTok += r.total_cache_write_tokens;
    outTok += r.total_output_tokens;
    rsTok += r.total_reasoning_tokens;
    todaySavedNano += r.cache_saved_nano_usd;
    dbTodaySpendNano += r.total_cost_nano_usd;
  }

  let monthSpendNano = 0;
  for (const r of monthRows) {
    monthSpendNano += r.total_cost_nano_usd;
  }

  const liveTodaySpendNano = Math.max(dbTodaySpendNano, status?.global_today_spend_nano || 0);
  const globalCapNano = status?.global_daily_budget_nano || 0;
  const capPct = globalCapNano > 0 ? Math.min(100, Math.round((liveTodaySpendNano / globalCapNano) * 100)) : 0;
  const capCls = capPct >= 100 ? "danger" : capPct >= 80 ? "warn" : "";

  const totalTok = inTok + crTok + cwTok + outTok + rsTok;
  const inputTotal = inTok + crTok + cwTok;
  const cacheHitPct = inputTotal > 0 ? ((crTok / inputTotal) * 100).toFixed(1) : "0.0";

  const pct = (v: number) => (totalTok > 0 ? (v / totalTok) * 100 : 0);

  const attentionCount = (status?.channels || []).reduce((acc, ch) => {
    let n = acc;
    if (ch.health.state !== "HEALTHY") n++;
    for (const cr of ch.credentials) {
      if (cr.health.state !== "HEALTHY") n++;
      n += (cr.model_lockouts || []).length;
    }
    return n;
  }, 0);

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">{nav.title}</h1>
          <p className="page-subtitle">{nav.sub}</p>
        </div>
      </div>

      {attentionCount > 0 && (
        <div className="attention-bar">
          <div className="attention-left">
            <span className="status-dot warn" />
            <span>{o.alertSingle} ({attentionCount})</span>
          </div>
          <button type="button" className="btn-link" onClick={() => onNavigate("channels")}>
            {o.alertAction}
          </button>
        </div>
      )}

      <section className="kpi-grid">
        <div className="kpi-card">
          <div>
            <div className="kpi-label">{o.todaySpend}</div>
            <div className="kpi-value num">{formatUsd(liveTodaySpendNano, 2)}</div>
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            <div className="progress-track">
              <div className={`progress-fill ${capCls}`} style={{ width: `${globalCapNano > 0 ? capPct : 0}%` }} />
            </div>
            <div className="kpi-foot num">
              <span>
                {o.globalCap} {globalCapNano > 0 ? formatUsd(globalCapNano, 0) : o.unlimited}
              </span>
              <span>
                {o.monthSpend} {formatUsd(Math.max(monthSpendNano, liveTodaySpendNano), 2)}
              </span>
            </div>
          </div>
        </div>

        <div className="kpi-card">
          <div>
            <div className="kpi-label">{o.cacheSaved}</div>
            <div className="kpi-value savings num">{formatUsd(todaySavedNano, 2)}</div>
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            <div className="progress-track">
              <div className="progress-fill ok" style={{ width: `${Math.min(100, Number(cacheHitPct))}%` }} />
            </div>
            <div className="kpi-foot num">
              <span>{o.cacheRate}</span>
              <strong>{cacheHitPct}%</strong>
            </div>
          </div>
        </div>

        <div className="kpi-card">
          <div>
            <div className="kpi-label">{o.reqToday}</div>
            <div className="kpi-value num">{new Intl.NumberFormat("en-US").format(todayReqs)}</div>
          </div>
          <div className="kpi-foot num" style={{ paddingTop: 13, borderTop: "0.5px solid var(--hairline)" }}>
            <span>{o.tokensToday}</span>
            <strong>{formatCompactTokens(totalTok)}</strong>
          </div>
        </div>
      </section>

      <section className="card">
        <div className="section-head" style={{ marginBottom: 4 }}>
          <div>
            <h2 className="section-title">{o.mixTitle}</h2>
            <p className="section-desc">{o.mixDesc}</p>
          </div>
        </div>
        <div className="mix-track">
          <div className="mix-seg seg-in" style={{ width: `${pct(inTok)}%` }} />
          <div className="mix-seg seg-cr" style={{ width: `${pct(crTok)}%` }} />
          <div className="mix-seg seg-cw" style={{ width: `${pct(cwTok)}%` }} />
          <div className="mix-seg seg-out" style={{ width: `${pct(outTok)}%` }} />
          <div className="mix-seg seg-rs" style={{ width: `${pct(rsTok)}%` }} />
        </div>
        <div className="mix-legend">
          <div className="mix-item">
            <div className="mix-item-head"><span className="mix-dot seg-in" />{o.inUncached}</div>
            <div className="mix-item-val num">{formatCompactTokens(inTok)}</div>
          </div>
          <div className="mix-item">
            <div className="mix-item-head"><span className="mix-dot seg-cr" />{o.cacheRead}</div>
            <div className="mix-item-val num">{formatCompactTokens(crTok)}</div>
          </div>
          <div className="mix-item">
            <div className="mix-item-head"><span className="mix-dot seg-cw" />{o.cacheWrite}</div>
            <div className="mix-item-val num">{formatCompactTokens(cwTok)}</div>
          </div>
          <div className="mix-item">
            <div className="mix-item-head"><span className="mix-dot seg-out" />{o.output}</div>
            <div className="mix-item-val num">{formatCompactTokens(outTok)}</div>
          </div>
          <div className="mix-item">
            <div className="mix-item-head"><span className="mix-dot seg-rs" />{o.reasoning}</div>
            <div className="mix-item-val num">{formatCompactTokens(rsTok)}</div>
          </div>
        </div>
      </section>

      <section className="card">
        <div className="section-head">
          <div>
            <h2 className="section-title">{o.healthTitle}</h2>
            <p className="section-desc">{o.healthDesc}</p>
          </div>
          <button type="button" className="btn-link" onClick={() => onNavigate("channels")}>
            {o.goManage}
          </button>
        </div>
        {!status || status.channels.length === 0 ? (
          <div className="empty-state" style={{ padding: "24px 0" }}>{o.noChannels}</div>
        ) : (
          <div className="inset-group">
            {status.channels.map((ch) => {
              const hasQuar = ch.credentials.some((c) => c.health.state === "CRED_QUARANTINED");
              const hasOpen = ch.health.state === "CHANNEL_OPEN";
              const lockCount = ch.credentials.reduce((sum, c) => sum + (c.model_lockouts?.length || 0), 0);
              const cls = !ch.enabled ? "muted" : hasQuar || hasOpen ? "danger" : lockCount > 0 ? "warn" : "ok";
              const label = !ch.enabled
                ? dict.channels.disabled
                : hasQuar
                  ? dict.channels.quarantined
                  : hasOpen
                    ? dict.channels.breakerOpen
                    : lockCount > 0
                      ? `${dict.channels.lockedModel} (${lockCount})`
                      : dict.channels.healthy;
              return (
                <div className="inset-row" key={ch.id}>
                  <div>
                    <strong style={{ fontWeight: 550 }}>{ch.name}</strong>
                    <span style={{ color: "var(--ink-secondary)", marginLeft: 10, fontSize: 13 }}>{ch.dialect}</span>
                    <span className="tag subtle num" style={{ marginLeft: 8, background: "#FFFFFF" }}>P{ch.priority}</span>
                  </div>
                  <span className={`status-text ${cls}`}>
                    <span className={`status-dot ${cls}`} />
                    {label}
                  </span>
                </div>
              );
            })}
          </div>
        )}
      </section>

      <section className="card-flush">
        <div style={{ padding: "24px 28px 14px" }}>
          <h2 className="section-title">{o.memberTitle}</h2>
          <p className="section-desc">{o.memberDesc}</p>
        </div>
        {loading ? (
          <div className="empty-state">{dict.loading}</div>
        ) : keys.length === 0 ? (
          <div className="empty-state">{o.noKeys}</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{o.colMember}</th>
                  <th>{o.colReqs}</th>
                  <th>{o.colTokens}</th>
                  <th>{o.colCache}</th>
                  <th>{o.colDaily}</th>
                  <th>{o.colPolicy}</th>
                </tr>
              </thead>
              <tbody>
                {keys.map((ak) => {
                  const tokSum =
                    ak.today.input_tokens +
                    ak.today.cache_read_tokens +
                    ak.today.cache_write_tokens +
                    ak.today.output_tokens +
                    ak.today.reasoning_tokens;
                  const pctSpend =
                    ak.daily_budget_nano > 0
                      ? Math.min(100, Math.round((ak.today.cost_nano_usd / ak.daily_budget_nano) * 100))
                      : 0;
                  const barCls = pctSpend >= 100 ? "danger" : pctSpend >= 80 ? "warn" : "";
                  return (
                    <tr key={ak.id}>
                      <td>
                        <div style={{ fontWeight: 550 }}>{ak.owner_label || ak.name}</div>
                        <div className="cell-sub">{ak.name}</div>
                      </td>
                      <td className="num">{ak.today.requests}</td>
                      <td className="num">{formatCompactTokens(tokSum)}</td>
                      <td className="num">{formatCompactTokens(ak.today.cache_read_tokens)}</td>
                      <td style={{ minWidth: 190 }}>
                        <div className="num" style={{ display: "flex", justifyContent: "space-between", fontSize: 13, marginBottom: 6 }}>
                          <strong>{formatUsd(ak.today.cost_nano_usd, 2)}</strong>
                          <span style={{ color: "var(--ink-secondary)" }}>
                            / {ak.daily_budget_nano > 0 ? formatUsd(ak.daily_budget_nano, 0) : dict.keys.unlimited}
                          </span>
                        </div>
                        <div className="progress-track">
                          <div className={`progress-fill ${barCls}`} style={{ width: `${pctSpend}%` }} />
                        </div>
                      </td>
                      <td>
                        <span className={`tag ${ak.budget_action === "block" ? "blue" : "subtle"}`}>
                          {ak.budget_action === "block" ? dict.keys.block : dict.keys.warnOnly}
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}
