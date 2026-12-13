import { useCallback, useEffect, useState } from "react";
import { api, formatUsd, UnauthorizedError, type ModelPriceItem, type SettingsResponse } from "../api/client";
import { Modal } from "../components/Primitives";
import type { Dict } from "../i18n";

export function PricingPage({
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
  const [settings, setSettings] = useState<SettingsResponse | null>(null);
  const [prices, setPrices] = useState<ModelPriceItem[]>([]);
  const [unpriced, setUnpriced] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);

  const [capInput, setCapInput] = useState("0");
  const [publicUrlInput, setPublicUrlInput] = useState("");

  const [editModal, setEditModal] = useState<boolean>(false);
  const [fModel, setFModel] = useState("");
  const [fIn, setFIn] = useState("0");
  const [fCR, setFCR] = useState("0");
  const [fCW, setFCW] = useState("0");
  const [fOut, setFOut] = useState("0");
  const [fRs, setFRs] = useState("0");

  const load = useCallback(async () => {
    try {
      const [sRes, pRes] = await Promise.all([api.getSettings(), api.listModelPrices()]);
      setSettings(sRes);
      setCapInput(sRes.global_daily_budget_usd.toFixed(2));
      setPublicUrlInput(sRes.gateway_public_base_url || "");
      setPrices(pRes.data || []);
      setUnpriced(pRes.unpriced_models || []);
    } catch (err) {
      if (err instanceof UnauthorizedError) onUnauthorized();
    } finally {
      setLoading(false);
    }
  }, [onUnauthorized]);

  useEffect(() => {
    load();
  }, [load]);

  async function saveSettings() {
    try {
      await api.updateSettings({
        global_daily_budget_usd: Math.max(0, parseFloat(capInput) || 0),
        gateway_public_base_url: publicUrlInput.trim(),
      });
      await load();
      onDataChanged();
      onNotify(dict.toast.saved);
    } catch (err) {
      if (err instanceof UnauthorizedError) onUnauthorized();
      else onNotify(dict.toast.errPrefix + (err as Error).message);
    }
  }

  function openPriceModal(item?: ModelPriceItem, prefillModel?: string) {
    setFModel(item?.model_id || prefillModel || "");
    setFIn(String(item?.input_usd_per_1m ?? 0));
    setFCR(String(item?.cache_read_usd_per_1m ?? 0));
    setFCW(String(item?.cache_write_usd_per_1m ?? 0));
    setFOut(String(item?.output_usd_per_1m ?? 0));
    setFRs(String(item?.reasoning_usd_per_1m ?? 0));
    setEditModal(true);
  }

  async function savePrice() {
    if (!fModel.trim()) return;
    try {
      await api.upsertModelPrice({
        model_id: fModel.trim(),
        input_usd_per_1m: Math.max(0, parseFloat(fIn) || 0),
        cache_read_usd_per_1m: Math.max(0, parseFloat(fCR) || 0),
        cache_write_usd_per_1m: Math.max(0, parseFloat(fCW) || 0),
        output_usd_per_1m: Math.max(0, parseFloat(fOut) || 0),
        reasoning_usd_per_1m: Math.max(0, parseFloat(fRs) || 0),
      });
      setEditModal(false);
      await load();
      onDataChanged();
      onNotify(dict.toast.saved);
    } catch (err) {
      if (err instanceof UnauthorizedError) onUnauthorized();
      else onNotify(dict.toast.errPrefix + (err as Error).message);
    }
  }

  async function handleDeletePrice(modelId: string) {
    try {
      await api.deleteModelPrice(modelId);
      await load();
      onDataChanged();
      onNotify(dict.toast.priceDeleted);
    } catch (err) {
      if (err instanceof UnauthorizedError) onUnauthorized();
      else onNotify(dict.toast.errPrefix + (err as Error).message);
    }
  }

  const p = dict.pricing;
  const nav = dict.nav.pricing;
  const capNano = settings?.global_daily_budget_nano || 0;
  const spentNano = settings?.global_today_spend_nano || 0;
  const pct = capNano > 0 ? Math.min(100, Math.round((spentNano / capNano) * 100)) : 0;

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">{nav.title}</h1>
          <p className="page-subtitle">{nav.sub}</p>
        </div>
      </div>

      <section className="card">
        <div className="section-head">
          <div>
            <h2 className="section-title">{p.capTitle}</h2>
            <p className="section-desc">{p.capDesc}</p>
          </div>
        </div>

        <div className="form-grid" style={{ marginBottom: 16 }}>
          <div className="field">
            <label>{p.capLabel}</label>
            <input className="input num" type="number" step="5" min={0} value={capInput} onChange={(e) => setCapInput(e.target.value)} />
          </div>
          <div className="field">
            <label>{p.publicUrlLabel}</label>
            <input
              className="input mono"
              value={publicUrlInput}
              onChange={(e) => setPublicUrlInput(e.target.value)}
              placeholder="https://nosignal-token-port.tailnet.ts.net"
            />
          </div>
        </div>

        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 14, flexWrap: "wrap", marginBottom: 16 }}>
          <button type="button" className="btn-apple" onClick={saveSettings}>{p.saveCap}</button>
          <div className="num" style={{ fontSize: 14, color: "var(--ink-secondary)" }}>
            {p.usedPrefix} <strong style={{ color: "var(--ink-primary)" }}>{formatUsd(spentNano, 2)}</strong> /{" "}
            {capNano > 0 ? formatUsd(capNano, 2) : dict.overview.unlimited}
          </div>
        </div>

        <div className="progress-track">
          <div className={`progress-fill ${pct >= 100 ? "danger" : pct >= 80 ? "warn" : ""}`} style={{ width: `${pct}%` }} />
        </div>
      </section>

      {unpriced.length > 0 && (
        <div className="attention-bar">
          <div className="attention-left">
            <span className="status-dot warn" />
            <span>
              {p.unpricedPrefix}
              <strong className="mono">{unpriced.join(", ")}</strong>
              {p.unpricedSuffix}
            </span>
          </div>
          <button type="button" className="btn-link" onClick={() => openPriceModal(undefined, unpriced[0])}>
            {p.unpricedBtn}
          </button>
        </div>
      )}

      <section className="card-flush">
        <div style={{ padding: "24px 28px 16px", display: "flex", alignItems: "flex-end", justifyContent: "space-between", gap: 16, flexWrap: "wrap" }}>
          <div>
            <h2 className="section-title">{p.tableTitle}</h2>
            <p className="section-desc">{p.tableDesc}</p>
          </div>
          <button type="button" className="btn-apple btn-sm" onClick={() => openPriceModal()}>
            + {p.addBtn}
          </button>
        </div>

        {loading ? (
          <div className="empty-state">{dict.loading}</div>
        ) : prices.length === 0 ? (
          <div className="empty-state">{p.empty}</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{p.colModel}</th>
                  <th>{p.colIn}</th>
                  <th>{p.colCR}</th>
                  <th>{p.colCW}</th>
                  <th>{p.colOut}</th>
                  <th>{p.colReason}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {prices.map((pr) => (
                  <tr key={pr.model_id}>
                    <td className="mono" style={{ fontWeight: 550 }}>{pr.model_id}</td>
                    <td className="num">${pr.input_usd_per_1m.toFixed(4)}</td>
                    <td className="num">${pr.cache_read_usd_per_1m.toFixed(4)}</td>
                    <td className="num">${pr.cache_write_usd_per_1m.toFixed(4)}</td>
                    <td className="num">${pr.output_usd_per_1m.toFixed(4)}</td>
                    <td className="num">${pr.reasoning_usd_per_1m.toFixed(4)}</td>
                    <td style={{ textAlign: "right" }}>
                      <div style={{ display: "inline-flex", gap: 14 }}>
                        <button type="button" className="btn-link" onClick={() => openPriceModal(pr)}>{p.edit}</button>
                        <button type="button" className="btn-link-danger" onClick={() => handleDeletePrice(pr.model_id)}>{p.del}</button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {editModal && (
        <Modal
          title={p.modalTitle}
          onClose={() => setEditModal(false)}
          footer={
            <>
              <button type="button" className="btn-soft" onClick={() => setEditModal(false)}>{dict.channels.cancel}</button>
              <button type="button" className="btn-apple" onClick={savePrice}>{p.savePrice}</button>
            </>
          }
        >
          <div className="form-grid">
            <div className="field full">
              <label>{p.colModel}</label>
              <input className="input mono" value={fModel} onChange={(e) => setFModel(e.target.value)} placeholder="deepseek-v3" />
            </div>
            <div className="field">
              <label>{p.colIn}</label>
              <input className="input num" type="number" step="0.01" min={0} value={fIn} onChange={(e) => setFIn(e.target.value)} />
            </div>
            <div className="field">
              <label>{p.colCR}</label>
              <input className="input num" type="number" step="0.01" min={0} value={fCR} onChange={(e) => setFCR(e.target.value)} />
            </div>
            <div className="field">
              <label>{p.colCW}</label>
              <input className="input num" type="number" step="0.01" min={0} value={fCW} onChange={(e) => setFCW(e.target.value)} />
            </div>
            <div className="field">
              <label>{p.colOut}</label>
              <input className="input num" type="number" step="0.01" min={0} value={fOut} onChange={(e) => setFOut(e.target.value)} />
            </div>
            <div className="field">
              <label>{p.colReason}</label>
              <input className="input num" type="number" step="0.01" min={0} value={fRs} onChange={(e) => setFRs(e.target.value)} />
            </div>
          </div>
        </Modal>
      )}
    </>
  );
}
