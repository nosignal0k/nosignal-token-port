import { useCallback, useEffect, useState } from "react";
import { api, UnauthorizedError, type ChannelDetail, type CredentialDetail } from "../api/client";
import { Modal, SegmentedControl, ToggleSwitch } from "../components/Primitives";
import type { Dict } from "../i18n";

function parseMappingText(raw: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of raw.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed || !trimmed.includes("=")) continue;
    const idx = trimmed.indexOf("=");
    const k = trimmed.slice(0, idx).trim();
    const v = trimmed.slice(idx + 1).trim();
    if (k && v) out[k] = v;
  }
  return out;
}

function formatMappingText(m: Record<string, string> | undefined): string {
  if (!m) return "";
  return Object.entries(m)
    .map(([k, v]) => `${k}=${v}`)
    .join("\n");
}

export function ChannelsPage({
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
  const [channels, setChannels] = useState<ChannelDetail[]>([]);
  const [loading, setLoading] = useState(true);
  const [dialectFilter, setDialectFilter] = useState<"all" | "anthropic" | "openai" | "gemini">("all");

  // Modals
  const [channelModal, setChannelModal] = useState<{ mode: "create" | "edit"; target?: ChannelDetail } | null>(null);
  const [credModal, setCredModal] = useState<{ mode: "create" | "edit"; channelId: string; target?: CredentialDetail } | null>(null);

  // Channel form fields
  const [fName, setFName] = useState("");
  const [fDialect, setFDialect] = useState("openai");
  const [fBaseUrl, setFBaseUrl] = useState("");
  const [fPriority, setFPriority] = useState("1");
  const [fModels, setFModels] = useState("");
  const [fMapping, setFMapping] = useState("");
  const [fEnabled, setFEnabled] = useState(true);
  const [fInitCredName, setFInitCredName] = useState("primary");
  const [fInitApiKey, setFInitApiKey] = useState("");
  const [fInitMaxConc, setFInitMaxConc] = useState("10");

  // Credential form fields
  const [cName, setCName] = useState("");
  const [cApiKey, setCApiKey] = useState("");
  const [cPriority, setCPriority] = useState("1");
  const [cMaxConc, setCMaxConc] = useState("10");
  const [cProxyUrl, setCProxyUrl] = useState("");
  const [cEnabled, setCEnabled] = useState(true);

  const load = useCallback(async () => {
    try {
      const res = await api.listChannels();
      setChannels(res.data || []);
    } catch (err) {
      if (err instanceof UnauthorizedError) onUnauthorized();
    } finally {
      setLoading(false);
    }
  }, [onUnauthorized]);

  useEffect(() => {
    load();
  }, [load]);

  function openCreateChannel() {
    setFName("");
    setFDialect("openai");
    setFBaseUrl("https://api.deepseek.com");
    setFPriority("1");
    setFModels("");
    setFMapping("");
    setFEnabled(true);
    setFInitCredName("primary");
    setFInitApiKey("");
    setFInitMaxConc("10");
    setChannelModal({ mode: "create" });
  }

  function openEditChannel(ch: ChannelDetail) {
    setFName(ch.name);
    setFDialect(ch.dialect);
    setFBaseUrl(ch.base_url);
    setFPriority(String(ch.priority));
    setFModels((ch.models || []).join(", "));
    setFMapping(formatMappingText(ch.model_mapping));
    setFEnabled(ch.enabled);
    setChannelModal({ mode: "edit", target: ch });
  }

  function openCreateCred(channelId: string) {
    setCName("");
    setCApiKey("");
    setCPriority("1");
    setCMaxConc("10");
    setCProxyUrl("");
    setCEnabled(true);
    setCredModal({ mode: "create", channelId });
  }

  function openEditCred(chId: string, cr: CredentialDetail) {
    setCName(cr.name);
    setCApiKey("");
    setCPriority(String(cr.priority));
    setCMaxConc(String(cr.max_concurrency));
    setCProxyUrl(cr.proxy_url || "");
    setCEnabled(cr.enabled);
    setCredModal({ mode: "edit", channelId: chId, target: cr });
  }

  async function saveChannel() {
    if (!channelModal) return;
    const models = fModels.split(",").map((s) => s.trim()).filter(Boolean);
    const mapping = parseMappingText(fMapping);
    const priority = Math.max(1, parseInt(fPriority, 10) || 1);
    try {
      if (channelModal.mode === "create") {
        const creds = fInitApiKey.trim()
          ? [{ name: fInitCredName.trim() || "primary", api_key: fInitApiKey.trim(), max_concurrency: Math.max(0, parseInt(fInitMaxConc, 10) || 0), priority: 1 }]
          : [];
        await api.createChannel({
          name: fName.trim(),
          dialect: fDialect,
          base_url: fBaseUrl.trim(),
          priority,
          models,
          model_mapping: mapping,
          enabled: fEnabled,
          credentials: creds,
        });
      } else if (channelModal.target) {
        await api.updateChannel(channelModal.target.id, {
          name: fName.trim(),
          dialect: fDialect,
          base_url: fBaseUrl.trim(),
          priority,
          models,
          model_mapping: mapping,
          enabled: fEnabled,
        });
      }
      setChannelModal(null);
      await load();
      onDataChanged();
      onNotify(dict.toast.saved);
    } catch (err) {
      if (err instanceof UnauthorizedError) onUnauthorized();
      else onNotify(dict.toast.errPrefix + (err as Error).message);
    }
  }

  async function saveCred() {
    if (!credModal) return;
    try {
      if (credModal.mode === "create") {
        await api.createCredential(credModal.channelId, {
          name: cName.trim(),
          api_key: cApiKey.trim(),
          priority: Math.max(1, parseInt(cPriority, 10) || 1),
          max_concurrency: Math.max(0, parseInt(cMaxConc, 10) || 0),
          proxy_url: cProxyUrl.trim(),
          enabled: cEnabled,
        });
      } else if (credModal.target) {
        await api.updateCredential(credModal.target.id, {
          name: cName.trim(),
          api_key: cApiKey.trim(),
          priority: Math.max(1, parseInt(cPriority, 10) || 1),
          max_concurrency: Math.max(0, parseInt(cMaxConc, 10) || 0),
          proxy_url: cProxyUrl.trim(),
          enabled: cEnabled,
        });
      }
      setCredModal(null);
      await load();
      onDataChanged();
      onNotify(dict.toast.saved);
    } catch (err) {
      if (err instanceof UnauthorizedError) onUnauthorized();
      else onNotify(dict.toast.errPrefix + (err as Error).message);
    }
  }

  async function handleResetCred(id: string) {
    try {
      await api.resetCredential(id);
      await load();
      onDataChanged();
      onNotify(dict.toast.reset);
    } catch (err) {
      if (err instanceof UnauthorizedError) onUnauthorized();
      else onNotify(dict.toast.errPrefix + (err as Error).message);
    }
  }

  async function handleUnlockModel(credId: string, model: string) {
    try {
      await api.unlockModel(credId, model);
      await load();
      onDataChanged();
      onNotify(dict.toast.unlocked);
    } catch (err) {
      if (err instanceof UnauthorizedError) onUnauthorized();
      else onNotify(dict.toast.errPrefix + (err as Error).message);
    }
  }

  const c = dict.channels;
  const nav = dict.nav.channels;
  const filtered = channels
    .filter((ch) => dialectFilter === "all" || ch.dialect === dialectFilter)
    .sort((a, b) => a.dialect.localeCompare(b.dialect) || a.priority - b.priority);

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">{nav.title}</h1>
          <p className="page-subtitle">{nav.sub}</p>
        </div>
        <button type="button" className="btn-apple" onClick={openCreateChannel}>
          + {c.addBtn}
        </button>
      </div>

      <div>
        <SegmentedControl
          value={dialectFilter}
          onChange={setDialectFilter}
          options={[
            { value: "all", label: c.all },
            { value: "anthropic", label: "Anthropic" },
            { value: "openai", label: "OpenAI" },
            { value: "gemini", label: "Gemini" },
          ]}
        />
      </div>

      {loading ? (
        <div className="card"><div className="empty-state">{dict.loading}</div></div>
      ) : filtered.length === 0 ? (
        <div className="card"><div className="empty-state">{c.empty}</div></div>
      ) : (
        <div className="channel-stack">
          {filtered.map((ch) => {
            const breakerCls = !ch.enabled
              ? "muted"
              : ch.health.state === "CHANNEL_OPEN"
                ? "danger"
                : ch.health.state === "CHANNEL_HALF_OPEN"
                  ? "warn"
                  : "ok";
            const breakerText = !ch.enabled
              ? c.disabled
              : ch.health.state === "CHANNEL_OPEN"
                ? `${c.breakerOpen} (${ch.health.open_remaining_sec}s)`
                : ch.health.state === "CHANNEL_HALF_OPEN"
                  ? c.breakerHalfOpen
                  : c.healthy;
            return (
              <article className="card" key={ch.id} style={{ opacity: ch.enabled ? 1 : 0.65 }}>
                <div className="channel-top">
                  <div>
                    <div className="channel-title-row">
                      <span className="priority-badge num">{c.priority} {ch.priority}</span>
                      <span className="channel-name">{ch.name}</span>
                      <span className="tag subtle">{ch.dialect}</span>
                    </div>
                    <div className="mono" style={{ color: "var(--ink-tertiary)", marginTop: 6 }}>{ch.base_url}</div>
                  </div>
                  <div style={{ display: "flex", alignItems: "center", gap: 16 }}>
                    <span className={`status-text ${breakerCls}`}>
                      <span className={`status-dot ${breakerCls}`} />
                      {breakerText}
                    </span>
                    <button type="button" className="btn-link" onClick={() => openEditChannel(ch)}>{c.editBtn}</button>
                    <button type="button" className="btn-link" onClick={() => openCreateCred(ch.id)}>+ {c.addCredBtn}</button>
                  </div>
                </div>

                {((ch.models && ch.models.length > 0) || Object.keys(ch.model_mapping || {}).length > 0) && (
                  <div className="model-row">
                    {(ch.models || []).map((m) => (
                      <span className="tag mono" key={m}>{m}</span>
                    ))}
                    {Object.entries(ch.model_mapping || {}).map(([from, to]) => (
                      <span className="tag blue mono" key={from}>{from} = {to}</span>
                    ))}
                  </div>
                )}

                <div className="inset-group">
                  {ch.credentials.map((cr) => {
                    const stCls = !cr.enabled
                      ? "muted"
                      : cr.health.state === "CRED_QUARANTINED"
                        ? "danger"
                        : cr.health.state === "CRED_COOLDOWN"
                          ? "warn"
                          : "ok";
                    const stText = !cr.enabled
                      ? c.disabled
                      : cr.health.state === "CRED_QUARANTINED"
                        ? c.quarantined
                        : cr.health.state === "CRED_COOLDOWN"
                          ? `${c.cooldown} (${cr.health.cooldown_remaining_sec}s)`
                          : c.healthy;
                    return (
                      <div className="inset-row" key={cr.id}>
                        <div style={{ display: "flex", alignItems: "center", gap: 14, flexWrap: "wrap" }}>
                          <strong style={{ fontWeight: 550 }}>{cr.name}</strong>
                          <span className="mono" style={{ color: "var(--ink-secondary)" }}>{cr.key_masked}</span>
                          <span className="num" style={{ fontSize: 13, color: "var(--ink-tertiary)" }}>
                            {c.inflight} {cr.inflight} / {cr.max_concurrency || "∞"}
                          </span>
                        </div>
                        <div style={{ display: "flex", alignItems: "center", gap: 14, flexWrap: "wrap" }}>
                          <span className={`status-text ${stCls}`}>
                            <span className={`status-dot ${stCls}`} />
                            {stText}
                          </span>
                          {cr.health.state !== "HEALTHY" && (
                            <button type="button" className="btn-link" onClick={() => handleResetCred(cr.id)}>
                              {c.reset}
                            </button>
                          )}
                          <button type="button" className="btn-link" onClick={() => openEditCred(ch.id, cr)}>
                            {c.rotateBtn}
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>

                {ch.credentials.flatMap((cr) =>
                  (cr.model_lockouts || []).map((lk) => (
                    <div className="lockout-inline" key={`${cr.id}:${lk.model}`}>
                      <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
                        <span className="status-dot warn" />
                        <strong>{c.lockedModel}</strong>
                        <span className="mono">{cr.name} / {lk.model}</span>
                        <span className="num">{lk.remaining_sec}s</span>
                        {lk.reason && <span style={{ opacity: 0.85 }}>{lk.reason}</span>}
                      </div>
                      <button
                        type="button"
                        className="btn-link"
                        style={{ color: "var(--orange)" }}
                        onClick={() => handleUnlockModel(cr.id, lk.model)}
                      >
                        {c.unlock}
                      </button>
                    </div>
                  ))
                )}
              </article>
            );
          })}
        </div>
      )}

      {channelModal && (
        <Modal
          title={channelModal.mode === "create" ? c.addTitle : c.editTitle}
          onClose={() => setChannelModal(null)}
          footer={
            <>
              <button type="button" className="btn-soft" onClick={() => setChannelModal(null)}>{c.cancel}</button>
              <button type="button" className="btn-apple" onClick={saveChannel}>{c.save}</button>
            </>
          }
        >
          <div className="form-grid">
            <div className="field">
              <label>{c.chName}</label>
              <input className="input" value={fName} onChange={(e) => setFName(e.target.value)} placeholder="deepseek-official" />
            </div>
            <div className="field">
              <label>{c.dialect}</label>
              <select className="input" value={fDialect} onChange={(e) => setFDialect(e.target.value)}>
                <option value="openai">OpenAI</option>
                <option value="anthropic">Anthropic</option>
                <option value="gemini">Gemini</option>
              </select>
            </div>
            <div className="field full">
              <label>{c.baseUrl}</label>
              <input className="input mono" value={fBaseUrl} onChange={(e) => setFBaseUrl(e.target.value)} placeholder="https://api.deepseek.com" />
            </div>
            <div className="field">
              <label>{c.priority}</label>
              <input className="input num" type="number" min={1} value={fPriority} onChange={(e) => setFPriority(e.target.value)} />
            </div>
            <div className="field" style={{ justifyContent: "center" }}>
              <label>{c.enabled}</label>
              <ToggleSwitch checked={fEnabled} onChange={setFEnabled} />
            </div>
            <div className="field full">
              <label>{c.models}</label>
              <input className="input mono" value={fModels} onChange={(e) => setFModels(e.target.value)} placeholder="deepseek-chat, deepseek-reasoner" />
            </div>
            <div className="field full">
              <label>{c.mapping}</label>
              <textarea className="input mono" rows={2} value={fMapping} onChange={(e) => setFMapping(e.target.value)} placeholder="deepseek-chat=deepseek-v3" />
            </div>
            {channelModal.mode === "create" && (
              <>
                <div className="field">
                  <label>{c.credName}</label>
                  <input className="input" value={fInitCredName} onChange={(e) => setFInitCredName(e.target.value)} />
                </div>
                <div className="field">
                  <label>{c.maxConc}</label>
                  <input className="input num" type="number" min={0} value={fInitMaxConc} onChange={(e) => setFInitMaxConc(e.target.value)} />
                </div>
                <div className="field full">
                  <label>{c.apiKey}</label>
                  <input className="input mono" type="password" value={fInitApiKey} onChange={(e) => setFInitApiKey(e.target.value)} placeholder="sk-..." />
                </div>
              </>
            )}
          </div>
        </Modal>
      )}

      {credModal && (
        <Modal
          title={credModal.mode === "create" ? c.addCredTitle : c.editCredTitle}
          onClose={() => setCredModal(null)}
          footer={
            <>
              <button type="button" className="btn-soft" onClick={() => setCredModal(null)}>{c.cancel}</button>
              <button type="button" className="btn-apple" onClick={saveCred}>{c.save}</button>
            </>
          }
        >
          <div className="form-grid">
            <div className="field">
              <label>{c.credName}</label>
              <input className="input" value={cName} onChange={(e) => setCName(e.target.value)} placeholder="primary-key" />
            </div>
            <div className="field">
              <label>{c.priority}</label>
              <input className="input num" type="number" min={1} value={cPriority} onChange={(e) => setCPriority(e.target.value)} />
            </div>
            <div className="field full">
              <label>{c.apiKey}</label>
              <input className="input mono" type="password" value={cApiKey} onChange={(e) => setCApiKey(e.target.value)} placeholder="sk-..." />
              {credModal.mode === "edit" && (
                <span style={{ fontSize: 12, color: "var(--ink-secondary)" }}>{c.apiKeyRotateHint}</span>
              )}
            </div>
            <div className="field">
              <label>{c.maxConc}</label>
              <input className="input num" type="number" min={0} value={cMaxConc} onChange={(e) => setCMaxConc(e.target.value)} />
            </div>
            <div className="field" style={{ justifyContent: "center" }}>
              <label>{c.enabled}</label>
              <ToggleSwitch checked={cEnabled} onChange={setCEnabled} />
            </div>
            <div className="field full">
              <label>{c.proxyUrl}</label>
              <input className="input mono" value={cProxyUrl} onChange={(e) => setCProxyUrl(e.target.value)} placeholder="http://127.0.0.1:7890" />
            </div>
          </div>
        </Modal>
      )}
    </>
  );
}
