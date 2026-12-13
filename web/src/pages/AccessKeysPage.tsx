import { useCallback, useEffect, useState } from "react";
import { api, formatUsd, nanoToUsd, UnauthorizedError, type AccessKeyItem } from "../api/client";
import { Modal, SegmentedControl, Sheet, ToggleSwitch } from "../components/Primitives";
import type { Dict } from "../i18n";

type ClientTab = "claude" | "codex" | "gemini" | "cursor";

export function AccessKeysPage({
  dict,
  publicBaseUrl,
  onNotify,
  onDataChanged,
  onUnauthorized,
}: {
  dict: Dict;
  publicBaseUrl: string;
  onNotify: (msg: string) => void;
  onDataChanged: () => void;
  onUnauthorized: () => void;
}) {
  const [keys, setKeys] = useState<AccessKeyItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [modalMode, setModalMode] = useState<{ mode: "create" | "edit"; target?: AccessKeyItem } | null>(null);
  const [issuedRawKey, setIssuedRawKey] = useState<string | null>(null);
  const [setupKey, setSetupKey] = useState<AccessKeyItem | null>(null);
  const [cliTab, setCliTab] = useState<ClientTab>("claude");

  const [fName, setFName] = useState("");
  const [fOwner, setFOwner] = useState("");
  const [fModels, setFModels] = useState("");
  const [fMaxConc, setFMaxConc] = useState("10");
  const [fDaily, setFDaily] = useState("0");
  const [fMonthly, setFMonthly] = useState("0");
  const [fAction, setFAction] = useState<"warn_only" | "block">("warn_only");

  const load = useCallback(async () => {
    try {
      const res = await api.listAccessKeys();
      setKeys(res.data || []);
    } catch (err) {
      if (err instanceof UnauthorizedError) onUnauthorized();
    } finally {
      setLoading(false);
    }
  }, [onUnauthorized]);

  useEffect(() => {
    load();
  }, [load]);

  function openCreate() {
    setFName("");
    setFOwner("");
    setFModels("");
    setFMaxConc("10");
    setFDaily("20");
    setFMonthly("300");
    setFAction("block");
    setModalMode({ mode: "create" });
  }

  function openEdit(ak: AccessKeyItem) {
    setFName(ak.name);
    setFOwner(ak.owner_label);
    setFModels((ak.allowed_models || []).join(", "));
    setFMaxConc(String(ak.max_concurrency));
    setFDaily(String(nanoToUsd(ak.daily_budget_nano)));
    setFMonthly(String(nanoToUsd(ak.monthly_budget_nano)));
    setFAction(ak.budget_action);
    setModalMode({ mode: "edit", target: ak });
  }

  async function saveKey() {
    if (!modalMode) return;
    const payload = {
      name: fName.trim(),
      owner_label: fOwner.trim(),
      allowed_models: fModels.split(",").map((s) => s.trim()).filter(Boolean),
      max_concurrency: Math.max(0, parseInt(fMaxConc, 10) || 0),
      daily_budget_usd: Math.max(0, parseFloat(fDaily) || 0),
      monthly_budget_usd: Math.max(0, parseFloat(fMonthly) || 0),
      budget_action: fAction,
    };
    try {
      if (modalMode.mode === "create") {
        const res = await api.createAccessKey(payload);
        setModalMode(null);
        setIssuedRawKey(res.raw_key);
      } else if (modalMode.target) {
        await api.updateAccessKey(modalMode.target.id, { ...payload, enabled: modalMode.target.enabled });
        setModalMode(null);
      }
      await load();
      onDataChanged();
      onNotify(dict.toast.saved);
    } catch (err) {
      if (err instanceof UnauthorizedError) onUnauthorized();
      else onNotify(dict.toast.errPrefix + (err as Error).message);
    }
  }

  async function toggleEnabled(ak: AccessKeyItem, next: boolean) {
    try {
      await api.updateAccessKey(ak.id, {
        name: ak.name,
        owner_label: ak.owner_label,
        allowed_models: ak.allowed_models,
        max_concurrency: ak.max_concurrency,
        daily_budget_nano: ak.daily_budget_nano,
        monthly_budget_nano: ak.monthly_budget_nano,
        budget_action: ak.budget_action,
        enabled: next,
      });
      await load();
      onDataChanged();
    } catch (err) {
      if (err instanceof UnauthorizedError) onUnauthorized();
      else onNotify(dict.toast.errPrefix + (err as Error).message);
    }
  }

  function copyText(text: string) {
    navigator.clipboard?.writeText(text).catch(() => {});
    onNotify(dict.toast.copied);
  }

  const k = dict.keys;
  const nav = dict.nav.keys;
  const origin = publicBaseUrl || "http://127.0.0.1:8080";

  const cliSnippet = (ak: AccessKeyItem, tab: ClientTab) => {
    const placeholder = ak.key_prefix;
    switch (tab) {
      case "claude":
        return `export ANTHROPIC_BASE_URL="${origin}"\nexport ANTHROPIC_AUTH_TOKEN="${placeholder}"`;
      case "codex":
        return `export OPENAI_BASE_URL="${origin}/v1"\nexport OPENAI_API_KEY="${placeholder}"`;
      case "gemini":
        return `export GOOGLE_GEMINI_BASE_URL="${origin}"\nexport GEMINI_API_KEY="${placeholder}"`;
      case "cursor":
        return `OpenAI Base URL: ${origin}/v1\nAPI Key:         ${placeholder}`;
    }
  };

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">{nav.title}</h1>
          <p className="page-subtitle">{nav.sub}</p>
        </div>
        <button type="button" className="btn-apple" onClick={openCreate}>
          + {k.issueBtn}
        </button>
      </div>

      <section className="card-flush">
        {loading ? (
          <div className="empty-state">{dict.loading}</div>
        ) : keys.length === 0 ? (
          <div className="empty-state">{k.empty}</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{k.colMember}</th>
                  <th>{k.colModels}</th>
                  <th>{k.colBudget}</th>
                  <th>{k.colPolicy}</th>
                  <th>{k.colEnabled}</th>
                  <th>{k.colAction}</th>
                </tr>
              </thead>
              <tbody>
                {keys.map((ak) => {
                  const pct =
                    ak.daily_budget_nano > 0
                      ? Math.min(100, Math.round((ak.today.cost_nano_usd / ak.daily_budget_nano) * 100))
                      : 0;
                  const cls = pct >= 100 ? "danger" : pct >= 80 ? "warn" : "";
                  return (
                    <tr key={ak.id}>
                      <td>
                        <div style={{ fontWeight: 550 }}>
                          {ak.name}{" "}
                          {ak.owner_label && (
                            <span style={{ fontWeight: 400, color: "var(--ink-secondary)", marginLeft: 4 }}>
                              {ak.owner_label}
                            </span>
                          )}
                        </div>
                        <div className="mono cell-sub">{ak.key_prefix}</div>
                      </td>
                      <td>
                        {!ak.allowed_models || ak.allowed_models.length === 0 ? (
                          <span style={{ color: "var(--ink-secondary)", fontSize: 13.5 }}>{k.allModels}</span>
                        ) : (
                          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                            {ak.allowed_models.map((m) => (
                              <span className="tag mono" key={m}>{m}</span>
                            ))}
                          </div>
                        )}
                      </td>
                      <td style={{ minWidth: 205 }}>
                        <div className="num" style={{ display: "flex", justifyContent: "space-between", fontSize: 13, marginBottom: 6 }}>
                          <span>
                            {formatUsd(ak.today.cost_nano_usd, 2)} / {ak.daily_budget_nano > 0 ? formatUsd(ak.daily_budget_nano, 0) : k.unlimited}
                          </span>
                          <span style={{ color: "var(--ink-tertiary)" }}>
                            {formatUsd(ak.month.cost_nano_usd, 0)} / {ak.monthly_budget_nano > 0 ? formatUsd(ak.monthly_budget_nano, 0) : k.unlimited}
                          </span>
                        </div>
                        <div className="progress-track">
                          <div className={`progress-fill ${cls}`} style={{ width: `${pct}%` }} />
                        </div>
                      </td>
                      <td>
                        <span className={`tag ${ak.budget_action === "block" ? "blue" : "subtle"}`}>
                          {ak.budget_action === "block" ? k.block : k.warnOnly}
                        </span>
                      </td>
                      <td>
                        <ToggleSwitch
                          checked={ak.enabled}
                          onChange={(next) => toggleEnabled(ak, next)}
                          ariaLabel={ak.name}
                        />
                      </td>
                      <td>
                        <div style={{ display: "flex", gap: 14 }}>
                          <button type="button" className="btn-link" onClick={() => setSetupKey(ak)}>{k.setupBtn}</button>
                          <button type="button" className="btn-link" onClick={() => openEdit(ak)}>{k.editBtn}</button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {modalMode && (
        <Modal
          title={modalMode.mode === "create" ? k.issueTitle : k.editTitle}
          onClose={() => setModalMode(null)}
          footer={
            <>
              <button type="button" className="btn-soft" onClick={() => setModalMode(null)}>{dict.channels.cancel}</button>
              <button type="button" className="btn-apple" onClick={saveKey}>
                {modalMode.mode === "create" ? k.generate : k.save}
              </button>
            </>
          }
        >
          <div className="form-grid">
            <div className="field">
              <label>{k.keyName}</label>
              <input className="input" value={fName} onChange={(e) => setFName(e.target.value)} placeholder="alice-claude-code" />
            </div>
            <div className="field">
              <label>{k.owner}</label>
              <input className="input" value={fOwner} onChange={(e) => setFOwner(e.target.value)} placeholder="alice" />
            </div>
            <div className="field full">
              <label>{k.allowedModels}</label>
              <input className="input mono" value={fModels} onChange={(e) => setFModels(e.target.value)} placeholder="claude-*, deepseek-chat" />
            </div>
            <div className="field">
              <label>{k.dailyCap}</label>
              <input className="input num" type="number" step="1" min={0} value={fDaily} onChange={(e) => setFDaily(e.target.value)} />
            </div>
            <div className="field">
              <label>{k.monthlyCap}</label>
              <input className="input num" type="number" step="10" min={0} value={fMonthly} onChange={(e) => setFMonthly(e.target.value)} />
            </div>
            <div className="field">
              <label>{k.maxConc}</label>
              <input className="input num" type="number" min={0} value={fMaxConc} onChange={(e) => setFMaxConc(e.target.value)} />
            </div>
            <div className="field">
              <label>{k.actionLabel}</label>
              <select className="input" value={fAction} onChange={(e) => setFAction(e.target.value as "warn_only" | "block")}>
                <option value="block">{k.block}</option>
                <option value="warn_only">{k.warnOnly}</option>
              </select>
            </div>
          </div>
        </Modal>
      )}

      {issuedRawKey && (
        <Modal
          title={k.issueTitle}
          onClose={() => setIssuedRawKey(null)}
          footer={
            <>
              <button type="button" className="btn-soft" onClick={() => copyText(issuedRawKey)}>{k.copy}</button>
              <button type="button" className="btn-apple" onClick={() => setIssuedRawKey(null)}>{k.saved}</button>
            </>
          }
        >
          <p style={{ margin: 0, color: "var(--orange)", fontSize: 13.5 }}>{k.onceHint}</p>
          <pre className="code-well">{issuedRawKey}</pre>
        </Modal>
      )}

      {setupKey && (
        <Sheet
          title={k.setupTitle}
          subtitle={`${setupKey.name}${setupKey.owner_label ? ` (${setupKey.owner_label})` : ""}`}
          onClose={() => setSetupKey(null)}
        >
          <p style={{ margin: 0, color: "var(--ink-secondary)", fontSize: 14 }}>{k.setupDesc}</p>
          <div style={{ alignSelf: "flex-start" }}>
            <SegmentedControl
              value={cliTab}
              onChange={setCliTab}
              options={[
                { value: "claude", label: "Claude Code" },
                { value: "codex", label: "Codex CLI" },
                { value: "gemini", label: "Gemini CLI" },
                { value: "cursor", label: "Cursor" },
              ]}
            />
          </div>
          <pre className="code-well">{cliSnippet(setupKey, cliTab)}</pre>
          <div>
            <button type="button" className="btn-apple" onClick={() => copyText(cliSnippet(setupKey, cliTab))}>
              {k.copyCmd}
            </button>
          </div>
        </Sheet>
      )}
    </>
  );
}
