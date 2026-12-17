import { useCallback, useEffect, useRef, useState } from "react";
import { api, UnauthorizedError, type StatusResponse } from "./api/client";
import { LoginGate } from "./components/LoginGate";
import { BrandMark } from "./components/Primitives";
import { DICT, type Lang } from "./i18n";
import { AccessKeysPage } from "./pages/AccessKeysPage";
import { ChannelsPage } from "./pages/ChannelsPage";
import { LogsTapPage } from "./pages/LogsTapPage";
import { OperationsPage } from "./pages/OperationsPage";
import { OverviewPage } from "./pages/OverviewPage";
import { PricingPage } from "./pages/PricingPage";

type PageID = "overview" | "channels" | "keys" | "pricing" | "logs" | "ops";

export function App() {
  const [lang, setLang] = useState<Lang>(() => {
    const saved = window.localStorage.getItem("ns_lang");
    return saved === "en" ? "en" : "zh";
  });
  const [authState, setAuthState] = useState<"checking" | "guest" | "authed">("checking");
  const [page, setPage] = useState<PageID>("overview");
  const [status, setStatus] = useState<StatusResponse | null>(null);
  const [toast, setToast] = useState<string>("");
  const toastTimer = useRef<number | null>(null);

  const dict = DICT[lang];

  function changeLang(next: Lang) {
    setLang(next);
    window.localStorage.setItem("ns_lang", next);
  }

  const notify = useCallback((msg: string) => {
    setToast(msg);
    if (toastTimer.current) window.clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => setToast(""), 2600);
  }, []);

  const handleUnauthorized = useCallback(() => {
    setAuthState("guest");
    setStatus(null);
  }, []);

  const loadStatus = useCallback(async () => {
    try {
      const s = await api.status();
      setStatus(s);
    } catch (err) {
      if (err instanceof UnauthorizedError) {
        setAuthState("guest");
      }
    }
  }, []);

  useEffect(() => {
    let active = true;
    api.session()
      .then((res) => {
        if (!active) return;
        if (res.authenticated) {
          setAuthState("authed");
          loadStatus();
        } else {
          setAuthState("guest");
        }
      })
      .catch(() => {
        if (active) setAuthState("guest");
      });
    return () => {
      active = false;
    };
  }, [loadStatus]);

  async function handleReload() {
    try {
      const res = await api.reload();
      await loadStatus();
      notify(dict.toast.reloaded + res.snapshot_version);
    } catch (err) {
      if (err instanceof UnauthorizedError) handleUnauthorized();
      else notify(dict.toast.errPrefix + (err as Error).message);
    }
  }

  async function handleLogout() {
    await api.logout().catch(() => {});
    setAuthState("guest");
    setStatus(null);
  }

  if (authState === "checking") {
    return (
      <div className="login-screen">
        <div style={{ color: "var(--ink-secondary)", fontSize: 14 }}>{dict.loading}</div>
      </div>
    );
  }

  if (authState === "guest") {
    return (
      <LoginGate
        dict={dict}
        lang={lang}
        onChangeLang={changeLang}
        onSuccess={() => {
          setAuthState("authed");
          loadStatus();
        }}
      />
    );
  }

  const attentionCount = (status?.channels || []).reduce((acc, ch) => {
    let n = acc;
    if (ch.health.state !== "HEALTHY") n++;
    for (const cr of ch.credentials) {
      if (cr.health.state !== "HEALTHY") n++;
      n += (cr.model_lockouts || []).length;
    }
    return n;
  }, 0);
  const tapActive = Boolean(status?.debug_tap?.enabled);

  const navOrder: PageID[] = ["overview", "channels", "keys", "pricing", "logs", "ops"];

  return (
    <>
      <header className="navbar">
        <div className="navbar-inner">
          <div className="brand">
            <BrandMark size={24} />
            <span className="brand-name">nosignal-token-port</span>
          </div>

          <nav className="nav-center" aria-label="Primary">
            {navOrder.map((id) => (
              <button
                key={id}
                type="button"
                className={`nav-link ${page === id ? "active" : ""}`}
                onClick={() => {
                  setPage(id);
                  window.scrollTo({ top: 0, behavior: "smooth" });
                }}
              >
                {dict.nav[id].label}
                {id === "channels" && attentionCount > 0 && <span className="nav-dot warn" />}
                {id === "logs" && tapActive && <span className="nav-dot live" />}
              </button>
            ))}
          </nav>

          <div className="nav-right">
            <button type="button" className="nav-text-btn" onClick={handleReload}>
              {dict.btnReload}
            </button>
            <button type="button" className="nav-text-btn" onClick={handleLogout}>
              {dict.btnLogout}
            </button>
            <div className="lang-pill" role="group" aria-label="Language">
              <button
                type="button"
                className={`lang-opt ${lang === "zh" ? "active" : ""}`}
                onClick={() => changeLang("zh")}
              >
                中
              </button>
              <button
                type="button"
                className={`lang-opt ${lang === "en" ? "active" : ""}`}
                onClick={() => changeLang("en")}
              >
                EN
              </button>
            </div>
          </div>
        </div>
      </header>

      <main className="container">
        {page === "overview" && (
          <OverviewPage
            dict={dict}
            status={status}
            onNavigate={(next) => setPage(next)}
            onUnauthorized={handleUnauthorized}
          />
        )}
        {page === "channels" && (
          <ChannelsPage
            dict={dict}
            onNotify={notify}
            onDataChanged={loadStatus}
            onUnauthorized={handleUnauthorized}
          />
        )}
        {page === "keys" && (
          <AccessKeysPage
            dict={dict}
            publicBaseUrl={status?.gateway_public_base_url || ""}
            onNotify={notify}
            onDataChanged={loadStatus}
            onUnauthorized={handleUnauthorized}
          />
        )}
        {page === "pricing" && (
          <PricingPage
            dict={dict}
            onNotify={notify}
            onDataChanged={loadStatus}
            onUnauthorized={handleUnauthorized}
          />
        )}
        {page === "logs" && (
          <LogsTapPage
            dict={dict}
            onNotify={notify}
            onDataChanged={loadStatus}
            onUnauthorized={handleUnauthorized}
          />
        )}
        {page === "ops" && (
          <OperationsPage
            dict={dict}
            onNotify={notify}
            onUnauthorized={handleUnauthorized}
          />
        )}
      </main>

      <footer className="footer-bar">
        <div className="footer-group">
          <span>
            <span className="status-dot ok" style={{ marginRight: 6 }} />
            {dict.footData} {status?.data_listen || "127.0.0.1:8080"}
          </span>
          <span>{dict.footStore}</span>
          <span>priority_relay</span>
        </div>
        <div className="footer-group">
          <span>{dict.snapPrefix}{status?.snapshot_version ?? "-"}</span>
          <span>{dict.footAdmin} {status?.admin_listen || "127.0.0.1:8081"}</span>
        </div>
      </footer>

      {toast && <div className="toast" role="status">{toast}</div>}
    </>
  );
}
