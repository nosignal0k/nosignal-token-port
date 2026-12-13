import React, { useState } from "react";
import { api } from "../api/client";
import type { Dict, Lang } from "../i18n";
import { BrandMark } from "./Primitives";

export function LoginGate({
  dict,
  lang,
  onChangeLang,
  onSuccess,
}: {
  dict: Dict;
  lang: Lang;
  onChangeLang: (l: Lang) => void;
  onSuccess: () => void;
}) {
  const [token, setToken] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!token.trim()) return;
    setSubmitting(true);
    setError("");
    try {
      await api.login(token.trim());
      setToken("");
      onSuccess();
    } catch {
      setError(dict.login.errInvalid);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="login-screen">
      <form className="login-card" onSubmit={handleSubmit}>
        <BrandMark size={46} />
        <h1 className="modal-title" style={{ fontSize: 24, marginTop: 4 }}>
          {dict.login.title}
        </h1>
        <p style={{ margin: 0, color: "var(--ink-secondary)", fontSize: 14, lineHeight: 1.5 }}>
          {dict.login.desc}
        </p>
        <input
          className="input mono"
          type="password"
          autoFocus
          value={token}
          onChange={(e) => setToken(e.target.value)}
          placeholder={dict.login.placeholder}
          style={{ marginTop: 8, textAlign: "center" }}
        />
        {error && (
          <div style={{ color: "var(--red)", fontSize: 13 }}>{error}</div>
        )}
        <button
          type="submit"
          className="btn-apple"
          disabled={submitting || !token.trim()}
          style={{ width: "100%", padding: "11px 18px", fontSize: 15, marginTop: 4 }}
        >
          {dict.login.submit}
        </button>

        <div className="lang-pill" style={{ marginTop: 10 }}>
          <button
            type="button"
            className={`lang-opt ${lang === "zh" ? "active" : ""}`}
            onClick={() => onChangeLang("zh")}
          >
            中
          </button>
          <button
            type="button"
            className={`lang-opt ${lang === "en" ? "active" : ""}`}
            onClick={() => onChangeLang("en")}
          >
            EN
          </button>
        </div>
      </form>
    </div>
  );
}
