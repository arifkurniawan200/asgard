import React, { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import QRCode from "qrcode";
import {
  Check,
  Copy,
  ExternalLink,
  KeyRound,
  LogOut,
  RefreshCw,
  Search,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Smartphone,
  Trash2,
} from "lucide-react";
import { api, ApiError, MFAStatus, PortalApp, PortalSession, TOTPEnrollment } from "../lib/api";
import { useAuth } from "../lib/auth";

export function PortalPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const { user, logout, refresh } = useAuth();
  const navigate = useNavigate();

  const initialTab = searchParams.get("tab") === "security" ? "security" : "apps";
  const [tab, setTab] = useState<"apps" | "security">(initialTab);
  const [apps, setApps] = useState<PortalApp[]>([]);
  const [sessions, setSessions] = useState<PortalSession[]>([]);
  const [loading, setLoading] = useState(true);
  const [query, setQuery] = useState("");
  const [selectedCategory, setSelectedCategory] = useState("All");

  // MFA self-service state
  const [mfaStatus, setMfaStatus] = useState<MFAStatus | null>(null);
  const [enrollData, setEnrollData] = useState<TOTPEnrollment | null>(null);
  const [qrDataUrl, setQrDataUrl] = useState("");
  const [confirmCode, setConfirmCode] = useState("");
  const [newRecoveryCodes, setNewRecoveryCodes] = useState<string[] | null>(null);
  const [regenCode, setRegenCode] = useState("");
  const [disablePw, setDisablePw] = useState("");
  const [disableCode, setDisableCode] = useState("");
  const [mfaMsg, setMfaMsg] = useState<{ type: "ok" | "err"; text: string } | null>(null);
  const [copiedCodes, setCopiedCodes] = useState(false);

  const [currentPw, setCurrentPw] = useState("");
  const [newPw, setNewPw] = useState("");
  const [pwMsg, setPwMsg] = useState<{ type: "ok" | "err"; text: string } | null>(null);

  useEffect(() => {
    const qTab = searchParams.get("tab");
    if (qTab === "security") setTab("security");
  }, [searchParams]);

  async function loadAll() {
    const [appList, sessList, mfa] = await Promise.all([
      api.listPortalApps(),
      api.listOwnSessions(),
      api.getMFAStatus().catch(() => null),
    ]);
    setApps(appList);
    setSessions(sessList);
    if (mfa) setMfaStatus(mfa);
  }

  useEffect(() => {
    let active = true;
    loadAll()
      .catch(() => {})
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const categories = useMemo(() => {
    const set = new Set<string>(["All"]);
    for (const app of apps) {
      if (app.category) set.add(app.category);
    }
    return Array.from(set);
  }, [apps]);

  const filteredApps = useMemo(() => {
    const q = query.trim().toLowerCase();
    return apps.filter((app) => {
      const catOk = selectedCategory === "All" || app.category === selectedCategory;
      const textOk =
        !q ||
        app.name.toLowerCase().includes(q) ||
        app.host.toLowerCase().includes(q) ||
        app.description.toLowerCase().includes(q);
      return catOk && textOk;
    });
  }, [apps, query, selectedCategory]);

  async function handleRevokeSession(id: string) {
    await api.revokeOwnSession(id);
    setSessions((prev) => prev.filter((s) => s.id !== id));
  }

  async function handleBeginMFA() {
    setMfaMsg(null);
    setNewRecoveryCodes(null);
    try {
      const data = await api.beginTOTPEnrollment();
      const qr = await QRCode.toDataURL(data.otpauth_uri, { width: 196, margin: 1 });
      setEnrollData(data);
      setQrDataUrl(qr);
      setConfirmCode("");
    } catch (err) {
      setMfaMsg({ type: "err", text: err instanceof ApiError ? err.message : "Failed starting enrollment" });
    }
  }

  async function handleConfirmMFA(e: React.FormEvent) {
    e.preventDefault();
    setMfaMsg(null);
    try {
      const res = await api.confirmTOTPEnrollment(confirmCode);
      setNewRecoveryCodes(res.recovery_codes);
      setEnrollData(null);
      setQrDataUrl("");
      setConfirmCode("");
      setMfaMsg({ type: "ok", text: "Two-factor authentication enabled. Save your recovery codes now." });
      await Promise.all([loadAll(), refresh()]);
    } catch (err) {
      setMfaMsg({ type: "err", text: err instanceof ApiError ? err.message : "Invalid code" });
    }
  }

  async function handleRegenCodes(e: React.FormEvent) {
    e.preventDefault();
    setMfaMsg(null);
    try {
      const res = await api.regenerateRecoveryCodes(regenCode);
      setNewRecoveryCodes(res.recovery_codes);
      setRegenCode("");
      setMfaMsg({ type: "ok", text: "Generated new single-use recovery codes. Old codes are invalidated." });
      await loadAll();
    } catch (err) {
      setMfaMsg({ type: "err", text: err instanceof ApiError ? err.message : "Failed regenerating codes" });
    }
  }

  async function handleDisableMFA(e: React.FormEvent) {
    e.preventDefault();
    setMfaMsg(null);
    try {
      await api.disableTOTP(disablePw, disableCode);
      setDisablePw("");
      setDisableCode("");
      setNewRecoveryCodes(null);
      setMfaMsg({ type: "ok", text: "Two-factor authentication has been disabled." });
      await Promise.all([loadAll(), refresh()]);
    } catch (err) {
      setMfaMsg({ type: "err", text: err instanceof ApiError ? err.message : "Failed disabling MFA" });
    }
  }

  async function handleCopyRecovery() {
    if (!newRecoveryCodes) return;
    await navigator.clipboard.writeText(newRecoveryCodes.join("\n"));
    setCopiedCodes(true);
    setTimeout(() => setCopiedCodes(false), 1800);
  }

  async function handleChangePassword(e: React.FormEvent) {
    e.preventDefault();
    setPwMsg(null);
    try {
      await api.changeOwnPassword(currentPw, newPw);
      setPwMsg({ type: "ok", text: "Password updated. All active sessions were revoked — redirecting to sign in." });
      setTimeout(() => navigate("/login", { replace: true }), 1200);
    } catch (err) {
      setPwMsg({
        type: "err",
        text: err instanceof ApiError ? err.message : "Failed to update password",
      });
    }
  }

  return (
    <div className="min-h-screen bg-canvas">
      <header className="bg-surface border-b border-line sticky top-0 z-20">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
          <div className="flex items-center gap-6">
            <Link to="/portal" className="flex items-center gap-2.5 text-ink font-semibold">
              <div className="w-8 h-8 rounded-lg bg-fjord text-white flex items-center justify-center">
                <ShieldCheck className="w-4 h-4" />
              </div>
              <span>Asgard Portal</span>
            </Link>

            <nav className="flex items-center gap-1">
              <button
                type="button"
                onClick={() => {
                  setTab("apps");
                  setSearchParams({});
                }}
                className={`px-3 py-1.5 rounded-lg text-sm font-medium transition-colors cursor-pointer ${
                  tab === "apps" ? "bg-fjord/10 text-fjord" : "text-muted hover:text-ink"
                }`}
              >
                Applications
              </button>
              <button
                type="button"
                onClick={() => {
                  setTab("security");
                  setSearchParams({ tab: "security" });
                }}
                className={`px-3 py-1.5 rounded-lg text-sm font-medium transition-colors cursor-pointer ${
                  tab === "security" ? "bg-fjord/10 text-fjord" : "text-muted hover:text-ink"
                }`}
              >
                Security, MFA &amp; Sessions
              </button>
            </nav>
          </div>

          <div className="flex items-center gap-3">
            {user?.is_superadmin && (
              <Link
                to="/admin/users"
                className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-surface hover:bg-canvas px-3 py-1.5 text-sm font-medium text-ink transition-colors"
              >
                <Settings2 className="w-4 h-4 text-fjord" />
                <span className="hidden sm:inline">Admin Console</span>
              </Link>
            )}
            <div className="hidden md:block text-right">
              <div className="text-sm font-medium text-ink leading-tight">{user?.display_name}</div>
              <div className="text-xs text-muted font-mono">{user?.email}</div>
            </div>
            <button
              type="button"
              onClick={() => void logout().then(() => navigate("/login"))}
              className="inline-flex items-center gap-1.5 rounded-lg border border-line hover:border-deny/40 hover:text-deny px-3 py-1.5 text-sm text-muted transition-colors cursor-pointer"
            >
              <LogOut className="w-4 h-4" />
              <span className="hidden sm:inline">Sign out</span>
            </button>
          </div>
        </div>
      </header>

      <main className="max-w-6xl mx-auto px-4 sm:px-6 py-8">
        {tab === "apps" ? (
          <div className="space-y-6">
            <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
              <div>
                <h1 className="text-2xl font-semibold text-ink">Authorized tools</h1>
                <p className="mt-1 text-sm text-muted">
                  Showing only applications permitted for your groups{" "}
                  <span className="font-mono text-ink">
                    ({user?.groups.length ? user.groups.join(", ") : "none"})
                  </span>
                  .
                </p>
              </div>

              <div className="relative w-full sm:w-72">
                <Search className="w-4 h-4 text-muted absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="search"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Filter by app name or host..."
                  className="w-full rounded-lg border border-line bg-surface pl-9 pr-3 py-2 text-sm text-ink focus:outline-none focus:ring-2 focus:ring-fjord/20 focus:border-fjord"
                />
              </div>
            </div>

            {categories.length > 1 && (
              <div className="flex flex-wrap gap-2">
                {categories.map((cat) => (
                  <button
                    key={cat}
                    type="button"
                    onClick={() => setSelectedCategory(cat)}
                    className={`px-3 py-1 rounded-full text-xs font-medium border transition-colors cursor-pointer ${
                      selectedCategory === cat
                        ? "bg-fjord text-white border-fjord"
                        : "bg-surface text-muted border-line hover:text-ink"
                    }`}
                  >
                    {cat}
                  </button>
                ))}
              </div>
            )}

            {loading ? (
              <div className="rounded-xl border border-line bg-surface p-10 text-center text-sm text-muted">
                Loading authorized applications...
              </div>
            ) : filteredApps.length === 0 ? (
              <div className="rounded-xl border border-line bg-surface p-10 text-center">
                <p className="text-sm font-medium text-ink">No matching applications available</p>
                <p className="mt-1 text-xs text-muted">
                  Ask an Asgard administrator to grant group access policies for the tool you need.
                </p>
              </div>
            ) : (
              <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-4">
                {filteredApps.map((app) => (
                  <a
                    key={app.id}
                    href={app.launch_url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="group bg-surface border border-line hover:border-fjord/50 rounded-xl p-5 flex flex-col justify-between transition-colors"
                  >
                    <div>
                      <div className="flex items-start justify-between gap-3">
                        <div className="flex items-center gap-3">
                          {app.icon_url ? (
                            <img
                              src={app.icon_url}
                              alt={app.name}
                              className="w-10 h-10 rounded-lg object-cover border border-line bg-canvas"
                            />
                          ) : (
                            <div className="w-10 h-10 rounded-lg bg-fjord/10 text-fjord font-semibold flex items-center justify-center border border-fjord/15">
                              {app.name.slice(0, 2).toUpperCase()}
                            </div>
                          )}
                          <div>
                            <h2 className="font-semibold text-ink group-hover:text-fjord transition-colors">
                              {app.name}
                            </h2>
                            <span className="inline-block text-xs text-muted">{app.category}</span>
                          </div>
                        </div>
                        <ExternalLink className="w-4 h-4 text-muted group-hover:text-fjord shrink-0" />
                      </div>
                      <p className="mt-3 text-sm text-muted line-clamp-2">
                        {app.description || "Protected internal service behind Traefik ForwardAuth."}
                      </p>
                    </div>
                    <div className="mt-4 pt-3 border-t border-line flex items-center justify-between gap-2 text-xs">
                      <span className="font-mono text-muted truncate">{app.host}</span>
                      {app.requires_step_up ? (
                        <span className="inline-flex items-center gap-1 rounded-full bg-warn/10 text-warn px-2 py-0.5 font-medium shrink-0">
                          <ShieldAlert className="w-3 h-3" />
                          MFA Step-Up
                        </span>
                      ) : (
                        <span className="text-allow font-medium shrink-0">Allowed</span>
                      )}
                    </div>
                  </a>
                ))}
              </div>
            )}
          </div>
        ) : (
          <div className="space-y-6">
            <section className="bg-surface border border-line rounded-xl p-6 space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div className="flex items-center gap-2.5">
                  <ShieldCheck className="w-5 h-5 text-fjord" />
                  <div>
                    <h2 className="font-semibold text-ink">Two-Factor Authentication (TOTP)</h2>
                    <p className="text-xs text-muted">
                      Protects your account at login and unlocks Step-Up MFA policies for sensitive apps.
                    </p>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  {mfaStatus?.mfa_enabled ? (
                    <>
                      <span className="inline-flex items-center rounded-full bg-allow/10 text-allow px-2.5 py-1 text-xs font-medium">
                        MFA Enabled
                      </span>
                      <span className="rounded-full border border-line bg-canvas px-2.5 py-1 text-xs font-mono text-muted">
                        {mfaStatus.recovery_codes_remaining} backup codes left
                      </span>
                    </>
                  ) : (
                    <span className="inline-flex items-center rounded-full bg-warn/10 text-warn px-2.5 py-1 text-xs font-medium">
                      Not Enrolled
                    </span>
                  )}
                </div>
              </div>

              {mfaMsg && (
                <div
                  className={`rounded-lg border px-3.5 py-2.5 text-sm ${
                    mfaMsg.type === "ok"
                      ? "border-allow/30 bg-allow/5 text-allow"
                      : "border-deny/30 bg-deny/5 text-deny"
                  }`}
                >
                  {mfaMsg.text}
                </div>
              )}

              {newRecoveryCodes && (
                <div className="rounded-xl border border-warn/35 bg-warn/5 p-5 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="text-sm font-semibold text-ink">
                      Save your one-time recovery codes (shown only once)
                    </div>
                    <button
                      type="button"
                      onClick={() => void handleCopyRecovery()}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-surface px-3 py-1.5 text-xs font-medium text-ink hover:bg-canvas cursor-pointer"
                    >
                      {copiedCodes ? <Check className="w-3.5 h-3.5 text-allow" /> : <Copy className="w-3.5 h-3.5" />}
                      <span>{copiedCodes ? "Copied" : "Copy codes"}</span>
                    </button>
                  </div>
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 font-mono text-xs">
                    {newRecoveryCodes.map((c) => (
                      <div key={c} className="rounded-md border border-line bg-surface px-3 py-2 text-center text-ink">
                        {c}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {!mfaStatus?.mfa_enabled ? (
                enrollData ? (
                  <div className="grid md:grid-cols-12 gap-6 pt-2 items-start">
                    <div className="md:col-span-4 flex flex-col items-center bg-canvas border border-line rounded-xl p-4">
                      {qrDataUrl && <img src={qrDataUrl} alt="TOTP QR Code" className="w-44 h-44 rounded-lg bg-white p-1" />}
                      <div className="mt-3 text-center">
                        <div className="text-xs text-muted">Manual entry key</div>
                        <div className="font-mono text-xs text-ink break-all mt-1 select-all">{enrollData.secret}</div>
                      </div>
                    </div>
                    <form onSubmit={handleConfirmMFA} className="md:col-span-8 space-y-4">
                      <p className="text-sm text-muted">
                        Scan the QR code with Google Authenticator, 1Password, or Authy, then enter the
                        6-digit code below to activate TOTP MFA.
                      </p>
                      <div className="max-w-xs">
                        <label className="block text-sm font-medium text-ink mb-1">Authenticator code</label>
                        <input
                          type="text"
                          required
                          autoFocus
                          value={confirmCode}
                          onChange={(e) => setConfirmCode(e.target.value)}
                          placeholder="123456"
                          className="w-full rounded-lg border border-line px-3.5 py-2 text-sm font-mono tracking-wider"
                        />
                      </div>
                      <div className="flex items-center gap-2">
                        <button
                          type="submit"
                          className="rounded-lg bg-fjord hover:bg-fjord-dark text-white text-sm font-medium px-4 py-2 cursor-pointer"
                        >
                          Confirm &amp; activate MFA
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setEnrollData(null);
                            setQrDataUrl("");
                          }}
                          className="rounded-lg border border-line px-3 py-2 text-sm text-muted hover:text-ink cursor-pointer"
                        >
                          Cancel
                        </button>
                      </div>
                    </form>
                  </div>
                ) : (
                  <div>
                    <button
                      type="button"
                      onClick={() => void handleBeginMFA()}
                      className="inline-flex items-center gap-2 rounded-lg bg-fjord hover:bg-fjord-dark text-white text-sm font-medium px-4 py-2 cursor-pointer"
                    >
                      <ShieldCheck className="w-4 h-4" />
                      <span>Enable TOTP Authenticator</span>
                    </button>
                  </div>
                )
              ) : (
                <div className="grid md:grid-cols-2 gap-6 pt-2 border-t border-line">
                  <form onSubmit={handleRegenCodes} className="space-y-3">
                    <div className="flex items-center gap-2 text-sm font-medium text-ink">
                      <RefreshCw className="w-4 h-4 text-fjord" />
                      <span>Regenerate recovery codes</span>
                    </div>
                    <p className="text-xs text-muted">
                      Issues 8 new recovery codes and invalidates any previously generated codes.
                    </p>
                    <div className="flex gap-2">
                      <input
                        type="text"
                        required
                        value={regenCode}
                        onChange={(e) => setRegenCode(e.target.value)}
                        placeholder="Current 6-digit TOTP"
                        className="flex-1 rounded-lg border border-line px-3 py-2 text-sm font-mono"
                      />
                      <button
                        type="submit"
                        className="rounded-lg border border-line hover:border-fjord text-ink text-sm font-medium px-4 py-2 cursor-pointer"
                      >
                        Regenerate
                      </button>
                    </div>
                  </form>

                  <form onSubmit={handleDisableMFA} className="space-y-3">
                    <div className="flex items-center gap-2 text-sm font-medium text-deny">
                      <ShieldOff className="w-4 h-4" />
                      <span>Disable two-factor authentication</span>
                    </div>
                    <div className="grid sm:grid-cols-2 gap-2">
                      <input
                        type="password"
                        value={disablePw}
                        onChange={(e) => setDisablePw(e.target.value)}
                        placeholder="Current password (if local)"
                        className="rounded-lg border border-line px-3 py-2 text-sm"
                      />
                      <input
                        type="text"
                        required
                        value={disableCode}
                        onChange={(e) => setDisableCode(e.target.value)}
                        placeholder="TOTP or recovery code"
                        className="rounded-lg border border-line px-3 py-2 text-sm font-mono"
                      />
                    </div>
                    <button
                      type="submit"
                      className="rounded-lg border border-deny/40 text-deny hover:bg-deny/5 text-sm font-medium px-4 py-2 cursor-pointer"
                    >
                      Disable MFA
                    </button>
                  </form>
                </div>
              )}
            </section>

            <div className="grid lg:grid-cols-12 gap-6">
              <section className="lg:col-span-7 bg-surface border border-line rounded-xl p-6">
                <div className="flex items-center gap-2 mb-4">
                  <Smartphone className="w-4 h-4 text-fjord" />
                  <h2 className="font-semibold text-ink">Active sessions</h2>
                </div>
                <div className="divide-y divide-line">
                  {sessions.map((sess) => (
                    <div key={sess.id} className="py-3.5 flex items-center justify-between gap-4">
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-xs text-ink">{sess.ip_address || "unknown"}</span>
                          {sess.is_current && (
                            <span className="rounded-full bg-allow/10 text-allow px-2 py-0.5 text-xs font-medium">
                              Current device
                            </span>
                          )}
                        </div>
                        <p className="text-xs text-muted truncate mt-0.5">{sess.user_agent || "Unknown client"}</p>
                        <p className="text-xs text-muted mt-0.5">
                          Expires {new Date(sess.expires_at).toLocaleString()}
                        </p>
                      </div>
                      {!sess.is_current && (
                        <button
                          type="button"
                          onClick={() => void handleRevokeSession(sess.id)}
                          className="inline-flex items-center gap-1 rounded-lg border border-line hover:border-deny hover:text-deny px-2.5 py-1.5 text-xs font-medium text-muted transition-colors cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                          <span>Revoke</span>
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              </section>

              <section className="lg:col-span-5 bg-surface border border-line rounded-xl p-6">
                <div className="flex items-center gap-2 mb-4">
                  <KeyRound className="w-4 h-4 text-fjord" />
                  <h2 className="font-semibold text-ink">Rotate password</h2>
                </div>
                <form onSubmit={handleChangePassword} className="space-y-4">
                  <div>
                    <label className="block text-sm font-medium text-ink mb-1">Current password</label>
                    <input
                      type="password"
                      required
                      value={currentPw}
                      onChange={(e) => setCurrentPw(e.target.value)}
                      className="w-full rounded-lg border border-line px-3 py-2 text-sm"
                    />
                  </div>
                  <div>
                    <label className="block text-sm font-medium text-ink mb-1">New password (min 8 chars)</label>
                    <input
                      type="password"
                      required
                      minLength={8}
                      value={newPw}
                      onChange={(e) => setNewPw(e.target.value)}
                      className="w-full rounded-lg border border-line px-3 py-2 text-sm"
                    />
                  </div>
                  {pwMsg && (
                    <div
                      className={`rounded-lg border px-3 py-2 text-xs ${
                        pwMsg.type === "ok"
                          ? "border-allow/30 bg-allow/5 text-allow"
                          : "border-deny/30 bg-deny/5 text-deny"
                      }`}
                    >
                      {pwMsg.text}
                    </div>
                  )}
                  <button
                    type="submit"
                    className="rounded-lg bg-fjord hover:bg-fjord-dark text-white text-sm font-medium px-4 py-2 transition-colors cursor-pointer"
                  >
                    Update password
                  </button>
                </form>
              </section>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
