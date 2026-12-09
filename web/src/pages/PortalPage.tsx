import React, { useEffect, useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import {
  ExternalLink,
  KeyRound,
  LogOut,
  Search,
  Settings2,
  ShieldCheck,
  Smartphone,
  Trash2,
} from "lucide-react";
import { api, ApiError, PortalApp, PortalSession } from "../lib/api";
import { useAuth } from "../lib/auth";

export function PortalPage() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  const [tab, setTab] = useState<"apps" | "security">("apps");
  const [apps, setApps] = useState<PortalApp[]>([]);
  const [sessions, setSessions] = useState<PortalSession[]>([]);
  const [loading, setLoading] = useState(true);
  const [query, setQuery] = useState("");
  const [selectedCategory, setSelectedCategory] = useState("All");

  const [currentPw, setCurrentPw] = useState("");
  const [newPw, setNewPw] = useState("");
  const [pwMsg, setPwMsg] = useState<{ type: "ok" | "err"; text: string } | null>(null);

  useEffect(() => {
    let active = true;
    async function load() {
      try {
        const [appList, sessList] = await Promise.all([
          api.listPortalApps(),
          api.listOwnSessions(),
        ]);
        if (!active) return;
        setApps(appList);
        setSessions(sessList);
      } finally {
        if (active) setLoading(false);
      }
    }
    void load();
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
                onClick={() => setTab("apps")}
                className={`px-3 py-1.5 rounded-lg text-sm font-medium transition-colors cursor-pointer ${
                  tab === "apps" ? "bg-fjord/10 text-fjord" : "text-muted hover:text-ink"
                }`}
              >
                Applications
              </button>
              <button
                type="button"
                onClick={() => setTab("security")}
                className={`px-3 py-1.5 rounded-lg text-sm font-medium transition-colors cursor-pointer ${
                  tab === "security" ? "bg-fjord/10 text-fjord" : "text-muted hover:text-ink"
                }`}
              >
                Sessions &amp; Password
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
                    <div className="mt-4 pt-3 border-t border-line flex items-center justify-between text-xs">
                      <span className="font-mono text-muted truncate">{app.host}</span>
                      <span className="text-allow font-medium shrink-0">Allowed</span>
                    </div>
                  </a>
                ))}
              </div>
            )}
          </div>
        ) : (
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
        )}
      </main>
    </div>
  );
}
