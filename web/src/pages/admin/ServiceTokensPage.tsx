import React, { useEffect, useState } from "react";
import { Check, Copy, Plus, Terminal, Trash2 } from "lucide-react";
import { api, ApiError, ProtectedApp, ServiceToken } from "../../lib/api";

function defaultExpiryLocal(): string {
  const dt = new Date(Date.now() + 30 * 24 * 3600 * 1000);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${dt.getFullYear()}-${pad(dt.getMonth() + 1)}-${pad(dt.getDate())}T${pad(dt.getHours())}:${pad(dt.getMinutes())}`;
}

export function ServiceTokensPage() {
  const [tokens, setTokens] = useState<ServiceToken[]>([]);
  const [apps, setApps] = useState<ProtectedApp[]>([]);
  const [error, setError] = useState("");
  const [createdToken, setCreatedToken] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [selectedAppIds, setSelectedAppIds] = useState<string[]>([]);
  const [pathsText, setPathsText] = useState("/**");
  const [methodsText, setMethodsText] = useState("GET");
  const [cidrsText, setCidrsText] = useState("");
  const [expiresLocal, setExpiresLocal] = useState(defaultExpiryLocal);

  async function load() {
    const [tList, aList] = await Promise.all([api.listServiceTokens(), api.listApps()]);
    setTokens(tList);
    setApps(aList);
    if (selectedAppIds.length === 0 && aList.length > 0) {
      setSelectedAppIds([aList[0].id]);
    }
  }

  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  function toggleApp(id: string) {
    setSelectedAppIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  }

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    setCreatedToken(null);
    try {
      const res = await api.createServiceToken({
        name,
        description,
        allowed_app_ids: selectedAppIds,
        allowed_paths: pathsText
          .split(",")
          .map((p) => p.trim())
          .filter(Boolean),
        allowed_methods: methodsText
          .split(",")
          .map((m) => m.trim().toUpperCase())
          .filter(Boolean),
        allowed_cidrs: cidrsText
          .split(",")
          .map((c) => c.trim())
          .filter(Boolean),
        expires_at: new Date(expiresLocal).toISOString(),
      });
      setCreatedToken(res.raw_token);
      setName("");
      setDescription("");
      setCidrsText("");
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed creating service token");
    }
  }

  async function copyRaw() {
    if (!createdToken) return;
    await navigator.clipboard.writeText(createdToken);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  }

  function resolveApps(ids: string[]) {
    return ids.map((id) => apps.find((a) => a.id === id)?.slug ?? id).join(", ");
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-ink">Service Tokens</h1>
        <p className="text-sm text-muted">
          Scoped non-interactive API keys (<code>Authorization: Bearer asg_...</code> or <code>X-Asgard-Token</code>) for CI/CD runners and CLIs.
        </p>
      </div>

      {error && <div className="rounded-lg border border-deny/30 bg-deny/5 px-4 py-2.5 text-sm text-deny">{error}</div>}

      {createdToken && (
        <div className="rounded-xl border border-allow/40 bg-allow/5 p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-sm font-semibold text-ink">
              Token generated — copy now (shown only once)
            </div>
            <button
              type="button"
              onClick={() => void copyRaw()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-surface px-3 py-1.5 text-xs font-medium text-ink cursor-pointer"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-allow" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copied ? "Copied" : "Copy token"}</span>
            </button>
          </div>
          <div className="rounded-lg border border-line bg-surface p-3 font-mono text-xs text-ink break-all select-all">
            {createdToken}
          </div>
          <div className="text-xs font-mono text-muted">
            Example: curl -H &quot;Authorization: Bearer {createdToken}&quot; https://grafana.asgard.localhost/api/health
          </div>
        </div>
      )}

      <form onSubmit={handleCreate} className="bg-surface border border-line rounded-xl p-5 space-y-4">
        <div className="flex items-center gap-2 text-sm font-medium text-ink">
          <Plus className="w-4 h-4 text-fjord" />
          <span>Issue service token</span>
        </div>

        <div className="grid sm:grid-cols-3 gap-3">
          <input
            type="text"
            required
            placeholder="Token name (e.g. github-deploy)"
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="rounded-lg border border-line px-3 py-2 text-sm"
          />
          <input
            type="text"
            placeholder="Description"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            className="rounded-lg border border-line px-3 py-2 text-sm"
          />
          <input
            type="datetime-local"
            required
            value={expiresLocal}
            onChange={(e) => setExpiresLocal(e.target.value)}
            className="rounded-lg border border-line px-3 py-2 text-sm font-mono"
            title="Mandatory expiration timestamp"
          />
        </div>

        <div className="grid sm:grid-cols-3 gap-3">
          <input
            type="text"
            placeholder="Allowed paths (comma-sep, /**)"
            value={pathsText}
            onChange={(e) => setPathsText(e.target.value)}
            className="rounded-lg border border-line px-3 py-2 text-sm font-mono"
          />
          <input
            type="text"
            placeholder="Allowed methods (GET,POST)"
            value={methodsText}
            onChange={(e) => setMethodsText(e.target.value)}
            className="rounded-lg border border-line px-3 py-2 text-sm font-mono"
          />
          <input
            type="text"
            placeholder="Allowed CIDRs (optional)"
            value={cidrsText}
            onChange={(e) => setCidrsText(e.target.value)}
            className="rounded-lg border border-line px-3 py-2 text-sm font-mono"
          />
        </div>

        <div className="flex flex-wrap items-center justify-between gap-4 pt-2 border-t border-line">
          <div className="flex flex-wrap items-center gap-3">
            <span className="text-xs font-medium text-muted">Allowed apps:</span>
            {apps.map((a) => (
              <label key={a.id} className="inline-flex items-center gap-1.5 text-xs text-ink cursor-pointer">
                <input
                  type="checkbox"
                  checked={selectedAppIds.includes(a.id)}
                  onChange={() => toggleApp(a.id)}
                />
                <span className="font-mono">{a.slug}</span>
              </label>
            ))}
          </div>
          <button
            type="submit"
            disabled={selectedAppIds.length === 0}
            className="inline-flex items-center gap-2 rounded-lg bg-fjord hover:bg-fjord-dark disabled:opacity-50 text-white text-sm font-medium px-4 py-2 cursor-pointer"
          >
            <Terminal className="w-4 h-4" />
            <span>Generate token</span>
          </button>
        </div>
      </form>

      <div className="bg-surface border border-line rounded-xl overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="bg-canvas border-b border-line text-xs text-muted">
            <tr>
              <th className="px-4 py-3 font-medium">Token</th>
              <th className="px-4 py-3 font-medium">Scope</th>
              <th className="px-4 py-3 font-medium">Expires / Last Used</th>
              <th className="px-4 py-3 font-medium">Status</th>
              <th className="px-4 py-3 font-medium text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-line">
            {tokens.map((tok) => {
              const expired = new Date(tok.expires_at).getTime() <= Date.now();
              const active = !tok.revoked_at && !expired;
              return (
                <tr key={tok.id}>
                  <td className="px-4 py-3">
                    <div className="font-medium text-ink">{tok.name}</div>
                    <div className="font-mono text-xs text-muted">{tok.token_prefix}••••••••</div>
                  </td>
                  <td className="px-4 py-3 font-mono text-xs">
                    <div className="text-ink">apps: {resolveApps(tok.allowed_app_ids)}</div>
                    <div className="text-muted">
                      {tok.allowed_methods.join(",")} {tok.allowed_paths.join(", ")}
                    </div>
                    {tok.allowed_cidrs && tok.allowed_cidrs.length > 0 && (
                      <div className="text-muted">CIDR: {tok.allowed_cidrs.join(", ")}</div>
                    )}
                  </td>
                  <td className="px-4 py-3 text-xs text-muted">
                    <div>Exp: {new Date(tok.expires_at).toLocaleString()}</div>
                    <div>
                      Used: {tok.last_used_at ? new Date(tok.last_used_at).toLocaleString() : "Never"}
                    </div>
                  </td>
                  <td className="px-4 py-3">
                    <span
                      className={`inline-flex rounded-full px-2.5 py-0.5 text-xs font-medium ${
                        tok.revoked_at
                          ? "bg-deny/10 text-deny"
                          : expired
                            ? "bg-warn/10 text-warn"
                            : "bg-allow/10 text-allow"
                      }`}
                    >
                      {tok.revoked_at ? "Revoked" : expired ? "Expired" : "Active"}
                    </span>
                  </td>
                  <td className="px-4 py-3 text-right">
                    {active && (
                      <button
                        type="button"
                        onClick={() => void api.revokeServiceToken(tok.id).then(load)}
                        className="inline-flex items-center gap-1 rounded-lg border border-line px-2.5 py-1 text-xs text-muted hover:border-deny hover:text-deny cursor-pointer"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                        <span>Revoke</span>
                      </button>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
