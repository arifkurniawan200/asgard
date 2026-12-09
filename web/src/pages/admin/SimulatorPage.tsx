import React, { useEffect, useState } from "react";
import { CheckCircle2, FlaskConical, ShieldAlert, XCircle } from "lucide-react";
import { AdminUser, api, ApiError, ProtectedApp, SimulationResult } from "../../lib/api";

export function SimulatorPage() {
  const [users, setUsers] = useState<AdminUser[]>([]);
  const [apps, setApps] = useState<ProtectedApp[]>([]);

  const [userId, setUserId] = useState("");
  const [host, setHost] = useState("");
  const [path, setPath] = useState("/");
  const [method, setMethod] = useState("GET");
  const [clientIP, setClientIP] = useState("10.0.0.10");
  const [atTimeLocal, setAtTimeLocal] = useState("");
  const [mfaAgo, setMfaAgo] = useState("");
  const [result, setResult] = useState<SimulationResult | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    async function load() {
      const [uList, aList] = await Promise.all([api.listUsers(), api.listApps()]);
      setUsers(uList);
      setApps(aList);
      if (uList.length > 0) setUserId(uList[0].id);
      if (aList.length > 0) setHost(aList[0].host);
    }
    void load();
  }, []);

  async function handleSimulate(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    try {
      const parsedAgo = mfaAgo.trim() !== "" ? Number(mfaAgo) : undefined;
      const res = await api.simulatePolicy({
        user_id: userId,
        host,
        path,
        method,
        client_ip: clientIP.trim() || undefined,
        at_time: atTimeLocal ? new Date(atTimeLocal).toISOString() : undefined,
        mfa_verified_ago_seconds: parsedAgo !== undefined && !Number.isNaN(parsedAgo) ? parsedAgo : undefined,
      });
      setResult(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Simulation failed");
    }
  }

  const cardTheme =
    result?.decision === "allow"
      ? "border-allow/40 bg-allow/5"
      : result?.decision === "step_up_required"
        ? "border-warn/40 bg-warn/5"
        : "border-deny/40 bg-deny/5";

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-ink">Policy Simulator</h1>
        <p className="text-sm text-muted">
          Test context-aware RBAC rules (CIDR, Time Window, JIT Expiry, Step-Up MFA) before affecting production traffic.
        </p>
      </div>

      <form onSubmit={handleSimulate} className="bg-surface border border-line rounded-xl p-5 space-y-4">
        <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3">
          <div>
            <label className="block text-xs font-medium text-muted mb-1">User</label>
            <select
              value={userId}
              onChange={(e) => setUserId(e.target.value)}
              className="w-full rounded-lg border border-line px-3 py-2 text-sm bg-surface"
            >
              {users.map((u) => (
                <option key={u.id} value={u.id}>
                  {u.username} ({u.email})
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-xs font-medium text-muted mb-1">Host</label>
            <input
              type="text"
              required
              list="asgard-app-hosts"
              value={host}
              onChange={(e) => setHost(e.target.value)}
              placeholder="grafana.asgard.localhost"
              className="w-full rounded-lg border border-line px-3 py-2 text-sm font-mono"
            />
            <datalist id="asgard-app-hosts">
              {apps.map((a) => (
                <option key={a.id} value={a.host} />
              ))}
            </datalist>
          </div>
          <div>
            <label className="block text-xs font-medium text-muted mb-1">Method</label>
            <select
              value={method}
              onChange={(e) => setMethod(e.target.value)}
              className="w-full rounded-lg border border-line px-3 py-2 text-sm font-mono bg-surface"
            >
              {["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"].map((m) => (
                <option key={m} value={m}>
                  {m}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-xs font-medium text-muted mb-1">Path</label>
            <input
              type="text"
              value={path}
              onChange={(e) => setPath(e.target.value)}
              placeholder="/api/admin/users"
              className="w-full rounded-lg border border-line px-3 py-2 text-sm font-mono"
            />
          </div>
        </div>

        <div className="grid sm:grid-cols-3 gap-3 pt-2 border-t border-line">
          <div>
            <label className="block text-xs font-medium text-muted mb-1">Client IP</label>
            <input
              type="text"
              value={clientIP}
              onChange={(e) => setClientIP(e.target.value)}
              placeholder="10.0.0.10"
              className="w-full rounded-lg border border-line px-3 py-2 text-sm font-mono"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-muted mb-1">Evaluation Time (blank = now)</label>
            <input
              type="datetime-local"
              value={atTimeLocal}
              onChange={(e) => setAtTimeLocal(e.target.value)}
              className="w-full rounded-lg border border-line px-3 py-2 text-sm font-mono"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-muted mb-1">MFA Verified Ago (seconds, blank=none)</label>
            <input
              type="number"
              min={0}
              value={mfaAgo}
              onChange={(e) => setMfaAgo(e.target.value)}
              placeholder="e.g. 60 or 1800"
              className="w-full rounded-lg border border-line px-3 py-2 text-sm font-mono"
            />
          </div>
        </div>

        <div className="flex justify-end">
          <button
            type="submit"
            className="inline-flex items-center gap-2 rounded-lg bg-fjord hover:bg-fjord-dark text-white text-sm font-medium px-4 py-2 cursor-pointer"
          >
            <FlaskConical className="w-4 h-4" />
            <span>Run simulation</span>
          </button>
        </div>
      </form>

      {error && <div className="rounded-lg border border-deny/30 bg-deny/5 px-4 py-2.5 text-sm text-deny">{error}</div>}

      {result && (
        <div className={`rounded-xl border p-6 ${cardTheme}`}>
          <div className="flex items-center gap-3">
            {result.decision === "allow" ? (
              <CheckCircle2 className="w-6 h-6 text-allow" />
            ) : result.decision === "step_up_required" ? (
              <ShieldAlert className="w-6 h-6 text-warn" />
            ) : (
              <XCircle className="w-6 h-6 text-deny" />
            )}
            <div>
              <div className="text-lg font-semibold uppercase tracking-wide text-ink">
                {result.decision}
              </div>
              <div className="text-xs font-mono text-muted">
                {result.method} https://{result.host}
                {result.path}
                {result.client_ip ? ` · IP ${result.client_ip}` : ""} · reason: {result.reason}
                {result.required_mfa_max_age_seconds
                  ? ` · max MFA age: ${result.required_mfa_max_age_seconds}s`
                  : ""}
              </div>
            </div>
          </div>

          {result.matched_policy && (
            <div className="mt-4 rounded-lg border border-line bg-surface p-4 text-xs font-mono space-y-1">
              <div className="font-sans font-medium text-ink text-sm">
                Matched policy: {result.matched_policy.name}
              </div>
              <div className="text-muted">
                Effect: {result.matched_policy.effect.toUpperCase()} · Priority #{result.matched_policy.priority} ·
                Pattern: {result.matched_policy.path_pattern} · Methods: {result.matched_policy.methods.join(",")}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
