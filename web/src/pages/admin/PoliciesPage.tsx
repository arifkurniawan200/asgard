import React, { useEffect, useState } from "react";
import { Plus, Trash2 } from "lucide-react";
import { AdminUser, api, ApiError, Group, Policy, ProtectedApp, TimeWindow } from "../../lib/api";

const WEEKDAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

export function PoliciesPage() {
  const [policies, setPolicies] = useState<Policy[]>([]);
  const [apps, setApps] = useState<ProtectedApp[]>([]);
  const [groups, setGroups] = useState<Group[]>([]);
  const [users, setUsers] = useState<AdminUser[]>([]);
  const [error, setError] = useState("");

  const [name, setName] = useState("");
  const [appId, setAppId] = useState("");
  const [subjectType, setSubjectType] = useState<"group" | "user">("group");
  const [subjectId, setSubjectId] = useState("");
  const [pathPattern, setPathPattern] = useState("/**");
  const [methodsText, setMethodsText] = useState("*");
  const [effect, setEffect] = useState<"allow" | "deny">("allow");
  const [priority, setPriority] = useState(100);

  // Phase 2 context-aware & Step-Up fields
  const [cidrsText, setCidrsText] = useState("");
  const [stepUpSeconds, setStepUpSeconds] = useState(0);
  const [expiresAtLocal, setExpiresAtLocal] = useState("");
  const [useTimeWindow, setUseTimeWindow] = useState(false);
  const [twDays, setTwDays] = useState<string[]>(["Mon", "Tue", "Wed", "Thu", "Fri"]);
  const [twStart, setTwStart] = useState("09:00");
  const [twEnd, setTwEnd] = useState("18:00");
  const [twZone, setTwZone] = useState("Asia/Jakarta");

  async function load() {
    const [pList, aList, gList, uList] = await Promise.all([
      api.listPolicies(),
      api.listApps(),
      api.listGroups(),
      api.listUsers(),
    ]);
    setPolicies(pList);
    setApps(aList);
    setGroups(gList);
    setUsers(uList);
    if (!subjectId && gList.length > 0) {
      setSubjectId(gList[0].id);
    }
  }

  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  function toggleDay(day: string) {
    setTwDays((prev) => (prev.includes(day) ? prev.filter((d) => d !== day) : [...prev, day]));
  }

  function applyJITPreset(hours: number) {
    const dt = new Date(Date.now() + hours * 3600 * 1000);
    const pad = (n: number) => String(n).padStart(2, "0");
    setExpiresAtLocal(
      `${dt.getFullYear()}-${pad(dt.getMonth() + 1)}-${pad(dt.getDate())}T${pad(dt.getHours())}:${pad(dt.getMinutes())}`,
    );
  }

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    try {
      const allowed_cidrs = cidrsText
        .split(",")
        .map((c) => c.trim())
        .filter(Boolean);
      const time_window: TimeWindow | null = useTimeWindow
        ? { days: twDays, start: twStart, end: twEnd, timezone: twZone || "UTC" }
        : null;
      const expires_at = expiresAtLocal ? new Date(expiresAtLocal).toISOString() : null;

      await api.createPolicy({
        name,
        app_id: appId ? appId : null,
        subject_type: subjectType,
        subject_id: subjectId,
        path_pattern: pathPattern || "/**",
        methods: methodsText
          .split(",")
          .map((m) => m.trim().toUpperCase())
          .filter(Boolean),
        effect,
        priority: Number(priority) || 100,
        is_enabled: true,
        allowed_cidrs: allowed_cidrs.length ? allowed_cidrs : undefined,
        time_window,
        expires_at,
        require_recent_mfa_seconds: Number(stepUpSeconds) || 0,
      });
      setName("");
      setCidrsText("");
      setStepUpSeconds(0);
      setExpiresAtLocal("");
      setUseTimeWindow(false);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to create policy");
    }
  }

  function resolveAppLabel(id?: string | null) {
    if (!id) return "All apps (*)";
    const app = apps.find((a) => a.id === id);
    return app ? app.host : id;
  }

  function resolveSubjectLabel(p: Policy) {
    if (p.subject_type === "group") {
      const g = groups.find((item) => item.id === p.subject_id);
      return `group:${g ? g.name : p.subject_id}`;
    }
    const u = users.find((item) => item.id === p.subject_id);
    return `user:${u ? u.username : p.subject_id}`;
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-ink">Access Policies</h1>
        <p className="text-sm text-muted">
          Context-Aware Default-Deny RBAC: explicit deny always wins; optional CIDR, Time Window, JIT Expiry, and Step-Up MFA.
        </p>
      </div>

      {error && <div className="rounded-lg border border-deny/30 bg-deny/5 px-4 py-2.5 text-sm text-deny">{error}</div>}

      <form onSubmit={handleCreate} className="bg-surface border border-line rounded-xl p-5 space-y-4">
        <div className="flex items-center gap-2 text-sm font-medium text-ink">
          <Plus className="w-4 h-4 text-fjord" />
          <span>Add policy rule</span>
        </div>

        <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3">
          <input
            type="text"
            required
            placeholder="Rule name (e.g. sre-adminer-jit)"
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="rounded-lg border border-line px-3 py-2 text-sm"
          />
          <select
            value={appId}
            onChange={(e) => setAppId(e.target.value)}
            className="rounded-lg border border-line px-3 py-2 text-sm bg-surface"
          >
            <option value="">All Protected Apps</option>
            {apps.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name} ({a.host})
              </option>
            ))}
          </select>
          <select
            value={subjectType}
            onChange={(e) => {
              const nextType = e.target.value as "group" | "user";
              setSubjectType(nextType);
              setSubjectId(nextType === "group" ? (groups[0]?.id ?? "") : (users[0]?.id ?? ""));
            }}
            className="rounded-lg border border-line px-3 py-2 text-sm bg-surface"
          >
            <option value="group">Subject: Group</option>
            <option value="user">Subject: User</option>
          </select>
          <select
            value={subjectId}
            onChange={(e) => setSubjectId(e.target.value)}
            className="rounded-lg border border-line px-3 py-2 text-sm bg-surface font-mono"
          >
            {subjectType === "group"
              ? groups.map((g) => (
                  <option key={g.id} value={g.id}>
                    {g.name}
                  </option>
                ))
              : users.map((u) => (
                  <option key={u.id} value={u.id}>
                    {u.username} ({u.email})
                  </option>
                ))}
          </select>
        </div>

        <div className="grid sm:grid-cols-4 gap-3">
          <input
            type="text"
            placeholder="Path pattern (/**, /api/*)"
            value={pathPattern}
            onChange={(e) => setPathPattern(e.target.value)}
            className="rounded-lg border border-line px-3 py-2 text-sm font-mono"
          />
          <input
            type="text"
            placeholder="Methods (* or GET,POST)"
            value={methodsText}
            onChange={(e) => setMethodsText(e.target.value)}
            className="rounded-lg border border-line px-3 py-2 text-sm font-mono"
          />
          <select
            value={effect}
            onChange={(e) => setEffect(e.target.value as "allow" | "deny")}
            className="rounded-lg border border-line px-3 py-2 text-sm bg-surface"
          >
            <option value="allow">Effect: ALLOW</option>
            <option value="deny">Effect: DENY</option>
          </select>
          <input
            type="number"
            value={priority}
            onChange={(e) => setPriority(Number(e.target.value))}
            className="rounded-lg border border-line px-3 py-2 text-sm font-mono"
            placeholder="Priority (100)"
            title="Priority (lower evaluated first)"
          />
        </div>

        <div className="pt-3 border-t border-line grid sm:grid-cols-2 lg:grid-cols-3 gap-3">
          <div>
            <label className="block text-xs font-medium text-muted mb-1">Allowed CIDRs (optional)</label>
            <input
              type="text"
              placeholder="10.0.0.0/8, 192.168.1.0/24"
              value={cidrsText}
              onChange={(e) => setCidrsText(e.target.value)}
              className="w-full rounded-lg border border-line px-3 py-2 text-sm font-mono"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-muted mb-1">Step-Up MFA Max Age (seconds, 0=off)</label>
            <input
              type="number"
              min={0}
              value={stepUpSeconds}
              onChange={(e) => setStepUpSeconds(Number(e.target.value))}
              placeholder="e.g. 900 (15m)"
              className="w-full rounded-lg border border-line px-3 py-2 text-sm font-mono"
            />
          </div>
          <div>
            <div className="flex items-center justify-between mb-1">
              <label className="text-xs font-medium text-muted">JIT Expiration (optional)</label>
              <div className="flex gap-1">
                {[1, 4, 24].map((h) => (
                  <button
                    key={h}
                    type="button"
                    onClick={() => applyJITPreset(h)}
                    className="rounded border border-line px-1.5 py-0.5 text-[11px] font-mono text-muted hover:text-ink cursor-pointer"
                  >
                    +{h}h
                  </button>
                ))}
              </div>
            </div>
            <input
              type="datetime-local"
              value={expiresAtLocal}
              onChange={(e) => setExpiresAtLocal(e.target.value)}
              className="w-full rounded-lg border border-line px-3 py-2 text-sm font-mono"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="space-y-2">
            <label className="inline-flex items-center gap-2 text-xs font-medium text-ink cursor-pointer">
              <input
                type="checkbox"
                checked={useTimeWindow}
                onChange={(e) => setUseTimeWindow(e.target.checked)}
              />
              <span>Restrict to Time Window</span>
            </label>
            {useTimeWindow && (
              <div className="flex flex-wrap items-center gap-2 pt-1">
                <div className="flex flex-wrap gap-1">
                  {WEEKDAYS.map((d) => (
                    <button
                      key={d}
                      type="button"
                      onClick={() => toggleDay(d)}
                      className={`rounded px-2 py-1 text-xs font-mono border cursor-pointer ${
                        twDays.includes(d)
                          ? "bg-fjord text-white border-fjord"
                          : "bg-canvas text-muted border-line"
                      }`}
                    >
                      {d}
                    </button>
                  ))}
                </div>
                <input
                  type="text"
                  value={twStart}
                  onChange={(e) => setTwStart(e.target.value)}
                  className="w-20 rounded border border-line px-2 py-1 text-xs font-mono"
                  placeholder="09:00"
                />
                <span className="text-xs text-muted">-</span>
                <input
                  type="text"
                  value={twEnd}
                  onChange={(e) => setTwEnd(e.target.value)}
                  className="w-20 rounded border border-line px-2 py-1 text-xs font-mono"
                  placeholder="18:00"
                />
                <input
                  type="text"
                  value={twZone}
                  onChange={(e) => setTwZone(e.target.value)}
                  className="w-36 rounded border border-line px-2 py-1 text-xs font-mono"
                  placeholder="Asia/Jakarta"
                />
              </div>
            )}
          </div>

          <button
            type="submit"
            className="rounded-lg bg-fjord hover:bg-fjord-dark text-white text-sm font-medium px-5 py-2 cursor-pointer"
          >
            Add policy
          </button>
        </div>
      </form>

      <div className="bg-surface border border-line rounded-xl overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="bg-canvas border-b border-line text-xs text-muted">
            <tr>
              <th className="px-4 py-3 font-medium">Priority / Rule</th>
              <th className="px-4 py-3 font-medium">Target &amp; Constraints</th>
              <th className="px-4 py-3 font-medium">Subject</th>
              <th className="px-4 py-3 font-medium">Effect</th>
              <th className="px-4 py-3 font-medium text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-line">
            {policies.map((p) => (
              <tr key={p.id}>
                <td className="px-4 py-3">
                  <div className="font-medium text-ink">
                    <span className="font-mono text-xs text-muted mr-2">#{p.priority}</span>
                    {p.name}
                  </div>
                </td>
                <td className="px-4 py-3 font-mono text-xs space-y-1">
                  <div className="text-ink">{resolveAppLabel(p.app_id)}</div>
                  <div className="text-muted">
                    {p.methods.join(",")} {p.path_pattern}
                  </div>
                  <div className="flex flex-wrap gap-1">
                    {p.allowed_cidrs && p.allowed_cidrs.length > 0 && (
                      <span className="rounded bg-canvas border border-line px-1.5 py-0.5 text-[11px] text-ink">
                        CIDR: {p.allowed_cidrs.join(", ")}
                      </span>
                    )}
                    {p.time_window && (
                      <span className="rounded bg-canvas border border-line px-1.5 py-0.5 text-[11px] text-ink">
                        {p.time_window.days.join("/")} {p.time_window.start}-{p.time_window.end} ({p.time_window.timezone})
                      </span>
                    )}
                    {p.expires_at && (
                      <span className="rounded bg-warn/10 text-warn px-1.5 py-0.5 text-[11px]">
                        JIT exp: {new Date(p.expires_at).toLocaleString()}
                      </span>
                    )}
                    {p.require_recent_mfa_seconds && p.require_recent_mfa_seconds > 0 ? (
                      <span className="rounded bg-fjord/10 text-fjord px-1.5 py-0.5 text-[11px]">
                        Step-Up MFA &le; {p.require_recent_mfa_seconds}s
                      </span>
                    ) : null}
                  </div>
                </td>
                <td className="px-4 py-3 font-mono text-xs text-ink">{resolveSubjectLabel(p)}</td>
                <td className="px-4 py-3">
                  <span
                    className={`rounded-full px-2.5 py-0.5 text-xs font-medium uppercase ${
                      p.effect === "allow" ? "bg-allow/10 text-allow" : "bg-deny/10 text-deny"
                    }`}
                  >
                    {p.effect}
                  </span>
                </td>
                <td className="px-4 py-3 text-right">
                  <button
                    type="button"
                    onClick={() => void api.deletePolicy(p.id).then(load)}
                    className="inline-flex items-center gap-1 rounded-lg border border-line px-2.5 py-1 text-xs text-muted hover:border-deny hover:text-deny cursor-pointer"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
