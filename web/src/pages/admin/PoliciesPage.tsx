import React, { useEffect, useState } from "react";
import { Plus, Trash2 } from "lucide-react";
import { AdminUser, api, ApiError, Group, Policy, ProtectedApp } from "../../lib/api";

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

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    try {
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
      });
      setName("");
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
          Default-Deny enforcement: explicit deny rules always override allow rules.
        </p>
      </div>

      {error && <div className="rounded-lg border border-deny/30 bg-deny/5 px-4 py-2.5 text-sm text-deny">{error}</div>}

      <form onSubmit={handleCreate} className="bg-surface border border-line rounded-xl p-5 space-y-3">
        <div className="flex items-center gap-2 text-sm font-medium text-ink">
          <Plus className="w-4 h-4 text-fjord" />
          <span>Add policy rule</span>
        </div>
        <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3">
          <input
            type="text"
            required
            placeholder="Rule name (e.g. sre-grafana-read)"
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
          <div className="flex gap-2">
            <input
              type="number"
              value={priority}
              onChange={(e) => setPriority(Number(e.target.value))}
              className="w-24 rounded-lg border border-line px-3 py-2 text-sm font-mono"
              title="Priority (lower evaluated first)"
            />
            <button
              type="submit"
              className="flex-1 rounded-lg bg-fjord hover:bg-fjord-dark text-white text-sm font-medium px-4 py-2 cursor-pointer"
            >
              Add policy
            </button>
          </div>
        </div>
      </form>

      <div className="bg-surface border border-line rounded-xl overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="bg-canvas border-b border-line text-xs text-muted">
            <tr>
              <th className="px-4 py-3 font-medium">Priority / Rule</th>
              <th className="px-4 py-3 font-medium">Target</th>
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
                <td className="px-4 py-3 font-mono text-xs">
                  <div className="text-ink">{resolveAppLabel(p.app_id)}</div>
                  <div className="text-muted">
                    {p.methods.join(",")} {p.path_pattern}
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
