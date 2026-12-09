import React, { useEffect, useState } from "react";
import { KeyRound, Plus, ShieldOff, UserCheck, UserX } from "lucide-react";
import { AdminUser, api, ApiError, Group } from "../../lib/api";

export function UsersPage() {
  const [users, setUsers] = useState<AdminUser[]>([]);
  const [groups, setGroups] = useState<Group[]>([]);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const [email, setEmail] = useState("");
  const [username, setUsername] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [password, setPassword] = useState("");
  const [isSuperadmin, setIsSuperadmin] = useState(false);
  const [selectedGroupIds, setSelectedGroupIds] = useState<string[]>([]);

  async function load() {
    const [uList, gList] = await Promise.all([api.listUsers(), api.listGroups()]);
    setUsers(uList);
    setGroups(gList);
  }

  useEffect(() => {
    void load();
  }, []);

  function toggleGroup(gid: string) {
    setSelectedGroupIds((prev) =>
      prev.includes(gid) ? prev.filter((id) => id !== gid) : [...prev, gid],
    );
  }

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    setNotice("");
    try {
      await api.createUser({
        email,
        username,
        display_name: displayName,
        password,
        is_active: true,
        is_superadmin: isSuperadmin,
        group_ids: selectedGroupIds,
      });
      setEmail("");
      setUsername("");
      setDisplayName("");
      setPassword("");
      setIsSuperadmin(false);
      setSelectedGroupIds([]);
      setNotice("User created.");
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to create user");
    }
  }

  async function handleToggleActive(u: AdminUser) {
    setError("");
    setNotice("");
    try {
      await api.updateUser(u.id, { is_active: !u.is_active });
      setNotice(u.is_active ? `Deactivated ${u.username} and purged active sessions.` : `Activated ${u.username}.`);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Update failed");
    }
  }

  async function handleAssignGroups(u: AdminUser, gid: string) {
    const next = u.group_ids.includes(gid)
      ? u.group_ids.filter((id) => id !== gid)
      : [...u.group_ids, gid];
    await api.updateUser(u.id, { group_ids: next });
    await load();
  }

  async function handleRevokeAll(u: AdminUser) {
    await api.revokeUserSessions(u.id);
    setNotice(`All active sessions revoked for ${u.email}.`);
  }

  async function handleResetMFA(u: AdminUser) {
    setError("");
    setNotice("");
    try {
      await api.adminResetUserMFA(u.id);
      setNotice(`Reset MFA and revoked active sessions for ${u.email}.`);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "MFA reset failed");
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-ink">Users</h1>
        <p className="text-sm text-muted">Manage human identities, group memberships, MFA status, and instant offboarding.</p>
      </div>

      {error && <div className="rounded-lg border border-deny/30 bg-deny/5 px-4 py-2.5 text-sm text-deny">{error}</div>}
      {notice && <div className="rounded-lg border border-allow/30 bg-allow/5 px-4 py-2.5 text-sm text-allow">{notice}</div>}

      <form onSubmit={handleCreate} className="bg-surface border border-line rounded-xl p-5 space-y-4">
        <div className="flex items-center gap-2 font-medium text-sm text-ink">
          <Plus className="w-4 h-4 text-fjord" />
          <span>Create user</span>
        </div>
        <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3">
          <input
            type="email"
            required
            placeholder="Email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className="rounded-lg border border-line px-3 py-2 text-sm"
          />
          <input
            type="text"
            required
            placeholder="Username"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            className="rounded-lg border border-line px-3 py-2 text-sm"
          />
          <input
            type="text"
            placeholder="Display name"
            value={displayName}
            onChange={(e) => setDisplayName(e.target.value)}
            className="rounded-lg border border-line px-3 py-2 text-sm"
          />
          <input
            type="password"
            required
            minLength={8}
            placeholder="Password (min 8 chars)"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="rounded-lg border border-line px-3 py-2 text-sm"
          />
        </div>

        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex flex-wrap items-center gap-3">
            <label className="inline-flex items-center gap-2 text-xs font-medium text-ink cursor-pointer">
              <input
                type="checkbox"
                checked={isSuperadmin}
                onChange={(e) => setIsSuperadmin(e.target.checked)}
              />
              <span>Superadmin</span>
            </label>
            <span className="text-line">|</span>
            {groups.map((g) => (
              <label key={g.id} className="inline-flex items-center gap-1.5 text-xs text-muted cursor-pointer">
                <input
                  type="checkbox"
                  checked={selectedGroupIds.includes(g.id)}
                  onChange={() => toggleGroup(g.id)}
                />
                <span className="font-mono">{g.name}</span>
              </label>
            ))}
          </div>
          <button
            type="submit"
            className="rounded-lg bg-fjord hover:bg-fjord-dark text-white text-sm font-medium px-4 py-2 cursor-pointer"
          >
            Create user
          </button>
        </div>
      </form>

      <div className="bg-surface border border-line rounded-xl overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="bg-canvas border-b border-line text-xs text-muted">
            <tr>
              <th className="px-4 py-3 font-medium">Identity</th>
              <th className="px-4 py-3 font-medium">Groups</th>
              <th className="px-4 py-3 font-medium">Status &amp; MFA</th>
              <th className="px-4 py-3 font-medium text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-line">
            {users.map((u) => (
              <tr key={u.id}>
                <td className="px-4 py-3">
                  <div className="font-medium text-ink">
                    {u.display_name}{" "}
                    {u.is_superadmin && (
                      <span className="ml-1 rounded bg-fjord/10 text-fjord px-1.5 py-0.5 text-xs font-mono">
                        superadmin
                      </span>
                    )}
                  </div>
                  <div className="text-xs text-muted font-mono">
                    {u.username} · {u.email}
                  </div>
                </td>
                <td className="px-4 py-3">
                  <div className="flex flex-wrap gap-1.5">
                    {groups.map((g) => {
                      const active = u.group_ids.includes(g.id);
                      return (
                        <button
                          key={g.id}
                          type="button"
                          onClick={() => void handleAssignGroups(u, g.id)}
                          className={`rounded-full px-2.5 py-0.5 text-xs font-mono border cursor-pointer ${
                            active
                              ? "bg-fjord/10 text-fjord border-fjord/30"
                              : "bg-canvas text-muted border-line hover:text-ink"
                          }`}
                        >
                          {g.name}
                        </button>
                      );
                    })}
                  </div>
                </td>
                <td className="px-4 py-3 space-x-1.5 whitespace-nowrap">
                  <span
                    className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium ${
                      u.is_active ? "bg-allow/10 text-allow" : "bg-deny/10 text-deny"
                    }`}
                  >
                    {u.is_active ? "Active" : "Suspended"}
                  </span>
                  <span
                    className={`inline-flex items-center rounded-full px-2 py-0.5 text-xs font-mono ${
                      u.mfa_enabled ? "bg-fjord/10 text-fjord" : "bg-canvas text-muted border border-line"
                    }`}
                  >
                    {u.mfa_enabled ? "MFA On" : "MFA Off"}
                  </span>
                </td>
                <td className="px-4 py-3 text-right space-x-2 whitespace-nowrap">
                  {u.mfa_enabled && (
                    <button
                      type="button"
                      onClick={() => void handleResetMFA(u)}
                      className="inline-flex items-center gap-1 rounded-lg border border-warn/40 text-warn hover:bg-warn/5 px-2.5 py-1 text-xs cursor-pointer"
                    >
                      <ShieldOff className="w-3.5 h-3.5" />
                      <span>Reset MFA</span>
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => void handleRevokeAll(u)}
                    className="inline-flex items-center gap-1 rounded-lg border border-line px-2.5 py-1 text-xs text-muted hover:text-ink cursor-pointer"
                  >
                    <KeyRound className="w-3.5 h-3.5" />
                    <span>Revoke sessions</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleToggleActive(u)}
                    className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 text-xs cursor-pointer ${
                      u.is_active
                        ? "border-deny/30 text-deny hover:bg-deny/5"
                        : "border-allow/30 text-allow hover:bg-allow/5"
                    }`}
                  >
                    {u.is_active ? <UserX className="w-3.5 h-3.5" /> : <UserCheck className="w-3.5 h-3.5" />}
                    <span>{u.is_active ? "Suspend" : "Activate"}</span>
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
