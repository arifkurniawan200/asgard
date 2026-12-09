import React, { useEffect, useState } from "react";
import { Plus, Trash2 } from "lucide-react";
import { api, ApiError, Group } from "../../lib/api";

export function GroupsPage() {
  const [groups, setGroups] = useState<Group[]>([]);
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [error, setError] = useState("");

  async function load() {
    setGroups(await api.listGroups());
  }

  useEffect(() => {
    void load();
  }, []);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    try {
      await api.createGroup({ name, description });
      setName("");
      setDescription("");
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to create group");
    }
  }

  async function handleDelete(id: string) {
    setError("");
    try {
      await api.deleteGroup(id);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to delete group");
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-ink">Groups</h1>
        <p className="text-sm text-muted">Define team or operational role groups targeted by RBAC policies.</p>
      </div>

      {error && <div className="rounded-lg border border-deny/30 bg-deny/5 px-4 py-2.5 text-sm text-deny">{error}</div>}

      <form onSubmit={handleCreate} className="bg-surface border border-line rounded-xl p-5 flex flex-col sm:flex-row gap-3">
        <input
          type="text"
          required
          placeholder="Group slug (e.g. sre, dba, qa)"
          value={name}
          onChange={(e) => setName(e.target.value)}
          className="sm:w-56 rounded-lg border border-line px-3 py-2 text-sm font-mono"
        />
        <input
          type="text"
          placeholder="Description"
          value={description}
          onChange={(e) => setDescription(e.target.value)}
          className="flex-1 rounded-lg border border-line px-3 py-2 text-sm"
        />
        <button
          type="submit"
          className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-fjord hover:bg-fjord-dark text-white text-sm font-medium px-4 py-2 cursor-pointer"
        >
          <Plus className="w-4 h-4" />
          <span>Add group</span>
        </button>
      </form>

      <div className="bg-surface border border-line rounded-xl divide-y divide-line">
        {groups.map((g) => (
          <div key={g.id} className="px-5 py-3.5 flex items-center justify-between gap-4">
            <div>
              <div className="font-mono text-sm font-medium text-ink">{g.name}</div>
              <div className="text-xs text-muted">{g.description || "No description"}</div>
            </div>
            <button
              type="button"
              onClick={() => void handleDelete(g.id)}
              className="inline-flex items-center gap-1 rounded-lg border border-line hover:border-deny hover:text-deny px-2.5 py-1 text-xs text-muted cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>Delete</span>
            </button>
          </div>
        ))}
      </div>
    </div>
  );
}
