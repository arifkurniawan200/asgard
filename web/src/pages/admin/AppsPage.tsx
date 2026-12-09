import React, { useEffect, useState } from "react";
import { ImagePlus, Plus, Trash2 } from "lucide-react";
import { api, ApiError, ProtectedApp } from "../../lib/api";

export function AppsPage() {
  const [apps, setApps] = useState<ProtectedApp[]>([]);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const [slug, setSlug] = useState("");
  const [name, setName] = useState("");
  const [host, setHost] = useState("");
  const [category, setCategory] = useState("Monitoring");
  const [description, setDescription] = useState("");
  const [bypassPaths, setBypassPaths] = useState("");

  async function load() {
    setApps(await api.listApps());
  }

  useEffect(() => {
    void load();
  }, []);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    setNotice("");
    try {
      await api.createApp({
        slug,
        name,
        host,
        category,
        description,
        bypass_paths: bypassPaths
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean),
        is_enabled: true,
      });
      setSlug("");
      setName("");
      setHost("");
      setDescription("");
      setBypassPaths("");
      setNotice("Protected App registered.");
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to create app");
    }
  }

  async function handleToggle(app: ProtectedApp) {
    await api.updateApp(app.id, {
      slug: app.slug,
      name: app.name,
      host: app.host,
      description: app.description,
      category: app.category,
      bypass_paths: app.bypass_paths ?? [],
      is_enabled: !app.is_enabled,
    });
    await load();
  }

  async function handleIconUpload(appId: string, file: File | undefined) {
    if (!file) return;
    setError("");
    setNotice("");
    try {
      await api.uploadAppIcon(appId, file);
      setNotice("Icon uploaded to S3 object storage.");
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Icon upload failed");
    }
  }

  async function handleIconDelete(appId: string) {
    await api.deleteAppIcon(appId);
    setNotice("Icon removed from S3.");
    await load();
  }

  async function handleDelete(id: string) {
    await api.deleteApp(id);
    await load();
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-ink">Protected Apps</h1>
        <p className="text-sm text-muted">Register internal tool hostnames protected by Traefik ForwardAuth and upload S3 icons (PNG/WebP/JPG/ICO).</p>
      </div>

      {error && <div className="rounded-lg border border-deny/30 bg-deny/5 px-4 py-2.5 text-sm text-deny">{error}</div>}
      {notice && <div className="rounded-lg border border-allow/30 bg-allow/5 px-4 py-2.5 text-sm text-allow">{notice}</div>}

      <form onSubmit={handleCreate} className="bg-surface border border-line rounded-xl p-5 space-y-3">
        <div className="flex items-center gap-2 text-sm font-medium text-ink">
          <Plus className="w-4 h-4 text-fjord" />
          <span>Register Protected App</span>
        </div>
        <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3">
          <input
            type="text"
            required
            placeholder="Slug (e.g. grafana)"
            value={slug}
            onChange={(e) => setSlug(e.target.value)}
            className="rounded-lg border border-line px-3 py-2 text-sm font-mono"
          />
          <input
            type="text"
            required
            placeholder="Display Name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="rounded-lg border border-line px-3 py-2 text-sm"
          />
          <input
            type="text"
            required
            placeholder="Host (grafana.asgard.localhost)"
            value={host}
            onChange={(e) => setHost(e.target.value)}
            className="rounded-lg border border-line px-3 py-2 text-sm font-mono"
          />
          <input
            type="text"
            placeholder="Category (Monitoring, Infra...)"
            value={category}
            onChange={(e) => setCategory(e.target.value)}
            className="rounded-lg border border-line px-3 py-2 text-sm"
          />
        </div>
        <div className="grid sm:grid-cols-2 gap-3">
          <input
            type="text"
            placeholder="Description"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            className="rounded-lg border border-line px-3 py-2 text-sm"
          />
          <input
            type="text"
            placeholder="Bypass paths comma-separated (e.g. /api/health,/ping)"
            value={bypassPaths}
            onChange={(e) => setBypassPaths(e.target.value)}
            className="rounded-lg border border-line px-3 py-2 text-sm font-mono"
          />
        </div>
        <div className="flex justify-end">
          <button
            type="submit"
            className="rounded-lg bg-fjord hover:bg-fjord-dark text-white text-sm font-medium px-4 py-2 cursor-pointer"
          >
            Register app
          </button>
        </div>
      </form>

      <div className="bg-surface border border-line rounded-xl divide-y divide-line">
        {apps.map((app) => (
          <div key={app.id} className="p-4 flex flex-col md:flex-row md:items-center justify-between gap-4">
            <div className="flex items-center gap-3.5 min-w-0">
              {app.icon_key ? (
                <img
                  src={`/api/portal/apps/${app.id}/icon?v=${encodeURIComponent(app.icon_key)}`}
                  alt={app.name}
                  className="w-10 h-10 rounded-lg border border-line object-cover shrink-0"
                />
              ) : (
                <div className="w-10 h-10 rounded-lg bg-fjord/10 text-fjord font-semibold flex items-center justify-center shrink-0">
                  {app.name.slice(0, 2).toUpperCase()}
                </div>
              )}
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <span className="font-medium text-ink">{app.name}</span>
                  <span className="text-xs text-muted">({app.category})</span>
                  <span
                    className={`rounded-full px-2 py-0.5 text-xs ${
                      app.is_enabled ? "bg-allow/10 text-allow" : "bg-deny/10 text-deny"
                    }`}
                  >
                    {app.is_enabled ? "Enabled" : "Disabled"}
                  </span>
                </div>
                <div className="text-xs font-mono text-muted truncate">{app.host}</div>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <label className="inline-flex items-center gap-1 rounded-lg border border-line hover:bg-canvas px-2.5 py-1.5 text-xs text-ink cursor-pointer">
                <ImagePlus className="w-3.5 h-3.5 text-fjord" />
                <span>Upload icon</span>
                <input
                  type="file"
                  accept="image/png,image/jpeg,image/webp,image/x-icon"
                  className="hidden"
                  onChange={(e) => void handleIconUpload(app.id, e.target.files?.[0])}
                />
              </label>
              {app.icon_key && (
                <button
                  type="button"
                  onClick={() => void handleIconDelete(app.id)}
                  className="rounded-lg border border-line px-2.5 py-1.5 text-xs text-muted hover:text-deny cursor-pointer"
                >
                  Clear icon
                </button>
              )}
              <button
                type="button"
                onClick={() => void handleToggle(app)}
                className="rounded-lg border border-line px-2.5 py-1.5 text-xs text-ink hover:bg-canvas cursor-pointer"
              >
                {app.is_enabled ? "Disable" : "Enable"}
              </button>
              <button
                type="button"
                onClick={() => void handleDelete(app.id)}
                className="inline-flex items-center gap-1 rounded-lg border border-line px-2.5 py-1.5 text-xs text-muted hover:border-deny hover:text-deny cursor-pointer"
              >
                <Trash2 className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
