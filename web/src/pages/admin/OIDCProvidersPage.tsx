import React, { useEffect, useState } from "react";
import { Globe, Pencil, Plus, Trash2 } from "lucide-react";
import { api, ApiError, OIDCProvider } from "../../lib/api";

function mappingToText(m: Record<string, string>): string {
  return Object.entries(m ?? {})
    .map(([k, v]) => `${k}=${v}`)
    .join("\n");
}

function parseMappingText(raw: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of raw.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const eq = trimmed.indexOf("=");
    if (eq <= 0) continue;
    const k = trimmed.slice(0, eq).trim();
    const v = trimmed.slice(eq + 1).trim();
    if (k && v) out[k] = v;
  }
  return out;
}

export function OIDCProvidersPage() {
  const [providers, setProviders] = useState<OIDCProvider[]>([]);
  const [error, setError] = useState("");
  const [editingId, setEditingId] = useState<string | null>(null);

  const [slug, setSlug] = useState("");
  const [name, setName] = useState("");
  const [issuerUrl, setIssuerUrl] = useState("");
  const [clientId, setClientId] = useState("");
  const [clientSecret, setClientSecret] = useState("");
  const [scopesText, setScopesText] = useState("openid, profile, email, groups");
  const [groupClaim, setGroupClaim] = useState("groups");
  const [mappingText, setMappingText] = useState("platform-admins=admins\nplatform-sre=sre");
  const [autoProvision, setAutoProvision] = useState(true);
  const [isEnabled, setIsEnabled] = useState(true);

  async function load() {
    setProviders(await api.listOIDCProviders());
  }

  useEffect(() => {
    void load();
  }, []);

  function resetForm() {
    setEditingId(null);
    setSlug("");
    setName("");
    setIssuerUrl("");
    setClientId("");
    setClientSecret("");
    setScopesText("openid, profile, email, groups");
    setGroupClaim("groups");
    setMappingText("");
    setAutoProvision(true);
    setIsEnabled(true);
  }

  function startEdit(p: OIDCProvider) {
    setEditingId(p.id);
    setSlug(p.slug);
    setName(p.name);
    setIssuerUrl(p.issuer_url);
    setClientId(p.client_id);
    setClientSecret("");
    setScopesText((p.scopes ?? []).join(", "));
    setGroupClaim(p.group_claim || "groups");
    setMappingText(mappingToText(p.group_mapping));
    setAutoProvision(p.auto_provision);
    setIsEnabled(p.is_enabled);
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    const payload = {
      slug,
      name,
      issuer_url: issuerUrl,
      client_id: clientId,
      client_secret: clientSecret || undefined,
      scopes: scopesText
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean),
      group_claim: groupClaim || "groups",
      group_mapping: parseMappingText(mappingText),
      auto_provision: autoProvision,
      is_enabled: isEnabled,
    };
    try {
      if (editingId) {
        await api.updateOIDCProvider(editingId, payload);
      } else {
        await api.createOIDCProvider(payload);
      }
      resetForm();
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed saving OIDC provider");
    }
  }

  const callbackPreview = `${window.location.origin}/api/auth/oidc/${slug.trim().toLowerCase() || "<slug>"}/callback`;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-ink">Upstream OIDC Providers</h1>
        <p className="text-sm text-muted">
          Configure external Identity Providers using Authorization Code + PKCE (S256), strict nonce/JWKS verification, and group mapping.
        </p>
      </div>

      {error && <div className="rounded-lg border border-deny/30 bg-deny/5 px-4 py-2.5 text-sm text-deny">{error}</div>}

      <form onSubmit={handleSubmit} className="bg-surface border border-line rounded-xl p-5 space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2 text-sm font-medium text-ink">
            <Plus className="w-4 h-4 text-fjord" />
            <span>{editingId ? "Edit OIDC provider" : "Add OIDC provider"}</span>
          </div>
          {editingId && (
            <button type="button" onClick={resetForm} className="text-xs text-muted hover:text-ink cursor-pointer">
              Cancel edit
            </button>
          )}
        </div>

        <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3">
          <input
            type="text"
            required
            placeholder="Slug (e.g. google, okta)"
            value={slug}
            onChange={(e) => setSlug(e.target.value)}
            className="rounded-lg border border-line px-3 py-2 text-sm font-mono"
          />
          <input
            type="text"
            required
            placeholder="Display name (e.g. Google Workspace)"
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="rounded-lg border border-line px-3 py-2 text-sm"
          />
          <input
            type="url"
            required
            placeholder="Issuer URL (https://accounts.google.com)"
            value={issuerUrl}
            onChange={(e) => setIssuerUrl(e.target.value)}
            className="rounded-lg border border-line px-3 py-2 text-sm font-mono sm:col-span-2"
          />
        </div>

        <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3">
          <input
            type="text"
            required
            placeholder="Client ID"
            value={clientId}
            onChange={(e) => setClientId(e.target.value)}
            className="rounded-lg border border-line px-3 py-2 text-sm font-mono"
          />
          <input
            type="password"
            placeholder={editingId ? "Client Secret (leave empty to keep)" : "Client Secret"}
            value={clientSecret}
            onChange={(e) => setClientSecret(e.target.value)}
            className="rounded-lg border border-line px-3 py-2 text-sm font-mono"
          />
          <input
            type="text"
            placeholder="Scopes (openid, profile, email)"
            value={scopesText}
            onChange={(e) => setScopesText(e.target.value)}
            className="rounded-lg border border-line px-3 py-2 text-sm font-mono"
          />
          <input
            type="text"
            placeholder="Group claim key (groups)"
            value={groupClaim}
            onChange={(e) => setGroupClaim(e.target.value)}
            className="rounded-lg border border-line px-3 py-2 text-sm font-mono"
          />
        </div>

        <div className="grid lg:grid-cols-2 gap-4 items-start">
          <div>
            <label className="block text-xs font-medium text-muted mb-1">
              Group Claim Mapping (one per line: <code>external_claim=asgard_group</code>)
            </label>
            <textarea
              rows={3}
              value={mappingText}
              onChange={(e) => setMappingText(e.target.value)}
              placeholder={"org-sre=sre\norg-qa=qa"}
              className="w-full rounded-lg border border-line px-3 py-2 text-xs font-mono"
            />
          </div>
          <div className="rounded-lg border border-line bg-canvas p-3.5 text-xs space-y-1">
            <div className="font-medium text-ink">Redirect / Callback URI</div>
            <div className="font-mono text-fjord break-all select-all">{callbackPreview}</div>
            <p className="text-muted">Register this exact callback URL in your upstream identity provider.</p>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-5">
            <label className="inline-flex items-center gap-2 text-xs font-medium text-ink cursor-pointer">
              <input
                type="checkbox"
                checked={autoProvision}
                onChange={(e) => setAutoProvision(e.target.checked)}
              />
              <span>Auto-provision JIT users (verified email)</span>
            </label>
            <label className="inline-flex items-center gap-2 text-xs font-medium text-ink cursor-pointer">
              <input
                type="checkbox"
                checked={isEnabled}
                onChange={(e) => setIsEnabled(e.target.checked)}
              />
              <span>Enabled</span>
            </label>
          </div>
          <button
            type="submit"
            className="inline-flex items-center gap-2 rounded-lg bg-fjord hover:bg-fjord-dark text-white text-sm font-medium px-4 py-2 cursor-pointer"
          >
            <Globe className="w-4 h-4" />
            <span>{editingId ? "Update provider" : "Add provider"}</span>
          </button>
        </div>
      </form>

      <div className="bg-surface border border-line rounded-xl overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="bg-canvas border-b border-line text-xs text-muted">
            <tr>
              <th className="px-4 py-3 font-medium">Provider</th>
              <th className="px-4 py-3 font-medium">Issuer &amp; Client</th>
              <th className="px-4 py-3 font-medium">Mappings</th>
              <th className="px-4 py-3 font-medium">Status</th>
              <th className="px-4 py-3 font-medium text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-line">
            {providers.map((p) => (
              <tr key={p.id}>
                <td className="px-4 py-3">
                  <div className="font-medium text-ink">{p.name}</div>
                  <div className="font-mono text-xs text-muted">{p.slug}</div>
                </td>
                <td className="px-4 py-3 font-mono text-xs">
                  <div className="text-ink truncate max-w-xs">{p.issuer_url}</div>
                  <div className="text-muted">client: {p.client_id}</div>
                </td>
                <td className="px-4 py-3 font-mono text-xs text-muted">
                  <div>claim: {p.group_claim}</div>
                  <div>{Object.keys(p.group_mapping ?? {}).length} group rules</div>
                </td>
                <td className="px-4 py-3">
                  <span
                    className={`rounded-full px-2.5 py-0.5 text-xs font-medium ${
                      p.is_enabled ? "bg-allow/10 text-allow" : "bg-deny/10 text-deny"
                    }`}
                  >
                    {p.is_enabled ? "Enabled" : "Disabled"}
                  </span>
                </td>
                <td className="px-4 py-3 text-right space-x-2 whitespace-nowrap">
                  <button
                    type="button"
                    onClick={() => startEdit(p)}
                    className="inline-flex items-center gap-1 rounded-lg border border-line px-2.5 py-1 text-xs text-muted hover:text-ink cursor-pointer"
                  >
                    <Pencil className="w-3.5 h-3.5" />
                    <span>Edit</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => void api.deleteOIDCProvider(p.id).then(load)}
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
