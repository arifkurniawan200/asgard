import React, { useEffect, useState } from "react";
import { Download, Search } from "lucide-react";
import { api, ApiError, AuditEvent, AuditExportResult } from "../../lib/api";

export function AuditLogsPage() {
  const [logs, setLogs] = useState<AuditEvent[]>([]);
  const [targetHost, setTargetHost] = useState("");
  const [decision, setDecision] = useState<"" | "allow" | "deny" | "info">("");
  const [eventType, setEventType] = useState("");
  const [exportResult, setExportResult] = useState<AuditExportResult | null>(null);
  const [error, setError] = useState("");

  async function load() {
    setError("");
    try {
      setLogs(
        await api.queryAuditLogs({
          target_host: targetHost || undefined,
          decision: decision || undefined,
          event_type: eventType || undefined,
          limit: 100,
        }),
      );
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to query audit logs");
    }
  }

  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function handleFilter(e: React.FormEvent) {
    e.preventDefault();
    await load();
  }

  async function handleExport(format: "csv" | "jsonl") {
    setError("");
    try {
      const res = await api.exportAuditLogs({
        format,
        target_host: targetHost || undefined,
        decision: decision || undefined,
        event_type: eventType || undefined,
      });
      setExportResult(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Export failed");
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-ink">Audit Logs</h1>
          <p className="text-sm text-muted">
            Chronological log of logins, admin changes, and ForwardAuth decisions. Export via S3 presigned URL.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void handleExport("csv")}
            className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-surface hover:bg-canvas px-3 py-2 text-xs font-medium text-ink cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 text-fjord" />
            <span>Export CSV</span>
          </button>
          <button
            type="button"
            onClick={() => void handleExport("jsonl")}
            className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-surface hover:bg-canvas px-3 py-2 text-xs font-medium text-ink cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 text-fjord" />
            <span>Export JSONL</span>
          </button>
        </div>
      </div>

      {error && <div className="rounded-lg border border-deny/30 bg-deny/5 px-4 py-2.5 text-sm text-deny">{error}</div>}

      {exportResult && (
        <div className="rounded-xl border border-allow/30 bg-allow/5 p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
          <div>
            <div className="font-medium text-ink">
              Exported {exportResult.row_count} events ({exportResult.format.toUpperCase()}) to S3
            </div>
            <div className="font-mono text-muted mt-0.5">{exportResult.object_key}</div>
          </div>
          <a
            href={exportResult.download_url}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1.5 rounded-lg bg-allow text-white px-3 py-2 font-medium shrink-0"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Download ({exportResult.expires_in_seconds}s)</span>
          </a>
        </div>
      )}

      <form onSubmit={handleFilter} className="bg-surface border border-line rounded-xl p-4 grid sm:grid-cols-4 gap-3">
        <input
          type="text"
          placeholder="Host (e.g. whoami.asgard.localhost)"
          value={targetHost}
          onChange={(e) => setTargetHost(e.target.value)}
          className="rounded-lg border border-line px-3 py-2 text-sm font-mono"
        />
        <select
          value={decision}
          onChange={(e) => setDecision(e.target.value as "" | "allow" | "deny" | "info")}
          className="rounded-lg border border-line px-3 py-2 text-sm bg-surface"
        >
          <option value="">All decisions</option>
          <option value="allow">allow</option>
          <option value="deny">deny</option>
          <option value="info">info</option>
        </select>
        <input
          type="text"
          placeholder="Event type (e.g. ACCESS_DENIED_POLICY)"
          value={eventType}
          onChange={(e) => setEventType(e.target.value)}
          className="rounded-lg border border-line px-3 py-2 text-sm font-mono"
        />
        <button
          type="submit"
          className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-fjord hover:bg-fjord-dark text-white text-sm font-medium px-4 py-2 cursor-pointer"
        >
          <Search className="w-4 h-4" />
          <span>Filter</span>
        </button>
      </form>

      <div className="bg-surface border border-line rounded-xl overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="bg-canvas border-b border-line text-muted">
            <tr>
              <th className="px-4 py-3 font-medium">Timestamp</th>
              <th className="px-4 py-3 font-medium">Event / Reason</th>
              <th className="px-4 py-3 font-medium">Actor</th>
              <th className="px-4 py-3 font-medium">Target</th>
              <th className="px-4 py-3 font-medium">Decision</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-line">
            {logs.map((ev) => (
              <tr key={ev.id}>
                <td className="px-4 py-3 font-mono text-muted whitespace-nowrap">
                  {new Date(ev.created_at).toLocaleString()}
                </td>
                <td className="px-4 py-3">
                  <div className="font-mono font-medium text-ink">{ev.event_type}</div>
                  <div className="text-muted">
                    {ev.reason} · req <span className="font-mono">{ev.request_id}</span>
                  </div>
                </td>
                <td className="px-4 py-3 font-mono">
                  <div className="text-ink">{ev.actor_email || "anonymous"}</div>
                  <div className="text-muted">{ev.client_ip}</div>
                </td>
                <td className="px-4 py-3 font-mono">
                  <div className="text-ink">{ev.target_host || "-"}</div>
                  <div className="text-muted">
                    {ev.http_method} {ev.target_path}
                  </div>
                </td>
                <td className="px-4 py-3">
                  <span
                    className={`rounded-full px-2 py-0.5 font-medium uppercase ${
                      ev.decision === "allow"
                        ? "bg-allow/10 text-allow"
                        : ev.decision === "deny"
                          ? "bg-deny/10 text-deny"
                          : "bg-fjord/10 text-fjord"
                    }`}
                  >
                    {ev.decision}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
