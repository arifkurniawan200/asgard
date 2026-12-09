import { Link, useSearchParams } from "react-router-dom";
import { ShieldAlert, ArrowLeft } from "lucide-react";

export function AccessDeniedPage() {
  const [searchParams] = useSearchParams();
  const host = searchParams.get("host") || "this application";
  const reason = searchParams.get("reason") || "default_deny";
  const reqId = searchParams.get("request_id") || "";

  return (
    <div className="min-h-screen bg-canvas flex items-center justify-center p-6">
      <div className="w-full max-w-lg bg-surface border border-line rounded-xl p-8">
        <div className="w-11 h-11 rounded-lg bg-deny/10 text-deny flex items-center justify-center mb-5">
          <ShieldAlert className="w-6 h-6" />
        </div>
        <h1 className="text-xl font-semibold text-ink">Access denied</h1>
        <p className="mt-2 text-sm text-muted leading-relaxed">
          Your current group memberships do not include an active allow policy for{" "}
          <span className="font-mono text-ink">{host}</span>.
        </p>

        <dl className="mt-5 rounded-lg border border-line bg-canvas p-4 space-y-2 text-xs">
          <div className="flex justify-between gap-4">
            <dt className="text-muted">Policy reason</dt>
            <dd className="font-mono text-ink">{reason}</dd>
          </div>
          {reqId && (
            <div className="flex justify-between gap-4">
              <dt className="text-muted">Request ID</dt>
              <dd className="font-mono text-ink">{reqId}</dd>
            </div>
          )}
        </dl>

        <div className="mt-6">
          <Link
            to="/portal"
            className="inline-flex items-center gap-2 rounded-lg border border-line bg-surface hover:bg-canvas px-4 py-2 text-sm font-medium text-ink transition-colors"
          >
            <ArrowLeft className="w-4 h-4" />
            <span>Back to app portal</span>
          </Link>
        </div>
      </div>
    </div>
  );
}
