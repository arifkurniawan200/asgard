import React, { useEffect, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { ArrowLeft, ArrowRight, KeyRound, ShieldAlert, ShieldCheck } from "lucide-react";
import { api, ApiError } from "../lib/api";
import { useAuth } from "../lib/auth";

export function StepUpPage() {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const { user, refresh } = useAuth();

  const rd = searchParams.get("rd") ?? "";
  const [code, setCode] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [mfaEnabled, setMfaEnabled] = useState<boolean | null>(null);

  useEffect(() => {
    api
      .getMFAStatus()
      .then((st) => setMfaEnabled(st.mfa_enabled))
      .catch(() => setMfaEnabled(user?.mfa_enabled ?? null));
  }, [user?.mfa_enabled]);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    setSubmitting(true);
    try {
      const res = await api.verifyStepUpMFA(code, rd);
      await refresh();
      const target = res.redirect_to || rd || "/portal";
      if (target.startsWith("http")) {
        window.location.href = target;
        return;
      }
      navigate(target, { replace: true });
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Step-up verification failed");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="min-h-screen bg-canvas flex items-center justify-center p-6">
      <div className="w-full max-w-md bg-surface border border-line rounded-xl p-8 space-y-6">
        <div className="flex items-start gap-3">
          <div className="w-10 h-10 rounded-lg bg-warn/10 text-warn border border-warn/25 flex items-center justify-center shrink-0">
            <ShieldAlert className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-lg font-semibold text-ink">Step-Up MFA Required</h1>
            <p className="text-sm text-muted mt-0.5">
              Recent two-factor verification is required to access this sensitive resource.
            </p>
          </div>
        </div>

        {rd && (
          <div className="rounded-lg border border-line bg-canvas px-3.5 py-2.5 text-xs">
            <span className="text-muted block">Target destination</span>
            <span className="font-mono text-ink break-all">{rd}</span>
          </div>
        )}

        {mfaEnabled === false ? (
          <div className="rounded-lg border border-warn/30 bg-warn/5 p-4 space-y-3">
            <p className="text-sm text-ink font-medium">Two-Factor Authentication not yet enrolled</p>
            <p className="text-xs text-muted leading-relaxed">
              This policy requires recent MFA verification, but your account ({user?.email}) has
              not enrolled TOTP yet. Enroll an authenticator app in Portal Security settings first.
            </p>
            <Link
              to="/portal?tab=security"
              className="inline-flex items-center gap-2 rounded-lg bg-fjord hover:bg-fjord-dark text-white text-xs font-medium px-3.5 py-2"
            >
              <KeyRound className="w-3.5 h-3.5" />
              <span>Enroll TOTP in Portal Security</span>
            </Link>
          </div>
        ) : (
          <form onSubmit={onSubmit} className="space-y-4">
            <div>
              <label htmlFor="stepup-code" className="block text-sm font-medium text-ink mb-1.5">
                Authenticator or recovery code
              </label>
              <input
                id="stepup-code"
                type="text"
                required
                autoFocus
                autoComplete="one-time-code"
                value={code}
                onChange={(e) => setCode(e.target.value)}
                placeholder="123456 or XXXXX-XXXXX"
                className="w-full rounded-lg border border-line bg-surface px-3.5 py-2.5 text-sm font-mono tracking-wider text-ink focus:outline-none focus:ring-2 focus:ring-fjord/25 focus:border-fjord"
              />
            </div>

            {error && (
              <div
                role="alert"
                className="rounded-lg border border-deny/25 bg-deny/5 px-3.5 py-2.5 text-sm text-deny"
              >
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={submitting}
              className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-fjord hover:bg-fjord-dark disabled:opacity-60 text-white font-medium text-sm px-4 py-2.5 cursor-pointer"
            >
              <ShieldCheck className="w-4 h-4" />
              <span>{submitting ? "Verifying..." : "Verify & unlock access"}</span>
              <ArrowRight className="w-4 h-4" />
            </button>
          </form>
        )}

        <div className="pt-2 border-t border-line">
          <Link to="/portal" className="inline-flex items-center gap-1.5 text-xs text-muted hover:text-ink">
            <ArrowLeft className="w-3.5 h-3.5" />
            <span>Back to Asgard Portal</span>
          </Link>
        </div>
      </div>
    </div>
  );
}
