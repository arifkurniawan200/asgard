import React, { useEffect, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { ArrowRight, Globe, KeyRound, LockKeyhole, ShieldCheck } from "lucide-react";
import { api, ApiError, PublicOIDCProvider } from "../lib/api";
import { useAuth } from "../lib/auth";

export function LoginPage() {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const { user, loading, setUser } = useAuth();

  const rd = searchParams.get("rd") ?? "";
  const urlChallenge = searchParams.get("mfa_challenge") ?? "";
  const oidcErr = searchParams.get("oidc_error") ?? "";

  const [identifier, setIdentifier] = useState("");
  const [password, setPassword] = useState("");
  const [challengeToken, setChallengeToken] = useState(urlChallenge);
  const [mfaCode, setMfaCode] = useState("");
  const [mfaRedirect, setMfaRedirect] = useState(rd);
  const [providers, setProviders] = useState<PublicOIDCProvider[]>([]);
  const [error, setError] = useState(oidcErr ? `SSO error: ${oidcErr}` : "");
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (urlChallenge) {
      setChallengeToken(urlChallenge);
      setMfaRedirect(rd);
    }
  }, [urlChallenge, rd]);

  useEffect(() => {
    if (!loading && user && !rd && !challengeToken) {
      navigate("/portal", { replace: true });
    }
  }, [loading, user, rd, challengeToken, navigate]);

  useEffect(() => {
    api.listPublicOIDCProviders().then(setProviders).catch(() => setProviders([]));
  }, []);

  async function onSubmitCredentials(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    setSubmitting(true);
    try {
      const res = await api.login(identifier, password, rd);
      if (res.mfa_required && res.challenge_token) {
        setChallengeToken(res.challenge_token);
        setMfaRedirect(res.redirect_to || rd || "/portal");
        setMfaCode("");
        return;
      }
      if (res.user) {
        setUser(res.user);
      }
      if (res.redirect_to && res.redirect_to.startsWith("http")) {
        window.location.href = res.redirect_to;
        return;
      }
      navigate(res.redirect_to || "/portal", { replace: true });
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Unable to reach authentication gateway");
    } finally {
      setSubmitting(false);
    }
  }

  async function onSubmitMFA(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    setSubmitting(true);
    try {
      const res = await api.verifyMFALogin(challengeToken, mfaCode);
      if (res.user) {
        setUser(res.user);
      }
      const target = res.redirect_to || mfaRedirect || "/portal";
      if (target.startsWith("http")) {
        window.location.href = target;
        return;
      }
      navigate(target, { replace: true });
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Invalid MFA verification code");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="min-h-screen bg-canvas grid lg:grid-cols-12">
      <aside className="hidden lg:flex lg:col-span-5 bg-fjord text-white flex-col justify-between p-12 border-r border-fjord-dark">
        <div>
          <div className="inline-flex items-center gap-2.5 text-sm font-medium text-white/85">
            <ShieldCheck className="w-5 h-5" />
            <span>Asgard Identity Gateway</span>
          </div>
          <h1 className="mt-10 text-3xl font-semibold tracking-tight leading-snug">
            Single sign-on for internal engineering systems.
          </h1>
          <p className="mt-4 text-sm text-white/75 leading-relaxed max-w-sm">
            Every request to protected dashboards, databases, and staging endpoints is verified at
            the Traefik ForwardAuth gate under a strict default-deny policy.
          </p>
        </div>

        <div className="space-y-3 border-t border-white/15 pt-6 text-xs text-white/75">
          <div className="flex items-center justify-between">
            <span>Session model</span>
            <span className="font-mono text-white">HttpOnly · SameSite=Lax</span>
          </div>
          <div className="flex items-center justify-between">
            <span>Multi-factor &amp; SSO</span>
            <span className="font-mono text-white">TOTP · PKCE OIDC · Step-Up</span>
          </div>
          <div className="flex items-center justify-between">
            <span>Authorization</span>
            <span className="font-mono text-white">Context-Aware Default-Deny</span>
          </div>
        </div>
      </aside>

      <main className="lg:col-span-7 flex items-center justify-center p-6 sm:p-12">
        <div className="w-full max-w-md bg-surface border border-line rounded-xl p-8">
          <div className="flex items-center gap-2 text-fjord lg:hidden mb-6">
            <ShieldCheck className="w-5 h-5" />
            <span className="font-semibold">Asgard Gateway</span>
          </div>

          {challengeToken ? (
            <>
              <div className="inline-flex items-center gap-2 text-xs font-mono uppercase tracking-wider text-fjord mb-2">
                <KeyRound className="w-3.5 h-3.5" />
                <span>Two-Factor Verification</span>
              </div>
              <h2 className="text-xl font-semibold text-ink">Enter authenticator code</h2>
              <p className="mt-1 text-sm text-muted">
                Enter the 6-digit TOTP code from your authenticator app or a one-time recovery code.
              </p>

              <form onSubmit={onSubmitMFA} className="mt-6 space-y-4">
                <div>
                  <label htmlFor="mfa-code" className="block text-sm font-medium text-ink mb-1.5">
                    Verification code
                  </label>
                  <input
                    id="mfa-code"
                    type="text"
                    required
                    autoFocus
                    autoComplete="one-time-code"
                    value={mfaCode}
                    onChange={(e) => setMfaCode(e.target.value)}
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
                  className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-fjord hover:bg-fjord-dark disabled:opacity-60 text-white font-medium text-sm px-4 py-2.5 transition-colors cursor-pointer"
                >
                  <ShieldCheck className="w-4 h-4" />
                  <span>{submitting ? "Verifying code..." : "Verify & continue"}</span>
                  <ArrowRight className="w-4 h-4" />
                </button>

                <button
                  type="button"
                  onClick={() => {
                    setChallengeToken("");
                    setMfaCode("");
                    setError("");
                    navigate("/login" + (rd ? `?rd=${encodeURIComponent(rd)}` : ""), { replace: true });
                  }}
                  className="w-full text-center text-xs text-muted hover:text-ink py-1 cursor-pointer"
                >
                  Sign in with a different account
                </button>
              </form>
            </>
          ) : (
            <>
              <h2 className="text-xl font-semibold text-ink">Sign in to continue</h2>
              <p className="mt-1 text-sm text-muted">
                Authenticate once to unlock your authorized internal tools.
              </p>

              {rd && (
                <div className="mt-4 rounded-lg border border-line bg-canvas px-3.5 py-2.5 text-xs">
                  <span className="text-muted block">Requested destination</span>
                  <span className="font-mono text-ink break-all">{rd}</span>
                </div>
              )}

              <form onSubmit={onSubmitCredentials} className="mt-6 space-y-4">
                <div>
                  <label htmlFor="identifier" className="block text-sm font-medium text-ink mb-1.5">
                    Email or username
                  </label>
                  <input
                    id="identifier"
                    type="text"
                    required
                    autoFocus
                    autoComplete="username"
                    value={identifier}
                    onChange={(e) => setIdentifier(e.target.value)}
                    placeholder="you@asgard.localhost"
                    className="w-full rounded-lg border border-line bg-surface px-3.5 py-2.5 text-sm text-ink focus:outline-none focus:ring-2 focus:ring-fjord/25 focus:border-fjord"
                  />
                </div>

                <div>
                  <label htmlFor="password" className="block text-sm font-medium text-ink mb-1.5">
                    Password
                  </label>
                  <input
                    id="password"
                    type="password"
                    required
                    autoComplete="current-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="w-full rounded-lg border border-line bg-surface px-3.5 py-2.5 text-sm text-ink focus:outline-none focus:ring-2 focus:ring-fjord/25 focus:border-fjord"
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
                  className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-fjord hover:bg-fjord-dark disabled:opacity-60 text-white font-medium text-sm px-4 py-2.5 transition-colors cursor-pointer"
                >
                  <LockKeyhole className="w-4 h-4" />
                  <span>{submitting ? "Verifying credentials..." : "Sign in"}</span>
                  <ArrowRight className="w-4 h-4" />
                </button>
              </form>

              {providers.length > 0 && (
                <div className="mt-6 pt-5 border-t border-line space-y-2.5">
                  <div className="text-xs font-medium text-muted uppercase tracking-wider text-center">
                    Or continue with federated SSO
                  </div>
                  <div className="space-y-2">
                    {providers.map((p) => (
                      <a
                        key={p.id}
                        href={`/api/auth/oidc/${encodeURIComponent(p.slug)}/start${
                          rd ? `?rd=${encodeURIComponent(rd)}` : ""
                        }`}
                        className="w-full inline-flex items-center justify-center gap-2 rounded-lg border border-line bg-canvas hover:border-fjord/50 hover:bg-surface text-ink text-sm font-medium px-4 py-2.5 transition-colors"
                      >
                        <Globe className="w-4 h-4 text-fjord" />
                        <span>Sign in with {p.name}</span>
                      </a>
                    ))}
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      </main>
    </div>
  );
}
