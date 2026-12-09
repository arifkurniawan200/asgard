package httpserver

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io/fs"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"

	"github.com/arifkurniawan200/asgard/internal/admin"
	"github.com/arifkurniawan200/asgard/internal/auth"
	"github.com/arifkurniawan200/asgard/internal/config"
	"github.com/arifkurniawan200/asgard/internal/domain"
)

type PublicDeps struct {
	Config       config.Config
	AuthService  *auth.Service
	AdminService *admin.Service
	SPAFS        fs.FS
}

type loginPayload struct {
	Identifier  string `json:"identifier"`
	Password    string `json:"password"`
	RedirectURL string `json:"redirect_url"`
}

// NewPublicRouter builds the public-facing HTTP router (:8080).
// SECURITY INVARIANT: /api/auth/verify MUST NEVER be registered on this router.
func NewPublicRouter(deps PublicDeps) http.Handler {
	r := chi.NewRouter()
	r.Use(chimw.Recoverer)
	r.Use(RequestIDMiddleware)

	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{
			"status": "ok",
		})
	})

	r.Get("/api/info", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{
			"service": "asgard",
			"version": "0.5.0-m5",
		})
	})

	// Public OIDC browser redirects & metadata
	r.Get("/api/auth/oidc/providers", handleOIDCPublicProviders(deps))
	r.Get("/api/auth/oidc/{slug}/start", handleOIDCStart(deps))
	r.Get("/api/auth/oidc/{slug}/callback", handleOIDCCallback(deps))

	r.Group(func(pr chi.Router) {
		pr.Use(OriginGuard(deps.Config))
		pr.Post("/api/auth/login", handleLogin(deps))
		pr.Post("/api/auth/mfa/verify", handleMFAVerifyLogin(deps))
	})

	r.Group(func(ar chi.Router) {
		ar.Use(OriginGuard(deps.Config))
		ar.Use(RequireSession(deps.AuthService))

		ar.Get("/api/auth/me", handleMe(deps))
		ar.With(RequireCSRF).Post("/api/auth/logout", handleLogout(deps))
		ar.With(RequireCSRF).Post("/api/auth/mfa/step-up", handleMFAStepUp(deps))

		// Portal Self-Service MFA endpoints
		ar.Route("/api/portal/mfa", func(mr chi.Router) {
			mr.Get("/status", handlePortalMFAStatus(deps))
			mr.With(RequireCSRF).Post("/totp/begin", handlePortalBeginTOTP(deps))
			mr.With(RequireCSRF).Post("/totp/confirm", handlePortalConfirmTOTP(deps))
			mr.With(RequireCSRF).Post("/totp/disable", handlePortalDisableTOTP(deps))
			mr.With(RequireCSRF).Post("/recovery-codes/regenerate", handlePortalRegenRecoveryCodes(deps))
		})

		// Portal APIs (authenticated end user)
		ar.Route("/api/portal", func(pr chi.Router) {
			pr.Use(requireAdminService(deps.AdminService))
			pr.Get("/apps", handlePortalApps(deps))
			pr.Get("/apps/{id}/icon", handlePortalAppIcon(deps))
			pr.Get("/sessions", handlePortalSessions(deps))
			pr.With(RequireCSRF).Delete("/sessions/{id}", handlePortalRevokeSession(deps))
			pr.With(RequireCSRF).Post("/password", handlePortalChangePassword(deps))
		})

		// Admin Console APIs (Superadmin only)
		ar.Route("/api/admin", func(adm chi.Router) {
			adm.Use(RequireSuperadmin)
			adm.Use(requireAdminService(deps.AdminService))

			adm.Get("/users", handleAdminListUsers(deps))
			adm.With(RequireCSRF).Post("/users", handleAdminCreateUser(deps))
			adm.With(RequireCSRF).Patch("/users/{id}", handleAdminUpdateUser(deps))
			adm.With(RequireCSRF).Post("/users/{id}/revoke-sessions", handleAdminRevokeUserSessions(deps))
			adm.With(RequireCSRF).Post("/users/{id}/reset-mfa", handleAdminResetUserMFA(deps))

			adm.Get("/groups", handleAdminListGroups(deps))
			adm.With(RequireCSRF).Post("/groups", handleAdminCreateGroup(deps))
			adm.With(RequireCSRF).Patch("/groups/{id}", handleAdminUpdateGroup(deps))
			adm.With(RequireCSRF).Delete("/groups/{id}", handleAdminDeleteGroup(deps))

			adm.Get("/apps", handleAdminListApps(deps))
			adm.With(RequireCSRF).Post("/apps", handleAdminCreateApp(deps))
			adm.With(RequireCSRF).Patch("/apps/{id}", handleAdminUpdateApp(deps))
			adm.With(RequireCSRF).Delete("/apps/{id}", handleAdminDeleteApp(deps))
			adm.With(RequireCSRF).Post("/apps/{id}/icon", handleAdminUploadAppIcon(deps))
			adm.With(RequireCSRF).Delete("/apps/{id}/icon", handleAdminDeleteAppIcon(deps))

			adm.Get("/policies", handleAdminListPolicies(deps))
			adm.With(RequireCSRF).Post("/policies", handleAdminCreatePolicy(deps))
			adm.With(RequireCSRF).Patch("/policies/{id}", handleAdminUpdatePolicy(deps))
			adm.With(RequireCSRF).Delete("/policies/{id}", handleAdminDeletePolicy(deps))
			adm.With(RequireCSRF).Post("/policies/simulate", handleAdminSimulatePolicy(deps))

			adm.Get("/oidc-providers", handleAdminListOIDCProviders(deps))
			adm.With(RequireCSRF).Post("/oidc-providers", handleAdminCreateOIDCProvider(deps))
			adm.With(RequireCSRF).Patch("/oidc-providers/{id}", handleAdminUpdateOIDCProvider(deps))
			adm.With(RequireCSRF).Delete("/oidc-providers/{id}", handleAdminDeleteOIDCProvider(deps))

			adm.Get("/service-tokens", handleAdminListServiceTokens(deps))
			adm.With(RequireCSRF).Post("/service-tokens", handleAdminCreateServiceToken(deps))
			adm.With(RequireCSRF).Delete("/service-tokens/{id}", handleAdminRevokeServiceToken(deps))

			adm.Get("/sessions", handleAdminListSessions(deps))
			adm.With(RequireCSRF).Delete("/sessions/{id}", handleAdminRevokeSession(deps))

			adm.Get("/audit-logs", handleAdminQueryAuditLogs(deps))
			adm.With(RequireCSRF).Post("/audit-logs/export", handleAdminExportAuditLogs(deps))
		})
	})

	if !mountSPA(r, deps.SPAFS) {
		r.Get("/login", handleLoginPage)
		r.With(RequireSession(deps.AuthService)).Get("/portal", func(w http.ResponseWriter, r *http.Request) {
			cs, _ := SessionFromContext(r.Context())
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Asgard Portal</title></head>
<body style="font-family: system-ui, sans-serif; background:#F7F8FA; color:#101828; margin:0; padding:3rem 1rem;">
  <main style="max-width:560px; margin:0 auto; background:#FFFFFF; border:1px solid #E2E8F0; border-radius:12px; padding:2rem;">
    <h1 style="margin-top:0;">Asgard SSO Authenticated</h1>
    <p>Signed in as <strong>%s</strong> (%s).</p>
    <p style="color:#526074;">Groups: <code>%s</code></p>
  </main>
</body>
</html>`, html.EscapeString(cs.DisplayName), html.EscapeString(cs.Email), html.EscapeString(strings.Join(cs.Groups, ", ")))
		})
	}

	return r
}

func requireAdminService(svc *admin.Service) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if svc == nil {
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{
					"error":   "service_unavailable",
					"message": "admin service not initialized",
				})
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func handleLogin(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if deps.AuthService == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{
				"error":   "service_unavailable",
				"message": "authentication service not initialized",
			})
			return
		}

		var body loginPayload
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error":   "invalid_json",
				"message": "invalid request payload",
			})
			return
		}

		res, err := deps.AuthService.Login(r.Context(), auth.LoginRequest{
			Identifier:  body.Identifier,
			Password:    body.Password,
			RedirectURL: body.RedirectURL,
			ClientIP:    extractClientIP(r),
			UserAgent:   r.Header.Get("User-Agent"),
			RequestID:   RequestIDFromContext(r.Context()),
		})
		if err != nil {
			switch {
			case errors.Is(err, domain.ErrRateLimited):
				writeJSON(w, http.StatusTooManyRequests, map[string]string{
					"error":   "rate_limited",
					"message": "too many login attempts, please try again later",
				})
			case errors.Is(err, domain.ErrInvalidInput):
				writeJSON(w, http.StatusBadRequest, map[string]string{
					"error":   "invalid_input",
					"message": "identifier and password are required",
				})
			case errors.Is(err, domain.ErrUnavailable):
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{
					"error":   "service_unavailable",
					"message": "authentication service temporarily unavailable",
				})
			default:
				writeJSON(w, http.StatusUnauthorized, map[string]string{
					"error":   "invalid_credentials",
					"message": "invalid username/email or password",
				})
			}
			return
		}

		if res.MFARequired {
			writeJSON(w, http.StatusOK, map[string]any{
				"mfa_required":    true,
				"challenge_token": res.MFAChallengeToken,
				"redirect_to":     res.RedirectTo,
			})
			return
		}

		csrfToken, err := auth.GenerateCSRFToken()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{
				"error":   "internal_error",
				"message": "failed to issue session",
			})
			return
		}

		SetSessionCookie(w, deps.Config, res.RawSessionToken)
		SetCSRFCookie(w, deps.Config, csrfToken)

		writeJSON(w, http.StatusOK, map[string]any{
			"user": map[string]any{
				"id":              res.User.ID,
				"email":           res.User.Email,
				"username":        res.User.Username,
				"display_name":    res.User.DisplayName,
				"is_superadmin":   res.User.IsSuperadmin,
				"mfa_enabled":     res.User.MFAEnabled,
				"mfa_verified_at": res.Session.MFAVerifiedAt,
				"groups":          res.Groups,
			},
			"redirect_to": res.RedirectTo,
			"csrf_token":  csrfToken,
		})
	}
}

func handleMe(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cs, ok := SessionFromContext(r.Context())
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthenticated"})
			return
		}
		if readCookie(r, CSRFCookieName) == "" {
			if csrfToken, err := auth.GenerateCSRFToken(); err == nil {
				SetCSRFCookie(w, deps.Config, csrfToken)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"id":              cs.UserID,
			"email":           cs.Email,
			"username":        cs.Username,
			"display_name":    cs.DisplayName,
			"is_superadmin":   cs.IsSuperadmin,
			"mfa_enabled":     cs.MFAEnabled,
			"mfa_verified_at": cs.MFAVerifiedAt,
			"groups":          cs.Groups,
		})
	}
}

func handleLogout(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rawToken := readCookie(r, SessionCookieName)
		if err := deps.AuthService.Logout(
			r.Context(),
			rawToken,
			extractClientIP(r),
			r.Header.Get("User-Agent"),
			RequestIDFromContext(r.Context()),
		); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{
				"error":   "service_unavailable",
				"message": "failed to revoke session",
			})
			return
		}
		ClearAuthCookies(w, deps.Config)
		writeJSON(w, http.StatusOK, map[string]string{
			"status": "logged_out",
		})
	}
}

func handleLoginPage(w http.ResponseWriter, r *http.Request) {
	rd := r.URL.Query().Get("rd")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Sign In — Asgard Zero-Trust Gateway</title>
</head>
<body style="font-family: system-ui, sans-serif; background:#0f172a; color:#f8fafc; margin:0; display:flex; align-items:center; justify-content:center; min-height:100vh;">
  <main style="width:100%%; max-width:400px; background:#1e293b; border:1px solid #334155; border-radius:12px; padding:2rem; box-sizing:border-box;">
    <h1 style="margin:0 0 0.25rem; font-size:1.5rem;">Asgard SSO</h1>
    <p style="margin:0 0 1.5rem; color:#94a3b8; font-size:0.9rem;">Zero-Trust Access Gateway</p>
    <form id="login-form" style="display:flex; flex-direction:column; gap:1rem;">
      <input type="hidden" id="rd" value="%s">
      <label style="display:flex; flex-direction:column; gap:0.35rem; font-size:0.9rem;">
        <span>Email or Username</span>
        <input id="identifier" type="text" required autocomplete="username" style="padding:0.6rem; border-radius:8px; border:1px solid #475569; background:#0f172a; color:#f8fafc;">
      </label>
      <label style="display:flex; flex-direction:column; gap:0.35rem; font-size:0.9rem;">
        <span>Password</span>
        <input id="password" type="password" required autocomplete="current-password" style="padding:0.6rem; border-radius:8px; border:1px solid #475569; background:#0f172a; color:#f8fafc;">
      </label>
      <div id="error-box" style="display:none; color:#fca5a5; background:#450a0a; border:1px solid #991b1b; padding:0.6rem; border-radius:8px; font-size:0.85rem;"></div>
      <button type="submit" style="padding:0.7rem; border-radius:8px; border:none; background:#3b82f6; color:#fff; font-weight:600; cursor:pointer;">Sign In</button>
    </form>
  </main>
  <script>
    document.getElementById('login-form').addEventListener('submit', async function (e) {
      e.preventDefault();
      const errBox = document.getElementById('error-box');
      errBox.style.display = 'none';
      const resp = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          identifier: document.getElementById('identifier').value,
          password: document.getElementById('password').value,
          redirect_url: document.getElementById('rd').value
        })
      });
      const data = await resp.json();
      if (!resp.ok) {
        errBox.textContent = data.message || 'Authentication failed';
        errBox.style.display = 'block';
        return;
      }
      window.location.href = data.redirect_to || '/portal';
    });
  </script>
</body>
</html>`, html.EscapeString(rd))
}
