package httpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"

	"github.com/arifkurniawan200/asgard/internal/auth"
)

type Pinger interface {
	Ping(ctx context.Context) error
}

type InternalDeps struct {
	AuthHost      string
	Primary       Pinger
	Cache         Pinger
	ObjectStore   Pinger
	AuthService   *auth.Service
	VerifyHandler http.HandlerFunc
}

// NewInternalRouter builds the internal-only HTTP router (:8081) hosting
// ForwardAuth verification and orchestrator health probes.
func NewInternalRouter(deps InternalDeps) http.Handler {
	r := chi.NewRouter()
	r.Use(chimw.Recoverer)
	r.Use(RequestIDMiddleware)

	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{
			"status": "ok",
		})
	})

	r.Get("/readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()

		checks := map[string]string{
			"postgres": "ok",
			"cache":    "ok",
			"storage":  "ok",
		}
		ready := true

		if deps.Primary == nil || deps.Primary.Ping(ctx) != nil {
			checks["postgres"] = "unhealthy"
			ready = false
		}
		if deps.Cache == nil || deps.Cache.Ping(ctx) != nil {
			checks["cache"] = "unhealthy"
			ready = false
		}
		if deps.ObjectStore == nil || deps.ObjectStore.Ping(ctx) != nil {
			checks["storage"] = "unhealthy"
			ready = false
		}

		if !ready {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"status": "not_ready",
				"checks": checks,
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "ready",
			"checks": checks,
		})
	})

	var verifyFn http.HandlerFunc
	switch {
	case deps.VerifyHandler != nil:
		verifyFn = deps.VerifyHandler
	case deps.AuthService != nil:
		verifyFn = forwardAuthHandler(deps.AuthService)
	default:
		verifyFn = defaultFailClosedVerify(deps.AuthHost)
	}
	r.HandleFunc("/api/auth/verify", verifyFn)

	return r
}

func forwardAuthHandler(authSvc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		reqID := RequestIDFromContext(r.Context())
		forwardedHost := r.Header.Get("X-Forwarded-Host")
		if forwardedHost == "" {
			forwardedHost = r.Host
		}
		forwardedURI := r.Header.Get("X-Forwarded-Uri")
		if forwardedURI == "" {
			forwardedURI = r.URL.RequestURI()
		}
		forwardedMethod := r.Header.Get("X-Forwarded-Method")
		if forwardedMethod == "" {
			forwardedMethod = r.Method
		}

		res := authSvc.VerifyForwardAuth(r.Context(), auth.VerifyRequest{
			ForwardedHost:   forwardedHost,
			ForwardedURI:    forwardedURI,
			ForwardedMethod: forwardedMethod,
			ForwardedProto:  r.Header.Get("X-Forwarded-Proto"),
			ClientIP:        extractClientIP(r),
			UserAgent:       r.Header.Get("User-Agent"),
			Accept:          r.Header.Get("Accept"),
			RequestedWith:   r.Header.Get("X-Requested-With"),
			RawSessionToken: readCookie(r, SessionCookieName),
			RawServiceToken: extractServiceToken(r),
			RequestID:       reqID,
		})

		switch res.StatusCode {
		case http.StatusOK:
			if res.Headers != nil {
				if res.Headers.User != "" {
					w.Header().Set("X-Asgard-User", res.Headers.User)
				}
				if res.Headers.Email != "" {
					w.Header().Set("X-Asgard-Email", res.Headers.Email)
				}
				if res.Headers.Name != "" {
					w.Header().Set("X-Asgard-Name", res.Headers.Name)
				}
				if res.Headers.Groups != "" {
					w.Header().Set("X-Asgard-Groups", res.Headers.Groups)
				}
				if res.Headers.RequestID != "" {
					w.Header().Set("X-Asgard-Request-Id", res.Headers.RequestID)
				}
			}
			w.WriteHeader(http.StatusOK)

		case http.StatusFound:
			http.Redirect(w, r, res.RedirectLocation, http.StatusFound)

		case http.StatusUnauthorized:
			writeJSON(w, http.StatusUnauthorized, map[string]string{
				"error":      "unauthenticated",
				"message":    "authentication required",
				"request_id": res.RequestID,
			})

		case http.StatusForbidden:
			if auth.IsBrowserRequest(r.Header.Get("Accept"), r.Header.Get("X-Requested-With")) {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusForbidden)
				_, _ = fmt.Fprintf(w, `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>403 Access Denied — Asgard</title></head>
<body style="font-family: system-ui, sans-serif; background:#0f172a; color:#f8fafc; margin:0; padding:3rem 1rem;">
  <main style="max-width:520px; margin:0 auto; background:#1e293b; border:1px solid #334155; border-radius:12px; padding:2rem;">
    <h1 style="margin-top:0; color:#f87171;">Access Denied (403)</h1>
    <p>You do not have permission to access <strong>%s</strong>.</p>
    <p style="color:#94a3b8; font-size:0.9rem;">Reason: <code>%s</code><br>Request ID: <code>%s</code></p>
  </main>
</body>
</html>`, html.EscapeString(forwardedHost), html.EscapeString(res.Reason), html.EscapeString(res.RequestID))
				return
			}
			errCode := "forbidden"
			if res.Reason == "step_up_mfa_required" {
				errCode = "step_up_mfa_required"
			}
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error":      errCode,
				"reason":     res.Reason,
				"request_id": res.RequestID,
			})

		default:
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{
				"error":      "service_unavailable",
				"reason":     res.Reason,
				"request_id": res.RequestID,
			})
		}
	}
}

func extractServiceToken(r *http.Request) string {
	if tok := strings.TrimSpace(r.Header.Get("X-Asgard-Token")); tok != "" {
		return tok
	}
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authz) > 7 && strings.EqualFold(authz[:7], "Bearer ") {
		tok := strings.TrimSpace(authz[7:])
		if strings.HasPrefix(tok, auth.ServiceTokenAuthPrefix) {
			return tok
		}
	}
	return ""
}

func defaultFailClosedVerify(authHost string) http.HandlerFunc {
	loginURL := fmt.Sprintf("https://%s/login", strings.TrimSpace(authHost))
	return func(w http.ResponseWriter, r *http.Request) {
		if auth.IsBrowserRequest(r.Header.Get("Accept"), r.Header.Get("X-Requested-With")) {
			http.Redirect(w, r, loginURL, http.StatusFound)
			return
		}
		writeJSON(w, http.StatusUnauthorized, map[string]string{
			"error":   "unauthenticated",
			"message": "authentication required",
		})
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
