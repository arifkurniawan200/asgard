package httpserver

import (
	"context"
	"crypto/subtle"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/arifkurniawan200/asgard/internal/auth"
	"github.com/arifkurniawan200/asgard/internal/config"
	"github.com/arifkurniawan200/asgard/internal/domain"
)

type ctxKey string

const (
	ctxKeyRequestID ctxKey = "request_id"
	ctxKeySession   ctxKey = "session"
)

func RequestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := strings.TrimSpace(r.Header.Get("X-Request-Id"))
		if reqID == "" {
			reqID = auth.NewULID()
		}
		w.Header().Set("X-Request-Id", reqID)
		ctx := context.WithValue(r.Context(), ctxKeyRequestID, reqID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func RequestIDFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(ctxKeyRequestID).(string); ok {
		return v
	}
	return ""
}

func SessionFromContext(ctx context.Context) (*domain.CachedSession, bool) {
	cs, ok := ctx.Value(ctxKeySession).(*domain.CachedSession)
	return cs, ok && cs != nil
}

// OriginGuard blocks cross-origin state-changing requests by verifying Origin or Referer host.
func OriginGuard(cfg config.Config) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !isMutatingMethod(r.Method) {
				next.ServeHTTP(w, r)
				return
			}

			origin := strings.TrimSpace(r.Header.Get("Origin"))
			referer := strings.TrimSpace(r.Header.Get("Referer"))
			if origin != "" {
				if !isTrustedOrigin(origin, cfg) {
					writeJSON(w, http.StatusForbidden, map[string]string{
						"error":   "forbidden_origin",
						"message": "cross-origin mutation rejected",
					})
					return
				}
			} else if referer != "" {
				if !isTrustedOrigin(referer, cfg) {
					writeJSON(w, http.StatusForbidden, map[string]string{
						"error":   "forbidden_origin",
						"message": "cross-origin referer rejected",
					})
					return
				}
			}

			next.ServeHTTP(w, r)
		})
	}
}

// RequireCSRF enforces double-submit CSRF validation on authenticated mutating requests.
func RequireCSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isMutatingMethod(r.Method) {
			next.ServeHTTP(w, r)
			return
		}
		cookieToken := readCookie(r, CSRFCookieName)
		headerToken := strings.TrimSpace(r.Header.Get("X-CSRF-Token"))
		if cookieToken == "" || headerToken == "" || subtle.ConstantTimeCompare([]byte(cookieToken), []byte(headerToken)) != 1 {
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error":   "csrf_invalid",
				"message": "invalid or missing CSRF token",
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func RequireSession(authSvc *auth.Service) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if authSvc == nil {
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{
					"error":   "service_unavailable",
					"message": "authentication service not initialized",
				})
				return
			}
			rawToken := readCookie(r, SessionCookieName)
			cs, err := authSvc.AuthenticateSession(r.Context(), rawToken)
			if err != nil {
				if errors.Is(err, domain.ErrUnavailable) {
					writeJSON(w, http.StatusServiceUnavailable, map[string]string{
						"error":   "service_unavailable",
						"message": "authentication dependency unavailable",
					})
					return
				}
				writeJSON(w, http.StatusUnauthorized, map[string]string{
					"error":   "unauthenticated",
					"message": "valid session required",
				})
				return
			}
			ctx := context.WithValue(r.Context(), ctxKeySession, cs)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func RequireSuperadmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cs, ok := SessionFromContext(r.Context())
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{
				"error":   "unauthenticated",
				"message": "valid session required",
			})
			return
		}
		if !cs.IsSuperadmin {
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error":   "forbidden",
				"message": "superadmin privileges required",
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func isTrustedOrigin(rawURL string, cfg config.Config) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !(scheme == "http" && !cfg.CookieSecure) {
		return false
	}
	return strings.EqualFold(u.Hostname(), cfg.AuthHost)
}

func extractClientIP(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		first := strings.TrimSpace(strings.Split(xff, ",")[0])
		if first != "" {
			return first
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-Ip")); xri != "" {
		return xri
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}
