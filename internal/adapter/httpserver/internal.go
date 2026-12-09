package httpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
)

type Pinger interface {
	Ping(ctx context.Context) error
}

type InternalDeps struct {
	AuthHost      string
	Primary       Pinger
	Cache         Pinger
	ObjectStore   Pinger
	VerifyHandler http.HandlerFunc
}

// NewInternalRouter builds the internal-only HTTP router (:8081) hosting
// ForwardAuth verification and orchestrator health probes.
func NewInternalRouter(deps InternalDeps) http.Handler {
	r := chi.NewRouter()
	r.Use(chimw.Recoverer)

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

	verifyFn := deps.VerifyHandler
	if verifyFn == nil {
		verifyFn = defaultM1FailClosedVerify(deps.AuthHost)
	}
	r.HandleFunc("/api/auth/verify", verifyFn)

	return r
}

func defaultM1FailClosedVerify(authHost string) http.HandlerFunc {
	loginURL := fmt.Sprintf("https://%s/login", strings.TrimSpace(authHost))
	return func(w http.ResponseWriter, r *http.Request) {
		if isBrowserNavigation(r) {
			http.Redirect(w, r, loginURL, http.StatusFound)
			return
		}
		writeJSON(w, http.StatusUnauthorized, map[string]string{
			"error":   "unauthenticated",
			"message": "authentication required",
		})
	}
}

func isBrowserNavigation(r *http.Request) bool {
	if strings.EqualFold(r.Header.Get("X-Requested-With"), "XMLHttpRequest") {
		return false
	}
	accept := strings.ToLower(r.Header.Get("Accept"))
	return strings.Contains(accept, "text/html")
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
