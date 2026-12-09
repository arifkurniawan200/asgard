package httpserver

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
)

type PublicDeps struct{}

// NewPublicRouter builds the public-facing HTTP router (:8080).
// SECURITY INVARIANT: /api/auth/verify MUST NEVER be registered on this router.
func NewPublicRouter(_ PublicDeps) http.Handler {
	r := chi.NewRouter()
	r.Use(chimw.Recoverer)

	r.Get("/api/info", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{
			"service": "asgard",
			"version": "0.1.0-m1",
		})
	})

	r.Get("/login", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Asgard SSO</title></head>
<body>
  <main style="font-family: system-ui, sans-serif; max-width: 460px; margin: 4rem auto; padding: 1.5rem;">
    <h1>Asgard Zero-Trust Gateway</h1>
    <p>Milestone 1 foundation is active. Full login &amp; portal UI arrives in Milestone 2/3.</p>
  </main>
</body>
</html>`))
	})

	return r
}
