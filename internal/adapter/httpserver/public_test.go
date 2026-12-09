package httpserver

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPublicRouter_InfoLoginAndVerifyIsolation(t *testing.T) {
	router := NewPublicRouter(PublicDeps{})

	t.Run("GET /api/info returns service metadata", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/info", nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 on /api/info, got %d", rec.Code)
		}
		var body map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("invalid JSON: %v", err)
		}
		if body["service"] != "asgard" || body["version"] != "0.1.0-m1" {
			t.Fatalf("unexpected info payload: %+v", body)
		}
	})

	t.Run("GET /login renders placeholder HTML", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/login", nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 on /login, got %d", rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "Asgard Zero-Trust Gateway") {
			t.Fatalf("unexpected /login HTML body")
		}
	})

	t.Run("GET /api/auth/verify is never exposed on public router", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/auth/verify", nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusNotFound {
			t.Fatalf("SECURITY VIOLATION: expected 404 on public /api/auth/verify, got %d", rec.Code)
		}
	})
}
