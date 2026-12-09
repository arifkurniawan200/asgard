package httpserver

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

type stubPinger struct {
	err error
}

func (s stubPinger) Ping(context.Context) error { return s.err }

func TestInternalRouter_HealthAndReady(t *testing.T) {
	healthy := NewInternalRouter(InternalDeps{
		AuthHost:    "auth.asgard.localhost",
		Primary:     stubPinger{},
		Cache:       stubPinger{},
		ObjectStore: stubPinger{},
	})

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	healthy.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /healthz, got %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rec = httptest.NewRecorder()
	healthy.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on healthy /readyz, got %d", rec.Code)
	}

	unhealthy := NewInternalRouter(InternalDeps{
		AuthHost:    "auth.asgard.localhost",
		Primary:     stubPinger{},
		Cache:       stubPinger{err: errors.New("cache down")},
		ObjectStore: stubPinger{},
	})
	req = httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rec = httptest.NewRecorder()
	unhealthy.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on unhealthy /readyz, got %d", rec.Code)
	}
}

func TestInternalRouter_M1FailClosedVerify(t *testing.T) {
	router := NewInternalRouter(InternalDeps{
		AuthHost:    "auth.asgard.localhost",
		Primary:     stubPinger{},
		Cache:       stubPinger{},
		ObjectStore: stubPinger{},
	})

	t.Run("browser receives 302 redirect to login", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/auth/verify", nil)
		req.Header.Set("Accept", "text/html,application/xhtml+xml")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusFound {
			t.Fatalf("expected 302, got %d", rec.Code)
		}
		if loc := rec.Header().Get("Location"); loc != "https://auth.asgard.localhost/login" {
			t.Fatalf("unexpected redirect location %q", loc)
		}
	})

	t.Run("api client receives 401 JSON", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/auth/verify", nil)
		req.Header.Set("Accept", "application/json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", rec.Code)
		}
		var body map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("expected valid JSON error body: %v", err)
		}
		if body["error"] != "unauthenticated" {
			t.Fatalf("unexpected error code %q", body["error"])
		}
	})

	t.Run("xhr with html accept still receives 401 JSON", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/auth/verify", nil)
		req.Header.Set("Accept", "text/html, */*")
		req.Header.Set("X-Requested-With", "XMLHttpRequest")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for XHR, got %d", rec.Code)
		}
	})
}
