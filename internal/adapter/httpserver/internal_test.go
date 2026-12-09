package httpserver

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	cachemem "github.com/arifkurniawan200/asgard/internal/adapter/cache/memory"
	"github.com/arifkurniawan200/asgard/internal/adapter/memorystore"
	"github.com/arifkurniawan200/asgard/internal/auth"
	"github.com/arifkurniawan200/asgard/internal/config"
	"github.com/arifkurniawan200/asgard/internal/domain"
	"github.com/arifkurniawan200/asgard/internal/port"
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

func TestInternalRouter_FailClosedStub(t *testing.T) {
	router := NewInternalRouter(InternalDeps{
		AuthHost:    "auth.asgard.localhost",
		Primary:     stubPinger{},
		Cache:       stubPinger{},
		ObjectStore: stubPinger{},
	})

	req := httptest.NewRequest(http.MethodGet, "/api/auth/verify", nil)
	req.Header.Set("Accept", "text/html")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "https://auth.asgard.localhost/login" {
		t.Fatalf("expected 302 login redirect, got %d %q", rec.Code, rec.Header().Get("Location"))
	}

	req = httptest.NewRequest(http.MethodGet, "/api/auth/verify", nil)
	req.Header.Set("Accept", "application/json")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 JSON, got %d", rec.Code)
	}
}

func TestInternalRouter_FullForwardAuthIntegration(t *testing.T) {
	primary := memorystore.New()
	cache := cachemem.New()
	cfg := config.Config{
		Env:             "production",
		BaseDomain:      "asgard.localhost",
		AuthHost:        "auth.asgard.localhost",
		CookieSecure:    true,
		SessionTTL:      24 * time.Hour,
		SessionIdleTTL:  8 * time.Hour,
		CacheSessionTTL: 120 * time.Second,
		CachePolicyTTL:  30 * time.Second,
	}
	authSvc := auth.NewService(primary, cache, cfg, nil, port.RealClock{})

	ctx := context.Background()
	now := time.Now().UTC()
	pwHash, _ := auth.HashPassword("pass-123")
	_ = primary.CreateGroup(ctx, domain.Group{ID: "grp-sre", Name: "sre", CreatedAt: now})
	_ = primary.CreateUser(ctx, domain.User{
		ID: "u1", Email: "sre@asgard.localhost", Username: "sreuser", DisplayName: "SRE User",
		PasswordHash: pwHash, IsActive: true, CreatedAt: now, UpdatedAt: now,
	})
	_ = primary.SetUserGroups(ctx, "u1", []string{"grp-sre"})
	appID := "app-whoami"
	_ = primary.CreateApp(ctx, domain.ProtectedApp{
		ID: appID, Slug: "whoami", Name: "Whoami", Host: "whoami.asgard.localhost",
		BypassPaths: []string{"/healthz"}, IsEnabled: true, CreatedAt: now, UpdatedAt: now,
	})
	_ = primary.CreateApp(ctx, domain.ProtectedApp{
		ID: "app-adminer", Slug: "adminer", Name: "Adminer", Host: "adminer.asgard.localhost",
		IsEnabled: true, CreatedAt: now, UpdatedAt: now,
	})
	_ = primary.CreatePolicy(ctx, domain.Policy{
		ID: "p1", Name: "sre-whoami", AppID: &appID, SubjectType: domain.SubjectGroup, SubjectID: "grp-sre",
		PathPattern: "/**", Methods: []string{"GET"}, Effect: domain.EffectAllow, Priority: 10, IsEnabled: true,
		CreatedAt: now, UpdatedAt: now,
	})

	loginRes, err := authSvc.Login(ctx, auth.LoginRequest{
		Identifier: "sreuser",
		Password:   "pass-123",
		ClientIP:   "10.0.0.2",
	})
	if err != nil {
		t.Fatalf("Login failed: %v", err)
	}

	router := NewInternalRouter(InternalDeps{
		AuthHost:    cfg.AuthHost,
		Primary:     primary,
		Cache:       cache,
		ObjectStore: stubPinger{},
		AuthService: authSvc,
	})

	t.Run("200 injects X-Asgard-* trusted headers", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/auth/verify", nil)
		req.Header.Set("X-Forwarded-Host", "whoami.asgard.localhost")
		req.Header.Set("X-Forwarded-Uri", "/headers")
		req.Header.Set("X-Forwarded-Method", "GET")
		req.Header.Set("X-Forwarded-Proto", "https")
		req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: loginRes.RawSessionToken})

		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d body=%s", rec.Code, rec.Body.String())
		}
		if rec.Header().Get("X-Asgard-User") != "sreuser" ||
			rec.Header().Get("X-Asgard-Email") != "sre@asgard.localhost" ||
			rec.Header().Get("X-Asgard-Groups") != "sre" ||
			rec.Header().Get("X-Asgard-Request-Id") == "" {
			t.Fatalf("missing or wrong trusted headers: %v", rec.Header())
		}
	})

	t.Run("bypass path returns 200 without user headers", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/auth/verify", nil)
		req.Header.Set("X-Forwarded-Host", "whoami.asgard.localhost")
		req.Header.Set("X-Forwarded-Uri", "/healthz")
		req.Header.Set("X-Forwarded-Method", "GET")

		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 on bypass path, got %d", rec.Code)
		}
		if rec.Header().Get("X-Asgard-User") != "" || rec.Header().Get("X-Asgard-Request-Id") == "" {
			t.Fatalf("unexpected headers on bypass path: %v", rec.Header())
		}
	})

	t.Run("403 returns HTML for browser and JSON for API", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/auth/verify", nil)
		req.Header.Set("X-Forwarded-Host", "adminer.asgard.localhost")
		req.Header.Set("X-Forwarded-Uri", "/")
		req.Header.Set("X-Forwarded-Method", "GET")
		req.Header.Set("Accept", "text/html")
		req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: loginRes.RawSessionToken})

		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "Access Denied (403)") {
			t.Fatalf("expected HTML 403, got %d body=%s", rec.Code, rec.Body.String())
		}

		apiReq := httptest.NewRequest(http.MethodGet, "/api/auth/verify", nil)
		apiReq.Header.Set("X-Forwarded-Host", "adminer.asgard.localhost")
		apiReq.Header.Set("X-Forwarded-Uri", "/")
		apiReq.Header.Set("X-Forwarded-Method", "GET")
		apiReq.Header.Set("Accept", "application/json")
		apiReq.AddCookie(&http.Cookie{Name: SessionCookieName, Value: loginRes.RawSessionToken})

		apiRec := httptest.NewRecorder()
		router.ServeHTTP(apiRec, apiReq)
		if apiRec.Code != http.StatusForbidden {
			t.Fatalf("expected JSON 403, got %d", apiRec.Code)
		}
		var payload map[string]string
		if err := json.Unmarshal(apiRec.Body.Bytes(), &payload); err != nil || payload["error"] != "forbidden" {
			t.Fatalf("unexpected 403 JSON payload: %s", apiRec.Body.String())
		}
	})
}
