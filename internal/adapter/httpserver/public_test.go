package httpserver

import (
	"bytes"
	"context"
	"encoding/json"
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

func setupPublicTestRouters(t *testing.T) (http.Handler, http.Handler, *memorystore.Store, config.Config) {
	t.Helper()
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
	authSvc := auth.NewService(primary, cache, cfg, nil, port.RealClock{}, auth.WithLoginRateLimits(5, 3, 5*time.Minute))

	ctx := context.Background()
	now := time.Now().UTC()
	pwHash, _ := auth.HashPassword("StrongPass!123")
	_ = primary.CreateGroup(ctx, domain.Group{ID: "grp-admins", Name: "admins", CreatedAt: now})
	_ = primary.CreateUser(ctx, domain.User{
		ID: "u-admin", Email: "admin@asgard.localhost", Username: "admin", DisplayName: "Admin",
		PasswordHash: pwHash, IsActive: true, IsSuperadmin: true, CreatedAt: now, UpdatedAt: now,
	})
	_ = primary.SetUserGroups(ctx, "u-admin", []string{"grp-admins"})
	_ = primary.CreateApp(ctx, domain.ProtectedApp{
		ID: "app-whoami", Slug: "whoami", Name: "Whoami", Host: "whoami.asgard.localhost",
		IsEnabled: true, CreatedAt: now, UpdatedAt: now,
	})

	pub := NewPublicRouter(PublicDeps{Config: cfg, AuthService: authSvc})
	intl := NewInternalRouter(InternalDeps{
		AuthHost:    cfg.AuthHost,
		Primary:     primary,
		Cache:       cache,
		ObjectStore: stubPinger{},
		AuthService: authSvc,
	})
	return pub, intl, primary, cfg
}

func TestPublicRouter_InfoLoginAndVerifyIsolation(t *testing.T) {
	pub, _, _, _ := setupPublicTestRouters(t)

	req := httptest.NewRequest(http.MethodGet, "/api/info", nil)
	rec := httptest.NewRecorder()
	pub.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/info, got %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/login?rd=https://whoami.asgard.localhost/", nil)
	rec = httptest.NewRecorder()
	pub.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Asgard SSO") {
		t.Fatalf("expected 200 login HTML, got %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/auth/verify", nil)
	rec = httptest.NewRecorder()
	pub.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("SECURITY VIOLATION: expected 404 on public /api/auth/verify, got %d", rec.Code)
	}
}

func TestPublicRouter_LoginMeCSRFAndLogoutRevocation(t *testing.T) {
	pub, intl, _, _ := setupPublicTestRouters(t)

	// 1. /api/auth/me without session -> 401
	meReq := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	meRec := httptest.NewRecorder()
	pub.ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on /api/auth/me without cookie, got %d", meRec.Code)
	}

	// 2. Cross-origin login rejected -> 403
	evilPayload := []byte(`{"identifier":"admin","password":"StrongPass!123"}`)
	evilReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader(evilPayload))
	evilReq.Header.Set("Origin", "https://evil.example.com")
	evilRec := httptest.NewRecorder()
	pub.ServeHTTP(evilRec, evilReq)
	if evilRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-origin login, got %d", evilRec.Code)
	}

	// 3. Valid login -> 200 + secure cookies + open redirect rejected
	loginPayload := []byte(`{"identifier":"admin@asgard.localhost","password":"StrongPass!123","redirect_url":"https://evil.example.com"}`)
	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader(loginPayload))
	loginReq.Header.Set("Origin", "https://auth.asgard.localhost")
	loginRec := httptest.NewRecorder()
	pub.ServeHTTP(loginRec, loginReq)

	if loginRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid login, got %d body=%s", loginRec.Code, loginRec.Body.String())
	}

	var loginBody map[string]any
	if err := json.Unmarshal(loginRec.Body.Bytes(), &loginBody); err != nil {
		t.Fatalf("invalid login response JSON: %v", err)
	}
	if loginBody["redirect_to"] != "/portal" {
		t.Fatalf("expected evil redirect normalized to /portal, got %v", loginBody["redirect_to"])
	}

	var sessionCookie, csrfCookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == SessionCookieName {
			sessionCookie = c
		}
		if c.Name == CSRFCookieName {
			csrfCookie = c
		}
	}
	if sessionCookie == nil || !sessionCookie.HttpOnly || !sessionCookie.Secure || sessionCookie.SameSite != http.SameSiteLaxMode || sessionCookie.Domain != "asgard.localhost" {
		t.Fatalf("session cookie missing security attributes: %+v", sessionCookie)
	}
	if csrfCookie == nil || csrfCookie.Value == "" {
		t.Fatalf("expected non-empty CSRF cookie")
	}

	// 4. /api/auth/me with cookie -> 200
	meReq2 := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	meReq2.AddCookie(sessionCookie)
	meRec2 := httptest.NewRecorder()
	pub.ServeHTTP(meRec2, meReq2)
	if meRec2.Code != http.StatusOK || !strings.Contains(meRec2.Body.String(), "admin@asgard.localhost") {
		t.Fatalf("expected 200 with user info, got %d body=%s", meRec2.Code, meRec2.Body.String())
	}

	// 5. Logout without CSRF header -> 403
	badLogout := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	badLogout.Header.Set("Origin", "https://auth.asgard.localhost")
	badLogout.AddCookie(sessionCookie)
	badLogout.AddCookie(csrfCookie)
	badLogoutRec := httptest.NewRecorder()
	pub.ServeHTTP(badLogoutRec, badLogout)
	if badLogoutRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when X-CSRF-Token missing, got %d", badLogoutRec.Code)
	}

	// 6. Logout with valid CSRF token -> 200 & revokes session immediately
	goodLogout := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	goodLogout.Header.Set("Origin", "https://auth.asgard.localhost")
	goodLogout.Header.Set("X-CSRF-Token", csrfCookie.Value)
	goodLogout.AddCookie(sessionCookie)
	goodLogout.AddCookie(csrfCookie)
	goodLogoutRec := httptest.NewRecorder()
	pub.ServeHTTP(goodLogoutRec, goodLogout)
	if goodLogoutRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid logout, got %d body=%s", goodLogoutRec.Code, goodLogoutRec.Body.String())
	}

	// 7. Subsequent /api/auth/me and :8081 /api/auth/verify reject revoked token
	meReq3 := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	meReq3.AddCookie(sessionCookie)
	meRec3 := httptest.NewRecorder()
	pub.ServeHTTP(meRec3, meReq3)
	if meRec3.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", meRec3.Code)
	}

	verifyReq := httptest.NewRequest(http.MethodGet, "/api/auth/verify", nil)
	verifyReq.Header.Set("X-Forwarded-Host", "whoami.asgard.localhost")
	verifyReq.Header.Set("Accept", "application/json")
	verifyReq.AddCookie(sessionCookie)
	verifyRec := httptest.NewRecorder()
	intl.ServeHTTP(verifyRec, verifyReq)
	if verifyRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on ForwardAuth after logout, got %d", verifyRec.Code)
	}
}
