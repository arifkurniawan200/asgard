package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	cachemem "github.com/arifkurniawan200/asgard/internal/adapter/cache/memory"
	"github.com/arifkurniawan200/asgard/internal/adapter/memorystore"
	"github.com/arifkurniawan200/asgard/internal/config"
	"github.com/arifkurniawan200/asgard/internal/domain"
)

type fakeClock struct {
	now time.Time
}

func (f *fakeClock) Now() time.Time { return f.now }

func testServiceSetup(t *testing.T) (*Service, *memorystore.Store, *cachemem.Store, *fakeClock) {
	t.Helper()
	primary := memorystore.New()
	cache := cachemem.New()
	clk := &fakeClock{now: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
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
	svc := NewService(primary, cache, cfg, nil, clk, WithLoginRateLimits(5, 3, 5*time.Minute))
	return svc, primary, cache, clk
}

func seedUserAppPolicy(t *testing.T, svc *Service, primary *memorystore.Store, clk *fakeClock) {
	t.Helper()
	ctx := context.Background()
	now := clk.Now()

	if err := svc.BootstrapSuperadmin(ctx, "admin@asgard.localhost", "super-secret-123"); err != nil {
		t.Fatalf("BootstrapSuperadmin failed: %v", err)
	}
	// Second call must be idempotent.
	if err := svc.BootstrapSuperadmin(ctx, "other@asgard.localhost", "other-123"); err != nil {
		t.Fatalf("idempotent BootstrapSuperadmin failed: %v", err)
	}

	sreGroup := domain.Group{ID: "grp-sre", Name: "sre", CreatedAt: now}
	if err := primary.CreateGroup(ctx, sreGroup); err != nil {
		t.Fatalf("CreateGroup sre failed: %v", err)
	}

	pwHash, err := HashPassword("dev-password-123")
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	alice := domain.User{
		ID:           "usr-alice",
		Email:        "alice@asgard.localhost",
		Username:     "alice",
		DisplayName:  "Alice SRE",
		PasswordHash: pwHash,
		IsActive:     true,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := primary.CreateUser(ctx, alice); err != nil {
		t.Fatalf("CreateUser alice failed: %v", err)
	}
	if err := primary.SetUserGroups(ctx, alice.ID, []string{"grp-sre"}); err != nil {
		t.Fatalf("SetUserGroups failed: %v", err)
	}

	whoami := domain.ProtectedApp{
		ID:          "app-whoami",
		Slug:        "whoami",
		Name:        "Whoami",
		Host:        "whoami.asgard.localhost",
		BypassPaths: []string{"/healthz"},
		IsEnabled:   true,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	adminer := domain.ProtectedApp{
		ID:        "app-adminer",
		Slug:      "adminer",
		Name:      "Adminer",
		Host:      "adminer.asgard.localhost",
		IsEnabled: true,
		CreatedAt: now,
		UpdatedAt: now,
	}
	for _, app := range []domain.ProtectedApp{whoami, adminer} {
		if err := primary.CreateApp(ctx, app); err != nil {
			t.Fatalf("CreateApp failed: %v", err)
		}
	}

	appID := whoami.ID
	if err := primary.CreatePolicy(ctx, domain.Policy{
		ID:          "pol-sre-whoami",
		Name:        "Allow SRE Whoami",
		AppID:       &appID,
		SubjectType: domain.SubjectGroup,
		SubjectID:   "grp-sre",
		PathPattern: "/**",
		Methods:     []string{"GET"},
		Effect:      domain.EffectAllow,
		Priority:    10,
		IsEnabled:   true,
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatalf("CreatePolicy failed: %v", err)
	}
}

func TestService_LoginForwardAuthAndInstantRevocation(t *testing.T) {
	svc, primary, _, clk := testServiceSetup(t)
	seedUserAppPolicy(t, svc, primary, clk)
	ctx := context.Background()

	// 1. Unauthenticated browser -> 302 with validated ?rd=
	res := svc.VerifyForwardAuth(ctx, VerifyRequest{
		ForwardedHost:   "whoami.asgard.localhost",
		ForwardedURI:    "/headers?foo=bar",
		ForwardedMethod: "GET",
		ForwardedProto:  "https",
		Accept:          "text/html",
		ClientIP:        "10.0.0.5",
	})
	if res.StatusCode != 302 || !strings.HasPrefix(res.RedirectLocation, "https://auth.asgard.localhost/login?rd=") {
		t.Fatalf("expected 302 redirect to login with rd, got %+v", res)
	}

	// 2. Unauthenticated API -> 401
	apiRes := svc.VerifyForwardAuth(ctx, VerifyRequest{
		ForwardedHost:   "whoami.asgard.localhost",
		ForwardedURI:    "/api/data",
		ForwardedMethod: "GET",
		Accept:          "application/json",
	})
	if apiRes.StatusCode != 401 {
		t.Fatalf("expected 401 for API unauthenticated, got %+v", apiRes)
	}

	// 3. Bypass path -> 200 OK with RequestID ONLY (no user identity headers)
	bypassRes := svc.VerifyForwardAuth(ctx, VerifyRequest{
		ForwardedHost:   "whoami.asgard.localhost",
		ForwardedURI:    "/healthz",
		ForwardedMethod: "GET",
	})
	if bypassRes.StatusCode != 200 || bypassRes.Headers == nil || bypassRes.Headers.RequestID == "" || bypassRes.Headers.User != "" {
		t.Fatalf("unexpected bypass result: %+v", bypassRes)
	}

	// 4. Login with evil ?rd= falls back to /portal, returns fresh opaque token
	loginRes, err := svc.Login(ctx, LoginRequest{
		Identifier:  "alice",
		Password:    "dev-password-123",
		RedirectURL: "https://evil.example.com/steal",
		ClientIP:    "10.0.0.5",
		UserAgent:   "test-agent",
	})
	if err != nil {
		t.Fatalf("Login failed: %v", err)
	}
	if loginRes.RedirectTo != "/portal" || loginRes.RawSessionToken == "" {
		t.Fatalf("unexpected login result: %+v", loginRes)
	}

	// 5. Authenticated request to allowed app -> 200 + TrustedHeaders
	allowRes := svc.VerifyForwardAuth(ctx, VerifyRequest{
		ForwardedHost:   "whoami.asgard.localhost",
		ForwardedURI:    "/headers",
		ForwardedMethod: "GET",
		RawSessionToken: loginRes.RawSessionToken,
		ClientIP:        "10.0.0.5",
	})
	if allowRes.StatusCode != 200 || allowRes.Headers == nil {
		t.Fatalf("expected 200 allow, got %+v", allowRes)
	}
	if allowRes.Headers.User != "alice" || allowRes.Headers.Email != "alice@asgard.localhost" || allowRes.Headers.Groups != "sre" {
		t.Fatalf("unexpected trusted headers: %+v", allowRes.Headers)
	}

	// 6. Default-Deny on Adminer (no policy for SRE) -> 403
	denyRes := svc.VerifyForwardAuth(ctx, VerifyRequest{
		ForwardedHost:   "adminer.asgard.localhost",
		ForwardedURI:    "/",
		ForwardedMethod: "GET",
		RawSessionToken: loginRes.RawSessionToken,
		Accept:          "text/html",
	})
	if denyRes.StatusCode != 403 {
		t.Fatalf("expected 403 default-deny on adminer, got %+v", denyRes)
	}

	// 7. Instant session revocation purges cache immediately
	if err := svc.RevokeAllUserSessions(ctx, "usr-alice", "admin", "admin@asgard.localhost", "10.0.0.1", "req-rev"); err != nil {
		t.Fatalf("RevokeAllUserSessions failed: %v", err)
	}
	afterRevoke := svc.VerifyForwardAuth(ctx, VerifyRequest{
		ForwardedHost:   "whoami.asgard.localhost",
		ForwardedURI:    "/headers",
		ForwardedMethod: "GET",
		RawSessionToken: loginRes.RawSessionToken,
		Accept:          "application/json",
	})
	if afterRevoke.StatusCode != 401 {
		t.Fatalf("expected immediate 401 after revocation, got %+v", afterRevoke)
	}

	// 8. Verify audit trail recorded login, allow, deny, and revoke events
	events, err := primary.QueryAuditEvents(ctx, domain.AuditFilter{Limit: 50})
	if err != nil || len(events) < 5 {
		t.Fatalf("expected >= 5 audit events, got %d err=%v", len(events), err)
	}
}

func TestService_LoginRateLimitAndInactiveUser(t *testing.T) {
	svc, primary, _, clk := testServiceSetup(t)
	seedUserAppPolicy(t, svc, primary, clk)
	ctx := context.Background()

	// Disable alice
	alice, err := primary.GetUserByID(ctx, "usr-alice")
	if err != nil {
		t.Fatalf("GetUserByID failed: %v", err)
	}
	alice.IsActive = false
	if err := primary.UpdateUser(ctx, alice); err != nil {
		t.Fatalf("UpdateUser failed: %v", err)
	}

	// Even with right password, inactive user cannot login
	_, err = svc.Login(ctx, LoginRequest{
		Identifier: "alice@asgard.localhost",
		Password:   "dev-password-123",
		ClientIP:   "192.0.2.10",
	})
	if !errors.Is(err, domain.ErrUnauthenticated) {
		t.Fatalf("expected ErrUnauthenticated for inactive user, got %v", err)
	}

	// Exhaust identifier rate limit (configured to 3 in testServiceSetup)
	for range 2 {
		_, _ = svc.Login(ctx, LoginRequest{
			Identifier: "alice@asgard.localhost",
			Password:   "wrong",
			ClientIP:   "192.0.2.11",
		})
	}
	_, err = svc.Login(ctx, LoginRequest{
		Identifier: "alice@asgard.localhost",
		Password:   "wrong",
		ClientIP:   "192.0.2.12",
	})
	if !errors.Is(err, domain.ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited after 3 identifier attempts, got %v", err)
	}
}

func TestService_FailClosedWhenPrimaryStoreUnavailable(t *testing.T) {
	svc, primary, _, clk := testServiceSetup(t)
	seedUserAppPolicy(t, svc, primary, clk)
	ctx := context.Background()

	// Inject PrimaryStore outage before bundle/session is cached
	primary.ForceErr = errors.New("postgres connection timeout")
	res := svc.VerifyForwardAuth(ctx, VerifyRequest{
		ForwardedHost:   "whoami.asgard.localhost",
		ForwardedURI:    "/",
		ForwardedMethod: "GET",
		Accept:          "application/json",
	})
	if res.StatusCode != 503 || res.Reason != "dependency_unavailable" {
		t.Fatalf("expected fail-closed 503 when primary store fails, got %+v", res)
	}
}
