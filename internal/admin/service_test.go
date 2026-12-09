package admin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	cachemem "github.com/arifkurniawan200/asgard/internal/adapter/cache/memory"
	"github.com/arifkurniawan200/asgard/internal/adapter/memorystore"
	"github.com/arifkurniawan200/asgard/internal/adapter/s3store"
	"github.com/arifkurniawan200/asgard/internal/auth"
	"github.com/arifkurniawan200/asgard/internal/config"
	"github.com/arifkurniawan200/asgard/internal/domain"
	"github.com/arifkurniawan200/asgard/internal/port"
)

func setupAdminTest(t *testing.T) (*Service, *auth.Service, *memorystore.Store, *cachemem.Store, *s3store.MemoryStore) {
	t.Helper()
	primary := memorystore.New()
	cache := cachemem.New()
	storage := s3store.NewMemory()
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
	adminSvc := NewService(primary, cache, storage, authSvc, nil, port.RealClock{})
	return adminSvc, authSvc, primary, cache, storage
}

func TestValidateAndDetectIcon_MagicBytes(t *testing.T) {
	validPNG := []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00}
	ct, ext, err := ValidateAndDetectIcon(validPNG)
	if err != nil || ct != "image/png" || ext != "png" {
		t.Fatalf("expected valid PNG, got (%q, %q, %v)", ct, ext, err)
	}

	validWebP := append([]byte("RIFF\x00\x00\x00\x00WEBP"), 0x01, 0x02)
	ct, ext, err = ValidateAndDetectIcon(validWebP)
	if err != nil || ct != "image/webp" || ext != "webp" {
		t.Fatalf("expected valid WebP, got (%q, %q, %v)", ct, ext, err)
	}

	validJPG := []byte{0xFF, 0xD8, 0xFF, 0xE0}
	ct, ext, err = ValidateAndDetectIcon(validJPG)
	if err != nil || ct != "image/jpeg" || ext != "jpg" {
		t.Fatalf("expected valid JPEG, got (%q, %q, %v)", ct, ext, err)
	}

	validICO := []byte{0x00, 0x00, 0x01, 0x00, 0x01, 0x00}
	ct, ext, err = ValidateAndDetectIcon(validICO)
	if err != nil || ct != "image/x-icon" || ext != "ico" {
		t.Fatalf("expected valid ICO, got (%q, %q, %v)", ct, ext, err)
	}

	// Reject SVG XSS payload
	svgPayload := []byte(`<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"></svg>`)
	if _, _, err := ValidateAndDetectIcon(svgPayload); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected SVG rejected with ErrInvalidInput, got %v", err)
	}

	// Reject oversize (> 512 KB)
	oversize := make([]byte, MaxIconBytes+1)
	copy(oversize, validPNG)
	if _, _, err := ValidateAndDetectIcon(oversize); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected oversize icon rejected, got %v", err)
	}
}

func TestAdminService_IconUploadCleanupAndAuditExport(t *testing.T) {
	adminSvc, _, _, _, storage := setupAdminTest(t)
	ctx := context.Background()
	actor := Actor{UserID: "u-admin", Email: "admin@asgard.localhost", ClientIP: "10.0.0.1", ReqID: "req-1"}

	app, err := adminSvc.CreateApp(ctx, AppInput{
		Slug:        "grafana",
		Name:        "Grafana",
		Host:        "grafana.asgard.localhost",
		Category:    "Monitoring",
		BypassPaths: []string{"/api/health"},
		IsEnabled:   true,
	}, actor)
	if err != nil {
		t.Fatalf("CreateApp failed: %v", err)
	}

	png1 := []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x11, 0x22}
	app1, err := adminSvc.UploadAppIcon(ctx, app.ID, png1, actor)
	if err != nil || app1.IconKey == "" {
		t.Fatalf("first UploadAppIcon failed: app=%+v err=%v", app1, err)
	}

	rc, ct, err := adminSvc.GetAppIcon(ctx, app.ID)
	if err != nil || ct != "image/png" {
		t.Fatalf("GetAppIcon failed: ct=%q err=%v", ct, err)
	}
	_ = rc.Close()

	// Second upload must replace and delete old S3 object
	png2 := []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x33, 0x44}
	app2, err := adminSvc.UploadAppIcon(ctx, app.ID, png2, actor)
	if err != nil || app2.IconKey == app1.IconKey {
		t.Fatalf("second UploadAppIcon failed: app=%+v err=%v", app2, err)
	}
	if _, _, err := storage.GetObject(ctx, app1.IconKey); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected old S3 icon %q deleted, got err=%v", app1.IconKey, err)
	}

	// Export audit logs as CSV and JSONL
	csvRes, err := adminSvc.ExportAuditLogs(ctx, domain.AuditFilter{}, domain.ExportCSV, actor)
	if err != nil || !strings.HasSuffix(csvRes.ObjectKey, ".csv") || csvRes.RowCount < 3 || csvRes.DownloadURL == "" {
		t.Fatalf("CSV ExportAuditLogs unexpected: %+v err=%v", csvRes, err)
	}
	csvRC, _, err := storage.GetObject(ctx, csvRes.ObjectKey)
	if err != nil {
		t.Fatalf("expected exported CSV in S3: %v", err)
	}
	csvBytes, _ := io.ReadAll(csvRC)
	_ = csvRC.Close()
	if !strings.Contains(string(csvBytes), "APP_ICON_UPDATED") {
		t.Fatalf("expected APP_ICON_UPDATED in CSV export, got:\n%s", string(csvBytes))
	}

	jsonlRes, err := adminSvc.ExportAuditLogs(ctx, domain.AuditFilter{}, domain.ExportJSONL, actor)
	if err != nil || !strings.HasSuffix(jsonlRes.ObjectKey, ".jsonl") {
		t.Fatalf("JSONL ExportAuditLogs unexpected: %+v err=%v", jsonlRes, err)
	}
	jRC, _, _ := storage.GetObject(ctx, jsonlRes.ObjectKey)
	jBytes, _ := io.ReadAll(jRC)
	_ = jRC.Close()
	firstLine := strings.Split(strings.TrimSpace(string(jBytes)), "\n")[0]
	var ev domain.AuditEvent
	if err := json.Unmarshal([]byte(firstLine), &ev); err != nil {
		t.Fatalf("expected valid JSONL line, got %v (%q)", err, firstLine)
	}
}

func TestAdminService_PortalZeroLeakageSimulationAndIDOR(t *testing.T) {
	adminSvc, authSvc, _, _, _ := setupAdminTest(t)
	ctx := context.Background()
	actor := Actor{UserID: "u-admin", Email: "admin@asgard.localhost", ClientIP: "10.0.0.1", ReqID: "req-2"}

	qaGrp, err := adminSvc.CreateGroup(ctx, GroupInput{Name: "qa", Description: "QA team"}, actor)
	if err != nil {
		t.Fatalf("CreateGroup failed: %v", err)
	}

	alice, err := adminSvc.CreateUser(ctx, CreateUserInput{
		Email:       "alice@asgard.localhost",
		Username:    "alice",
		DisplayName: "Alice QA",
		Password:    "Password!123",
		IsActive:    true,
		GroupIDs:    []string{qaGrp.ID},
	}, actor)
	if err != nil {
		t.Fatalf("CreateUser alice failed: %v", err)
	}
	_, err = adminSvc.CreateUser(ctx, CreateUserInput{
		Email:       "bob@asgard.localhost",
		Username:    "bob",
		DisplayName: "Bob",
		Password:    "Password!123",
		IsActive:    true,
	}, actor)
	if err != nil {
		t.Fatalf("CreateUser bob failed: %v", err)
	}

	whoami, _ := adminSvc.CreateApp(ctx, AppInput{Slug: "whoami", Name: "Whoami", Host: "whoami.asgard.localhost", IsEnabled: true}, actor)
	_, _ = adminSvc.CreateApp(ctx, AppInput{Slug: "adminer", Name: "Adminer", Host: "adminer.asgard.localhost", IsEnabled: true}, actor)

	_, err = adminSvc.CreatePolicy(ctx, PolicyInput{
		Name:        "qa-whoami-read",
		AppID:       &whoami.ID,
		SubjectType: domain.SubjectGroup,
		SubjectID:   qaGrp.ID,
		PathPattern: "/**",
		Methods:     []string{"GET"},
		Effect:      domain.EffectAllow,
		Priority:    10,
		IsEnabled:   true,
	}, actor)
	if err != nil {
		t.Fatalf("CreatePolicy failed: %v", err)
	}

	aliceLogin, err := authSvc.Login(ctx, auth.LoginRequest{Identifier: "alice", Password: "Password!123", ClientIP: "10.0.0.5"})
	if err != nil {
		t.Fatalf("alice login failed: %v", err)
	}
	bobLogin, err := authSvc.Login(ctx, auth.LoginRequest{Identifier: "bob", Password: "Password!123", ClientIP: "10.0.0.6"})
	if err != nil {
		t.Fatalf("bob login failed: %v", err)
	}

	aliceSession, err := authSvc.AuthenticateSession(ctx, aliceLogin.RawSessionToken)
	if err != nil {
		t.Fatalf("AuthenticateSession alice failed: %v", err)
	}

	// Portal zero-leakage: alice sees only whoami (not adminer)
	portalApps, err := adminSvc.ListPortalApps(ctx, aliceSession)
	if err != nil || len(portalApps) != 1 || portalApps[0].Slug != "whoami" {
		t.Fatalf("expected only whoami in alice portal, got %+v err=%v", portalApps, err)
	}

	// Simulator verifies allow on whoami GET and deny on adminer GET
	simAllow, err := adminSvc.SimulatePolicy(ctx, SimulateRequest{
		UserID: alice.ID, Host: "whoami.asgard.localhost", Path: "/headers", Method: "GET",
	})
	if err != nil || simAllow.Decision != domain.DecisionAllow {
		t.Fatalf("expected simulator ALLOW, got %+v err=%v", simAllow, err)
	}
	simDeny, err := adminSvc.SimulatePolicy(ctx, SimulateRequest{
		UserID: alice.ID, Host: "adminer.asgard.localhost", Path: "/", Method: "GET",
	})
	if err != nil || simDeny.Decision != domain.DecisionDeny {
		t.Fatalf("expected simulator DENY, got %+v err=%v", simDeny, err)
	}

	// IDOR guard: alice cannot revoke bob's session via RevokeOwnSession
	if err := adminSvc.RevokeOwnSession(ctx, alice.ID, bobLogin.Session.ID, Actor{UserID: alice.ID, Email: alice.Email}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden on IDOR session revoke, got %v", err)
	}

	// Deactivating alice immediately revokes her cached session
	inactive := false
	if _, err := adminSvc.UpdateUser(ctx, alice.ID, UpdateUserInput{IsActive: &inactive}, actor); err != nil {
		t.Fatalf("UpdateUser deactivate failed: %v", err)
	}
	verifyAfter := authSvc.VerifyForwardAuth(ctx, auth.VerifyRequest{
		ForwardedHost:   "whoami.asgard.localhost",
		ForwardedURI:    "/",
		ForwardedMethod: "GET",
		RawSessionToken: aliceLogin.RawSessionToken,
		Accept:          "application/json",
	})
	if verifyAfter.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected immediate 401 after deactivation, got %+v", verifyAfter)
	}
}
