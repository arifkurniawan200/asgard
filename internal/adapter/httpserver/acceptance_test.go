package httpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/arifkurniawan200/asgard/internal/adapter/cache/sqlite"
	"github.com/arifkurniawan200/asgard/internal/adapter/memorystore"
	"github.com/arifkurniawan200/asgard/internal/adapter/s3store"
	"github.com/arifkurniawan200/asgard/internal/admin"
	"github.com/arifkurniawan200/asgard/internal/auth"
	"github.com/arifkurniawan200/asgard/internal/config"
	"github.com/arifkurniawan200/asgard/internal/port"
	"github.com/arifkurniawan200/asgard/web"
)

// TestMVPAcceptanceCriteria_AC1_To_AC9 verifies all 9 PRD MVP Acceptance Criteria end-to-end
// against a real SQLite WAL EphemeralStore, embedded SPA, ForwardAuth internal listener (:8081),
// and public listener (:8080).
func TestMVPAcceptanceCriteria_AC1_To_AC9(t *testing.T) {
	ctx := context.Background()
	cachePath := filepath.Join(t.TempDir(), "asgard_ac.db")
	cacheStore, err := sqlite.New(ctx, cachePath)
	if err != nil {
		t.Fatalf("failed creating sqlite WAL cache: %v", err)
	}
	t.Cleanup(func() { _ = cacheStore.Close() })

	primary := memorystore.New()
	storage := s3store.NewMemory()
	cfg := config.Config{
		Env:                    "production",
		BaseDomain:             "asgard.localhost",
		AuthHost:               "auth.asgard.localhost",
		CookieSecure:           true,
		SessionTTL:             24 * time.Hour,
		SessionIdleTTL:         8 * time.Hour,
		CacheDriver:            config.CacheDriverSQLite,
		SQLiteCachePath:        cachePath,
		CacheSessionTTL:        120 * time.Second,
		CachePolicyTTL:         30 * time.Second,
		StorageDriver:          config.StorageDriverMemory,
		BootstrapAdminEmail:    "admin@asgard.localhost",
		BootstrapAdminPassword: "super-admin-pass-123",
		SeedDemo:               true,
	}

	authSvc := auth.NewService(primary, cacheStore, cfg, nil, port.RealClock{})
	if err := authSvc.BootstrapSuperadmin(ctx, cfg.BootstrapAdminEmail, cfg.BootstrapAdminPassword); err != nil {
		t.Fatalf("BootstrapSuperadmin failed: %v", err)
	}
	adminSvc := admin.NewService(primary, cacheStore, storage, authSvc, nil, port.RealClock{})

	// Run SeedDemoData twice to verify idempotency.
	if err := adminSvc.SeedDemoData(ctx, cfg.BaseDomain); err != nil {
		t.Fatalf("first SeedDemoData failed: %v", err)
	}
	if err := adminSvc.SeedDemoData(ctx, cfg.BaseDomain); err != nil {
		t.Fatalf("second SeedDemoData failed: %v", err)
	}

	pub := NewPublicRouter(PublicDeps{
		Config:       cfg,
		AuthService:  authSvc,
		AdminService: adminSvc,
		SPAFS:        web.DistFS(),
	})
	intl := NewInternalRouter(InternalDeps{
		AuthHost:    cfg.AuthHost,
		Primary:     primary,
		Cache:       cacheStore,
		ObjectStore: storage,
		AuthService: authSvc,
	})

	loginAndGetRedirect := func(identifier, password, rd string) (*http.Cookie, *http.Cookie, string) {
		payload, _ := json.Marshal(map[string]string{
			"identifier":   identifier,
			"password":     password,
			"redirect_url": rd,
		})
		req := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader(payload))
		req.Header.Set("Origin", "https://auth.asgard.localhost")
		rec := httptest.NewRecorder()
		pub.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("login failed for %s: %d %s", identifier, rec.Code, rec.Body.String())
		}
		var body struct {
			RedirectTo string `json:"redirect_to"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		var sessC, csrfC *http.Cookie
		for _, c := range rec.Result().Cookies() {
			if c.Name == SessionCookieName {
				sessC = c
			}
			if c.Name == CSRFCookieName {
				csrfC = c
			}
		}
		return sessC, csrfC, body.RedirectTo
	}

	forwardCheck := func(host, uri, method, accept string, sess *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/auth/verify", nil)
		req.Header.Set("X-Forwarded-Host", host)
		req.Header.Set("X-Forwarded-Uri", uri)
		req.Header.Set("X-Forwarded-Method", method)
		req.Header.Set("X-Forwarded-Proto", "https")
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		if sess != nil {
			req.AddCookie(sess)
		}
		rec := httptest.NewRecorder()
		intl.ServeHTTP(rec, req)
		return rec
	}

	t.Run("AC1_UnauthenticatedBrowserRedirect", func(t *testing.T) {
		rec := forwardCheck("whoami.asgard.localhost", "/headers?x=1", "GET", "text/html", nil)
		if rec.Code != http.StatusFound {
			t.Fatalf("expected 302, got %d", rec.Code)
		}
		loc := rec.Header().Get("Location")
		parsed, err := url.Parse(loc)
		if err != nil || parsed.Host != "auth.asgard.localhost" || parsed.Path != "/login" {
			t.Fatalf("unexpected login location: %q", loc)
		}
		rd := parsed.Query().Get("rd")
		if rd != "https://whoami.asgard.localhost/headers?x=1" {
			t.Fatalf("unexpected rd param: %q", rd)
		}
		_, _, redirectTo := loginAndGetRedirect("qauser", "qa-demo-password", rd)
		if redirectTo != rd {
			t.Fatalf("expected post-login redirect %q, got %q", rd, redirectTo)
		}
	})

	t.Run("AC2_UnauthenticatedAPIReturns401JSON", func(t *testing.T) {
		rec := forwardCheck("whoami.asgard.localhost", "/api/info", "GET", "application/json", nil)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", rec.Code)
		}
	})

	t.Run("AC3_AntiOpenRedirect", func(t *testing.T) {
		_, _, redirectTo := loginAndGetRedirect("qauser", "qa-demo-password", "https://evil.example.com/phish")
		if redirectTo != "/portal" {
			t.Fatalf("expected evil rd neutralized to /portal, got %q", redirectTo)
		}
	})

	qaSess, _, _ := loginAndGetRedirect("qauser", "qa-demo-password", "")
	adminSess, adminCSRF, _ := loginAndGetRedirect("admin", "super-admin-pass-123", "")

	t.Run("AC4_DefaultDenyAndPortalZeroLeakage", func(t *testing.T) {
		denyRec := forwardCheck("adminer.asgard.localhost", "/", "GET", "text/html", qaSess)
		if denyRec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 default-deny on adminer for qauser, got %d", denyRec.Code)
		}

		portalReq := httptest.NewRequest(http.MethodGet, "/api/portal/apps", nil)
		portalReq.AddCookie(qaSess)
		portalRec := httptest.NewRecorder()
		pub.ServeHTTP(portalRec, portalReq)
		if portalRec.Code != http.StatusOK {
			t.Fatalf("expected 200 on /api/portal/apps, got %d", portalRec.Code)
		}
		body := portalRec.Body.String()
		if !strings.Contains(body, "whoami.asgard.localhost") || !strings.Contains(body, "grafana.asgard.localhost") {
			t.Fatalf("expected whoami and grafana visible to qauser, got %s", body)
		}
		if strings.Contains(body, "adminer.asgard.localhost") || strings.Contains(body, "traefik.asgard.localhost") {
			t.Fatalf("zero-leakage violated: restricted apps leaked to qauser portal: %s", body)
		}
	})

	t.Run("AC5_ExplicitDenyAndGranularMethods", func(t *testing.T) {
		if rec := forwardCheck("whoami.asgard.localhost", "/api/item", "GET", "application/json", qaSess); rec.Code != http.StatusOK {
			t.Fatalf("expected GET allowed on whoami, got %d", rec.Code)
		}
		if rec := forwardCheck("whoami.asgard.localhost", "/api/item", "DELETE", "application/json", qaSess); rec.Code != http.StatusForbidden {
			t.Fatalf("expected explicit deny on DELETE /api/item, got %d", rec.Code)
		}
		if rec := forwardCheck("whoami.asgard.localhost", "/api/item", "POST", "application/json", qaSess); rec.Code != http.StatusForbidden {
			t.Fatalf("expected default-deny on POST /api/item, got %d", rec.Code)
		}
	})

	t.Run("AC6_AntiHeaderSpoofingAndVerifyIsolation", func(t *testing.T) {
		pubVerify := httptest.NewRequest(http.MethodGet, "/api/auth/verify", nil)
		pubVerify.Header.Set("X-Asgard-User", "admin")
		pubRec := httptest.NewRecorder()
		pub.ServeHTTP(pubRec, pubVerify)
		if pubRec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 on public /api/auth/verify, got %d", pubRec.Code)
		}

		// Bypass path on internal listener must never leak user headers even if client sends X-Asgard-User.
		bypassReq := httptest.NewRequest(http.MethodGet, "/api/auth/verify", nil)
		bypassReq.Header.Set("X-Forwarded-Host", "whoami.asgard.localhost")
		bypassReq.Header.Set("X-Forwarded-Uri", "/healthz")
		bypassReq.Header.Set("X-Forwarded-Method", "GET")
		bypassReq.Header.Set("X-Asgard-User", "admin")
		bypassRec := httptest.NewRecorder()
		intl.ServeHTTP(bypassRec, bypassReq)
		if bypassRec.Code != http.StatusOK || bypassRec.Header().Get("X-Asgard-User") != "" {
			t.Fatalf("expected clean bypass without X-Asgard-User, got %d hdr=%v", bypassRec.Code, bypassRec.Header())
		}
	})

	t.Run("AC7_InstantSessionRevocationPurgesSQLiteCache", func(t *testing.T) {
		// Warm cache with an allowed check first.
		if rec := forwardCheck("whoami.asgard.localhost", "/", "GET", "application/json", qaSess); rec.Code != http.StatusOK {
			t.Fatalf("expected initial 200 to warm SQLite cache, got %d", rec.Code)
		}
		qaUser, err := primary.GetUserByEmailOrUsername(ctx, "qauser")
		if err != nil {
			t.Fatalf("lookup qauser failed: %v", err)
		}

		revReq := httptest.NewRequest(http.MethodPost, "/api/admin/users/"+qaUser.ID+"/revoke-sessions", nil)
		revReq.Header.Set("Origin", "https://auth.asgard.localhost")
		revReq.Header.Set("X-CSRF-Token", adminCSRF.Value)
		revReq.AddCookie(adminSess)
		revReq.AddCookie(adminCSRF)
		revRec := httptest.NewRecorder()
		pub.ServeHTTP(revRec, revReq)
		if revRec.Code != http.StatusOK {
			t.Fatalf("expected 200 revoking qauser sessions, got %d %s", revRec.Code, revRec.Body.String())
		}

		afterRevoke := forwardCheck("whoami.asgard.localhost", "/", "GET", "application/json", qaSess)
		if afterRevoke.Code != http.StatusUnauthorized {
			t.Fatalf("expected immediate 401 after SQLite cache purge, got %d", afterRevoke.Code)
		}
	})

	t.Run("AC8_GrafanaAutoLoginHeadersAndTraefikDogfooding", func(t *testing.T) {
		qaSess2, _, _ := loginAndGetRedirect("qauser", "qa-demo-password", "")

		grafRec := forwardCheck("grafana.asgard.localhost", "/", "GET", "text/html", qaSess2)
		if grafRec.Code != http.StatusOK ||
			grafRec.Header().Get("X-Asgard-User") != "qauser" ||
			grafRec.Header().Get("X-Asgard-Email") != "qa@asgard.localhost" ||
			grafRec.Header().Get("X-Asgard-Groups") != "qa" {
			t.Fatalf("unexpected grafana auth proxy headers: code=%d hdr=%v", grafRec.Code, grafRec.Header())
		}

		traefikDeny := forwardCheck("traefik.asgard.localhost", "/dashboard/", "GET", "text/html", qaSess2)
		if traefikDeny.Code != http.StatusForbidden {
			t.Fatalf("expected qauser denied on traefik dashboard, got %d", traefikDeny.Code)
		}

		traefikAllow := forwardCheck("traefik.asgard.localhost", "/dashboard/", "GET", "text/html", adminSess)
		if traefikAllow.Code != http.StatusOK || traefikAllow.Header().Get("X-Asgard-User") != "admin" {
			t.Fatalf("expected admin allowed on traefik dashboard, got %d", traefikAllow.Code)
		}
	})

	t.Run("AC9_AuditTrailAndS3Assets", func(t *testing.T) {
		logsReq := httptest.NewRequest(http.MethodGet, "/api/admin/audit-logs?limit=50", nil)
		logsReq.AddCookie(adminSess)
		logsRec := httptest.NewRecorder()
		pub.ServeHTTP(logsRec, logsReq)
		if logsRec.Code != http.StatusOK || !strings.Contains(logsRec.Body.String(), "ACCESS_DENIED_POLICY") {
			t.Fatalf("expected audit logs containing ACCESS_DENIED_POLICY, got %d %s", logsRec.Code, logsRec.Body.String())
		}

		// Reject SVG upload (XSS prevention) and accept + stream PNG icon via S3
		grafApp, err := primary.GetAppByHost(ctx, "grafana.asgard.localhost")
		if err != nil {
			t.Fatalf("GetAppByHost grafana failed: %v", err)
		}
		uploadIcon := func(payload []byte) *httptest.ResponseRecorder {
			var buf bytes.Buffer
			mw := multipart.NewWriter(&buf)
			fw, _ := mw.CreateFormFile("icon", "grafana.png")
			_, _ = fw.Write(payload)
			_ = mw.Close()

			req := httptest.NewRequest(http.MethodPost, "/api/admin/apps/"+grafApp.ID+"/icon", &buf)
			req.Header.Set("Content-Type", mw.FormDataContentType())
			req.Header.Set("Origin", "https://auth.asgard.localhost")
			req.Header.Set("X-CSRF-Token", adminCSRF.Value)
			req.AddCookie(adminSess)
			req.AddCookie(adminCSRF)
			rec := httptest.NewRecorder()
			pub.ServeHTTP(rec, req)
			return rec
		}

		if svgRec := uploadIcon([]byte(`<svg onload="alert(1)"></svg>`)); svgRec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 rejecting SVG upload, got %d", svgRec.Code)
		}

		pngBytes := []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x01, 0x02}
		if upRec := uploadIcon(pngBytes); upRec.Code != http.StatusOK {
			t.Fatalf("expected 200 uploading grafana PNG icon, got %d %s", upRec.Code, upRec.Body.String())
		}

		iconGet := httptest.NewRequest(http.MethodGet, "/api/portal/apps/"+grafApp.ID+"/icon", nil)
		iconGet.AddCookie(adminSess)
		iconRec := httptest.NewRecorder()
		pub.ServeHTTP(iconRec, iconGet)
		gotIcon, _ := io.ReadAll(iconRec.Result().Body)
		if iconRec.Code != http.StatusOK || !bytes.Equal(gotIcon, pngBytes) {
			t.Fatalf("expected streamed PNG icon, got %d len=%d", iconRec.Code, len(gotIcon))
		}

		expReq := httptest.NewRequest(http.MethodPost, "/api/admin/audit-logs/export", bytes.NewReader([]byte(`{"format":"jsonl"}`)))
		expReq.Header.Set("Origin", "https://auth.asgard.localhost")
		expReq.Header.Set("X-CSRF-Token", adminCSRF.Value)
		expReq.AddCookie(adminSess)
		expReq.AddCookie(adminCSRF)
		expRec := httptest.NewRecorder()
		pub.ServeHTTP(expRec, expReq)
		if expRec.Code != http.StatusOK || !strings.Contains(expRec.Body.String(), "exports/audit/") {
			t.Fatalf("expected S3 export URL, got %d %s", expRec.Code, expRec.Body.String())
		}
	})
}
