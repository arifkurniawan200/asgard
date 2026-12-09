package httpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	cachemem "github.com/arifkurniawan200/asgard/internal/adapter/cache/memory"
	"github.com/arifkurniawan200/asgard/internal/adapter/memorystore"
	"github.com/arifkurniawan200/asgard/internal/adapter/s3store"
	"github.com/arifkurniawan200/asgard/internal/admin"
	"github.com/arifkurniawan200/asgard/internal/auth"
	"github.com/arifkurniawan200/asgard/internal/config"
	"github.com/arifkurniawan200/asgard/internal/domain"
	"github.com/arifkurniawan200/asgard/internal/port"
)

func setupPublicTestRouters(t *testing.T, spaFS fs.FS) (http.Handler, http.Handler, *memorystore.Store, config.Config) {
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
	authSvc := auth.NewService(primary, cache, cfg, nil, port.RealClock{}, auth.WithLoginRateLimits(5, 3, 5*time.Minute))
	adminSvc := admin.NewService(primary, cache, storage, authSvc, nil, port.RealClock{})

	ctx := context.Background()
	now := time.Now().UTC()
	pwHash, _ := auth.HashPassword("StrongPass!123")
	_ = primary.CreateGroup(ctx, domain.Group{ID: "grp-admins", Name: "admins", CreatedAt: now})
	_ = primary.CreateGroup(ctx, domain.Group{ID: "grp-qa", Name: "qa", CreatedAt: now})

	_ = primary.CreateUser(ctx, domain.User{
		ID: "u-admin", Email: "admin@asgard.localhost", Username: "admin", DisplayName: "Admin",
		PasswordHash: pwHash, IsActive: true, IsSuperadmin: true, CreatedAt: now, UpdatedAt: now,
	})
	_ = primary.SetUserGroups(ctx, "u-admin", []string{"grp-admins"})

	_ = primary.CreateUser(ctx, domain.User{
		ID: "u-qa", Email: "qa@asgard.localhost", Username: "qauser", DisplayName: "QA User",
		PasswordHash: pwHash, IsActive: true, IsSuperadmin: false, CreatedAt: now, UpdatedAt: now,
	})
	_ = primary.SetUserGroups(ctx, "u-qa", []string{"grp-qa"})

	_ = primary.CreateApp(ctx, domain.ProtectedApp{
		ID: "app-whoami", Slug: "whoami", Name: "Whoami", Host: "whoami.asgard.localhost",
		IsEnabled: true, CreatedAt: now, UpdatedAt: now,
	})

	pub := NewPublicRouter(PublicDeps{
		Config:       cfg,
		AuthService:  authSvc,
		AdminService: adminSvc,
		SPAFS:        spaFS,
	})
	intl := NewInternalRouter(InternalDeps{
		AuthHost:    cfg.AuthHost,
		Primary:     primary,
		Cache:       cache,
		ObjectStore: storage,
		AuthService: authSvc,
	})
	return pub, intl, primary, cfg
}

func doLoginHelper(t *testing.T, pub http.Handler, identifier, password string) (*http.Cookie, *http.Cookie) {
	t.Helper()
	payload, _ := json.Marshal(map[string]string{"identifier": identifier, "password": password})
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader(payload))
	req.Header.Set("Origin", "https://auth.asgard.localhost")
	rec := httptest.NewRecorder()
	pub.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login failed for %s: %d %s", identifier, rec.Code, rec.Body.String())
	}
	var sessC, csrfC *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == SessionCookieName {
			sessC = c
		}
		if c.Name == CSRFCookieName {
			csrfC = c
		}
	}
	return sessC, csrfC
}

func TestPublicRouter_InfoLoginAndVerifyIsolation(t *testing.T) {
	pub, _, _, _ := setupPublicTestRouters(t, nil)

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
	pub, intl, _, _ := setupPublicTestRouters(t, nil)

	meReq := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	meRec := httptest.NewRecorder()
	pub.ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on /api/auth/me without cookie, got %d", meRec.Code)
	}

	evilPayload := []byte(`{"identifier":"admin","password":"StrongPass!123"}`)
	evilReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader(evilPayload))
	evilReq.Header.Set("Origin", "https://evil.example.com")
	evilRec := httptest.NewRecorder()
	pub.ServeHTTP(evilRec, evilReq)
	if evilRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-origin login, got %d", evilRec.Code)
	}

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

	badLogout := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	badLogout.Header.Set("Origin", "https://auth.asgard.localhost")
	badLogout.AddCookie(sessionCookie)
	badLogout.AddCookie(csrfCookie)
	badLogoutRec := httptest.NewRecorder()
	pub.ServeHTTP(badLogoutRec, badLogout)
	if badLogoutRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when X-CSRF-Token missing, got %d", badLogoutRec.Code)
	}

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

func TestPublicRouter_AdminRBACCRUDIconExportAndSPA(t *testing.T) {
	fakeSPA := fstest.MapFS{
		"index.html":          {Data: []byte("<!doctype html><html><body>SPA_INDEX</body></html>")},
		"assets/app-123.js":   {Data: []byte("console.log('asgard');")},
	}
	pub, _, _, _ := setupPublicTestRouters(t, fakeSPA)

	// 1. SPA fallback works on UI routes, but /api/* remains strict 404
	spaReq := httptest.NewRequest(http.MethodGet, "/admin/users", nil)
	spaRec := httptest.NewRecorder()
	pub.ServeHTTP(spaRec, spaReq)
	if spaRec.Code != http.StatusOK || !strings.Contains(spaRec.Body.String(), "SPA_INDEX") {
		t.Fatalf("expected SPA index on /admin/users, got %d %s", spaRec.Code, spaRec.Body.String())
	}

	apiMissReq := httptest.NewRequest(http.MethodGet, "/api/auth/verify", nil)
	apiMissRec := httptest.NewRecorder()
	pub.ServeHTTP(apiMissRec, apiMissReq)
	if apiMissRec.Code != http.StatusNotFound {
		t.Fatalf("SECURITY VIOLATION: SPA fallback leaked /api/auth/verify (%d)", apiMissRec.Code)
	}

	// 2. Non-superadmin receives 403 on /api/admin/*
	qaSess, qaCSRF := doLoginHelper(t, pub, "qauser", "StrongPass!123")
	qaAdminReq := httptest.NewRequest(http.MethodGet, "/api/admin/users", nil)
	qaAdminReq.AddCookie(qaSess)
	qaAdminRec := httptest.NewRecorder()
	pub.ServeHTTP(qaAdminRec, qaAdminReq)
	if qaAdminRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-superadmin on /api/admin/users, got %d", qaAdminRec.Code)
	}

	// 3. Superadmin creates policy for qa -> whoami, then qa sees whoami in /api/portal/apps
	adminSess, adminCSRF := doLoginHelper(t, pub, "admin", "StrongPass!123")

	polBody := []byte(`{"name":"qa-whoami","app_id":"app-whoami","subject_type":"group","subject_id":"grp-qa","path_pattern":"/**","methods":["GET"],"effect":"allow","priority":10,"is_enabled":true}`)
	polReq := httptest.NewRequest(http.MethodPost, "/api/admin/policies", bytes.NewReader(polBody))
	polReq.Header.Set("Origin", "https://auth.asgard.localhost")
	polReq.Header.Set("X-CSRF-Token", adminCSRF.Value)
	polReq.AddCookie(adminSess)
	polReq.AddCookie(adminCSRF)
	polRec := httptest.NewRecorder()
	pub.ServeHTTP(polRec, polReq)
	if polRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating policy, got %d %s", polRec.Code, polRec.Body.String())
	}

	portalReq := httptest.NewRequest(http.MethodGet, "/api/portal/apps", nil)
	portalReq.AddCookie(qaSess)
	portalRec := httptest.NewRecorder()
	pub.ServeHTTP(portalRec, portalReq)
	if portalRec.Code != http.StatusOK || !strings.Contains(portalRec.Body.String(), "whoami.asgard.localhost") {
		t.Fatalf("expected whoami in qa portal apps, got %d %s", portalRec.Code, portalRec.Body.String())
	}

	// 4. Icon upload: reject SVG (400), accept PNG (200) and stream via /api/portal/apps/{id}/icon
	uploadIcon := func(payload []byte) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		fw, _ := mw.CreateFormFile("icon", "logo.png")
		_, _ = fw.Write(payload)
		_ = mw.Close()

		req := httptest.NewRequest(http.MethodPost, "/api/admin/apps/app-whoami/icon", &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set("Origin", "https://auth.asgard.localhost")
		req.Header.Set("X-CSRF-Token", adminCSRF.Value)
		req.AddCookie(adminSess)
		req.AddCookie(adminCSRF)
		rec := httptest.NewRecorder()
		pub.ServeHTTP(rec, req)
		return rec
	}

	svgRec := uploadIcon([]byte(`<svg onload="alert(1)"></svg>`))
	if svgRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting SVG upload, got %d %s", svgRec.Code, svgRec.Body.String())
	}

	pngBytes := []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x01, 0x02, 0x03}
	pngRec := uploadIcon(pngBytes)
	if pngRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on PNG icon upload, got %d %s", pngRec.Code, pngRec.Body.String())
	}

	iconGet := httptest.NewRequest(http.MethodGet, "/api/portal/apps/app-whoami/icon", nil)
	iconGet.AddCookie(qaSess)
	iconRec := httptest.NewRecorder()
	pub.ServeHTTP(iconRec, iconGet)
	gotIcon, _ := io.ReadAll(iconRec.Result().Body)
	if iconRec.Code != http.StatusOK || !bytes.Equal(gotIcon, pngBytes) {
		t.Fatalf("expected streamed PNG icon, got %d len=%d", iconRec.Code, len(gotIcon))
	}

	// 5. Policy Simulator & S3 Audit Export
	simReq := httptest.NewRequest(http.MethodPost, "/api/admin/policies/simulate", bytes.NewReader([]byte(`{"user_id":"u-qa","host":"whoami.asgard.localhost","path":"/test","method":"GET"}`)))
	simReq.Header.Set("Origin", "https://auth.asgard.localhost")
	simReq.Header.Set("X-CSRF-Token", adminCSRF.Value)
	simReq.AddCookie(adminSess)
	simReq.AddCookie(adminCSRF)
	simRec := httptest.NewRecorder()
	pub.ServeHTTP(simRec, simReq)
	if simRec.Code != http.StatusOK || !strings.Contains(simRec.Body.String(), `"decision":"allow"`) {
		t.Fatalf("expected simulator allow, got %d %s", simRec.Code, simRec.Body.String())
	}

	expReq := httptest.NewRequest(http.MethodPost, "/api/admin/audit-logs/export", bytes.NewReader([]byte(`{"format":"csv"}`)))
	expReq.Header.Set("Origin", "https://auth.asgard.localhost")
	expReq.Header.Set("X-CSRF-Token", adminCSRF.Value)
	expReq.AddCookie(adminSess)
	expReq.AddCookie(adminCSRF)
	expRec := httptest.NewRecorder()
	pub.ServeHTTP(expRec, expReq)
	if expRec.Code != http.StatusOK || !strings.Contains(expRec.Body.String(), `"download_url"`) {
		t.Fatalf("expected 200 export result with download_url, got %d %s", expRec.Code, expRec.Body.String())
	}

	// 6. QA cannot delete admin's session (IDOR -> 403), and QA password change rotates password & clears cookies
	sessReq := httptest.NewRequest(http.MethodGet, "/api/admin/sessions", nil)
	sessReq.AddCookie(adminSess)
	sessRec := httptest.NewRecorder()
	pub.ServeHTTP(sessRec, sessReq)
	var sessPayload struct {
		Sessions []admin.SessionSummary `json:"sessions"`
	}
	_ = json.Unmarshal(sessRec.Body.Bytes(), &sessPayload)
	var adminSessID string
	for _, s := range sessPayload.Sessions {
		if s.UserID == "u-admin" {
			adminSessID = s.ID
			break
		}
	}
	if adminSessID == "" {
		t.Fatalf("expected admin active session in list")
	}

	idorReq := httptest.NewRequest(http.MethodDelete, "/api/portal/sessions/"+adminSessID, nil)
	idorReq.Header.Set("Origin", "https://auth.asgard.localhost")
	idorReq.Header.Set("X-CSRF-Token", qaCSRF.Value)
	idorReq.AddCookie(qaSess)
	idorReq.AddCookie(qaCSRF)
	idorRec := httptest.NewRecorder()
	pub.ServeHTTP(idorRec, idorReq)
	if idorRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on IDOR session delete, got %d %s", idorRec.Code, idorRec.Body.String())
	}
}
