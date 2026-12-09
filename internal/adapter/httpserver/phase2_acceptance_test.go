package httpserver

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/arifkurniawan200/asgard/internal/adapter/cache/sqlite"
	"github.com/arifkurniawan200/asgard/internal/adapter/memorystore"
	"github.com/arifkurniawan200/asgard/internal/adapter/s3store"
	"github.com/arifkurniawan200/asgard/internal/admin"
	"github.com/arifkurniawan200/asgard/internal/auth"
	"github.com/arifkurniawan200/asgard/internal/config"
	"github.com/arifkurniawan200/asgard/internal/domain"
	"github.com/arifkurniawan200/asgard/web"
)

type p2Clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *p2Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *p2Clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func (c *p2Clock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t.UTC()
}

type p2MockOIDCServer struct {
	t           *testing.T
	clk         *p2Clock
	srv         *httptest.Server
	privKey     *rsa.PrivateKey
	kid         string
	issuer      string
	nonceNext   string
	sub         string
	email       string
	verified    bool
	groups      []string
	algOverride string
}

func startP2MockOIDCServer(t *testing.T, clk *p2Clock) *p2MockOIDCServer {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	m := &p2MockOIDCServer{
		t:        t,
		clk:      clk,
		privKey:  priv,
		kid:      "p2-key-1",
		sub:      "oidc-sub-e2e-1",
		email:    "sre.federated@asgard.localhost",
		verified: true,
		groups:   []string{"platform-sre"},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(auth.OIDCDiscovery{
			Issuer:                m.issuer,
			AuthorizationEndpoint: m.issuer + "/authorize",
			TokenEndpoint:         m.issuer + "/token",
			UserInfoEndpoint:      m.issuer + "/userinfo",
			JWKSURI:               m.issuer + "/jwks.json",
		})
	})
	mux.HandleFunc("/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		nEnc := base64.RawURLEncoding.EncodeToString(m.privKey.PublicKey.N.Bytes())
		eEnc := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(m.privKey.PublicKey.E)).Bytes())
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []auth.JWK{{
				Kty: "RSA",
				Use: "sig",
				Kid: m.kid,
				Alg: "RS256",
				N:   nEnc,
				E:   eEnc,
			}},
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		code := r.FormValue("code")
		verifier := r.FormValue("code_verifier")
		sum := sha256.Sum256([]byte(verifier))
		actualChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
		if code == "" || verifier == "" || actualChallenge != code {
			http.Error(w, "pkce mismatch", http.StatusBadRequest)
			return
		}
		idTok := m.signJWT(m.nonceNext, m.clk.Now().Add(5*time.Minute))
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "p2-mock-access-tok",
			"id_token":     idTok,
			"token_type":   "Bearer",
		})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"sub":            m.sub,
			"email":          m.email,
			"email_verified": m.verified,
			"groups":         m.groups,
		})
	})

	m.srv = httptest.NewServer(mux)
	m.issuer = m.srv.URL
	t.Cleanup(m.srv.Close)
	return m
}

func (m *p2MockOIDCServer) signJWT(nonce string, exp time.Time) string {
	alg := "RS256"
	if m.algOverride != "" {
		alg = m.algOverride
	}
	hdrJSON, _ := json.Marshal(map[string]any{
		"alg": alg,
		"kid": m.kid,
		"typ": "JWT",
	})
	claimsJSON, _ := json.Marshal(map[string]any{
		"iss":            m.issuer,
		"sub":            m.sub,
		"aud":            "asgard-p2-client",
		"exp":            exp.Unix(),
		"iat":            m.clk.Now().UTC().Unix(),
		"nonce":          nonce,
		"email":          m.email,
		"email_verified": m.verified,
		"name":           "Federated SRE",
		"groups":         m.groups,
	})
	hEnc := base64.RawURLEncoding.EncodeToString(hdrJSON)
	pEnc := base64.RawURLEncoding.EncodeToString(claimsJSON)
	signingInput := hEnc + "." + pEnc
	if alg == "none" {
		return signingInput + "."
	}
	sum := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, m.privKey, crypto.SHA256, sum[:])
	if err != nil {
		m.t.Fatal(err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// TestPhase2AcceptanceCriteria_P2AC1_To_P2AC5 verifies all 5 Phase 2 PRD Acceptance Criteria
// end-to-end (TOTP MFA + Recovery Codes, Step-Up MFA, OIDC PKCE/JWKS/JIT, Context-Aware Policies
// + JIT Expiry + Simulator, and Scoped Service Tokens + Instant Revocation) against SQLite WAL.
func TestPhase2AcceptanceCriteria_P2AC1_To_P2AC5(t *testing.T) {
	ctx := context.Background()
	clk := &p2Clock{now: time.Date(2026, 6, 3, 9, 0, 0, 0, time.UTC)} // Wednesday 09:00 UTC

	cachePath := filepath.Join(t.TempDir(), "asgard_p2.db")
	cacheStore, err := sqlite.New(ctx, cachePath)
	if err != nil {
		t.Fatalf("failed creating sqlite WAL cache: %v", err)
	}
	t.Cleanup(func() { _ = cacheStore.Close() })

	primary := memorystore.New()
	storage := s3store.NewMemory()
	mockIDP := startP2MockOIDCServer(t, clk)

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
		EncryptionKey:          strings.Repeat("ab", 32),
		BootstrapAdminEmail:    "admin@asgard.localhost",
		BootstrapAdminPassword: "super-admin-pass-123",
		SeedDemo:               true,
	}

	authSvc := auth.NewService(primary, cacheStore, cfg, nil, clk, auth.WithHTTPClient(mockIDP.srv.Client()))
	if err := authSvc.BootstrapSuperadmin(ctx, cfg.BootstrapAdminEmail, cfg.BootstrapAdminPassword); err != nil {
		t.Fatalf("BootstrapSuperadmin failed: %v", err)
	}
	adminSvc := admin.NewService(primary, cacheStore, storage, authSvc, nil, clk)
	if err := adminSvc.SeedDemoData(ctx, cfg.BaseDomain); err != nil {
		t.Fatalf("SeedDemoData failed: %v", err)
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

	extractCookies := func(rec *httptest.ResponseRecorder) (*http.Cookie, *http.Cookie) {
		var sessC, csrfC *http.Cookie
		for _, c := range rec.Result().Cookies() {
			if c.Name == SessionCookieName && c.Value != "" {
				sessC = c
			}
			if c.Name == CSRFCookieName && c.Value != "" {
				csrfC = c
			}
		}
		return sessC, csrfC
	}

	loginDirect := func(identifier, password, rd string) (*http.Cookie, *http.Cookie, string) {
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
			RedirectTo  string `json:"redirect_to"`
			MFARequired bool   `json:"mfa_required"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		if body.MFARequired {
			t.Fatalf("unexpected mfa_required during direct login for %s", identifier)
		}
		sessC, csrfC := extractCookies(rec)
		return sessC, csrfC, body.RedirectTo
	}

	publicMutate := func(method, path string, body any, sess, csrf *http.Cookie) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(method, path, bytes.NewReader(raw))
		req.Header.Set("Origin", "https://auth.asgard.localhost")
		req.Header.Set("Content-Type", "application/json")
		if sess != nil {
			req.AddCookie(sess)
		}
		if csrf != nil {
			req.AddCookie(csrf)
			req.Header.Set("X-CSRF-Token", csrf.Value)
		}
		rec := httptest.NewRecorder()
		pub.ServeHTTP(rec, req)
		return rec
	}

	publicGet := func(path string, sess *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		if sess != nil {
			req.AddCookie(sess)
		}
		rec := httptest.NewRecorder()
		pub.ServeHTTP(rec, req)
		return rec
	}

	forwardCheck := func(host, uri, method, accept, clientIP string, sess *http.Cookie, headers map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/auth/verify", nil)
		req.Header.Set("X-Forwarded-Host", host)
		req.Header.Set("X-Forwarded-Uri", uri)
		req.Header.Set("X-Forwarded-Method", method)
		req.Header.Set("X-Forwarded-Proto", "https")
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		if clientIP != "" {
			req.Header.Set("X-Forwarded-For", clientIP)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		if sess != nil {
			req.AddCookie(sess)
		}
		rec := httptest.NewRecorder()
		intl.ServeHTTP(rec, req)
		return rec
	}

	// Lookup demo QA user and whoami/adminer IDs for policy & token tests.
	adminSess, adminCSRF, _ := loginDirect("admin", "super-admin-pass-123", "")

	var qaUserID string
	usersRec := publicGet("/api/admin/users", adminSess)
	if usersRec.Code != http.StatusOK {
		t.Fatalf("failed listing users: %d %s", usersRec.Code, usersRec.Body.String())
	}
	var usersResp struct {
		Users []struct {
			ID       string `json:"id"`
			Username string `json:"username"`
		} `json:"users"`
	}
	_ = json.Unmarshal(usersRec.Body.Bytes(), &usersResp)
	for _, u := range usersResp.Users {
		if u.Username == "qauser" {
			qaUserID = u.ID
		}
	}
	if qaUserID == "" {
		t.Fatal("demo user qauser not found")
	}

	var whoamiAppID, adminerAppID string
	appsRec := publicGet("/api/admin/apps", adminSess)
	if appsRec.Code != http.StatusOK {
		t.Fatalf("failed listing apps: %d %s", appsRec.Code, appsRec.Body.String())
	}
	var appsResp struct {
		Apps []domain.ProtectedApp `json:"apps"`
	}
	_ = json.Unmarshal(appsRec.Body.Bytes(), &appsResp)
	for _, a := range appsResp.Apps {
		switch a.Slug {
		case "whoami":
			whoamiAppID = a.ID
		case "adminer":
			adminerAppID = a.ID
		}
	}
	if whoamiAppID == "" || adminerAppID == "" {
		t.Fatal("demo apps whoami/adminer not found")
	}

	var totpSecret string
	var recoveryCodes []string
	var qaSess, qaCSRF *http.Cookie

	t.Run("P2AC1_TOTPEnroll_TwoStepLogin_ReplayBlock_And_RecoveryCode", func(t *testing.T) {
		qaSess, qaCSRF, _ = loginDirect("qauser", "qa-demo-password", "")

		beginRec := publicMutate(http.MethodPost, "/api/portal/mfa/totp/begin", map[string]any{}, qaSess, qaCSRF)
		if beginRec.Code != http.StatusOK {
			t.Fatalf("totp begin failed: %d %s", beginRec.Code, beginRec.Body.String())
		}
		var beginResp struct {
			Secret     string `json:"secret"`
			OTPAuthURI string `json:"otpauth_uri"`
		}
		_ = json.Unmarshal(beginRec.Body.Bytes(), &beginResp)
		if beginResp.Secret == "" || !strings.HasPrefix(beginResp.OTPAuthURI, "otpauth://totp/") {
			t.Fatalf("unexpected begin response: %+v", beginResp)
		}
		totpSecret = beginResp.Secret

		enrollCode, err := auth.GenerateTOTPCode(totpSecret, clk.Now())
		if err != nil {
			t.Fatal(err)
		}
		confirmRec := publicMutate(http.MethodPost, "/api/portal/mfa/totp/confirm", map[string]string{"code": enrollCode}, qaSess, qaCSRF)
		if confirmRec.Code != http.StatusOK {
			t.Fatalf("totp confirm failed: %d %s", confirmRec.Code, confirmRec.Body.String())
		}
		var confirmResp struct {
			MFAEnabled    bool     `json:"mfa_enabled"`
			RecoveryCodes []string `json:"recovery_codes"`
		}
		_ = json.Unmarshal(confirmRec.Body.Bytes(), &confirmResp)
		if !confirmResp.MFAEnabled || len(confirmResp.RecoveryCodes) != 8 {
			t.Fatalf("expected mfa_enabled=true and 8 recovery codes, got %+v", confirmResp)
		}
		recoveryCodes = confirmResp.RecoveryCodes

		// Advance 30s into a new TOTP step so confirmation code isn't colliding with login step.
		clk.Advance(30 * time.Second)

		// Step 1: Login returns mfa_required and no session cookie yet.
		loginRec := publicMutate(http.MethodPost, "/api/auth/login", map[string]string{
			"identifier":   "qauser",
			"password":     "qa-demo-password",
			"redirect_url": "https://whoami.asgard.localhost/",
		}, nil, nil)
		if loginRec.Code != http.StatusOK {
			t.Fatalf("2-step login step1 failed: %d %s", loginRec.Code, loginRec.Body.String())
		}
		var step1 struct {
			MFARequired    bool   `json:"mfa_required"`
			ChallengeToken string `json:"challenge_token"`
		}
		_ = json.Unmarshal(loginRec.Body.Bytes(), &step1)
		if !step1.MFARequired || step1.ChallengeToken == "" {
			t.Fatalf("expected mfa_required + challenge_token, got %+v", step1)
		}
		if s, _ := extractCookies(loginRec); s != nil {
			t.Fatal("expected NO session cookie before MFA verification")
		}

		// Step 2: Verify TOTP completes login.
		stepCode, err := auth.GenerateTOTPCode(totpSecret, clk.Now())
		if err != nil {
			t.Fatal(err)
		}
		mfaRec := publicMutate(http.MethodPost, "/api/auth/mfa/verify", map[string]string{
			"challenge_token": step1.ChallengeToken,
			"code":            stepCode,
		}, nil, nil)
		if mfaRec.Code != http.StatusOK {
			t.Fatalf("mfa verify failed: %d %s", mfaRec.Code, mfaRec.Body.String())
		}
		qaSess, qaCSRF = extractCookies(mfaRec)
		if qaSess == nil || qaCSRF == nil {
			t.Fatal("expected session and csrf cookies after MFA verify")
		}

		// Replay protection: reusing the same TOTP code in the same time step must fail.
		loginRec2 := publicMutate(http.MethodPost, "/api/auth/login", map[string]string{
			"identifier": "qauser",
			"password":   "qa-demo-password",
		}, nil, nil)
		var step1b struct {
			ChallengeToken string `json:"challenge_token"`
		}
		_ = json.Unmarshal(loginRec2.Body.Bytes(), &step1b)
		replayRec := publicMutate(http.MethodPost, "/api/auth/mfa/verify", map[string]string{
			"challenge_token": step1b.ChallengeToken,
			"code":            stepCode,
		}, nil, nil)
		if replayRec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 on TOTP replay, got %d %s", replayRec.Code, replayRec.Body.String())
		}

		// Recovery code single-use login.
		recRec := publicMutate(http.MethodPost, "/api/auth/mfa/verify", map[string]string{
			"challenge_token": step1b.ChallengeToken,
			"code":            recoveryCodes[0],
		}, nil, nil)
		if recRec.Code != http.StatusOK {
			t.Fatalf("expected 200 on unused recovery code, got %d %s", recRec.Code, recRec.Body.String())
		}
		qaSess, qaCSRF = extractCookies(recRec)

		// Reuse consumed recovery code must be rejected.
		loginRec3 := publicMutate(http.MethodPost, "/api/auth/login", map[string]string{
			"identifier": "qauser",
			"password":   "qa-demo-password",
		}, nil, nil)
		var step1c struct {
			ChallengeToken string `json:"challenge_token"`
		}
		_ = json.Unmarshal(loginRec3.Body.Bytes(), &step1c)
		recReuse := publicMutate(http.MethodPost, "/api/auth/mfa/verify", map[string]string{
			"challenge_token": step1c.ChallengeToken,
			"code":            recoveryCodes[0],
		}, nil, nil)
		if recReuse.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 when reusing consumed recovery code, got %d", recReuse.Code)
		}
	})

	t.Run("P2AC2_StepUpMFA_Browser302_API403_And_AllowAfterStepUp", func(t *testing.T) {
		polRec := publicMutate(http.MethodPost, "/api/admin/policies", admin.PolicyInput{
			Name:                    "QA Step-Up Adminer",
			AppID:                   &adminerAppID,
			SubjectType:             domain.SubjectUser,
			SubjectID:               qaUserID,
			PathPattern:             "/**",
			Methods:                 []string{"GET", "POST"},
			Effect:                  domain.EffectAllow,
			Priority:                50,
			IsEnabled:               true,
			RequireRecentMFASeconds: 300,
		}, adminSess, adminCSRF)
		if polRec.Code != http.StatusCreated {
			t.Fatalf("create step-up policy failed: %d %s", polRec.Code, polRec.Body.String())
		}

		// Advance 10 minutes so mfa_verified_at is older than 300s.
		clk.Advance(10 * time.Minute)

		// Browser client receives 302 redirect to /mfa-step-up?rd=...
		browserRec := forwardCheck("adminer.asgard.localhost", "/?db=app", "GET", "text/html", "127.0.0.1", qaSess, nil)
		if browserRec.Code != http.StatusFound {
			t.Fatalf("expected 302 for stale MFA browser request, got %d %s", browserRec.Code, browserRec.Body.String())
		}
		loc := browserRec.Header().Get("Location")
		u, err := url.Parse(loc)
		if err != nil || u.Path != "/mfa-step-up" || u.Query().Get("rd") != "https://adminer.asgard.localhost/?db=app" {
			t.Fatalf("unexpected step-up redirect location: %q", loc)
		}

		// API client receives 403 JSON with step_up_mfa_required.
		apiRec := forwardCheck("adminer.asgard.localhost", "/api/query", "GET", "application/json", "127.0.0.1", qaSess, nil)
		if apiRec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for stale MFA API request, got %d", apiRec.Code)
		}
		var errBody struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(apiRec.Body.Bytes(), &errBody)
		if errBody.Error != "step_up_mfa_required" {
			t.Fatalf("expected error=step_up_mfa_required, got %q (%s)", errBody.Error, apiRec.Body.String())
		}

		// Complete Step-Up MFA.
		freshCode, err := auth.GenerateTOTPCode(totpSecret, clk.Now())
		if err != nil {
			t.Fatal(err)
		}
		stepUpRec := publicMutate(http.MethodPost, "/api/auth/mfa/step-up", map[string]string{
			"code":         freshCode,
			"redirect_url": "https://adminer.asgard.localhost/?db=app",
		}, qaSess, qaCSRF)
		if stepUpRec.Code != http.StatusOK {
			t.Fatalf("step-up verify failed: %d %s", stepUpRec.Code, stepUpRec.Body.String())
		}

		// Retry ForwardAuth -> 200 OK with X-Asgard-User.
		allowRec := forwardCheck("adminer.asgard.localhost", "/?db=app", "GET", "text/html", "127.0.0.1", qaSess, nil)
		if allowRec.Code != http.StatusOK {
			t.Fatalf("expected 200 after step-up MFA, got %d %s", allowRec.Code, allowRec.Body.String())
		}
		if allowRec.Header().Get("X-Asgard-User") != "qauser" {
			t.Fatalf("expected X-Asgard-User=qauser, got %q", allowRec.Header().Get("X-Asgard-User"))
		}
	})

	t.Run("P2AC3_OIDC_PKCE_JWKS_Attacks_JIT_And_GroupMapping", func(t *testing.T) {
		createProv := publicMutate(http.MethodPost, "/api/admin/oidc-providers", admin.OIDCProviderInput{
			Slug:          "corp-sso",
			Name:          "Corporate IdP",
			IssuerURL:     mockIDP.issuer,
			ClientID:      "asgard-p2-client",
			ClientSecret:  "p2-idp-secret",
			Scopes:        []string{"openid", "profile", "email", "groups"},
			GroupClaim:    "groups",
			GroupMapping:  map[string]string{"platform-sre": "admins"},
			AutoProvision: true,
			IsEnabled:     true,
		}, adminSess, adminCSRF)
		if createProv.Code != http.StatusCreated {
			t.Fatalf("create oidc provider failed: %d %s", createProv.Code, createProv.Body.String())
		}

		pubProvs := publicGet("/api/auth/oidc/providers", nil)
		if pubProvs.Code != http.StatusOK || !strings.Contains(pubProvs.Body.String(), "corp-sso") {
			t.Fatalf("expected public OIDC provider list to include corp-sso, got %d %s", pubProvs.Code, pubProvs.Body.String())
		}

		startFlow := func(rd string) (*http.Cookie, string, string, string) {
			req := httptest.NewRequest(http.MethodGet, "/api/auth/oidc/corp-sso/start?rd="+url.QueryEscape(rd), nil)
			rec := httptest.NewRecorder()
			pub.ServeHTTP(rec, req)
			if rec.Code != http.StatusFound {
				t.Fatalf("oidc start failed: %d %s", rec.Code, rec.Body.String())
			}
			var bindC *http.Cookie
			for _, c := range rec.Result().Cookies() {
				if c.Name == OIDCBindCookieName && c.Value != "" {
					bindC = c
				}
			}
			if bindC == nil {
				t.Fatal("expected asgard_oidc_bind cookie from oidc start")
			}
			u, _ := url.Parse(rec.Header().Get("Location"))
			q := u.Query()
			return bindC, q.Get("state"), q.Get("nonce"), q.Get("code_challenge")
		}

		// Attack 1: Missing bind cookie on callback must be rejected without issuing session.
		_, state1, nonce1, chal1 := startFlow("https://adminer.asgard.localhost/")
		mockIDP.nonceNext = nonce1
		noBindReq := httptest.NewRequest(http.MethodGet, "/api/auth/oidc/corp-sso/callback?code="+url.QueryEscape(chal1)+"&state="+url.QueryEscape(state1), nil)
		noBindRec := httptest.NewRecorder()
		pub.ServeHTTP(noBindRec, noBindReq)
		if noBindRec.Code != http.StatusFound || !strings.Contains(noBindRec.Header().Get("Location"), "oidc_error=") {
			t.Fatalf("expected error redirect on missing bind cookie, got %d %s", noBindRec.Code, noBindRec.Header().Get("Location"))
		}
		if s, _ := extractCookies(noBindRec); s != nil {
			t.Fatal("expected NO session on missing bind cookie")
		}

		// Attack 2: alg=none unsigned JWT must be rejected.
		bind2, state2, nonce2, chal2 := startFlow("https://adminer.asgard.localhost/")
		mockIDP.algOverride = "none"
		mockIDP.nonceNext = nonce2
		algNoneReq := httptest.NewRequest(http.MethodGet, "/api/auth/oidc/corp-sso/callback?code="+url.QueryEscape(chal2)+"&state="+url.QueryEscape(state2), nil)
		algNoneReq.AddCookie(bind2)
		algNoneRec := httptest.NewRecorder()
		pub.ServeHTTP(algNoneRec, algNoneReq)
		mockIDP.algOverride = ""
		if algNoneRec.Code != http.StatusFound || !strings.Contains(algNoneRec.Header().Get("Location"), "oidc_error=") {
			t.Fatalf("expected error redirect on alg=none, got %d %s", algNoneRec.Code, algNoneRec.Header().Get("Location"))
		}
		if s, _ := extractCookies(algNoneRec); s != nil {
			t.Fatal("expected NO session on alg=none JWT")
		}

		// Happy path: PKCE + RS256 JWKS + nonce + bind cookie -> JIT provisioning + group mapping (platform-sre -> admins).
		bind3, state3, nonce3, chal3 := startFlow("https://adminer.asgard.localhost/")
		mockIDP.nonceNext = nonce3
		cbReq := httptest.NewRequest(http.MethodGet, "/api/auth/oidc/corp-sso/callback?code="+url.QueryEscape(chal3)+"&state="+url.QueryEscape(state3), nil)
		cbReq.AddCookie(bind3)
		cbRec := httptest.NewRecorder()
		pub.ServeHTTP(cbRec, cbReq)
		if cbRec.Code != http.StatusFound || cbRec.Header().Get("Location") != "https://adminer.asgard.localhost/" {
			t.Fatalf("expected redirect to adminer, got %d %s", cbRec.Code, cbRec.Header().Get("Location"))
		}
		oidcSess, _ := extractCookies(cbRec)
		if oidcSess == nil {
			t.Fatal("expected asgard_session cookie after valid OIDC callback")
		}

		// Verify ForwardAuth grants access to adminer via mapped "admins" group.
		admRec := forwardCheck("adminer.asgard.localhost", "/", "GET", "text/html", "127.0.0.1", oidcSess, nil)
		if admRec.Code != http.StatusOK {
			t.Fatalf("expected 200 on adminer for JIT OIDC admins user, got %d %s", admRec.Code, admRec.Body.String())
		}
		if !strings.Contains(admRec.Header().Get("X-Asgard-Groups"), "admins") {
			t.Fatalf("expected mapped group admins in X-Asgard-Groups, got %q", admRec.Header().Get("X-Asgard-Groups"))
		}

		// Verify JIT-provisioned federated user cannot bypass via local password marker.
		localMarkerRec := publicMutate(http.MethodPost, "/api/auth/login", map[string]string{
			"identifier": mockIDP.email,
			"password":   auth.OIDCFederatedPasswordMarker,
		}, nil, nil)
		if localMarkerRec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for local password login against OIDC-only user, got %d", localMarkerRec.Code)
		}
	})

	t.Run("P2AC4_ContextAwarePolicy_CIDR_TimeWindow_JITExpiry_And_Simulator", func(t *testing.T) {
		clk.Set(time.Date(2026, 6, 3, 10, 0, 0, 0, time.UTC)) // Wed 10:00 UTC

		appRec := publicMutate(http.MethodPost, "/api/admin/apps", admin.AppInput{
			Slug:      "ops",
			Name:      "Ops Console",
			Host:      "ops.asgard.localhost",
			Category:  "Infrastructure",
			IsEnabled: true,
		}, adminSess, adminCSRF)
		if appRec.Code != http.StatusCreated {
			t.Fatalf("create ops app failed: %d %s", appRec.Code, appRec.Body.String())
		}
		var createdApp struct {
			App domain.ProtectedApp `json:"app"`
		}
		_ = json.Unmarshal(appRec.Body.Bytes(), &createdApp)

		jitExpiry := time.Date(2026, 6, 4, 9, 0, 0, 0, time.UTC) // Thu 09:00 UTC
		polRec := publicMutate(http.MethodPost, "/api/admin/policies", admin.PolicyInput{
			Name:        "Ops Contextual JIT",
			AppID:       &createdApp.App.ID,
			SubjectType: domain.SubjectUser,
			SubjectID:   qaUserID,
			PathPattern: "/**",
			Methods:     []string{"GET"},
			Effect:      domain.EffectAllow,
			Priority:    50,
			IsEnabled:   true,
			AllowedCIDRs: []string{
				"10.50.0.0/16",
			},
			TimeWindow: &domain.TimeWindow{
				Days:     []string{"wed", "thu"},
				Start:    "09:00",
				End:      "17:00",
				Timezone: "UTC",
			},
			ExpiresAt: &jitExpiry,
		}, adminSess, adminCSRF)
		if polRec.Code != http.StatusCreated {
			t.Fatalf("create contextual policy failed: %d %s", polRec.Code, polRec.Body.String())
		}

		// Re-authenticate QA cleanly at 10:00 UTC so session idle TTL is fresh across time advances.
		loginQAAtCurrentClock := func() {
			clk.Advance(30 * time.Second)
			r1 := publicMutate(http.MethodPost, "/api/auth/login", map[string]string{
				"identifier": "qauser",
				"password":   "qa-demo-password",
			}, nil, nil)
			var s1 struct {
				ChallengeToken string `json:"challenge_token"`
			}
			_ = json.Unmarshal(r1.Body.Bytes(), &s1)
			c, _ := auth.GenerateTOTPCode(totpSecret, clk.Now())
			r2 := publicMutate(http.MethodPost, "/api/auth/mfa/verify", map[string]string{
				"challenge_token": s1.ChallengeToken,
				"code":            c,
			}, nil, nil)
			if r2.Code != http.StatusOK {
				t.Fatalf("re-login qauser failed: %d %s", r2.Code, r2.Body.String())
			}
			qaSess, qaCSRF = extractCookies(r2)
		}
		loginQAAtCurrentClock()

		// 1. Inside CIDR + Inside TimeWindow + Not Expired -> 200
		okRec := forwardCheck("ops.asgard.localhost", "/status", "GET", "text/html", "10.50.1.9", qaSess, nil)
		if okRec.Code != http.StatusOK {
			t.Fatalf("expected 200 inside CIDR & time window, got %d %s", okRec.Code, okRec.Body.String())
		}

		// 2. Outside CIDR -> 403
		badCIDR := forwardCheck("ops.asgard.localhost", "/status", "GET", "text/html", "203.0.113.5", qaSess, nil)
		if badCIDR.Code != http.StatusForbidden {
			t.Fatalf("expected 403 outside CIDR, got %d", badCIDR.Code)
		}

		// 3. Outside TimeWindow (Wed 17:30 UTC, session still within 8h idle TTL) -> 403
		clk.Set(time.Date(2026, 6, 3, 17, 30, 0, 0, time.UTC))
		badWindow := forwardCheck("ops.asgard.localhost", "/status", "GET", "text/html", "10.50.1.9", qaSess, nil)
		if badWindow.Code != http.StatusForbidden {
			t.Fatalf("expected 403 outside time window, got %d", badWindow.Code)
		}

		// 4. Policy Simulator with synthetic context (must keep admin session active too).
		adminSess, adminCSRF, _ = loginDirect("admin", "super-admin-pass-123", "")
		simAllow := publicMutate(http.MethodPost, "/api/admin/policies/simulate", admin.SimulateRequest{
			UserID:   qaUserID,
			Host:     "ops.asgard.localhost",
			Path:     "/status",
			Method:   "GET",
			ClientIP: "10.50.1.9",
			AtTime:   "2026-06-03T10:30:00Z",
		}, adminSess, adminCSRF)
		if simAllow.Code != http.StatusOK {
			t.Fatalf("simulate failed: %d %s", simAllow.Code, simAllow.Body.String())
		}
		var simRes struct {
			Result domain.SimulationResult `json:"result"`
		}
		_ = json.Unmarshal(simAllow.Body.Bytes(), &simRes)
		if simRes.Result.Decision != domain.DecisionAllow {
			t.Fatalf("expected simulator ALLOW, got %+v", simRes.Result)
		}

		simDenyCIDR := publicMutate(http.MethodPost, "/api/admin/policies/simulate", admin.SimulateRequest{
			UserID:   qaUserID,
			Host:     "ops.asgard.localhost",
			Path:     "/status",
			Method:   "GET",
			ClientIP: "203.0.113.5",
			AtTime:   "2026-06-03T10:30:00Z",
		}, adminSess, adminCSRF)
		_ = json.Unmarshal(simDenyCIDR.Body.Bytes(), &simRes)
		if simRes.Result.Decision != domain.DecisionDeny || simRes.Result.Reason != "cidr_not_allowed" {
			t.Fatalf("expected simulator DENY (cidr_not_allowed), got %+v", simRes.Result)
		}

		simDenyExp := publicMutate(http.MethodPost, "/api/admin/policies/simulate", admin.SimulateRequest{
			UserID:   qaUserID,
			Host:     "ops.asgard.localhost",
			Path:     "/status",
			Method:   "GET",
			ClientIP: "10.50.1.9",
			AtTime:   "2026-06-04T10:30:00Z",
		}, adminSess, adminCSRF)
		_ = json.Unmarshal(simDenyExp.Body.Bytes(), &simRes)
		if simRes.Result.Decision != domain.DecisionDeny || simRes.Result.Reason != "policy_expired" {
			t.Fatalf("expected simulator DENY (policy_expired), got %+v", simRes.Result)
		}

		// 5. Advance real test clock to Thu 10:00 UTC (inside time_window Thu 09-17, but past JIT ExpiresAt 09:00) -> 403.
		clk.Set(time.Date(2026, 6, 4, 10, 0, 0, 0, time.UTC))
		loginQAAtCurrentClock()
		expRec := forwardCheck("ops.asgard.localhost", "/status", "GET", "text/html", "10.50.1.9", qaSess, nil)
		if expRec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 after JIT policy expiration, got %d", expRec.Code)
		}
	})

	t.Run("P2AC5_ScopedServiceTokens_Bearer_Header_Scope_And_InstantRevoke", func(t *testing.T) {
		adminSess, adminCSRF, _ = loginDirect("admin", "super-admin-pass-123", "")

		tokRec := publicMutate(http.MethodPost, "/api/admin/service-tokens", admin.CreateServiceTokenInput{
			Name:           "ci-health-probe",
			Description:    "Automated whoami read probe",
			AllowedAppIDs:  []string{whoamiAppID},
			AllowedPaths:   []string{"/api/**"},
			AllowedMethods: []string{"GET"},
			AllowedCIDRs:   []string{"10.99.0.0/24"},
			ExpiresAt:      clk.Now().Add(24 * time.Hour),
		}, adminSess, adminCSRF)
		if tokRec.Code != http.StatusCreated {
			t.Fatalf("create service token failed: %d %s", tokRec.Code, tokRec.Body.String())
		}
		var created admin.CreateServiceTokenResult
		_ = json.Unmarshal(tokRec.Body.Bytes(), &created)
		if !strings.HasPrefix(created.RawToken, auth.ServiceTokenAuthPrefix) {
			t.Fatalf("expected raw_token starting with asg_, got %q", created.RawToken)
		}

		// 1. Authorization: Bearer asg_... allowed when app/path/method/CIDR match.
		bearerRec := forwardCheck("whoami.asgard.localhost", "/api/status", "GET", "text/html", "10.99.0.5", nil, map[string]string{
			"Authorization": "Bearer " + created.RawToken,
		})
		if bearerRec.Code != http.StatusOK {
			t.Fatalf("expected 200 with Bearer service token, got %d %s", bearerRec.Code, bearerRec.Body.String())
		}
		if !strings.HasPrefix(bearerRec.Header().Get("X-Asgard-User"), "svc:") {
			t.Fatalf("expected X-Asgard-User starting with svc:, got %q", bearerRec.Header().Get("X-Asgard-User"))
		}

		// 2. X-Asgard-Token header alternative works identically.
		altRec := forwardCheck("whoami.asgard.localhost", "/api/status", "GET", "application/json", "10.99.0.8", nil, map[string]string{
			"X-Asgard-Token": created.RawToken,
		})
		if altRec.Code != http.StatusOK {
			t.Fatalf("expected 200 with X-Asgard-Token header, got %d", altRec.Code)
		}

		// 3. Scope rejections: wrong method, wrong path, wrong CIDR, wrong app.
		if rec := forwardCheck("whoami.asgard.localhost", "/api/status", "DELETE", "application/json", "10.99.0.5", nil, map[string]string{
			"Authorization": "Bearer " + created.RawToken,
		}); rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for disallowed method DELETE, got %d", rec.Code)
		}
		if rec := forwardCheck("whoami.asgard.localhost", "/admin", "GET", "application/json", "10.99.0.5", nil, map[string]string{
			"Authorization": "Bearer " + created.RawToken,
		}); rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for disallowed path /admin, got %d", rec.Code)
		}
		if rec := forwardCheck("whoami.asgard.localhost", "/api/status", "GET", "application/json", "198.51.100.7", nil, map[string]string{
			"Authorization": "Bearer " + created.RawToken,
		}); rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for disallowed CIDR, got %d", rec.Code)
		}
		if rec := forwardCheck("adminer.asgard.localhost", "/api/status", "GET", "application/json", "10.99.0.5", nil, map[string]string{
			"Authorization": "Bearer " + created.RawToken,
		}); rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for disallowed app adminer, got %d", rec.Code)
		}

		// 4. Invalid service token must ALWAYS return 401 (never 302 redirect even with Accept: text/html).
		invalidRec := forwardCheck("whoami.asgard.localhost", "/api/status", "GET", "text/html", "10.99.0.5", nil, map[string]string{
			"Authorization": "Bearer asg_nonexistent_invalid_token_12345",
		})
		if invalidRec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 (never 302) for invalid service token, got %d", invalidRec.Code)
		}

		// 5. Instant revocation purges SQLite WAL cache immediately -> 401.
		revRec := publicMutate(http.MethodDelete, "/api/admin/service-tokens/"+created.ServiceToken.ID, map[string]any{}, adminSess, adminCSRF)
		if revRec.Code != http.StatusOK {
			t.Fatalf("revoke service token failed: %d %s", revRec.Code, revRec.Body.String())
		}
		afterRevRec := forwardCheck("whoami.asgard.localhost", "/api/status", "GET", "application/json", "10.99.0.5", nil, map[string]string{
			"Authorization": "Bearer " + created.RawToken,
		})
		if afterRevRec.Code != http.StatusUnauthorized {
			t.Fatalf("expected immediate 401 after service token revocation, got %d", afterRevRec.Code)
		}
	})
}
