package auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/arifkurniawan200/asgard/internal/domain"
)

type mockOIDCServer struct {
	t          *testing.T
	srv        *httptest.Server
	privKey    *rsa.PrivateKey
	kid        string
	issuer     string
	nonceNext  string
	sub        string
	email      string
	verified   bool
	groups     []string
	amr        []string
	algOverride string
}

func startMockOIDCServer(t *testing.T) *mockOIDCServer {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	m := &mockOIDCServer{
		t:        t,
		privKey:  priv,
		kid:      "mock-key-1",
		sub:      "idp-sub-42",
		email:    "oidc.dev@asgard.localhost",
		verified: true,
		groups:   []string{"platform-sre"},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(OIDCDiscovery{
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
		_ = json.NewEncoder(w).Encode(jwksResponse{
			Keys: []JWK{{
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
		expectedChallenge := code
		sum := sha256.Sum256([]byte(verifier))
		actualChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
		if code == "" || verifier == "" || actualChallenge != expectedChallenge {
			http.Error(w, "pkce mismatch", http.StatusBadRequest)
			return
		}
		idTok := m.signJWT(m.nonceNext, time.Now().UTC().Add(5*time.Minute))
		_ = json.NewEncoder(w).Encode(oidcTokenResponse{
			AccessToken: "mock-access-tok",
			IDToken:     idTok,
			TokenType:   "Bearer",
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

func (m *mockOIDCServer) signJWT(nonce string, exp time.Time) string {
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
		"aud":            "asgard-client",
		"exp":            exp.Unix(),
		"iat":            time.Now().UTC().Unix(),
		"nonce":          nonce,
		"email":          m.email,
		"email_verified": m.verified,
		"name":           "OIDC Developer",
		"groups":         m.groups,
		"amr":            m.amr,
	})
	hEnc := base64.RawURLEncoding.EncodeToString(hdrJSON)
	pEnc := base64.RawURLEncoding.EncodeToString(claimsJSON)
	signingInput := hEnc + "." + pEnc
	if alg == "none" {
		return signingInput + "."
	}
	if alg == "HS256" {
		s := sha512.Sum512([]byte(signingInput))
		return signingInput + "." + base64.RawURLEncoding.EncodeToString(s[:32])
	}
	sum := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, m.privKey, crypto.SHA256, sum[:])
	if err != nil {
		m.t.Fatal(err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestService_OIDC_PKCE_JWT_JITProvisioning_And_Attacks(t *testing.T) {
	mockIDP := startMockOIDCServer(t)
	svc, primary, _, clk := testServiceSetup(t)
	WithHTTPClient(mockIDP.srv.Client())(svc)
	ctx := context.Background()
	seedUserAppPolicy(t, svc, primary, clk)

	encSecret, err := svc.EncryptSecret("super-oidc-secret")
	if err != nil {
		t.Fatal(err)
	}
	if err := primary.CreateOIDCProvider(ctx, domain.OIDCProvider{
		ID:                    "oidc-corp",
		Slug:                  "corp-sso",
		Name:                  "Corp SSO",
		IssuerURL:             mockIDP.issuer,
		ClientID:              "asgard-client",
		ClientSecretEncrypted: encSecret,
		HasClientSecret:       true,
		Scopes:                []string{"openid", "profile", "email", "groups"},
		GroupClaim:            "groups",
		GroupMapping:          map[string]string{"platform-sre": "sre"},
		AutoProvision:         true,
		IsEnabled:             true,
		CreatedAt:             clk.Now(),
		UpdatedAt:             clk.Now(),
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Start OIDC login -> PKCE S256 challenge + state + nonce + bind token
	startRes, err := svc.StartOIDCLogin(ctx, "corp-sso", "https://whoami.asgard.localhost/debug", "10.0.0.5", "req-oidc-1")
	if err != nil || startRes.BindToken == "" {
		t.Fatalf("StartOIDCLogin failed: %v", err)
	}
	parsedAuth, err := url.Parse(startRes.AuthURL)
	if err != nil {
		t.Fatal(err)
	}
	q := parsedAuth.Query()
	state := q.Get("state")
	nonce := q.Get("nonce")
	challenge := q.Get("code_challenge")
	if q.Get("code_challenge_method") != "S256" || challenge == "" || state == "" || nonce == "" {
		t.Fatalf("missing PKCE/state/nonce params in AuthURL: %s", startRes.AuthURL)
	}
	mockIDP.nonceNext = nonce

	// 2. Callback with wrong bind cookie must be rejected AND state must be consumed (fail replay)
	_, err = svc.CompleteOIDCCallback(ctx, OIDCCallbackRequest{
		Slug:      "corp-sso",
		Code:      challenge,
		State:     state,
		BindToken: "wrong-bind-cookie",
		ClientIP:  "10.0.0.5",
	})
	if !errors.Is(err, domain.ErrUnauthenticated) {
		t.Fatalf("expected CSRF bind mismatch error, got %v", err)
	}
	// Replay same state after consumption -> rejected
	_, err = svc.CompleteOIDCCallback(ctx, OIDCCallbackRequest{
		Slug:      "corp-sso",
		Code:      challenge,
		State:     state,
		BindToken: startRes.BindToken,
		ClientIP:  "10.0.0.5",
	})
	if !errors.Is(err, domain.ErrUnauthenticated) {
		t.Fatalf("expected consumed state replay rejected, got %v", err)
	}

	// 3. Reject alg:none attack in VerifyIDToken directly
	mockIDP.algOverride = "none"
	forged := mockIDP.signJWT(nonce, clk.Now().Add(5*time.Minute))
	mockIDP.algOverride = ""
	jwks, _ := FetchJWKS(ctx, mockIDP.srv.Client(), mockIDP.issuer+"/jwks.json")
	if _, err := VerifyIDToken(forged, mockIDP.issuer, "asgard-client", nonce, "groups", jwks, clk.Now()); err == nil {
		t.Fatalf("expected alg:none JWT rejected")
	}

	// 4. Full happy path: PKCE + JWKS + JIT User + Group Mapping -> ForwardAuth Allowed
	start2, err := svc.StartOIDCLogin(ctx, "corp-sso", "https://whoami.asgard.localhost/debug", "10.0.0.5", "req-oidc-2")
	if err != nil {
		t.Fatal(err)
	}
	parsed2, _ := url.Parse(start2.AuthURL)
	q2 := parsed2.Query()
	mockIDP.nonceNext = q2.Get("nonce")

	cbRes, err := svc.CompleteOIDCCallback(ctx, OIDCCallbackRequest{
		Slug:      "corp-sso",
		Code:      q2.Get("code_challenge"),
		State:     q2.Get("state"),
		BindToken: start2.BindToken,
		ClientIP:  "10.0.0.5",
		UserAgent: "Chrome",
		RequestID: "req-cb-2",
	})
	if err != nil || cbRes.RawSessionToken == "" || cbRes.RedirectTo != "https://whoami.asgard.localhost/debug" {
		t.Fatalf("CompleteOIDCCallback failed: %+v err=%v", cbRes, err)
	}
	if cbRes.User.Email != "oidc.dev@asgard.localhost" || cbRes.User.IsSuperadmin {
		t.Fatalf("unexpected JIT user: %+v", cbRes.User)
	}

	// Federated account cannot log in with empty/random local password
	if _, err := svc.Login(ctx, LoginRequest{
		Identifier: "oidc.dev@asgard.localhost",
		Password:   OIDCFederatedPasswordMarker,
		ClientIP:   "10.0.0.5",
	}); !errors.Is(err, domain.ErrUnauthenticated) {
		t.Fatalf("expected local password login blocked for federated user, got %v", err)
	}

	// ForwardAuth sees mapped `sre` group and grants 200 OK on whoami
	resVerify := svc.VerifyForwardAuth(ctx, VerifyRequest{
		ForwardedHost:   "whoami.asgard.localhost",
		ForwardedURI:    "/debug",
		ForwardedMethod: "GET",
		ForwardedProto:  "https",
		ClientIP:        "10.0.0.5",
		RawSessionToken: cbRes.RawSessionToken,
	})
	if resVerify.StatusCode != 200 || resVerify.Headers == nil || resVerify.Headers.Groups != "sre" {
		t.Fatalf("expected 200 OK with mapped sre group, got %+v", resVerify)
	}
}
