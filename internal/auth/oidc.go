package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/arifkurniawan200/asgard/internal/domain"
)

const oidcStateTTL = 10 * time.Minute

type PublicOIDCProvider struct {
	ID   string `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name"`
}

type OIDCStartResult struct {
	AuthURL   string
	BindToken string
}

type OIDCCallbackRequest struct {
	Slug      string
	Code      string
	State     string
	BindToken string
	ClientIP  string
	UserAgent string
	RequestID string
}

type OIDCCallbackResult struct {
	RawSessionToken   string
	RedirectTo        string
	MFARequired       bool
	MFAChallengeToken string
	User              domain.User
}

type oidcStateRecord struct {
	ProviderID string `json:"provider_id"`
	Slug       string `json:"slug"`
	Nonce      string `json:"nonce"`
	Verifier   string `json:"verifier"`
	BindHash   string `json:"bind_hash"`
	RedirectTo string `json:"redirect_to"`
}

func (s *Service) ListPublicOIDCProviders(ctx context.Context) ([]PublicOIDCProvider, error) {
	all, err := s.primary.ListOIDCProviders(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]PublicOIDCProvider, 0, len(all))
	for _, p := range all {
		if p.IsEnabled {
			out = append(out, PublicOIDCProvider{
				ID:   p.ID,
				Slug: p.Slug,
				Name: p.Name,
			})
		}
	}
	return out, nil
}

func (s *Service) StartOIDCLogin(ctx context.Context, slug, redirectURL, clientIP, reqID string) (OIDCStartResult, error) {
	reqID = fallbackReqID(reqID)
	ip := strings.TrimSpace(clientIP)
	if ip == "" {
		ip = "unknown"
	}
	if allowed, _, _, err := s.cache.AllowRate(ctx, "oidc:start:"+ip, 30, 5*time.Minute); err != nil {
		return OIDCStartResult{}, fmt.Errorf("%w: %v", domain.ErrUnavailable, err)
	} else if !allowed {
		return OIDCStartResult{}, domain.ErrRateLimited
	}

	p, err := s.primary.GetOIDCProviderBySlug(ctx, slug)
	if err != nil {
		return OIDCStartResult{}, err
	}
	if !p.IsEnabled {
		return OIDCStartResult{}, domain.ErrNotFound
	}

	disc, err := FetchOIDCDiscovery(ctx, s.httpClient, p.IssuerURL)
	if err != nil {
		return OIDCStartResult{}, fmt.Errorf("%w: %v", domain.ErrUnavailable, err)
	}

	state, stateHash, err := GenerateSessionToken()
	if err != nil {
		return OIDCStartResult{}, err
	}
	nonce, _, err := GenerateSessionToken()
	if err != nil {
		return OIDCStartResult{}, err
	}
	verifier, _, err := GenerateSessionToken()
	if err != nil {
		return OIDCStartResult{}, err
	}
	bindToken, bindHash, err := GenerateSessionToken()
	if err != nil {
		return OIDCStartResult{}, err
	}

	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	safeRD := s.resolveSafeRedirect(ctx, redirectURL)

	recPayload, err := json.Marshal(oidcStateRecord{
		ProviderID: p.ID,
		Slug:       p.Slug,
		Nonce:      nonce,
		Verifier:   verifier,
		BindHash:   bindHash,
		RedirectTo: safeRD,
	})
	if err != nil {
		return OIDCStartResult{}, err
	}
	if err := s.cache.SetKV(ctx, "oidc:state:"+stateHash, recPayload, oidcStateTTL); err != nil {
		return OIDCStartResult{}, fmt.Errorf("%w: %v", domain.ErrUnavailable, err)
	}

	authURL, err := url.Parse(disc.AuthorizationEndpoint)
	if err != nil {
		return OIDCStartResult{}, err
	}
	q := authURL.Query()
	q.Set("response_type", "code")
	q.Set("client_id", p.ClientID)
	q.Set("redirect_uri", s.oidcCallbackURL(p.Slug))
	scopes := p.Scopes
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile", "email"}
	}
	q.Set("scope", strings.Join(scopes, " "))
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	authURL.RawQuery = q.Encode()

	s.recordAudit(ctx, domain.AuditEvent{
		EventType:  "OIDC_LOGIN_STARTED",
		ClientIP:   ip,
		TargetHost: s.cfg.AuthHost,
		TargetPath: "/api/auth/oidc/" + p.Slug + "/start",
		HTTPMethod: "GET",
		Decision:   domain.AuditInfo,
		Reason:     "oidc_started:" + p.Slug,
		RequestID:  reqID,
	})

	return OIDCStartResult{
		AuthURL:   authURL.String(),
		BindToken: bindToken,
	}, nil
}

func (s *Service) CompleteOIDCCallback(ctx context.Context, req OIDCCallbackRequest) (OIDCCallbackResult, error) {
	reqID := fallbackReqID(req.RequestID)
	slug := strings.ToLower(strings.TrimSpace(req.Slug))
	if slug == "" || strings.TrimSpace(req.Code) == "" || strings.TrimSpace(req.State) == "" || strings.TrimSpace(req.BindToken) == "" {
		return OIDCCallbackResult{}, domain.ErrUnauthenticated
	}

	rawRec, ok, err := s.cache.ConsumeKV(ctx, "oidc:state:"+HashToken(req.State))
	if err != nil {
		return OIDCCallbackResult{}, fmt.Errorf("%w: %v", domain.ErrUnavailable, err)
	}
	if !ok {
		return OIDCCallbackResult{}, fmt.Errorf("%w: invalid or expired oidc state", domain.ErrUnauthenticated)
	}
	var rec oidcStateRecord
	if err := json.Unmarshal(rawRec, &rec); err != nil {
		return OIDCCallbackResult{}, domain.ErrUnauthenticated
	}
	if rec.Slug != slug {
		return OIDCCallbackResult{}, domain.ErrUnauthenticated
	}
	bindHash := HashToken(req.BindToken)
	if subtle.ConstantTimeCompare([]byte(bindHash), []byte(rec.BindHash)) != 1 {
		return OIDCCallbackResult{}, fmt.Errorf("%w: oidc session binding mismatch", domain.ErrUnauthenticated)
	}

	p, err := s.primary.GetOIDCProviderByID(ctx, rec.ProviderID)
	if err != nil || !p.IsEnabled {
		return OIDCCallbackResult{}, domain.ErrUnauthenticated
	}

	disc, err := FetchOIDCDiscovery(ctx, s.httpClient, p.IssuerURL)
	if err != nil {
		return OIDCCallbackResult{}, fmt.Errorf("%w: %v", domain.ErrUnavailable, err)
	}

	clientSecret := ""
	if p.ClientSecretEncrypted != "" {
		clientSecret, err = s.secretBox.Decrypt(p.ClientSecretEncrypted)
		if err != nil {
			return OIDCCallbackResult{}, err
		}
	}

	tokResp, err := s.exchangeOIDCCode(ctx, disc.TokenEndpoint, p.ClientID, clientSecret, s.oidcCallbackURL(p.Slug), req.Code, rec.Verifier)
	if err != nil {
		return OIDCCallbackResult{}, fmt.Errorf("%w: %v", domain.ErrUnauthenticated, err)
	}
	if strings.TrimSpace(tokResp.IDToken) == "" {
		return OIDCCallbackResult{}, fmt.Errorf("%w: oidc token response missing id_token", domain.ErrUnauthenticated)
	}

	jwks, err := FetchJWKS(ctx, s.httpClient, disc.JWKSURI)
	if err != nil {
		return OIDCCallbackResult{}, fmt.Errorf("%w: %v", domain.ErrUnavailable, err)
	}

	groupClaim := p.GroupClaim
	if strings.TrimSpace(groupClaim) == "" {
		groupClaim = "groups"
	}
	claims, err := VerifyIDToken(tokResp.IDToken, disc.Issuer, p.ClientID, rec.Nonce, groupClaim, jwks, s.clock.Now())
	if err != nil {
		s.recordAudit(ctx, domain.AuditEvent{
			EventType:  "OIDC_LOGIN_FAILED",
			ClientIP:   req.ClientIP,
			UserAgent:  req.UserAgent,
			TargetHost: s.cfg.AuthHost,
			TargetPath: "/api/auth/oidc/" + p.Slug + "/callback",
			HTTPMethod: "GET",
			Decision:   domain.AuditDeny,
			Reason:     "id_token_verification_failed",
			RequestID:  reqID,
		})
		return OIDCCallbackResult{}, fmt.Errorf("%w: %v", domain.ErrUnauthenticated, err)
	}

	if (claims.Email == "" || len(claims.Groups) == 0) && disc.UserInfoEndpoint != "" && tokResp.AccessToken != "" {
		s.enrichFromUserInfo(ctx, disc.UserInfoEndpoint, tokResp.AccessToken, groupClaim, &claims)
	}

	user, err := s.resolveOrProvisionOIDCUser(ctx, p, claims)
	if err != nil {
		s.recordAudit(ctx, domain.AuditEvent{
			EventType:  "OIDC_LOGIN_FAILED",
			ActorEmail: claims.Email,
			ClientIP:   req.ClientIP,
			UserAgent:  req.UserAgent,
			TargetHost: s.cfg.AuthHost,
			TargetPath: "/api/auth/oidc/" + p.Slug + "/callback",
			HTTPMethod: "GET",
			Decision:   domain.AuditDeny,
			Reason:     "user_resolution_failed",
			RequestID:  reqID,
		})
		return OIDCCallbackResult{}, err
	}

	if !user.IsActive {
		return OIDCCallbackResult{}, domain.ErrUnauthenticated
	}

	if err := s.syncOIDCUserGroups(ctx, user.ID, p, claims.Groups); err != nil {
		return OIDCCallbackResult{}, err
	}

	now := s.clock.Now()
	upstreamMFA := hasMFAAMR(claims.AMR)
	if user.MFAEnabled && !upstreamMFA {
		chToken, chHash, err := GenerateSessionToken()
		if err != nil {
			return OIDCCallbackResult{}, err
		}
		payload, err := json.Marshal(mfaChallengePayload{
			UserID:     user.ID,
			Email:      user.Email,
			RedirectTo: rec.RedirectTo,
		})
		if err != nil {
			return OIDCCallbackResult{}, err
		}
		if err := s.cache.SetKV(ctx, "mfa:ch:"+chHash, payload, mfaChallengeTTL); err != nil {
			return OIDCCallbackResult{}, fmt.Errorf("%w: %v", domain.ErrUnavailable, err)
		}
		s.recordAudit(ctx, domain.AuditEvent{
			EventType:   "OIDC_MFA_CHALLENGE",
			ActorUserID: &user.ID,
			ActorEmail:  user.Email,
			ClientIP:    req.ClientIP,
			UserAgent:   req.UserAgent,
			TargetHost:  s.cfg.AuthHost,
			TargetPath:  "/api/auth/oidc/" + p.Slug + "/callback",
			HTTPMethod:  "GET",
			Decision:    domain.AuditInfo,
			Reason:      "mfa_challenge_issued",
			RequestID:   reqID,
		})
		return OIDCCallbackResult{
			MFARequired:       true,
			MFAChallengeToken: chToken,
			RedirectTo:        rec.RedirectTo,
			User:              user,
		}, nil
	}

	var mfaVerifiedAt *time.Time
	if upstreamMFA {
		t := now
		mfaVerifiedAt = &t
	}
	sessRes, err := s.issueSessionForUser(ctx, user, rec.RedirectTo, mfaVerifiedAt, req.ClientIP, req.UserAgent, reqID, "OIDC_LOGIN_SUCCESS", "oidc_authenticated:"+p.Slug)
	if err != nil {
		return OIDCCallbackResult{}, err
	}
	return OIDCCallbackResult{
		RawSessionToken: sessRes.RawSessionToken,
		RedirectTo:      sessRes.RedirectTo,
		User:            sessRes.User,
	}, nil
}

type oidcTokenResponse struct {
	AccessToken string `json:"access_token"`
	IDToken     string `json:"id_token"`
	TokenType   string `json:"token_type"`
}

func (s *Service) exchangeOIDCCode(ctx context.Context, tokenEndpoint, clientID, clientSecret, redirectURI, code, verifier string) (oidcTokenResponse, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("client_id", clientID)
	form.Set("code_verifier", verifier)
	if clientSecret != "" {
		form.Set("client_secret", clientSecret)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return oidcTokenResponse{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return oidcTokenResponse{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return oidcTokenResponse{}, fmt.Errorf("token endpoint returned HTTP %d", resp.StatusCode)
	}
	var out oidcTokenResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxOIDCHTTPBody)).Decode(&out); err != nil {
		return oidcTokenResponse{}, err
	}
	return out, nil
}

func (s *Service) enrichFromUserInfo(ctx context.Context, endpoint, accessToken, groupClaim string, claims *VerifiedIDClaims) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return
	}
	var info map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxOIDCHTTPBody)).Decode(&info); err != nil {
		return
	}
	if claims.Email == "" {
		if email, _ := info["email"].(string); email != "" {
			claims.Email = strings.ToLower(strings.TrimSpace(email))
			if ev, ok := info["email_verified"].(bool); ok {
				claims.EmailVerified = ev
			}
		}
	}
	if claims.Name == "" {
		if name, _ := info["name"].(string); name != "" {
			claims.Name = strings.TrimSpace(name)
		}
	}
	if claims.PreferredUsername == "" {
		if pu, _ := info["preferred_username"].(string); pu != "" {
			claims.PreferredUsername = strings.TrimSpace(pu)
		}
	}
	if len(claims.Groups) == 0 {
		claims.Groups = extractStringArray(info[groupClaim])
	}
}

func (s *Service) resolveOrProvisionOIDCUser(ctx context.Context, p domain.OIDCProvider, claims VerifiedIDClaims) (domain.User, error) {
	ident, err := s.primary.GetOIDCIdentity(ctx, p.ID, claims.Sub)
	if err == nil {
		return s.primary.GetUserByID(ctx, ident.UserID)
	}
	if !errors.Is(err, domain.ErrNotFound) {
		return domain.User{}, fmt.Errorf("%w: %v", domain.ErrUnavailable, err)
	}

	now := s.clock.Now()
	if claims.Email != "" && claims.EmailVerified {
		if existing, err := s.primary.GetUserByEmailOrUsername(ctx, claims.Email); err == nil {
			_ = s.primary.UpsertOIDCIdentity(ctx, domain.OIDCIdentity{
				ID:         uuid.NewString(),
				ProviderID: p.ID,
				Subject:    claims.Sub,
				UserID:     existing.ID,
				Email:      claims.Email,
				CreatedAt:  now,
				UpdatedAt:  now,
			})
			return existing, nil
		}
	}

	if !p.AutoProvision || claims.Email == "" || !claims.EmailVerified {
		return domain.User{}, fmt.Errorf("%w: user not provisioned or email unverified", domain.ErrUnauthenticated)
	}

	username := deriveOIDCUsername(claims)
	if _, err := s.primary.GetUserByEmailOrUsername(ctx, username); err == nil {
		username = fmt.Sprintf("%s-%s", username, uuid.NewString()[:6])
	}
	displayName := claims.Name
	if displayName == "" {
		displayName = username
	}

	u := domain.User{
		ID:           uuid.NewString(),
		Email:        claims.Email,
		Username:     username,
		DisplayName:  displayName,
		PasswordHash: OIDCFederatedPasswordMarker,
		IsActive:     true,
		IsSuperadmin: false,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := s.primary.CreateUser(ctx, u); err != nil {
		return domain.User{}, err
	}
	if err := s.primary.UpsertOIDCIdentity(ctx, domain.OIDCIdentity{
		ID:         uuid.NewString(),
		ProviderID: p.ID,
		Subject:    claims.Sub,
		UserID:     u.ID,
		Email:      u.Email,
		CreatedAt:  now,
		UpdatedAt:  now,
	}); err != nil {
		return domain.User{}, err
	}
	return u, nil
}

func (s *Service) syncOIDCUserGroups(ctx context.Context, userID string, p domain.OIDCProvider, extGroups []string) error {
	if len(p.GroupMapping) == 0 {
		return nil
	}
	allGroups, err := s.primary.ListGroups(ctx)
	if err != nil {
		return err
	}
	byID := make(map[string]string, len(allGroups))
	byName := make(map[string]string, len(allGroups))
	for _, g := range allGroups {
		byID[g.ID] = g.ID
		byName[strings.ToLower(g.Name)] = g.ID
	}

	resolveTarget := func(target string) (string, bool) {
		trimmed := strings.TrimSpace(target)
		if id, ok := byID[trimmed]; ok {
			return id, true
		}
		if id, ok := byName[strings.ToLower(trimmed)]; ok {
			return id, true
		}
		return "", false
	}

	managedSet := make(map[string]struct{})
	for _, target := range p.GroupMapping {
		if gid, ok := resolveTarget(target); ok {
			managedSet[gid] = struct{}{}
		}
	}
	if len(managedSet) == 0 {
		return nil
	}

	desiredMapped := make(map[string]struct{})
	for _, ext := range extGroups {
		if target, ok := p.GroupMapping[ext]; ok {
			if gid, ok := resolveTarget(target); ok {
				desiredMapped[gid] = struct{}{}
			}
		}
	}

	currentGroups, err := s.primary.ListUserGroups(ctx, userID)
	if err != nil {
		return err
	}
	nextSet := make(map[string]struct{})
	for _, g := range currentGroups {
		if _, managed := managedSet[g.ID]; !managed {
			nextSet[g.ID] = struct{}{}
		}
	}
	for gid := range desiredMapped {
		nextSet[gid] = struct{}{}
	}

	nextIDs := make([]string, 0, len(nextSet))
	for gid := range nextSet {
		nextIDs = append(nextIDs, gid)
	}
	slices.Sort(nextIDs)

	if err := s.primary.SetUserGroups(ctx, userID, nextIDs); err != nil {
		return err
	}
	_ = s.cache.DeleteCachedSessionsByUser(ctx, userID)
	return nil
}

func (s *Service) oidcCallbackURL(slug string) string {
	scheme := "https"
	if s.cfg.Env == "development" && !s.cfg.CookieSecure {
		scheme = "http"
	}
	return fmt.Sprintf("%s://%s/api/auth/oidc/%s/callback", scheme, s.cfg.AuthHost, slug)
}

func deriveOIDCUsername(claims VerifiedIDClaims) string {
	base := claims.PreferredUsername
	if base == "" {
		if at := strings.Index(claims.Email, "@"); at > 0 {
			base = claims.Email[:at]
		} else {
			base = claims.Email
		}
	}
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(base)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	out := b.String()
	if out == "" {
		return "oidc-user"
	}
	return out
}

func hasMFAAMR(amr []string) bool {
	for _, item := range amr {
		switch strings.ToLower(strings.TrimSpace(item)) {
		case "mfa", "otp", "totp", "hwk", "swk":
			return true
		}
	}
	return false
}
