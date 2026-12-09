package admin

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/arifkurniawan200/asgard/internal/auth"
	"github.com/arifkurniawan200/asgard/internal/domain"
	"github.com/arifkurniawan200/asgard/internal/policy"
)

type CreateServiceTokenInput struct {
	Name           string    `json:"name"`
	Description    string    `json:"description"`
	AllowedAppIDs  []string  `json:"allowed_app_ids"`
	AllowedPaths   []string  `json:"allowed_paths"`
	AllowedMethods []string  `json:"allowed_methods"`
	AllowedCIDRs   []string  `json:"allowed_cidrs,omitempty"`
	ExpiresAt      time.Time `json:"expires_at"`
}

type CreateServiceTokenResult struct {
	ServiceToken domain.ServiceToken `json:"service_token"`
	RawToken     string              `json:"raw_token"`
}

type OIDCProviderInput struct {
	Slug          string            `json:"slug"`
	Name          string            `json:"name"`
	IssuerURL     string            `json:"issuer_url"`
	ClientID      string            `json:"client_id"`
	ClientSecret  string            `json:"client_secret,omitempty"`
	Scopes        []string          `json:"scopes"`
	GroupClaim    string            `json:"group_claim"`
	GroupMapping  map[string]string `json:"group_mapping"`
	AutoProvision bool              `json:"auto_provision"`
	IsEnabled     bool              `json:"is_enabled"`
}

// --- User MFA Management (F2.1) ---

func (s *Service) ResetUserMFA(ctx context.Context, targetUserID string, actor Actor) error {
	return s.authSvc.AdminResetUserMFA(ctx, targetUserID, actor.UserID, actor.Email, actor.ClientIP, actor.ReqID)
}

// --- Service Tokens (F2.4) ---

func (s *Service) ListServiceTokens(ctx context.Context) ([]domain.ServiceToken, error) {
	return s.primary.ListServiceTokens(ctx)
}

func (s *Service) CreateServiceToken(ctx context.Context, in CreateServiceTokenInput, actor Actor) (CreateServiceTokenResult, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return CreateServiceTokenResult{}, fmt.Errorf("%w: token name is required", domain.ErrInvalidInput)
	}
	appIDs := cleanStringSlice(in.AllowedAppIDs)
	if len(appIDs) == 0 {
		return CreateServiceTokenResult{}, fmt.Errorf("%w: allowed_app_ids cannot be empty", domain.ErrInvalidInput)
	}
	cidrs := cleanStringSlice(in.AllowedCIDRs)
	if err := policy.ValidateCIDRs(cidrs); err != nil {
		return CreateServiceTokenResult{}, fmt.Errorf("%w: %v", domain.ErrInvalidInput, err)
	}
	paths := cleanStringSlice(in.AllowedPaths)
	if len(paths) == 0 {
		paths = []string{"/**"}
	}
	methods := cleanUpperSlice(in.AllowedMethods)
	if len(methods) == 0 {
		methods = []string{"GET"}
	}

	now := s.clock.Now()
	if in.ExpiresAt.IsZero() || !in.ExpiresAt.After(now) {
		return CreateServiceTokenResult{}, fmt.Errorf("%w: expires_at must be a future timestamp", domain.ErrInvalidInput)
	}

	raw, prefix, hash, err := auth.GenerateServiceToken()
	if err != nil {
		return CreateServiceTokenResult{}, err
	}

	tok := domain.ServiceToken{
		ID:              uuid.NewString(),
		Name:            name,
		Description:     strings.TrimSpace(in.Description),
		TokenPrefix:     prefix,
		TokenHash:       hash,
		AllowedAppIDs:   appIDs,
		AllowedPaths:    paths,
		AllowedMethods:  methods,
		AllowedCIDRs:    cidrs,
		CreatedByUserID: actor.UserID,
		ExpiresAt:       in.ExpiresAt.UTC(),
		CreatedAt:       now,
	}
	if err := s.primary.CreateServiceToken(ctx, tok); err != nil {
		return CreateServiceTokenResult{}, err
	}

	s.recordAudit(ctx, domain.AuditEvent{
		EventType:  "SERVICE_TOKEN_CREATED",
		TargetHost: "",
		Decision:   domain.AuditInfo,
		Reason:     "created_service_token:" + tok.Name,
	}, actor)

	return CreateServiceTokenResult{
		ServiceToken: tok,
		RawToken:     raw,
	}, nil
}

func (s *Service) RevokeServiceToken(ctx context.Context, id string, actor Actor) error {
	tok, err := s.primary.GetServiceTokenByID(ctx, id)
	if err != nil {
		return err
	}
	if err := s.primary.RevokeServiceToken(ctx, id, s.clock.Now()); err != nil {
		return err
	}
	_ = s.cache.DeleteKV(ctx, "svctok:"+tok.TokenHash)
	s.recordAudit(ctx, domain.AuditEvent{
		EventType: "SERVICE_TOKEN_REVOKED",
		Decision:  domain.AuditInfo,
		Reason:    "revoked_service_token:" + tok.Name,
	}, actor)
	return nil
}

// --- Upstream OIDC Providers (F2.2) ---

func (s *Service) ListOIDCProviders(ctx context.Context) ([]domain.OIDCProvider, error) {
	return s.primary.ListOIDCProviders(ctx)
}

func (s *Service) CreateOIDCProvider(ctx context.Context, in OIDCProviderInput, actor Actor) (domain.OIDCProvider, error) {
	norm, err := validateOIDCInput(in)
	if err != nil {
		return domain.OIDCProvider{}, err
	}
	encSecret := ""
	if norm.ClientSecret != "" {
		encSecret, err = s.authSvc.EncryptSecret(norm.ClientSecret)
		if err != nil {
			return domain.OIDCProvider{}, err
		}
	}
	now := s.clock.Now()
	p := domain.OIDCProvider{
		ID:                    uuid.NewString(),
		Slug:                  norm.Slug,
		Name:                  norm.Name,
		IssuerURL:             norm.IssuerURL,
		ClientID:              norm.ClientID,
		ClientSecretEncrypted: encSecret,
		HasClientSecret:       encSecret != "",
		Scopes:                norm.Scopes,
		GroupClaim:            norm.GroupClaim,
		GroupMapping:          norm.GroupMapping,
		AutoProvision:         norm.AutoProvision,
		IsEnabled:             norm.IsEnabled,
		CreatedAt:             now,
		UpdatedAt:             now,
	}
	if err := s.primary.CreateOIDCProvider(ctx, p); err != nil {
		return domain.OIDCProvider{}, err
	}
	s.recordAudit(ctx, domain.AuditEvent{
		EventType: "OIDC_PROVIDER_CREATED",
		Decision:  domain.AuditInfo,
		Reason:    "created_oidc_provider:" + p.Slug,
	}, actor)
	return p, nil
}

func (s *Service) UpdateOIDCProvider(ctx context.Context, id string, in OIDCProviderInput, actor Actor) (domain.OIDCProvider, error) {
	existing, err := s.primary.GetOIDCProviderByID(ctx, id)
	if err != nil {
		return domain.OIDCProvider{}, err
	}
	norm, err := validateOIDCInput(in)
	if err != nil {
		return domain.OIDCProvider{}, err
	}
	encSecret := existing.ClientSecretEncrypted
	if norm.ClientSecret != "" {
		encSecret, err = s.authSvc.EncryptSecret(norm.ClientSecret)
		if err != nil {
			return domain.OIDCProvider{}, err
		}
	}

	existing.Slug = norm.Slug
	existing.Name = norm.Name
	existing.IssuerURL = norm.IssuerURL
	existing.ClientID = norm.ClientID
	existing.ClientSecretEncrypted = encSecret
	existing.HasClientSecret = encSecret != ""
	existing.Scopes = norm.Scopes
	existing.GroupClaim = norm.GroupClaim
	existing.GroupMapping = norm.GroupMapping
	existing.AutoProvision = norm.AutoProvision
	existing.IsEnabled = norm.IsEnabled
	existing.UpdatedAt = s.clock.Now()

	if err := s.primary.UpdateOIDCProvider(ctx, existing); err != nil {
		return domain.OIDCProvider{}, err
	}
	s.recordAudit(ctx, domain.AuditEvent{
		EventType: "OIDC_PROVIDER_UPDATED",
		Decision:  domain.AuditInfo,
		Reason:    "updated_oidc_provider:" + existing.Slug,
	}, actor)
	return existing, nil
}

func (s *Service) DeleteOIDCProvider(ctx context.Context, id string, actor Actor) error {
	existing, err := s.primary.GetOIDCProviderByID(ctx, id)
	if err != nil {
		return err
	}
	if err := s.primary.DeleteOIDCProvider(ctx, id); err != nil {
		return err
	}
	s.recordAudit(ctx, domain.AuditEvent{
		EventType: "OIDC_PROVIDER_DELETED",
		Decision:  domain.AuditInfo,
		Reason:    "deleted_oidc_provider:" + existing.Slug,
	}, actor)
	return nil
}

func validateOIDCInput(in OIDCProviderInput) (OIDCProviderInput, error) {
	slug := strings.ToLower(strings.TrimSpace(in.Slug))
	if slug == "" || strings.ContainsAny(slug, " /\\?&#") {
		return OIDCProviderInput{}, fmt.Errorf("%w: slug must be a non-empty URL-safe identifier", domain.ErrInvalidInput)
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return OIDCProviderInput{}, fmt.Errorf("%w: provider name is required", domain.ErrInvalidInput)
	}
	issuer := strings.TrimRight(strings.TrimSpace(in.IssuerURL), "/")
	if issuer == "" {
		return OIDCProviderInput{}, fmt.Errorf("%w: issuer_url is required", domain.ErrInvalidInput)
	}
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" {
		return OIDCProviderInput{}, fmt.Errorf("%w: invalid issuer_url", domain.ErrInvalidInput)
	}
	scheme := strings.ToLower(u.Scheme)
	hostOnly := strings.ToLower(u.Hostname())
	isLocal := hostOnly == "localhost" || hostOnly == "127.0.0.1"
	if scheme != "https" && !(scheme == "http" && isLocal) {
		return OIDCProviderInput{}, fmt.Errorf("%w: issuer_url must use https (or http for localhost/127.0.0.1)", domain.ErrInvalidInput)
	}

	clientID := strings.TrimSpace(in.ClientID)
	if clientID == "" {
		return OIDCProviderInput{}, fmt.Errorf("%w: client_id is required", domain.ErrInvalidInput)
	}

	scopes := cleanStringSlice(in.Scopes)
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile", "email"}
	}
	groupClaim := strings.TrimSpace(in.GroupClaim)
	if groupClaim == "" {
		groupClaim = "groups"
	}

	cleanedMap := make(map[string]string, len(in.GroupMapping))
	for k, v := range in.GroupMapping {
		ck := strings.TrimSpace(k)
		cv := strings.TrimSpace(v)
		if ck != "" && cv != "" {
			cleanedMap[ck] = cv
		}
	}

	return OIDCProviderInput{
		Slug:          slug,
		Name:          name,
		IssuerURL:     issuer,
		ClientID:      clientID,
		ClientSecret:  strings.TrimSpace(in.ClientSecret),
		Scopes:        scopes,
		GroupClaim:    groupClaim,
		GroupMapping:  cleanedMap,
		AutoProvision: in.AutoProvision,
		IsEnabled:     in.IsEnabled,
	}, nil
}
