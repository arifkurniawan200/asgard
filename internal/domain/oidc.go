package domain

import "time"

// OIDCProvider represents an upstream OIDC / OAuth2 identity provider configuration.
type OIDCProvider struct {
	ID                    string            `json:"id"`
	Slug                  string            `json:"slug"`
	Name                  string            `json:"name"`
	IssuerURL             string            `json:"issuer_url"`
	ClientID              string            `json:"client_id"`
	ClientSecretEncrypted string            `json:"-"`
	HasClientSecret       bool              `json:"has_client_secret"`
	Scopes                []string          `json:"scopes"`
	GroupClaim            string            `json:"group_claim"`
	GroupMapping          map[string]string `json:"group_mapping"`
	AutoProvision         bool              `json:"auto_provision"`
	IsEnabled             bool              `json:"is_enabled"`
	CreatedAt             time.Time         `json:"created_at"`
	UpdatedAt             time.Time         `json:"updated_at"`
}

// OIDCIdentity links an external OIDC (provider_id, sub) pair to a local Asgard User.
type OIDCIdentity struct {
	ID         string    `json:"id"`
	ProviderID string    `json:"provider_id"`
	Subject    string    `json:"subject"`
	UserID     string    `json:"user_id"`
	Email      string    `json:"email"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}
