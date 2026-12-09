package domain

import "time"

// ServiceToken represents a scoped non-interactive API credential (Bearer asg_... / X-Asgard-Token).
type ServiceToken struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	Description     string     `json:"description"`
	TokenPrefix     string     `json:"token_prefix"`
	TokenHash       string     `json:"-"`
	AllowedAppIDs   []string   `json:"allowed_app_ids"`
	AllowedPaths    []string   `json:"allowed_paths"`
	AllowedMethods  []string   `json:"allowed_methods"`
	AllowedCIDRs    []string   `json:"allowed_cidrs,omitempty"`
	CreatedByUserID string     `json:"created_by_user_id"`
	ExpiresAt       time.Time  `json:"expires_at"`
	RevokedAt       *time.Time `json:"revoked_at,omitempty"`
	LastUsedAt      *time.Time `json:"last_used_at,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
}
