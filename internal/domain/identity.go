package domain

import "time"

// User represents an authenticated human identity in Asgard.
type User struct {
	ID                  string     `json:"id"`
	Email               string     `json:"email"`
	Username            string     `json:"username"`
	DisplayName         string     `json:"display_name"`
	PasswordHash        string     `json:"-"`
	IsActive            bool       `json:"is_active"`
	IsSuperadmin        bool       `json:"is_superadmin"`
	MFAEnabled          bool       `json:"mfa_enabled"`
	TOTPSecretEncrypted string     `json:"-"`
	MFAEnrolledAt       *time.Time `json:"mfa_enrolled_at,omitempty"`
	LastLoginAt         *time.Time `json:"last_login_at,omitempty"`
	CreatedAt           time.Time  `json:"created_at"`
	UpdatedAt           time.Time  `json:"updated_at"`
}

// Group represents a named collection of users targeted by Policy rules.
type Group struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"created_at"`
}

// Session represents a revocable server-side authentication state.
type Session struct {
	ID            string     `json:"id"`
	UserID        string     `json:"user_id"`
	TokenHash     string     `json:"-"`
	IPAddress     string     `json:"ip_address"`
	UserAgent     string     `json:"user_agent"`
	MFAVerifiedAt *time.Time `json:"mfa_verified_at,omitempty"`
	ExpiresAt     time.Time  `json:"expires_at"`
	RevokedAt     *time.Time `json:"revoked_at,omitempty"`
	LastSeenAt    time.Time  `json:"last_seen_at"`
	CreatedAt     time.Time  `json:"created_at"`
}

// SessionWithUser bundles a Session with its owner User, Group names, and Group IDs.
type SessionWithUser struct {
	Session  Session  `json:"session"`
	User     User     `json:"user"`
	Groups   []string `json:"groups"`
	GroupIDs []string `json:"group_ids"`
}

// CachedSession is the fast-path session projection stored in EphemeralStore.
type CachedSession struct {
	SessionID     string     `json:"session_id"`
	UserID        string     `json:"user_id"`
	Email         string     `json:"email"`
	Username      string     `json:"username"`
	DisplayName   string     `json:"display_name"`
	IsActive      bool       `json:"is_active"`
	IsSuperadmin  bool       `json:"is_superadmin"`
	MFAEnabled    bool       `json:"mfa_enabled"`
	MFAVerifiedAt *time.Time `json:"mfa_verified_at,omitempty"`
	Groups        []string   `json:"groups"`
	GroupIDs      []string   `json:"group_ids"`
	ExpiresAt     time.Time  `json:"expires_at"`
}

// RecoveryCode represents a single-use backup MFA code (only SHA-256 hash stored).
type RecoveryCode struct {
	ID        string     `json:"id"`
	UserID    string     `json:"user_id"`
	CodeHash  string     `json:"-"`
	UsedAt    *time.Time `json:"used_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

// TrustedHeaders holds the sanitized identity headers injected into allowed upstream requests.
type TrustedHeaders struct {
	User      string `json:"x_asgard_user"`
	Email     string `json:"x_asgard_email"`
	Name      string `json:"x_asgard_name"`
	Groups    string `json:"x_asgard_groups"`
	RequestID string `json:"x_asgard_request_id"`
}
