package port

import (
	"context"
	"time"

	"github.com/arifkurniawan200/asgard/internal/domain"
)

// PrimaryStore is the durable source of truth (PostgreSQL in production).
type PrimaryStore interface {
	Ping(ctx context.Context) error
	Close()

	// Users & Groups
	GetUserByID(ctx context.Context, id string) (domain.User, error)
	GetUserByEmailOrUsername(ctx context.Context, identifier string) (domain.User, error)
	ListUsers(ctx context.Context) ([]domain.User, error)
	CreateUser(ctx context.Context, u domain.User) error
	UpdateUser(ctx context.Context, u domain.User) error
	SetUserGroups(ctx context.Context, userID string, groupIDs []string) error
	ListUserGroups(ctx context.Context, userID string) ([]domain.Group, error)

	ListGroups(ctx context.Context) ([]domain.Group, error)
	CreateGroup(ctx context.Context, g domain.Group) error
	UpdateGroup(ctx context.Context, g domain.Group) error
	DeleteGroup(ctx context.Context, id string) error

	// Protected Apps & Policies
	GetAppByHost(ctx context.Context, host string) (domain.ProtectedApp, error)
	GetAppByID(ctx context.Context, id string) (domain.ProtectedApp, error)
	ListApps(ctx context.Context) ([]domain.ProtectedApp, error)
	CreateApp(ctx context.Context, app domain.ProtectedApp) error
	UpdateApp(ctx context.Context, app domain.ProtectedApp) error
	DeleteApp(ctx context.Context, id string) error

	ListPolicies(ctx context.Context) ([]domain.Policy, error)
	ListActivePoliciesForHost(ctx context.Context, host string) ([]domain.Policy, error)
	CreatePolicy(ctx context.Context, p domain.Policy) error
	UpdatePolicy(ctx context.Context, p domain.Policy) error
	DeletePolicy(ctx context.Context, id string) error

	// Sessions
	CreateSession(ctx context.Context, s domain.Session) error
	GetSessionByID(ctx context.Context, sessionID string) (domain.Session, error)
	GetSessionByTokenHash(ctx context.Context, tokenHash string) (domain.SessionWithUser, error)
	ListActiveSessions(ctx context.Context, userID string) ([]domain.Session, error)
	UpdateSessionMFAVerifiedAt(ctx context.Context, sessionID string, verifiedAt time.Time) error
	RevokeSession(ctx context.Context, sessionID string, revokedAt time.Time) error
	RevokeAllUserSessions(ctx context.Context, userID string, revokedAt time.Time) ([]string, error)

	// MFA Recovery Codes
	ReplaceUserRecoveryCodes(ctx context.Context, userID string, codes []domain.RecoveryCode) error
	ConsumeUserRecoveryCode(ctx context.Context, userID, codeHash string, usedAt time.Time) (bool, error)
	CountUnusedRecoveryCodes(ctx context.Context, userID string) (int, error)
	DeleteUserRecoveryCodes(ctx context.Context, userID string) error

	// Upstream OIDC Providers & Identities
	ListOIDCProviders(ctx context.Context) ([]domain.OIDCProvider, error)
	GetOIDCProviderByID(ctx context.Context, id string) (domain.OIDCProvider, error)
	GetOIDCProviderBySlug(ctx context.Context, slug string) (domain.OIDCProvider, error)
	CreateOIDCProvider(ctx context.Context, p domain.OIDCProvider) error
	UpdateOIDCProvider(ctx context.Context, p domain.OIDCProvider) error
	DeleteOIDCProvider(ctx context.Context, id string) error
	GetOIDCIdentity(ctx context.Context, providerID, subject string) (domain.OIDCIdentity, error)
	UpsertOIDCIdentity(ctx context.Context, ident domain.OIDCIdentity) error

	// Scoped Service Tokens
	ListServiceTokens(ctx context.Context) ([]domain.ServiceToken, error)
	GetServiceTokenByID(ctx context.Context, id string) (domain.ServiceToken, error)
	GetServiceTokenByHash(ctx context.Context, tokenHash string) (domain.ServiceToken, error)
	CreateServiceToken(ctx context.Context, tok domain.ServiceToken) error
	RevokeServiceToken(ctx context.Context, id string, revokedAt time.Time) error
	TouchServiceTokenLastUsed(ctx context.Context, id string, usedAt time.Time) error

	// Audit Logs
	InsertAuditEvent(ctx context.Context, ev domain.AuditEvent) error
	QueryAuditEvents(ctx context.Context, filter domain.AuditFilter) ([]domain.AuditEvent, error)
}
