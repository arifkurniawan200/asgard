package port

import (
	"context"
	"time"

	"github.com/arifkurniawan200/asgard/internal/domain"
)

// EphemeralStore unifies hot-path session/policy caching and rate limiting so
// ForwardAuth checks avoid WAN round-trips to PostgreSQL on every request.
type EphemeralStore interface {
	Ping(ctx context.Context) error
	Close() error

	// Session fast-path cache
	GetCachedSession(ctx context.Context, tokenHash string) (*domain.CachedSession, bool, error)
	SetCachedSession(ctx context.Context, tokenHash string, cs domain.CachedSession, ttl time.Duration) error
	DeleteCachedSession(ctx context.Context, tokenHash string) error
	DeleteCachedSessionsByUser(ctx context.Context, userID string) error

	// App + Policy snapshot cache per host
	GetCachedHostBundle(ctx context.Context, host string) (*domain.HostPolicyBundle, bool, error)
	SetCachedHostBundle(ctx context.Context, host string, bundle domain.HostPolicyBundle, ttl time.Duration) error
	InvalidateHostBundle(ctx context.Context, host string) error
	InvalidateAllHostBundles(ctx context.Context) error

	// Fixed-window rate limiter (login brute-force protection)
	AllowRate(ctx context.Context, key string, limit int, window time.Duration) (allowed bool, remaining int, resetAt time.Time, err error)

	// Generic short-lived KV & atomic single-use consume (MFA challenges, replay guards, OIDC state, token cache)
	GetKV(ctx context.Context, key string) ([]byte, bool, error)
	SetKV(ctx context.Context, key string, value []byte, ttl time.Duration) error
	DeleteKV(ctx context.Context, key string) error
	ConsumeKV(ctx context.Context, key string) ([]byte, bool, error)
}
