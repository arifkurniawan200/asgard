package config

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	CacheDriverSQLite = "sqlite"
	CacheDriverRedis  = "redis"

	StorageDriverS3     = "s3"
	StorageDriverMemory = "memory"
)

type Config struct {
	Env            string
	BaseDomain     string
	AuthHost       string
	PublicAddr     string
	InternalAddr   string
	CookieSecure   bool
	SessionTTL     time.Duration
	SessionIdleTTL time.Duration
	LogLevel       string

	DatabaseURL string

	CacheDriver     string
	SQLiteCachePath string
	CacheSessionTTL time.Duration
	CachePolicyTTL  time.Duration
	RedisURL        string

	StorageDriver     string
	S3Endpoint        string
	S3Region          string
	S3Bucket          string
	S3AccessKeyID     string
	S3SecretAccessKey string
	S3ForcePathStyle  bool

	BootstrapAdminEmail    string
	BootstrapAdminPassword string
	SeedDemo               bool
	EncryptionKey          string
}

func Load() (Config, error) {
	return LoadFromEnv(os.LookupEnv)
}

func LoadFromEnv(lookup func(string) (string, bool)) (Config, error) {
	var errs []error

	getString := func(key, def string) string {
		if v, ok := lookup(key); ok {
			return strings.TrimSpace(v)
		}
		return def
	}

	parseBool := func(key string, def bool) bool {
		v, ok := lookup(key)
		if !ok || strings.TrimSpace(v) == "" {
			return def
		}
		b, err := strconv.ParseBool(strings.TrimSpace(v))
		if err != nil {
			errs = append(errs, fmt.Errorf("invalid boolean for %s: %w", key, err))
			return def
		}
		return b
	}

	parsePositiveDuration := func(key string, def time.Duration) time.Duration {
		v, ok := lookup(key)
		if !ok || strings.TrimSpace(v) == "" {
			return def
		}
		d, err := time.ParseDuration(strings.TrimSpace(v))
		if err != nil {
			errs = append(errs, fmt.Errorf("invalid duration for %s: %w", key, err))
			return def
		}
		if d <= 0 {
			errs = append(errs, fmt.Errorf("%s must be positive, got %s", key, d))
			return def
		}
		return d
	}

	publicAddr, hasPublicAddr := lookup("ASGARD_PUBLIC_ADDR")
	publicAddr = strings.TrimSpace(publicAddr)
	if !hasPublicAddr || publicAddr == "" {
		if port := strings.TrimSpace(getString("PORT", "")); port != "" {
			publicAddr = ":" + strings.TrimPrefix(port, ":")
		} else {
			publicAddr = ":8080"
		}
	}

	internalAddr, hasInternalAddr := lookup("ASGARD_INTERNAL_ADDR")
	internalAddr = strings.TrimSpace(internalAddr)
	if !hasInternalAddr || internalAddr == "" {
		if publicAddr == ":8081" {
			internalAddr = ":18081"
		} else {
			internalAddr = ":8081"
		}
	}

	cfg := Config{
		Env:            strings.ToLower(getString("ASGARD_ENV", "development")),
		BaseDomain:     strings.ToLower(getString("ASGARD_BASE_DOMAIN", "asgard.localhost")),
		AuthHost:       strings.ToLower(getString("ASGARD_AUTH_HOST", "auth.asgard.localhost")),
		PublicAddr:     publicAddr,
		InternalAddr:   internalAddr,
		CookieSecure:   parseBool("ASGARD_COOKIE_SECURE", true),
		SessionTTL:     parsePositiveDuration("ASGARD_SESSION_TTL", 24*time.Hour),
		SessionIdleTTL: parsePositiveDuration("ASGARD_SESSION_IDLE_TTL", 8*time.Hour),
		LogLevel:       strings.ToLower(getString("ASGARD_LOG_LEVEL", "info")),

		DatabaseURL: getString("DATABASE_URL", ""),

		CacheDriver:     strings.ToLower(getString("CACHE_DRIVER", CacheDriverSQLite)),
		SQLiteCachePath: getString("SQLITE_CACHE_PATH", "./data/asgard_cache.db"),
		CacheSessionTTL: parsePositiveDuration("CACHE_SESSION_TTL", 120*time.Second),
		CachePolicyTTL:  parsePositiveDuration("CACHE_POLICY_TTL", 30*time.Second),
		RedisURL:        getString("REDIS_URL", ""),

		StorageDriver:     strings.ToLower(getString("STORAGE_DRIVER", StorageDriverS3)),
		S3Endpoint:        getString("S3_ENDPOINT", ""),
		S3Region:          getString("S3_REGION", "auto"),
		S3Bucket:          getString("S3_BUCKET", ""),
		S3AccessKeyID:     getString("S3_ACCESS_KEY_ID", ""),
		S3SecretAccessKey: getString("S3_SECRET_ACCESS_KEY", ""),
		S3ForcePathStyle:  parseBool("S3_FORCE_PATH_STYLE", true),

		BootstrapAdminEmail:    strings.ToLower(getString("ASGARD_BOOTSTRAP_ADMIN_EMAIL", "")),
		BootstrapAdminPassword: getString("ASGARD_BOOTSTRAP_ADMIN_PASSWORD", ""),
		SeedDemo:               parseBool("ASGARD_SEED_DEMO", false),
		EncryptionKey:          getString("ASGARD_ENCRYPTION_KEY", ""),
	}

	if cfg.BaseDomain == "" {
		errs = append(errs, errors.New("ASGARD_BASE_DOMAIN cannot be empty"))
	}
	if cfg.AuthHost == "" {
		errs = append(errs, errors.New("ASGARD_AUTH_HOST cannot be empty"))
	}
	if cfg.PublicAddr == "" {
		errs = append(errs, errors.New("ASGARD_PUBLIC_ADDR cannot be empty"))
	}
	if cfg.InternalAddr == "" {
		errs = append(errs, errors.New("ASGARD_INTERNAL_ADDR cannot be empty"))
	}
	if cfg.PublicAddr == cfg.InternalAddr {
		errs = append(errs, errors.New("ASGARD_PUBLIC_ADDR and ASGARD_INTERNAL_ADDR must be distinct"))
	}
	if cfg.SessionIdleTTL > cfg.SessionTTL {
		errs = append(errs, errors.New("ASGARD_SESSION_IDLE_TTL cannot exceed ASGARD_SESSION_TTL"))
	}
	if cfg.DatabaseURL == "" {
		errs = append(errs, errors.New("DATABASE_URL is required"))
	}
	if cfg.EncryptionKey != "" {
		if _, err := DecodeEncryptionKey(cfg.EncryptionKey); err != nil {
			errs = append(errs, fmt.Errorf("invalid ASGARD_ENCRYPTION_KEY: %w", err))
		}
	} else if cfg.Env == "production" {
		errs = append(errs, errors.New("ASGARD_ENCRYPTION_KEY is required in production"))
	}

	switch cfg.CacheDriver {
	case CacheDriverSQLite:
		if cfg.SQLiteCachePath == "" {
			errs = append(errs, errors.New("SQLITE_CACHE_PATH is required when CACHE_DRIVER=sqlite"))
		}
	case CacheDriverRedis:
		if cfg.RedisURL == "" {
			errs = append(errs, errors.New("REDIS_URL is required when CACHE_DRIVER=redis"))
		}
	default:
		errs = append(errs, fmt.Errorf("invalid CACHE_DRIVER %q: must be %q or %q", cfg.CacheDriver, CacheDriverSQLite, CacheDriverRedis))
	}

	switch cfg.StorageDriver {
	case StorageDriverS3:
		if cfg.S3Endpoint == "" {
			errs = append(errs, errors.New("S3_ENDPOINT is required when STORAGE_DRIVER=s3"))
		}
		if cfg.S3Bucket == "" {
			errs = append(errs, errors.New("S3_BUCKET is required when STORAGE_DRIVER=s3"))
		}
		if cfg.S3AccessKeyID == "" {
			errs = append(errs, errors.New("S3_ACCESS_KEY_ID is required when STORAGE_DRIVER=s3"))
		}
		if cfg.S3SecretAccessKey == "" {
			errs = append(errs, errors.New("S3_SECRET_ACCESS_KEY is required when STORAGE_DRIVER=s3"))
		}
	case StorageDriverMemory:
		// No external credentials required.
	default:
		errs = append(errs, fmt.Errorf("invalid STORAGE_DRIVER %q: must be %q or %q", cfg.StorageDriver, StorageDriverS3, StorageDriverMemory))
	}

	if len(errs) > 0 {
		return Config{}, errors.Join(errs...)
	}

	return cfg, nil
}

// DecodeEncryptionKey parses a 32-byte AES-256 key encoded as 64 hex chars or base64.
func DecodeEncryptionKey(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("encryption key is empty")
	}
	if len(trimmed) == 64 {
		if b, err := hex.DecodeString(trimmed); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(trimmed); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	return nil, errors.New("must be a 64-char hex or base64 string encoding 32 bytes")
}
