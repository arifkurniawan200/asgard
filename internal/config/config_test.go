package config

import (
	"strings"
	"testing"
	"time"
)

func baseValidEnv() map[string]string {
	return map[string]string{
		"DATABASE_URL":         "postgresql://user:pass@localhost:5432/asgard?sslmode=require",
		"CACHE_DRIVER":         "sqlite",
		"SQLITE_CACHE_PATH":    "/tmp/asgard_cache.db",
		"STORAGE_DRIVER":       "s3",
		"S3_ENDPOINT":          "https://u3.altare.global",
		"S3_REGION":            "auto",
		"S3_BUCKET":            "prod",
		"S3_ACCESS_KEY_ID":     "test-ak",
		"S3_SECRET_ACCESS_KEY": "test-sk",
	}
}

func mapLookup(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func TestLoadFromEnv_ValidSQLite(t *testing.T) {
	env := baseValidEnv()
	cfg, err := LoadFromEnv(mapLookup(env))
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if cfg.CacheDriver != CacheDriverSQLite {
		t.Fatalf("expected sqlite cache driver, got %q", cfg.CacheDriver)
	}
	if cfg.SessionTTL != 24*time.Hour {
		t.Fatalf("expected default 24h session TTL, got %s", cfg.SessionTTL)
	}
	if !cfg.S3ForcePathStyle {
		t.Fatalf("expected S3ForcePathStyle default true")
	}
	if cfg.SeedDemo {
		t.Fatalf("expected SeedDemo default false")
	}
}

func TestLoadFromEnv_ValidRedisAndMemoryStorage(t *testing.T) {
	env := map[string]string{
		"DATABASE_URL":     "postgresql://user:pass@localhost:5432/asgard",
		"CACHE_DRIVER":     "redis",
		"REDIS_URL":        "redis://localhost:6379/0",
		"STORAGE_DRIVER":   "memory",
		"ASGARD_SEED_DEMO": "true",
	}
	cfg, err := LoadFromEnv(mapLookup(env))
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if cfg.CacheDriver != CacheDriverRedis {
		t.Fatalf("expected redis cache driver, got %q", cfg.CacheDriver)
	}
	if cfg.StorageDriver != StorageDriverMemory {
		t.Fatalf("expected memory storage driver, got %q", cfg.StorageDriver)
	}
	if !cfg.SeedDemo {
		t.Fatalf("expected SeedDemo true when ASGARD_SEED_DEMO=true")
	}
}

func TestLoadFromEnv_ValidationFailures(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(map[string]string)
		wantErr string
	}{
		{
			name:    "missing DATABASE_URL",
			mutate:  func(m map[string]string) { delete(m, "DATABASE_URL") },
			wantErr: "DATABASE_URL is required",
		},
		{
			name:    "empty SQLITE_CACHE_PATH",
			mutate:  func(m map[string]string) { m["SQLITE_CACHE_PATH"] = "" },
			wantErr: "SQLITE_CACHE_PATH is required",
		},
		{
			name: "redis without REDIS_URL",
			mutate: func(m map[string]string) {
				m["CACHE_DRIVER"] = "redis"
				delete(m, "REDIS_URL")
			},
			wantErr: "REDIS_URL is required",
		},
		{
			name:    "invalid CACHE_DRIVER",
			mutate:  func(m map[string]string) { m["CACHE_DRIVER"] = "memcached" },
			wantErr: "invalid CACHE_DRIVER",
		},
		{
			name:    "invalid STORAGE_DRIVER",
			mutate:  func(m map[string]string) { m["STORAGE_DRIVER"] = "gcs" },
			wantErr: "invalid STORAGE_DRIVER",
		},
		{
			name:    "missing S3_BUCKET when s3",
			mutate:  func(m map[string]string) { delete(m, "S3_BUCKET") },
			wantErr: "S3_BUCKET is required",
		},
		{
			name:    "non-positive duration",
			mutate:  func(m map[string]string) { m["CACHE_SESSION_TTL"] = "-5s" },
			wantErr: "CACHE_SESSION_TTL must be positive",
		},
		{
			name:    "invalid duration syntax",
			mutate:  func(m map[string]string) { m["ASGARD_SESSION_TTL"] = "not-a-duration" },
			wantErr: "invalid duration for ASGARD_SESSION_TTL",
		},
		{
			name:    "idle TTL exceeds session TTL",
			mutate:  func(m map[string]string) { m["ASGARD_SESSION_IDLE_TTL"] = "48h" },
			wantErr: "ASGARD_SESSION_IDLE_TTL cannot exceed ASGARD_SESSION_TTL",
		},
		{
			name: "same public and internal addr",
			mutate: func(m map[string]string) {
				m["ASGARD_PUBLIC_ADDR"] = ":8080"
				m["ASGARD_INTERNAL_ADDR"] = ":8080"
			},
			wantErr: "must be distinct",
		},
		{
			name:    "invalid encryption key",
			mutate:  func(m map[string]string) { m["ASGARD_ENCRYPTION_KEY"] = "too-short" },
			wantErr: "ASGARD_ENCRYPTION_KEY",
		},
		{
			name: "missing encryption key in production",
			mutate: func(m map[string]string) {
				m["ASGARD_ENV"] = "production"
				delete(m, "ASGARD_ENCRYPTION_KEY")
			},
			wantErr: "ASGARD_ENCRYPTION_KEY is required in production",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := baseValidEnv()
			tc.mutate(env)
			_, err := LoadFromEnv(mapLookup(env))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %q", tc.wantErr, err.Error())
			}
		})
	}
}

func TestLoadFromEnv_EncryptionKeyFormats(t *testing.T) {
	hexKey := strings.Repeat("ab", 32)
	env := baseValidEnv()
	env["ASGARD_ENV"] = "production"
	env["ASGARD_ENCRYPTION_KEY"] = hexKey

	cfg, err := LoadFromEnv(mapLookup(env))
	if err != nil {
		t.Fatalf("expected valid 64-char hex encryption key, got: %v", err)
	}
	decoded, err := DecodeEncryptionKey(cfg.EncryptionKey)
	if err != nil || len(decoded) != 32 {
		t.Fatalf("expected 32 decoded bytes from hex key, len=%d err=%v", len(decoded), err)
	}

	// Base64 (32 zero bytes = 44 chars)
	b64Key := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	env["ASGARD_ENCRYPTION_KEY"] = b64Key
	cfg2, err := LoadFromEnv(mapLookup(env))
	if err != nil {
		t.Fatalf("expected valid base64 encryption key, got: %v", err)
	}
	decoded2, err := DecodeEncryptionKey(cfg2.EncryptionKey)
	if err != nil || len(decoded2) != 32 {
		t.Fatalf("expected 32 decoded bytes from base64 key, len=%d err=%v", len(decoded2), err)
	}

	// Development env allows empty ASGARD_ENCRYPTION_KEY
	devEnv := baseValidEnv()
	devEnv["ASGARD_ENV"] = "development"
	if _, err := LoadFromEnv(mapLookup(devEnv)); err != nil {
		t.Fatalf("expected empty ASGARD_ENCRYPTION_KEY allowed in development, got: %v", err)
	}
}

func TestLoadFromEnv_PORTFallback(t *testing.T) {
	env := baseValidEnv()
	env["PORT"] = "10000"
	cfg, err := LoadFromEnv(mapLookup(env))
	if err != nil {
		t.Fatalf("unexpected error with PORT=10000: %v", err)
	}
	if cfg.PublicAddr != ":10000" {
		t.Fatalf("expected PublicAddr :10000 from PORT, got %q", cfg.PublicAddr)
	}

	env["ASGARD_PUBLIC_ADDR"] = ":9090"
	cfg2, err := LoadFromEnv(mapLookup(env))
	if err != nil {
		t.Fatalf("unexpected error with explicit ASGARD_PUBLIC_ADDR: %v", err)
	}
	if cfg2.PublicAddr != ":9090" {
		t.Fatalf("expected explicit ASGARD_PUBLIC_ADDR :9090 to win over PORT, got %q", cfg2.PublicAddr)
	}

	env3 := baseValidEnv()
	env3["PORT"] = "8081"
	cfg3, err := LoadFromEnv(mapLookup(env3))
	if err != nil {
		t.Fatalf("unexpected error when PORT=8081: %v", err)
	}
	if cfg3.PublicAddr != ":8081" || cfg3.InternalAddr != ":18081" {
		t.Fatalf("expected collision avoidance (:8081 / :18081), got %q / %q", cfg3.PublicAddr, cfg3.InternalAddr)
	}
}
