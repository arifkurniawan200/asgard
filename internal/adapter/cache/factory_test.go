package cache

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/alicebob/miniredis/v2"

	"github.com/arifkurniawan200/asgard/internal/config"
)

func TestFactory_SelectsSQLiteOrRedis(t *testing.T) {
	ctx := context.Background()

	sqliteCfg := config.Config{
		CacheDriver:     config.CacheDriverSQLite,
		SQLiteCachePath: filepath.Join(t.TempDir(), "cache.db"),
	}
	s1, err := New(ctx, sqliteCfg)
	if err != nil {
		t.Fatalf("expected sqlite store, got error: %v", err)
	}
	if err := s1.Ping(ctx); err != nil {
		t.Fatalf("sqlite ping failed: %v", err)
	}
	_ = s1.Close()

	mr := miniredis.RunT(t)
	redisCfg := config.Config{
		CacheDriver: config.CacheDriverRedis,
		RedisURL:    "redis://" + mr.Addr() + "/0",
	}
	s2, err := New(ctx, redisCfg)
	if err != nil {
		t.Fatalf("expected redis store, got error: %v", err)
	}
	if err := s2.Ping(ctx); err != nil {
		t.Fatalf("redis ping failed: %v", err)
	}
	_ = s2.Close()

	if _, err := New(ctx, config.Config{CacheDriver: "unknown"}); err == nil {
		t.Fatalf("expected error for unknown cache driver")
	}
}
