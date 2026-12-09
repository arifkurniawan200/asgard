package cache

import (
	"context"
	"fmt"

	"github.com/arifkurniawan200/asgard/internal/adapter/cache/redis"
	"github.com/arifkurniawan200/asgard/internal/adapter/cache/sqlite"
	"github.com/arifkurniawan200/asgard/internal/config"
	"github.com/arifkurniawan200/asgard/internal/port"
)

// New selects the concrete EphemeralStore implementation from CACHE_DRIVER.
func New(ctx context.Context, cfg config.Config) (port.EphemeralStore, error) {
	switch cfg.CacheDriver {
	case config.CacheDriverSQLite:
		return sqlite.New(ctx, cfg.SQLiteCachePath)
	case config.CacheDriverRedis:
		return redis.New(ctx, cfg.RedisURL)
	default:
		return nil, fmt.Errorf("unsupported cache driver %q", cfg.CacheDriver)
	}
}
