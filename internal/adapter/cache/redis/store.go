package redis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/arifkurniawan200/asgard/internal/domain"
	"github.com/arifkurniawan200/asgard/internal/port"
)

var _ port.EphemeralStore = (*Store)(nil)

const (
	prefixSess     = "asgard:sess:"
	prefixUserSess = "asgard:user_sess:"
	prefixHost     = "asgard:host:"
	prefixRate     = "asgard:rl:"
	prefixKV       = "asgard:kv:"
)

var allowRateScript = goredis.NewScript(`
local current = redis.call("INCR", KEYS[1])
if current == 1 then
	redis.call("PEXPIRE", KEYS[1], ARGV[1])
end
local pttl = redis.call("PTTL", KEYS[1])
if pttl < 0 then
	redis.call("PEXPIRE", KEYS[1], ARGV[1])
	pttl = tonumber(ARGV[1])
end
return {current, pttl}
`)

var consumeKVScript = goredis.NewScript(`
local val = redis.call("GET", KEYS[1])
if val then
	redis.call("DEL", KEYS[1])
end
return val
`)

// Store implements port.EphemeralStore backed by Redis / Valkey.
type Store struct {
	client *goredis.Client
}

func New(ctx context.Context, redisURL string) (*Store, error) {
	opts, err := goredis.ParseURL(redisURL)
	if err != nil {
		return nil, fmt.Errorf("parse redis url: %w", err)
	}
	client := goredis.NewClient(opts)
	if err := client.Ping(ctx).Err(); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("ping redis: %w", err)
	}
	return &Store{client: client}, nil
}

func (s *Store) Ping(ctx context.Context) error {
	return s.client.Ping(ctx).Err()
}

func (s *Store) Close() error {
	return s.client.Close()
}

func (s *Store) GetCachedSession(ctx context.Context, tokenHash string) (*domain.CachedSession, bool, error) {
	data, err := s.client.Get(ctx, prefixSess+tokenHash).Bytes()
	if errors.Is(err, goredis.Nil) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var cs domain.CachedSession
	if err := json.Unmarshal(data, &cs); err != nil {
		return nil, false, err
	}
	return &cs, true, nil
}

func (s *Store) SetCachedSession(ctx context.Context, tokenHash string, cs domain.CachedSession, ttl time.Duration) error {
	if ttl <= 0 {
		return s.DeleteCachedSession(ctx, tokenHash)
	}
	payload, err := json.Marshal(cs)
	if err != nil {
		return err
	}
	pipe := s.client.TxPipeline()
	pipe.Set(ctx, prefixSess+tokenHash, payload, ttl)
	if cs.UserID != "" {
		userKey := prefixUserSess + cs.UserID
		pipe.SAdd(ctx, userKey, tokenHash)
		pipe.PExpire(ctx, userKey, ttl+time.Minute)
	}
	_, err = pipe.Exec(ctx)
	return err
}

func (s *Store) DeleteCachedSession(ctx context.Context, tokenHash string) error {
	return s.client.Del(ctx, prefixSess+tokenHash).Err()
}

func (s *Store) DeleteCachedSessionsByUser(ctx context.Context, userID string) error {
	userKey := prefixUserSess + userID
	hashes, err := s.client.SMembers(ctx, userKey).Result()
	if err != nil && !errors.Is(err, goredis.Nil) {
		return err
	}
	keys := make([]string, 0, len(hashes)+1)
	for _, h := range hashes {
		keys = append(keys, prefixSess+h)
	}
	keys = append(keys, userKey)
	return s.client.Del(ctx, keys...).Err()
}

func (s *Store) GetCachedHostBundle(ctx context.Context, host string) (*domain.HostPolicyBundle, bool, error) {
	data, err := s.client.Get(ctx, prefixHost+normalizeHost(host)).Bytes()
	if errors.Is(err, goredis.Nil) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var bundle domain.HostPolicyBundle
	if err := json.Unmarshal(data, &bundle); err != nil {
		return nil, false, err
	}
	return &bundle, true, nil
}

func (s *Store) SetCachedHostBundle(ctx context.Context, host string, bundle domain.HostPolicyBundle, ttl time.Duration) error {
	norm := normalizeHost(host)
	if ttl <= 0 {
		return s.InvalidateHostBundle(ctx, norm)
	}
	payload, err := json.Marshal(bundle)
	if err != nil {
		return err
	}
	return s.client.Set(ctx, prefixHost+norm, payload, ttl).Err()
}

func (s *Store) InvalidateHostBundle(ctx context.Context, host string) error {
	return s.client.Del(ctx, prefixHost+normalizeHost(host)).Err()
}

func (s *Store) InvalidateAllHostBundles(ctx context.Context) error {
	var cursor uint64
	for {
		keys, next, err := s.client.Scan(ctx, cursor, prefixHost+"*", 100).Result()
		if err != nil {
			return err
		}
		if len(keys) > 0 {
			if err := s.client.Del(ctx, keys...).Err(); err != nil {
				return err
			}
		}
		cursor = next
		if cursor == 0 {
			break
		}
	}
	return nil
}

func (s *Store) AllowRate(ctx context.Context, key string, limit int, window time.Duration) (bool, int, time.Time, error) {
	windowMS := window.Milliseconds()
	if windowMS < 1 {
		windowMS = 1
	}

	res, err := allowRateScript.Run(ctx, s.client, []string{prefixRate + key}, windowMS).Int64Slice()
	if err != nil {
		return false, 0, time.Time{}, err
	}
	if len(res) != 2 {
		return false, 0, time.Time{}, fmt.Errorf("unexpected lua script response length: %d", len(res))
	}

	current := int(res[0])
	pttlMS := res[1]
	resetAt := time.Now().UTC().Add(time.Duration(pttlMS) * time.Millisecond)
	if current > limit || limit < 1 {
		return false, 0, resetAt, nil
	}
	return true, limit - current, resetAt, nil
}

func (s *Store) GetKV(ctx context.Context, key string) ([]byte, bool, error) {
	val, err := s.client.Get(ctx, prefixKV+key).Bytes()
	if errors.Is(err, goredis.Nil) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return val, true, nil
}

func (s *Store) SetKV(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	if ttl <= 0 {
		return s.DeleteKV(ctx, key)
	}
	return s.client.Set(ctx, prefixKV+key, value, ttl).Err()
}

func (s *Store) DeleteKV(ctx context.Context, key string) error {
	return s.client.Del(ctx, prefixKV+key).Err()
}

func (s *Store) ConsumeKV(ctx context.Context, key string) ([]byte, bool, error) {
	res, err := consumeKVScript.Run(ctx, s.client, []string{prefixKV + key}).Text()
	if errors.Is(err, goredis.Nil) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return []byte(res), true, nil
}

func normalizeHost(h string) string {
	return strings.ToLower(strings.TrimSpace(h))
}
