package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"github.com/arifkurniawan200/asgard/internal/domain"
	"github.com/arifkurniawan200/asgard/internal/port"
)

var _ port.EphemeralStore = (*Store)(nil)

const schemaSQL = `
CREATE TABLE IF NOT EXISTS session_cache (
    token_hash TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL,
    payload    BLOB NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sc_user ON session_cache (user_id);
CREATE INDEX IF NOT EXISTS idx_sc_exp  ON session_cache (expires_at);

CREATE TABLE IF NOT EXISTS policy_cache (
    host       TEXT PRIMARY KEY,
    payload    BLOB NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pc_exp ON policy_cache (expires_at);

CREATE TABLE IF NOT EXISTS rate_limits (
    bucket_key TEXT PRIMARY KEY,
    count      INTEGER NOT NULL,
    reset_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rl_reset ON rate_limits (reset_at);

CREATE TABLE IF NOT EXISTS ephemeral_kv (
    k          TEXT PRIMARY KEY,
    v          BLOB NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_kv_exp ON ephemeral_kv (expires_at);
`

// Store implements port.EphemeralStore using pure-Go SQLite in WAL mode.
type Store struct {
	db     *sql.DB
	stopCh chan struct{}
	wg     sync.WaitGroup
}

func New(ctx context.Context, dbPath string) (*Store, error) {
	if strings.TrimSpace(dbPath) == "" {
		return nil, errors.New("sqlite cache path cannot be empty")
	}

	if dbPath != ":memory:" && !strings.HasPrefix(dbPath, "file:") {
		dir := filepath.Dir(dbPath)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("create sqlite cache dir: %w", err)
		}
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite cache: %w", err)
	}

	// Single connection prevents SQLITE_BUSY under concurrent goroutine writes.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	pragmas := []string{
		"PRAGMA journal_mode = WAL;",
		"PRAGMA synchronous = NORMAL;",
		"PRAGMA busy_timeout = 5000;",
		"PRAGMA temp_store = MEMORY;",
	}
	for _, p := range pragmas {
		if _, err := db.ExecContext(ctx, p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("exec pragma %q: %w", p, err)
		}
	}

	if _, err := db.ExecContext(ctx, schemaSQL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init sqlite cache schema: %w", err)
	}

	s := &Store{
		db:     db,
		stopCh: make(chan struct{}),
	}
	s.startSweeper(30 * time.Second)
	return s, nil
}

func (s *Store) startSweeper(interval time.Duration) {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-s.stopCh:
				return
			case <-ticker.C:
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				_ = s.sweepExpired(ctx)
				cancel()
			}
		}
	}()
}

func (s *Store) sweepExpired(ctx context.Context) error {
	now := time.Now().UTC().UnixNano()
	if _, err := s.db.ExecContext(ctx, `DELETE FROM session_cache WHERE expires_at <= ?`, now); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM policy_cache WHERE expires_at <= ?`, now); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM rate_limits WHERE reset_at <= ?`, now); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM ephemeral_kv WHERE expires_at <= ?`, now); err != nil {
		return err
	}
	return nil
}

func (s *Store) Ping(ctx context.Context) error {
	if err := s.db.PingContext(ctx); err != nil {
		return err
	}
	var one int
	return s.db.QueryRowContext(ctx, `SELECT 1`).Scan(&one)
}

func (s *Store) Close() error {
	close(s.stopCh)
	s.wg.Wait()
	return s.db.Close()
}

func (s *Store) GetCachedSession(ctx context.Context, tokenHash string) (*domain.CachedSession, bool, error) {
	var payload []byte
	var expiresAt int64
	err := s.db.QueryRowContext(ctx,
		`SELECT payload, expires_at FROM session_cache WHERE token_hash = ?`,
		tokenHash,
	).Scan(&payload, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}

	now := time.Now().UTC().UnixNano()
	if now >= expiresAt {
		_, _ = s.db.ExecContext(ctx, `DELETE FROM session_cache WHERE token_hash = ?`, tokenHash)
		return nil, false, nil
	}

	var cs domain.CachedSession
	if err := json.Unmarshal(payload, &cs); err != nil {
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
	exp := time.Now().UTC().Add(ttl).UnixNano()
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO session_cache (token_hash, user_id, payload, expires_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(token_hash) DO UPDATE SET
			user_id = excluded.user_id,
			payload = excluded.payload,
			expires_at = excluded.expires_at
	`, tokenHash, cs.UserID, payload, exp)
	return err
}

func (s *Store) DeleteCachedSession(ctx context.Context, tokenHash string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM session_cache WHERE token_hash = ?`, tokenHash)
	return err
}

func (s *Store) DeleteCachedSessionsByUser(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM session_cache WHERE user_id = ?`, userID)
	return err
}

func (s *Store) GetCachedHostBundle(ctx context.Context, host string) (*domain.HostPolicyBundle, bool, error) {
	norm := normalizeHost(host)
	var payload []byte
	var expiresAt int64
	err := s.db.QueryRowContext(ctx,
		`SELECT payload, expires_at FROM policy_cache WHERE host = ?`,
		norm,
	).Scan(&payload, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}

	now := time.Now().UTC().UnixNano()
	if now >= expiresAt {
		_, _ = s.db.ExecContext(ctx, `DELETE FROM policy_cache WHERE host = ?`, norm)
		return nil, false, nil
	}

	var bundle domain.HostPolicyBundle
	if err := json.Unmarshal(payload, &bundle); err != nil {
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
	exp := time.Now().UTC().Add(ttl).UnixNano()
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO policy_cache (host, payload, expires_at)
		VALUES (?, ?, ?)
		ON CONFLICT(host) DO UPDATE SET
			payload = excluded.payload,
			expires_at = excluded.expires_at
	`, norm, payload, exp)
	return err
}

func (s *Store) InvalidateHostBundle(ctx context.Context, host string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM policy_cache WHERE host = ?`, normalizeHost(host))
	return err
}

func (s *Store) InvalidateAllHostBundles(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM policy_cache`)
	return err
}

func (s *Store) AllowRate(ctx context.Context, key string, limit int, window time.Duration) (bool, int, time.Time, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, 0, time.Time{}, err
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC()
	nowNano := now.UnixNano()

	var count int
	var resetNano int64
	err = tx.QueryRowContext(ctx,
		`SELECT count, reset_at FROM rate_limits WHERE bucket_key = ?`,
		key,
	).Scan(&count, &resetNano)

	switch {
	case errors.Is(err, sql.ErrNoRows) || nowNano >= resetNano:
		count = 1
		resetNano = now.Add(window).UnixNano()
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO rate_limits (bucket_key, count, reset_at)
			VALUES (?, ?, ?)
			ON CONFLICT(bucket_key) DO UPDATE SET
				count = excluded.count,
				reset_at = excluded.reset_at
		`, key, count, resetNano); err != nil {
			return false, 0, time.Time{}, err
		}
	case err != nil:
		return false, 0, time.Time{}, err
	default:
		count++
		if _, err := tx.ExecContext(ctx,
			`UPDATE rate_limits SET count = ? WHERE bucket_key = ?`,
			count, key,
		); err != nil {
			return false, 0, time.Time{}, err
		}
	}

	if err := tx.Commit(); err != nil {
		return false, 0, time.Time{}, err
	}

	resetAt := time.Unix(0, resetNano).UTC()
	if count > limit || limit < 1 {
		return false, 0, resetAt, nil
	}
	return true, limit - count, resetAt, nil
}

func (s *Store) GetKV(ctx context.Context, key string) ([]byte, bool, error) {
	var val []byte
	var expiresAt int64
	err := s.db.QueryRowContext(ctx,
		`SELECT v, expires_at FROM ephemeral_kv WHERE k = ?`,
		key,
	).Scan(&val, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	now := time.Now().UTC().UnixNano()
	if now >= expiresAt {
		_, _ = s.db.ExecContext(ctx, `DELETE FROM ephemeral_kv WHERE k = ?`, key)
		return nil, false, nil
	}
	return val, true, nil
}

func (s *Store) SetKV(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	if ttl <= 0 {
		return s.DeleteKV(ctx, key)
	}
	exp := time.Now().UTC().Add(ttl).UnixNano()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO ephemeral_kv (k, v, expires_at)
		VALUES (?, ?, ?)
		ON CONFLICT(k) DO UPDATE SET
			v = excluded.v,
			expires_at = excluded.expires_at
	`, key, value, exp)
	return err
}

func (s *Store) DeleteKV(ctx context.Context, key string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM ephemeral_kv WHERE k = ?`, key)
	return err
}

func (s *Store) ConsumeKV(ctx context.Context, key string) ([]byte, bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = tx.Rollback() }()

	var val []byte
	var expiresAt int64
	err = tx.QueryRowContext(ctx,
		`SELECT v, expires_at FROM ephemeral_kv WHERE k = ?`,
		key,
	).Scan(&val, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM ephemeral_kv WHERE k = ?`, key); err != nil {
		return nil, false, err
	}
	if err := tx.Commit(); err != nil {
		return nil, false, err
	}

	now := time.Now().UTC().UnixNano()
	if now >= expiresAt {
		return nil, false, nil
	}
	return val, true, nil
}

func normalizeHost(h string) string {
	return strings.ToLower(strings.TrimSpace(h))
}
