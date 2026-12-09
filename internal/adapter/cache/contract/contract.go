package contract

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/arifkurniawan200/asgard/internal/domain"
	"github.com/arifkurniawan200/asgard/internal/port"
)

// Harness binds an EphemeralStore instance with a time-advancement helper
// (real sleep for wall-clock stores, FastForward for miniredis).
type Harness struct {
	Store       port.EphemeralStore
	AdvanceTime func(d time.Duration)
}

// RunEphemeralStoreContract verifies behavioral parity across all EphemeralStore adapters
// (Memory, SQLite WAL, and Redis).
func RunEphemeralStoreContract(t *testing.T, newHarness func(t *testing.T) Harness) {
	t.Helper()

	advance := func(h Harness, d time.Duration) {
		if h.AdvanceTime != nil {
			h.AdvanceTime(d)
			return
		}
		time.Sleep(d)
	}

	t.Run("ping", func(t *testing.T) {
		h := newHarness(t)
		if err := h.Store.Ping(context.Background()); err != nil {
			t.Fatalf("Ping failed: %v", err)
		}
	})

	t.Run("session cache hit miss expiry and delete", func(t *testing.T) {
		h := newHarness(t)
		ctx := context.Background()

		if got, ok, err := h.Store.GetCachedSession(ctx, "missing-hash"); err != nil || ok || got != nil {
			t.Fatalf("expected cache miss, got=(%v, %v, %v)", got, ok, err)
		}

		sess := domain.CachedSession{
			SessionID:    "sess-1",
			UserID:       "user-1",
			Email:        "alice@asgard.localhost",
			Username:     "alice",
			DisplayName:  "Alice",
			IsActive:     true,
			IsSuperadmin: false,
			Groups:       []string{"sre", "devs"},
			GroupIDs:     []string{"g1", "g2"},
			ExpiresAt:    time.Now().UTC().Add(10 * time.Minute).Truncate(time.Second),
		}

		if err := h.Store.SetCachedSession(ctx, "hash-1", sess, 120*time.Millisecond); err != nil {
			t.Fatalf("SetCachedSession failed: %v", err)
		}

		got, ok, err := h.Store.GetCachedSession(ctx, "hash-1")
		if err != nil || !ok || got == nil {
			t.Fatalf("expected cache hit, got=(%v, %v, %v)", got, ok, err)
		}
		if got.UserID != sess.UserID || got.Email != sess.Email || len(got.Groups) != 2 {
			t.Fatalf("unexpected cached session payload: %+v", got)
		}

		advance(h, 200*time.Millisecond)
		if got, ok, err := h.Store.GetCachedSession(ctx, "hash-1"); err != nil || ok || got != nil {
			t.Fatalf("expected expired cache miss, got=(%v, %v, %v)", got, ok, err)
		}

		if err := h.Store.SetCachedSession(ctx, "hash-del", sess, 5*time.Second); err != nil {
			t.Fatalf("SetCachedSession failed: %v", err)
		}
		if err := h.Store.DeleteCachedSession(ctx, "hash-del"); err != nil {
			t.Fatalf("DeleteCachedSession failed: %v", err)
		}
		if got, ok, err := h.Store.GetCachedSession(ctx, "hash-del"); err != nil || ok || got != nil {
			t.Fatalf("expected miss after delete, got=(%v, %v, %v)", got, ok, err)
		}
		if err := h.Store.DeleteCachedSession(ctx, "does-not-exist"); err != nil {
			t.Fatalf("idempotent delete failed: %v", err)
		}
	})

	t.Run("delete cached sessions by user isolates other users", func(t *testing.T) {
		h := newHarness(t)
		ctx := context.Background()

		u1a := domain.CachedSession{SessionID: "s1", UserID: "user-1", Email: "u1@x", Username: "u1", IsActive: true}
		u1b := domain.CachedSession{SessionID: "s2", UserID: "user-1", Email: "u1@x", Username: "u1", IsActive: true}
		u2 := domain.CachedSession{SessionID: "s3", UserID: "user-2", Email: "u2@x", Username: "u2", IsActive: true}

		for hash, cs := range map[string]domain.CachedSession{"h1": u1a, "h2": u1b, "h3": u2} {
			if err := h.Store.SetCachedSession(ctx, hash, cs, 5*time.Second); err != nil {
				t.Fatalf("SetCachedSession(%s) failed: %v", hash, err)
			}
		}

		if err := h.Store.DeleteCachedSessionsByUser(ctx, "user-1"); err != nil {
			t.Fatalf("DeleteCachedSessionsByUser failed: %v", err)
		}

		for _, key := range []string{"h1", "h2"} {
			if _, ok, err := h.Store.GetCachedSession(ctx, key); err != nil || ok {
				t.Fatalf("expected user-1 session %s to be deleted, ok=%v err=%v", key, ok, err)
			}
		}
		if got, ok, err := h.Store.GetCachedSession(ctx, "h3"); err != nil || !ok || got.UserID != "user-2" {
			t.Fatalf("expected user-2 session h3 preserved, got=(%v, %v, %v)", got, ok, err)
		}
	})

	t.Run("host policy bundle cache hit expiry and invalidation", func(t *testing.T) {
		h := newHarness(t)
		ctx := context.Background()

		bundleA := domain.HostPolicyBundle{
			AppFound: true,
			App: domain.ProtectedApp{
				ID:          "app-a",
				Slug:        "grafana",
				Name:        "Grafana",
				Host:        "grafana.asgard.localhost",
				BypassPaths: []string{"/api/health"},
				IsEnabled:   true,
			},
			Policies: []domain.Policy{
				{
					ID:          "pol-1",
					Name:        "sre-read",
					SubjectType: domain.SubjectGroup,
					SubjectID:   "grp-sre",
					PathPattern: "/**",
					Methods:     []string{"GET"},
					Effect:      domain.EffectAllow,
					Priority:    100,
					IsEnabled:   true,
				},
			},
		}
		bundleB := domain.HostPolicyBundle{
			AppFound: true,
			App: domain.ProtectedApp{
				ID:        "app-b",
				Slug:      "whoami",
				Name:      "Whoami",
				Host:      "whoami.asgard.localhost",
				IsEnabled: true,
			},
		}

		if err := h.Store.SetCachedHostBundle(ctx, "Grafana.Asgard.Localhost", bundleA, 120*time.Millisecond); err != nil {
			t.Fatalf("SetCachedHostBundle A failed: %v", err)
		}
		got, ok, err := h.Store.GetCachedHostBundle(ctx, "grafana.asgard.localhost")
		if err != nil || !ok || got == nil || !got.AppFound || len(got.Policies) != 1 {
			t.Fatalf("expected host bundle hit, got=(%v, %v, %v)", got, ok, err)
		}

		advance(h, 200*time.Millisecond)
		if _, ok, err := h.Store.GetCachedHostBundle(ctx, "grafana.asgard.localhost"); err != nil || ok {
			t.Fatalf("expected expired host bundle miss, ok=%v err=%v", ok, err)
		}

		if err := h.Store.SetCachedHostBundle(ctx, bundleA.App.Host, bundleA, 5*time.Second); err != nil {
			t.Fatalf("SetCachedHostBundle A failed: %v", err)
		}
		if err := h.Store.SetCachedHostBundle(ctx, bundleB.App.Host, bundleB, 5*time.Second); err != nil {
			t.Fatalf("SetCachedHostBundle B failed: %v", err)
		}

		if err := h.Store.InvalidateHostBundle(ctx, bundleA.App.Host); err != nil {
			t.Fatalf("InvalidateHostBundle failed: %v", err)
		}
		if _, ok, _ := h.Store.GetCachedHostBundle(ctx, bundleA.App.Host); ok {
			t.Fatalf("expected bundle A invalidated")
		}
		if _, ok, _ := h.Store.GetCachedHostBundle(ctx, bundleB.App.Host); !ok {
			t.Fatalf("expected bundle B still cached")
		}

		if err := h.Store.InvalidateAllHostBundles(ctx); err != nil {
			t.Fatalf("InvalidateAllHostBundles failed: %v", err)
		}
		if _, ok, _ := h.Store.GetCachedHostBundle(ctx, bundleB.App.Host); ok {
			t.Fatalf("expected bundle B invalidated after InvalidateAllHostBundles")
		}
	})

	t.Run("rate limit enforces limit, resets window, and is concurrency safe", func(t *testing.T) {
		h := newHarness(t)
		ctx := context.Background()
		key := "login:ip:127.0.0.1"
		window := 150 * time.Millisecond

		allowed, rem, resetAt, err := h.Store.AllowRate(ctx, key, 3, window)
		if err != nil || !allowed || rem != 2 || resetAt.IsZero() {
			t.Fatalf("attempt 1 unexpected: allowed=%v rem=%d resetAt=%v err=%v", allowed, rem, resetAt, err)
		}
		allowed, rem, _, err = h.Store.AllowRate(ctx, key, 3, window)
		if err != nil || !allowed || rem != 1 {
			t.Fatalf("attempt 2 unexpected: allowed=%v rem=%d err=%v", allowed, rem, err)
		}
		allowed, rem, _, err = h.Store.AllowRate(ctx, key, 3, window)
		if err != nil || !allowed || rem != 0 {
			t.Fatalf("attempt 3 unexpected: allowed=%v rem=%d err=%v", allowed, rem, err)
		}
		allowed, rem, _, err = h.Store.AllowRate(ctx, key, 3, window)
		if err != nil || allowed || rem != 0 {
			t.Fatalf("attempt 4 should be denied: allowed=%v rem=%d err=%v", allowed, rem, err)
		}

		advance(h, 250*time.Millisecond)
		allowed, rem, _, err = h.Store.AllowRate(ctx, key, 3, window)
		if err != nil || !allowed || rem != 2 {
			t.Fatalf("after window reset expected allowed=true rem=2, got allowed=%v rem=%d err=%v", allowed, rem, err)
		}

		concKey := fmt.Sprintf("conc:%d", time.Now().UnixNano())
		var wg sync.WaitGroup
		var allowedCount atomic.Int32
		const total = 20
		const limit = 7

		for range total {
			wg.Add(1)
			go func() {
				defer wg.Done()
				ok, _, _, err := h.Store.AllowRate(ctx, concKey, limit, 5*time.Second)
				if err != nil {
					t.Errorf("concurrent AllowRate error: %v", err)
					return
				}
				if ok {
					allowedCount.Add(1)
				}
			}()
		}
		wg.Wait()

		if got := allowedCount.Load(); got != limit {
			t.Fatalf("expected exactly %d concurrent requests allowed, got %d", limit, got)
		}
	})

	t.Run("ephemeral kv set get delete consume and ttl expiry", func(t *testing.T) {
		h := newHarness(t)
		ctx := context.Background()

		if got, ok, err := h.Store.GetKV(ctx, "kv-missing"); err != nil || ok || got != nil {
			t.Fatalf("expected kv miss, got=(%v, %v, %v)", got, ok, err)
		}

		if err := h.Store.SetKV(ctx, "kv-1", []byte(`{"step":1}`), 120*time.Millisecond); err != nil {
			t.Fatalf("SetKV failed: %v", err)
		}
		got, ok, err := h.Store.GetKV(ctx, "kv-1")
		if err != nil || !ok || string(got) != `{"step":1}` {
			t.Fatalf("expected kv hit, got=(%q, %v, %v)", string(got), ok, err)
		}

		advance(h, 200*time.Millisecond)
		if got, ok, err := h.Store.GetKV(ctx, "kv-1"); err != nil || ok || got != nil {
			t.Fatalf("expected expired kv miss, got=(%v, %v, %v)", got, ok, err)
		}

		if err := h.Store.SetKV(ctx, "kv-del", []byte("bye"), 5*time.Second); err != nil {
			t.Fatal(err)
		}
		if err := h.Store.DeleteKV(ctx, "kv-del"); err != nil {
			t.Fatal(err)
		}
		if _, ok, err := h.Store.GetKV(ctx, "kv-del"); err != nil || ok {
			t.Fatalf("expected deleted kv miss, ok=%v err=%v", ok, err)
		}

		// Atomic ConsumeKV: concurrent callers must see exactly 1 winner.
		const total = 12
		key := fmt.Sprintf("kv-once:%d", time.Now().UnixNano())
		if err := h.Store.SetKV(ctx, key, []byte("secret-payload"), 5*time.Second); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		var winners atomic.Int32
		for range total {
			wg.Add(1)
			go func() {
				defer wg.Done()
				val, ok, err := h.Store.ConsumeKV(ctx, key)
				if err != nil {
					t.Errorf("concurrent ConsumeKV error: %v", err)
					return
				}
				if ok {
					if string(val) != "secret-payload" {
						t.Errorf("unexpected payload %q", string(val))
					}
					winners.Add(1)
				}
			}()
		}
		wg.Wait()
		if winners.Load() != 1 {
			t.Fatalf("expected exactly 1 atomic ConsumeKV winner, got %d", winners.Load())
		}
		if _, ok, err := h.Store.GetKV(ctx, key); err != nil || ok {
			t.Fatalf("expected key deleted after ConsumeKV, ok=%v err=%v", ok, err)
		}
	})
}
