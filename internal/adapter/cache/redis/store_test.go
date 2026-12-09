package redis

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"github.com/arifkurniawan200/asgard/internal/adapter/cache/contract"
)

func TestRedisEphemeralStoreContract(t *testing.T) {
	contract.RunEphemeralStoreContract(t, func(t *testing.T) contract.Harness {
		t.Helper()
		mr := miniredis.RunT(t)
		store, err := New(context.Background(), "redis://"+mr.Addr()+"/0")
		if err != nil {
			t.Fatalf("failed to create redis store: %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })
		return contract.Harness{
			Store:       store,
			AdvanceTime: func(d time.Duration) { mr.FastForward(d) },
		}
	})
}
