package sqlite

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/arifkurniawan200/asgard/internal/adapter/cache/contract"
)

func TestSQLiteEphemeralStoreContract(t *testing.T) {
	contract.RunEphemeralStoreContract(t, func(t *testing.T) contract.Harness {
		t.Helper()
		dbPath := filepath.Join(t.TempDir(), "asgard_cache.db")
		store, err := New(context.Background(), dbPath)
		if err != nil {
			t.Fatalf("failed to create sqlite store: %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })
		return contract.Harness{Store: store}
	})
}
