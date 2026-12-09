package memory

import (
	"testing"

	"github.com/arifkurniawan200/asgard/internal/adapter/cache/contract"
)

func TestMemoryEphemeralStoreContract(t *testing.T) {
	contract.RunEphemeralStoreContract(t, func(t *testing.T) contract.Harness {
		t.Helper()
		return contract.Harness{Store: New()}
	})
}
