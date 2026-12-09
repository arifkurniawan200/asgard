package auth

import (
	"strings"
	"testing"
)

func TestHashAndVerifyPassword(t *testing.T) {
	hash, err := HashPassword("correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=65536,t=2,p=1$") {
		t.Fatalf("unexpected PHC hash prefix: %q", hash)
	}

	ok, err := VerifyPassword("correct-horse-battery-staple", hash)
	if err != nil || !ok {
		t.Fatalf("expected valid password match, ok=%v err=%v", ok, err)
	}

	ok, err = VerifyPassword("wrong-password", hash)
	if err != nil || ok {
		t.Fatalf("expected wrong password mismatch, ok=%v err=%v", ok, err)
	}

	if _, err := HashPassword(""); err == nil {
		t.Fatalf("expected empty password rejected")
	}
	if _, err := VerifyPassword("abc", "not-a-phc-hash"); err == nil {
		t.Fatalf("expected malformed PHC hash error")
	}
}
