package auth

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"testing"

	"github.com/arifkurniawan200/asgard/internal/config"
)

func TestSecretBox_EncryptDecryptRoundTrip(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	box, err := NewSecretBox(key)
	if err != nil {
		t.Fatalf("NewSecretBox failed: %v", err)
	}

	plain := "JBSWY3DPEHPK3PXP"
	enc1, err := box.Encrypt(plain)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}
	enc2, err := box.Encrypt(plain)
	if err != nil {
		t.Fatalf("Encrypt #2 failed: %v", err)
	}
	if enc1 == enc2 {
		t.Fatalf("expected distinct ciphertexts due to random nonces")
	}

	dec, err := box.Decrypt(enc1)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}
	if dec != plain {
		t.Fatalf("expected %q, got %q", plain, dec)
	}

	// Tampering check
	tampered := []byte(enc1)
	tampered[len(tampered)-2] ^= 0xff
	if _, err := box.Decrypt(string(tampered)); err == nil {
		t.Fatalf("expected authentication error on tampered ciphertext")
	}

	// Wrong key check
	otherKey := make([]byte, 32)
	copy(otherKey, key)
	otherKey[0] ^= 0x01
	otherBox, _ := NewSecretBox(otherKey)
	if _, err := otherBox.Decrypt(enc1); err == nil {
		t.Fatalf("expected error decrypting with wrong key")
	}
}

func TestSecretBox_FromConfig(t *testing.T) {
	rawKey := bytes.Repeat([]byte{0xab}, 32)
	boxHex, devHex, err := NewSecretBoxFromConfig(config.Config{
		EncryptionKey: hex.EncodeToString(rawKey),
	})
	if err != nil || devHex {
		t.Fatalf("expected configured hex key without dev flag, dev=%v err=%v", devHex, err)
	}
	enc, err := boxHex.Encrypt("client-secret-123")
	if err != nil {
		t.Fatal(err)
	}

	boxB64, devB64, err := NewSecretBoxFromConfig(config.Config{
		EncryptionKey: base64.StdEncoding.EncodeToString(rawKey),
	})
	if err != nil || devB64 {
		t.Fatalf("expected configured b64 key without dev flag, dev=%v err=%v", devB64, err)
	}
	dec, err := boxB64.Decrypt(enc)
	if err != nil || dec != "client-secret-123" {
		t.Fatalf("cross-format key decrypt failed: dec=%q err=%v", dec, err)
	}

	// Empty key in dev mode falls back to deterministic dev key
	devBox, isDev, err := NewSecretBoxFromConfig(config.Config{Env: "development", BaseDomain: "asgard.localhost"})
	if err != nil || !isDev || devBox == nil {
		t.Fatalf("expected dev fallback secret box, isDev=%v err=%v", isDev, err)
	}
}
