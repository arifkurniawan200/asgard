package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/arifkurniawan200/asgard/internal/config"
)

const secretBoxPrefix = "v1:"

// SecretBox encrypts and authenticates sensitive database fields (TOTP secrets, OIDC client secrets)
// using AES-256-GCM.
type SecretBox struct {
	aead cipher.AEAD
}

// NewSecretBox constructs a SecretBox from a raw 32-byte AES-256 key.
func NewSecretBox(key []byte) (*SecretBox, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("encryption key must be 32 bytes, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create aes cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create gcm aead: %w", err)
	}
	return &SecretBox{aead: aead}, nil
}

// NewSecretBoxFromConfig builds a SecretBox from ASGARD_ENCRYPTION_KEY if provided,
// or falls back to a deterministic development key when ASGARD_ENCRYPTION_KEY is empty.
func NewSecretBoxFromConfig(cfg config.Config) (*SecretBox, bool, error) {
	if strings.TrimSpace(cfg.EncryptionKey) != "" {
		key, err := config.DecodeEncryptionKey(cfg.EncryptionKey)
		if err != nil {
			return nil, false, err
		}
		box, err := NewSecretBox(key)
		return box, false, err
	}

	baseDomain := strings.TrimSpace(cfg.BaseDomain)
	if baseDomain == "" {
		baseDomain = "asgard.localhost"
	}
	sum := sha256.Sum256([]byte("asgard-dev-encryption-key:" + baseDomain))
	box, err := NewSecretBox(sum[:])
	return box, true, err
}

// Encrypt seals plaintext using AES-256-GCM with a random 12-byte nonce.
func (b *SecretBox) Encrypt(plaintext string) (string, error) {
	if b == nil || b.aead == nil {
		return "", errors.New("secret box not initialized")
	}
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("generate gcm nonce: %w", err)
	}
	sealed := b.aead.Seal(nonce, nonce, []byte(plaintext), nil)
	return secretBoxPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

// Decrypt authenticates and decrypts a sealed string produced by Encrypt.
func (b *SecretBox) Decrypt(encoded string) (string, error) {
	if b == nil || b.aead == nil {
		return "", errors.New("secret box not initialized")
	}
	if !strings.HasPrefix(encoded, secretBoxPrefix) {
		return "", errors.New("invalid encrypted payload version")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encoded, secretBoxPrefix))
	if err != nil {
		return "", fmt.Errorf("decode encrypted payload: %w", err)
	}
	nonceSize := b.aead.NonceSize()
	if len(raw) < nonceSize {
		return "", errors.New("encrypted payload truncated")
	}
	nonce, ciphertext := raw[:nonceSize], raw[nonceSize:]
	plain, err := b.aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", fmt.Errorf("decrypt payload: %w", err)
	}
	return string(plain), nil
}
