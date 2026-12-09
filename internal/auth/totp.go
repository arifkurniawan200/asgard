package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	totpPeriodSeconds = 30
	totpDigits        = 6
	totpSkewSteps     = 1
	recoveryAlphabet  = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ" // 32 symbols: zero modulo bias on 5-bit mask
)

var base32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateTOTPSecret generates a 160-bit base32 secret compatible with RFC 6238 TOTP apps.
func GenerateTOTPSecret() (string, error) {
	buf := make([]byte, 20)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate totp secret: %w", err)
	}
	return base32NoPad.EncodeToString(buf), nil
}

// BuildOTPAuthURI builds an otpauth:// URI for authenticator app QR enrollment.
func BuildOTPAuthURI(issuer, account, secret string) string {
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	return fmt.Sprintf("otpauth://totp/%s?%s", label, q.Encode())
}

// GenerateTOTPCode generates a 6-digit RFC 6238 HMAC-SHA1 TOTP code for secret at timestamp at.
func GenerateTOTPCode(secret string, at time.Time) (string, error) {
	return totpCodeForStep(secret, at.UTC().Unix()/totpPeriodSeconds)
}

func totpCodeForStep(secret string, step int64) (string, error) {
	norm := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	norm = strings.TrimRight(norm, "=")
	key, err := base32NoPad.DecodeString(norm)
	if err != nil {
		return "", fmt.Errorf("decode totp secret: %w", err)
	}

	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))

	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(counter[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	bin := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])

	otp := bin % 1000000
	return fmt.Sprintf("%06d", otp), nil
}

// VerifyTOTPCode validates a 6-digit TOTP code across [-1, 0, +1] 30-second steps
// and returns the matched time step for replay prevention.
func VerifyTOTPCode(secret, code string, at time.Time) (int64, bool) {
	clean := strings.TrimSpace(strings.ReplaceAll(code, " ", ""))
	if len(clean) != totpDigits {
		return 0, false
	}
	for _, r := range clean {
		if r < '0' || r > '9' {
			return 0, false
		}
	}

	baseStep := at.UTC().Unix() / totpPeriodSeconds
	for delta := int64(-totpSkewSteps); delta <= int64(totpSkewSteps); delta++ {
		step := baseStep + delta
		expected, err := totpCodeForStep(secret, step)
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(clean), []byte(expected)) == 1 {
			return step, true
		}
	}
	return 0, false
}

// GenerateRecoveryCodes returns count human-readable backup codes (XXXXX-XXXXX) and their hashes.
func GenerateRecoveryCodes(count int) (plain []string, hashes []string, err error) {
	if count <= 0 {
		count = 8
	}
	plain = make([]string, 0, count)
	hashes = make([]string, 0, count)
	seen := make(map[string]struct{}, count)

	for len(plain) < count {
		buf := make([]byte, 10)
		if _, err := rand.Read(buf); err != nil {
			return nil, nil, fmt.Errorf("generate recovery code: %w", err)
		}
		var rawChars [10]byte
		for i, b := range buf {
			rawChars[i] = recoveryAlphabet[int(b)&31]
		}
		formatted := string(rawChars[:5]) + "-" + string(rawChars[5:])
		h := HashRecoveryCode(formatted)
		if _, dup := seen[h]; dup {
			continue
		}
		seen[h] = struct{}{}
		plain = append(plain, formatted)
		hashes = append(hashes, h)
	}
	return plain, hashes, nil
}

// NormalizeRecoveryCode uppercases and strips separators from user-entered backup codes.
func NormalizeRecoveryCode(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(raw)) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// HashRecoveryCode hashes a normalized recovery code with SHA-256.
func HashRecoveryCode(raw string) string {
	return HashToken("asgard-rc:" + NormalizeRecoveryCode(raw))
}
