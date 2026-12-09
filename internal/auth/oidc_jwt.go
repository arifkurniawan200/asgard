package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"time"
)

const maxOIDCHTTPBody = 1 << 20 // 1 MiB

type OIDCDiscovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserInfoEndpoint      string `json:"userinfo_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

type JWK struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type jwksResponse struct {
	Keys []JWK `json:"keys"`
}

type VerifiedIDClaims struct {
	Sub               string
	Email             string
	EmailVerified     bool
	Name              string
	PreferredUsername string
	Nonce             string
	AMR               []string
	Groups            []string
}

func FetchOIDCDiscovery(ctx context.Context, client *http.Client, issuerURL string) (OIDCDiscovery, error) {
	wellKnown := strings.TrimRight(strings.TrimSpace(issuerURL), "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wellKnown, nil)
	if err != nil {
		return OIDCDiscovery{}, fmt.Errorf("build oidc discovery request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return OIDCDiscovery{}, fmt.Errorf("fetch oidc discovery: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return OIDCDiscovery{}, fmt.Errorf("oidc discovery returned HTTP %d", resp.StatusCode)
	}
	var doc OIDCDiscovery
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxOIDCHTTPBody)).Decode(&doc); err != nil {
		return OIDCDiscovery{}, fmt.Errorf("decode oidc discovery: %w", err)
	}
	if doc.Issuer == "" || doc.AuthorizationEndpoint == "" || doc.TokenEndpoint == "" || doc.JWKSURI == "" {
		return OIDCDiscovery{}, errors.New("oidc discovery document missing required endpoints")
	}
	if strings.TrimRight(doc.Issuer, "/") != strings.TrimRight(issuerURL, "/") {
		return OIDCDiscovery{}, fmt.Errorf("oidc discovery issuer mismatch: got %q expected %q", doc.Issuer, issuerURL)
	}
	return doc, nil
}

func FetchJWKS(ctx context.Context, client *http.Client, jwksURI string) ([]JWK, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, fmt.Errorf("build jwks request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch jwks: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks returned HTTP %d", resp.StatusCode)
	}
	var payload jwksResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxOIDCHTTPBody)).Decode(&payload); err != nil {
		return nil, fmt.Errorf("decode jwks: %w", err)
	}
	if len(payload.Keys) == 0 {
		return nil, errors.New("jwks contains zero keys")
	}
	return payload.Keys, nil
}

func VerifyIDToken(rawJWT, expectedIssuer, expectedClientID, expectedNonce, groupClaim string, keys []JWK, now time.Time) (VerifiedIDClaims, error) {
	parts := strings.Split(strings.TrimSpace(rawJWT), ".")
	if len(parts) != 3 {
		return VerifiedIDClaims{}, errors.New("invalid jwt segment count")
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return VerifiedIDClaims{}, fmt.Errorf("decode jwt header: %w", err)
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return VerifiedIDClaims{}, fmt.Errorf("parse jwt header: %w", err)
	}

	if !isAllowedJWTAlg(hdr.Alg) {
		return VerifiedIDClaims{}, fmt.Errorf("disallowed jwt algorithm %q", hdr.Alg)
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return VerifiedIDClaims{}, fmt.Errorf("decode jwt signature: %w", err)
	}

	key, err := selectJWK(keys, hdr.Kid, hdr.Alg)
	if err != nil {
		return VerifiedIDClaims{}, err
	}

	signingInput := []byte(parts[0] + "." + parts[1])
	if err := verifyJWTSignature(hdr.Alg, key, signingInput, sigBytes); err != nil {
		return VerifiedIDClaims{}, err
	}

	claimBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return VerifiedIDClaims{}, fmt.Errorf("decode jwt payload: %w", err)
	}
	var claimsMap map[string]any
	if err := json.Unmarshal(claimBytes, &claimsMap); err != nil {
		return VerifiedIDClaims{}, fmt.Errorf("parse jwt payload: %w", err)
	}

	iss, _ := claimsMap["iss"].(string)
	if strings.TrimRight(iss, "/") != strings.TrimRight(expectedIssuer, "/") {
		return VerifiedIDClaims{}, fmt.Errorf("jwt issuer mismatch: got %q", iss)
	}

	if !matchesAudience(claimsMap["aud"], claimsMap["azp"], expectedClientID) {
		return VerifiedIDClaims{}, errors.New("jwt audience mismatch")
	}

	nowUnix := now.UTC().Unix()
	const clockSkewSec = int64(30)

	expVal, hasExp := numericClaim(claimsMap["exp"])
	if !hasExp || nowUnix > expVal+clockSkewSec {
		return VerifiedIDClaims{}, errors.New("jwt expired or missing exp")
	}
	if nbfVal, hasNbf := numericClaim(claimsMap["nbf"]); hasNbf && nowUnix < nbfVal-clockSkewSec {
		return VerifiedIDClaims{}, errors.New("jwt not yet valid (nbf)")
	}

	nonceVal, _ := claimsMap["nonce"].(string)
	if expectedNonce == "" || subtle.ConstantTimeCompare([]byte(nonceVal), []byte(expectedNonce)) != 1 {
		return VerifiedIDClaims{}, errors.New("jwt nonce mismatch")
	}

	sub, _ := claimsMap["sub"].(string)
	if strings.TrimSpace(sub) == "" {
		return VerifiedIDClaims{}, errors.New("jwt missing sub")
	}

	email, _ := claimsMap["email"].(string)
	emailVerified, _ := claimsMap["email_verified"].(bool)
	name, _ := claimsMap["name"].(string)
	prefUser, _ := claimsMap["preferred_username"].(string)

	return VerifiedIDClaims{
		Sub:               strings.TrimSpace(sub),
		Email:             strings.ToLower(strings.TrimSpace(email)),
		EmailVerified:     emailVerified,
		Name:              strings.TrimSpace(name),
		PreferredUsername: strings.TrimSpace(prefUser),
		Nonce:             nonceVal,
		AMR:               extractStringArray(claimsMap["amr"]),
		Groups:            extractStringArray(claimsMap[groupClaim]),
	}, nil
}

func isAllowedJWTAlg(alg string) bool {
	switch alg {
	case "RS256", "RS384", "RS512", "PS256", "ES256", "ES384":
		return true
	default:
		return false
	}
}

func selectJWK(keys []JWK, kid, alg string) (JWK, error) {
	if strings.TrimSpace(kid) != "" {
		for _, k := range keys {
			if k.Kid == kid && (k.Use == "" || k.Use == "sig") {
				return k, nil
			}
		}
		return JWK{}, fmt.Errorf("no matching JWK for kid %q", kid)
	}
	var candidates []JWK
	for _, k := range keys {
		if (k.Use == "" || k.Use == "sig") && (k.Alg == "" || k.Alg == alg) {
			candidates = append(candidates, k)
		}
	}
	if len(candidates) == 1 {
		return candidates[0], nil
	}
	return JWK{}, errors.New("ambiguous or missing JWK key")
}

func verifyJWTSignature(alg string, jwk JWK, signingInput, sig []byte) error {
	switch alg {
	case "RS256", "RS384", "RS512", "PS256":
		if jwk.Kty != "RSA" {
			return fmt.Errorf("algorithm %s requires RSA JWK, got %q", alg, jwk.Kty)
		}
		pub, err := parseRSAPublicKey(jwk)
		if err != nil {
			return err
		}
		hashID, digest := digestForAlg(alg, signingInput)
		if alg == "PS256" {
			return rsa.VerifyPSS(pub, hashID, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		}
		return rsa.VerifyPKCS1v15(pub, hashID, digest, sig)

	case "ES256", "ES384":
		if jwk.Kty != "EC" {
			return fmt.Errorf("algorithm %s requires EC JWK, got %q", alg, jwk.Kty)
		}
		pub, coordSize, err := parseECPublicKey(jwk, alg)
		if err != nil {
			return err
		}
		if len(sig) != coordSize*2 {
			return errors.New("invalid ECDSA signature length")
		}
		r := new(big.Int).SetBytes(sig[:coordSize])
		s := new(big.Int).SetBytes(sig[coordSize:])
		_, digest := digestForAlg(alg, signingInput)
		if !ecdsa.Verify(pub, digest, r, s) {
			return errors.New("ecdsa signature verification failed")
		}
		return nil

	default:
		return fmt.Errorf("unsupported jwt algorithm %q", alg)
	}
}

func parseRSAPublicKey(jwk JWK) (*rsa.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(jwk.N)
	if err != nil || len(nBytes) == 0 {
		return nil, errors.New("invalid RSA JWK modulus")
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(jwk.E)
	if err != nil || len(eBytes) == 0 {
		return nil, errors.New("invalid RSA JWK exponent")
	}
	n := new(big.Int).SetBytes(nBytes)
	e := int(new(big.Int).SetBytes(eBytes).Int64())
	if e <= 1 {
		return nil, errors.New("invalid RSA public exponent")
	}
	return &rsa.PublicKey{N: n, E: e}, nil
}

func parseECPublicKey(jwk JWK, alg string) (*ecdsa.PublicKey, int, error) {
	var curve elliptic.Curve
	var coordSize int
	switch alg {
	case "ES256":
		if jwk.Crv != "P-256" {
			return nil, 0, fmt.Errorf("ES256 requires P-256 curve, got %q", jwk.Crv)
		}
		curve = elliptic.P256()
		coordSize = 32
	case "ES384":
		if jwk.Crv != "P-384" {
			return nil, 0, fmt.Errorf("ES384 requires P-384 curve, got %q", jwk.Crv)
		}
		curve = elliptic.P384()
		coordSize = 48
	default:
		return nil, 0, errors.New("unsupported EC algorithm")
	}
	xb, err := base64.RawURLEncoding.DecodeString(jwk.X)
	if err != nil || len(xb) == 0 {
		return nil, 0, errors.New("invalid EC JWK x coordinate")
	}
	yb, err := base64.RawURLEncoding.DecodeString(jwk.Y)
	if err != nil || len(yb) == 0 {
		return nil, 0, errors.New("invalid EC JWK y coordinate")
	}
	x := new(big.Int).SetBytes(xb)
	y := new(big.Int).SetBytes(yb)
	pub := &ecdsa.PublicKey{Curve: curve, X: x, Y: y}
	if _, err := pub.ECDH(); err != nil {
		return nil, 0, fmt.Errorf("invalid EC public point: %w", err)
	}
	return pub, coordSize, nil
}

func digestForAlg(alg string, data []byte) (crypto.Hash, []byte) {
	var hID crypto.Hash
	var h hash.Hash
	switch alg {
	case "RS256", "PS256", "ES256":
		hID = crypto.SHA256
		h = sha256.New()
	case "RS384", "ES384":
		hID = crypto.SHA384
		h = sha512.New384()
	case "RS512":
		hID = crypto.SHA512
		h = sha512.New()
	default:
		hID = crypto.SHA256
		h = sha256.New()
	}
	_, _ = h.Write(data)
	return hID, h.Sum(nil)
}

func matchesAudience(audClaim, azpClaim any, expectedClientID string) bool {
	if expectedClientID == "" {
		return false
	}
	audList := extractStringArray(audClaim)
	if !slices.Contains(audList, expectedClientID) {
		return false
	}
	if azp, ok := azpClaim.(string); ok && azp != "" && azp != expectedClientID {
		return false
	}
	return true
}

func numericClaim(v any) (int64, bool) {
	switch x := v.(type) {
	case float64:
		return int64(x), true
	case int64:
		return x, true
	case json.Number:
		n, err := x.Int64()
		return n, err == nil
	default:
		return 0, false
	}
}

func extractStringArray(v any) []string {
	switch x := v.(type) {
	case string:
		if trimmed := strings.TrimSpace(x); trimmed != "" {
			return []string{trimmed}
		}
	case []string:
		return append([]string(nil), x...)
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	}
	return nil
}
