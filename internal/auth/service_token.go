package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/arifkurniawan200/asgard/internal/domain"
	"github.com/arifkurniawan200/asgard/internal/policy"
)

const ServiceTokenAuthPrefix = "asg_"

// GenerateServiceToken creates a new prefixed non-interactive token (asg_...), its display prefix,
// and the SHA-256 hash stored in PrimaryStore.
func GenerateServiceToken() (raw, prefix, hash string, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", "", fmt.Errorf("generate service token: %w", err)
	}
	raw = ServiceTokenAuthPrefix + base64.RawURLEncoding.EncodeToString(buf)
	prefix = raw[:12]
	hash = HashToken(raw)
	return raw, prefix, hash, nil
}

func (s *Service) verifyServiceToken(
	ctx context.Context,
	req VerifyRequest,
	bundle domain.HostPolicyBundle,
	host, method string,
	start time.Time,
	reqID string,
) VerifyResult {
	tokHash := HashToken(req.RawServiceToken)
	now := s.clock.Now()

	tok, found, err := s.lookupServiceToken(ctx, tokHash)
	if err != nil {
		return VerifyResult{
			StatusCode: 503,
			Reason:     "dependency_unavailable",
			RequestID:  reqID,
		}
	}
	if !found || tok.RevokedAt != nil || !now.Before(tok.ExpiresAt) {
		s.recordAudit(ctx, domain.AuditEvent{
			EventType:  "AUTH_DENIED_UNAUTHENTICATED",
			ClientIP:   req.ClientIP,
			UserAgent:  req.UserAgent,
			TargetHost: host,
			TargetPath: req.ForwardedURI,
			HTTPMethod: method,
			Decision:   domain.AuditDeny,
			Reason:     "service_token_invalid",
			RequestID:  reqID,
			LatencyMS:  int(time.Since(start).Milliseconds()),
		})
		return VerifyResult{
			StatusCode: 401,
			Reason:     "service_token_invalid",
			RequestID:  reqID,
		}
	}

	actorLabel := "token:" + tok.Name
	deny := func(reason string) VerifyResult {
		s.recordAudit(ctx, domain.AuditEvent{
			EventType:  "ACCESS_DENIED_POLICY",
			ActorEmail: actorLabel,
			ClientIP:   req.ClientIP,
			UserAgent:  req.UserAgent,
			TargetHost: host,
			TargetPath: req.ForwardedURI,
			HTTPMethod: method,
			Decision:   domain.AuditDeny,
			Reason:     reason,
			RequestID:  reqID,
			LatencyMS:  int(time.Since(start).Milliseconds()),
		})
		return VerifyResult{
			StatusCode: 403,
			Reason:     reason,
			RequestID:  reqID,
		}
	}

	if !bundle.AppFound {
		return deny("app_not_registered")
	}
	if !bundle.App.IsEnabled {
		return deny("app_disabled")
	}

	cleanedPath, err := policy.CleanPath(req.ForwardedURI)
	if err != nil {
		return deny("malformed_path")
	}

	if len(tok.AllowedAppIDs) == 0 || !slices.Contains(tok.AllowedAppIDs, bundle.App.ID) {
		return deny("service_token_scope_denied")
	}

	pathMatched := false
	for _, pat := range tok.AllowedPaths {
		if policy.MatchPath(pat, cleanedPath) {
			pathMatched = true
			break
		}
	}
	if !pathMatched {
		return deny("service_token_scope_denied")
	}

	if !policy.MatchMethod(tok.AllowedMethods, method) {
		return deny("service_token_scope_denied")
	}

	if len(tok.AllowedCIDRs) > 0 && !policy.MatchCIDRs(tok.AllowedCIDRs, req.ClientIP) {
		return deny("cidr_not_allowed")
	}

	_ = s.primary.TouchServiceTokenLastUsed(ctx, tok.ID, now)

	s.recordAudit(ctx, domain.AuditEvent{
		EventType:  "ACCESS_ALLOWED",
		ActorEmail: actorLabel,
		ClientIP:   req.ClientIP,
		UserAgent:  req.UserAgent,
		TargetHost: host,
		TargetPath: req.ForwardedURI,
		HTTPMethod: method,
		Decision:   domain.AuditAllow,
		Reason:     "service_token_allow",
		RequestID:  reqID,
		LatencyMS:  int(time.Since(start).Milliseconds()),
	})

	svcEmail := fmt.Sprintf("svc-%s@%s", tok.TokenPrefix, s.cfg.BaseDomain)
	return VerifyResult{
		StatusCode: 200,
		Reason:     "service_token_allow",
		RequestID:  reqID,
		Headers: &domain.TrustedHeaders{
			User:      "svc:" + sanitizeServiceHeaderUser(tok.Name),
			Email:     svcEmail,
			Name:      "Service Token: " + tok.Name,
			Groups:    "service-tokens",
			RequestID: reqID,
		},
	}
}

func (s *Service) lookupServiceToken(ctx context.Context, tokHash string) (domain.ServiceToken, bool, error) {
	if raw, ok, err := s.cache.GetKV(ctx, "svctok:"+tokHash); err == nil && ok {
		var cached domain.ServiceToken
		if json.Unmarshal(raw, &cached) == nil {
			return cached, true, nil
		}
	}

	tok, err := s.primary.GetServiceTokenByHash(ctx, tokHash)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return domain.ServiceToken{}, false, nil
		}
		return domain.ServiceToken{}, false, fmt.Errorf("%w: %v", domain.ErrUnavailable, err)
	}

	if tok.RevokedAt == nil {
		rem := tok.ExpiresAt.Sub(s.clock.Now())
		if ttl := minDuration(s.cfg.CacheSessionTTL, rem); ttl > 0 {
			if payload, err := json.Marshal(tok); err == nil {
				_ = s.cache.SetKV(ctx, "svctok:"+tokHash, payload, ttl)
			}
		}
	}
	return tok, true, nil
}

func sanitizeServiceHeaderUser(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else if r == ' ' {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "token"
	}
	return out
}
