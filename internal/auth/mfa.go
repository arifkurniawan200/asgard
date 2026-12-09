package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/arifkurniawan200/asgard/internal/domain"
)

const (
	mfaEnrollTTL         = 10 * time.Minute
	mfaChallengeTTL      = 5 * time.Minute
	totpReplayTTL        = 90 * time.Second
	defaultRecoveryCount = 8
	defaultMFAAttemptLim = 10
	defaultMFAAttemptWin = 5 * time.Minute
)

type TOTPEnrollment struct {
	Secret     string `json:"secret"`
	OTPAuthURI string `json:"otpauth_uri"`
	Issuer     string `json:"issuer"`
	Account    string `json:"account"`
}

type MFAStatus struct {
	MFAEnabled             bool       `json:"mfa_enabled"`
	MFAEnrolledAt          *time.Time `json:"mfa_enrolled_at,omitempty"`
	RecoveryCodesRemaining int        `json:"recovery_codes_remaining"`
}

type MFALoginRequest struct {
	ChallengeToken string
	Code           string
	ClientIP       string
	UserAgent      string
	RequestID      string
}

type StepUpResult struct {
	RedirectTo    string    `json:"redirect_to"`
	MFAVerifiedAt time.Time `json:"mfa_verified_at"`
}

type pendingEnrollPayload struct {
	SecretEncrypted string `json:"secret_encrypted"`
}

type mfaChallengePayload struct {
	UserID     string `json:"user_id"`
	Email      string `json:"email"`
	RedirectTo string `json:"redirect_to"`
}

func (s *Service) EncryptSecret(plain string) (string, error) {
	return s.secretBox.Encrypt(plain)
}

func (s *Service) DecryptSecret(enc string) (string, error) {
	return s.secretBox.Decrypt(enc)
}

func (s *Service) GetMFAStatus(ctx context.Context, userID string) (MFAStatus, error) {
	u, err := s.primary.GetUserByID(ctx, userID)
	if err != nil {
		return MFAStatus{}, err
	}
	rem, err := s.primary.CountUnusedRecoveryCodes(ctx, userID)
	if err != nil {
		return MFAStatus{}, err
	}
	return MFAStatus{
		MFAEnabled:             u.MFAEnabled,
		MFAEnrolledAt:          u.MFAEnrolledAt,
		RecoveryCodesRemaining: rem,
	}, nil
}

func (s *Service) BeginTOTPEnrollment(ctx context.Context, userID string) (TOTPEnrollment, error) {
	u, err := s.primary.GetUserByID(ctx, userID)
	if err != nil {
		return TOTPEnrollment{}, err
	}
	secret, err := GenerateTOTPSecret()
	if err != nil {
		return TOTPEnrollment{}, err
	}
	enc, err := s.secretBox.Encrypt(secret)
	if err != nil {
		return TOTPEnrollment{}, err
	}
	payload, _ := json.Marshal(pendingEnrollPayload{SecretEncrypted: enc})
	if err := s.cache.SetKV(ctx, "mfa:enroll:"+userID, payload, mfaEnrollTTL); err != nil {
		return TOTPEnrollment{}, fmt.Errorf("%w: %v", domain.ErrUnavailable, err)
	}
	issuer := "Asgard"
	return TOTPEnrollment{
		Secret:     secret,
		OTPAuthURI: BuildOTPAuthURI(issuer, u.Email, secret),
		Issuer:     issuer,
		Account:    u.Email,
	}, nil
}

func (s *Service) ConfirmTOTPEnrollment(ctx context.Context, userID, rawSessionToken, code, clientIP, reqID string) ([]string, error) {
	reqID = fallbackReqID(reqID)
	raw, ok, err := s.cache.GetKV(ctx, "mfa:enroll:"+userID)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", domain.ErrUnavailable, err)
	}
	if !ok {
		return nil, fmt.Errorf("%w: no pending TOTP enrollment or enrollment expired", domain.ErrInvalidInput)
	}
	var pend pendingEnrollPayload
	if err := json.Unmarshal(raw, &pend); err != nil {
		return nil, domain.ErrInvalidInput
	}
	secret, err := s.secretBox.Decrypt(pend.SecretEncrypted)
	if err != nil {
		return nil, err
	}

	now := s.clock.Now()
	step, valid := VerifyTOTPCode(secret, code, now)
	if !valid {
		return nil, fmt.Errorf("%w: invalid authenticator code", domain.ErrUnauthenticated)
	}
	if replayed, err := s.checkAndMarkTOTPUsed(ctx, userID, step); err != nil {
		return nil, err
	} else if replayed {
		return nil, fmt.Errorf("%w: authenticator code already used", domain.ErrUnauthenticated)
	}

	u, err := s.primary.GetUserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	u.MFAEnabled = true
	u.TOTPSecretEncrypted = pend.SecretEncrypted
	enrolledAt := now
	u.MFAEnrolledAt = &enrolledAt
	u.UpdatedAt = now
	if err := s.primary.UpdateUser(ctx, u); err != nil {
		return nil, err
	}

	plainCodes, hashes, err := GenerateRecoveryCodes(defaultRecoveryCount)
	if err != nil {
		return nil, err
	}
	rcs := make([]domain.RecoveryCode, 0, len(hashes))
	for _, h := range hashes {
		rcs = append(rcs, domain.RecoveryCode{
			ID:        uuid.NewString(),
			UserID:    userID,
			CodeHash:  h,
			CreatedAt: now,
		})
	}
	if err := s.primary.ReplaceUserRecoveryCodes(ctx, userID, rcs); err != nil {
		return nil, err
	}
	_ = s.cache.DeleteKV(ctx, "mfa:enroll:"+userID)

	if strings.TrimSpace(rawSessionToken) != "" {
		tokenHash := HashToken(rawSessionToken)
		if cs, err := s.AuthenticateSession(ctx, rawSessionToken); err == nil && cs != nil {
			_ = s.primary.UpdateSessionMFAVerifiedAt(ctx, cs.SessionID, now)
			verified := now
			cs.MFAEnabled = true
			cs.MFAVerifiedAt = &verified
			rem := cs.ExpiresAt.Sub(now)
			if ttl := minDuration(s.cfg.CacheSessionTTL, rem); ttl > 0 {
				_ = s.cache.SetCachedSession(ctx, tokenHash, *cs, ttl)
			}
		}
	} else {
		_ = s.cache.DeleteCachedSessionsByUser(ctx, userID)
	}

	s.recordAudit(ctx, domain.AuditEvent{
		EventType:   "MFA_ENROLLED",
		ActorUserID: &u.ID,
		ActorEmail:  u.Email,
		ClientIP:    clientIP,
		TargetHost:  s.cfg.AuthHost,
		TargetPath:  "/api/portal/mfa/confirm",
		HTTPMethod:  "POST",
		Decision:    domain.AuditInfo,
		Reason:      "totp_enrolled",
		RequestID:   reqID,
	})
	return plainCodes, nil
}

func (s *Service) DisableTOTP(ctx context.Context, userID, currentPassword, code, clientIP, reqID string) error {
	reqID = fallbackReqID(reqID)
	u, err := s.primary.GetUserByID(ctx, userID)
	if err != nil {
		return err
	}
	if !u.MFAEnabled {
		return nil
	}
	if u.PasswordHash != OIDCFederatedPasswordMarker {
		ok, err := VerifyPassword(currentPassword, u.PasswordHash)
		if err != nil || !ok {
			return fmt.Errorf("%w: invalid current password", domain.ErrUnauthenticated)
		}
	}
	if err := s.verifyUserSecondFactor(ctx, u, code); err != nil {
		return err
	}

	u.MFAEnabled = false
	u.TOTPSecretEncrypted = ""
	u.MFAEnrolledAt = nil
	u.UpdatedAt = s.clock.Now()
	if err := s.primary.UpdateUser(ctx, u); err != nil {
		return err
	}
	if err := s.primary.DeleteUserRecoveryCodes(ctx, userID); err != nil {
		return err
	}
	_ = s.cache.DeleteCachedSessionsByUser(ctx, userID)

	s.recordAudit(ctx, domain.AuditEvent{
		EventType:   "MFA_DISABLED",
		ActorUserID: &u.ID,
		ActorEmail:  u.Email,
		ClientIP:    clientIP,
		TargetHost:  s.cfg.AuthHost,
		TargetPath:  "/api/portal/mfa/disable",
		HTTPMethod:  "POST",
		Decision:    domain.AuditInfo,
		Reason:      "totp_disabled",
		RequestID:   reqID,
	})
	return nil
}

func (s *Service) RegenerateRecoveryCodes(ctx context.Context, userID, code, clientIP, reqID string) ([]string, error) {
	reqID = fallbackReqID(reqID)
	u, err := s.primary.GetUserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if !u.MFAEnabled {
		return nil, fmt.Errorf("%w: MFA is not enabled", domain.ErrInvalidInput)
	}
	secret, err := s.secretBox.Decrypt(u.TOTPSecretEncrypted)
	if err != nil {
		return nil, err
	}
	now := s.clock.Now()
	step, valid := VerifyTOTPCode(secret, code, now)
	if !valid {
		return nil, fmt.Errorf("%w: invalid authenticator code", domain.ErrUnauthenticated)
	}
	if replayed, err := s.checkAndMarkTOTPUsed(ctx, userID, step); err != nil {
		return nil, err
	} else if replayed {
		return nil, fmt.Errorf("%w: authenticator code already used", domain.ErrUnauthenticated)
	}

	plainCodes, hashes, err := GenerateRecoveryCodes(defaultRecoveryCount)
	if err != nil {
		return nil, err
	}
	rcs := make([]domain.RecoveryCode, 0, len(hashes))
	for _, h := range hashes {
		rcs = append(rcs, domain.RecoveryCode{
			ID:        uuid.NewString(),
			UserID:    userID,
			CodeHash:  h,
			CreatedAt: now,
		})
	}
	if err := s.primary.ReplaceUserRecoveryCodes(ctx, userID, rcs); err != nil {
		return nil, err
	}

	s.recordAudit(ctx, domain.AuditEvent{
		EventType:   "MFA_RECOVERY_REGENERATED",
		ActorUserID: &u.ID,
		ActorEmail:  u.Email,
		ClientIP:    clientIP,
		TargetHost:  s.cfg.AuthHost,
		TargetPath:  "/api/portal/mfa/recovery-codes/regenerate",
		HTTPMethod:  "POST",
		Decision:    domain.AuditInfo,
		Reason:      "recovery_codes_regenerated",
		RequestID:   reqID,
	})
	return plainCodes, nil
}

func (s *Service) AdminResetUserMFA(ctx context.Context, targetUserID, actorUserID, actorEmail, clientIP, reqID string) error {
	reqID = fallbackReqID(reqID)
	u, err := s.primary.GetUserByID(ctx, targetUserID)
	if err != nil {
		return err
	}
	u.MFAEnabled = false
	u.TOTPSecretEncrypted = ""
	u.MFAEnrolledAt = nil
	u.UpdatedAt = s.clock.Now()
	if err := s.primary.UpdateUser(ctx, u); err != nil {
		return err
	}
	if err := s.primary.DeleteUserRecoveryCodes(ctx, u.ID); err != nil {
		return err
	}
	if err := s.RevokeAllUserSessions(ctx, u.ID, actorUserID, actorEmail, clientIP, reqID); err != nil {
		return err
	}
	var actorPtr *string
	if actorUserID != "" {
		actorPtr = &actorUserID
	}
	s.recordAudit(ctx, domain.AuditEvent{
		EventType:   "ADMIN_MFA_RESET",
		ActorUserID: actorPtr,
		ActorEmail:  actorEmail,
		ClientIP:    clientIP,
		TargetHost:  s.cfg.AuthHost,
		TargetPath:  "/api/admin/users/" + targetUserID + "/reset-mfa",
		HTTPMethod:  "POST",
		Decision:    domain.AuditInfo,
		Reason:      "admin_reset_mfa:" + u.Email,
		RequestID:   reqID,
	})
	return nil
}

func (s *Service) VerifyMFALogin(ctx context.Context, req MFALoginRequest) (LoginResult, error) {
	reqID := fallbackReqID(req.RequestID)
	ip := strings.TrimSpace(req.ClientIP)
	if ip == "" {
		ip = "unknown"
	}

	if allowed, _, _, err := s.cache.AllowRate(ctx, "mfa:ip:"+ip, defaultMFAAttemptLim*2, defaultMFAAttemptWin); err != nil {
		return LoginResult{}, fmt.Errorf("%w: %v", domain.ErrUnavailable, err)
	} else if !allowed {
		return LoginResult{}, domain.ErrRateLimited
	}

	chToken := strings.TrimSpace(req.ChallengeToken)
	if chToken == "" || strings.TrimSpace(req.Code) == "" {
		return LoginResult{}, domain.ErrInvalidInput
	}
	chHash := HashToken(chToken)
	if allowed, _, _, err := s.cache.AllowRate(ctx, "mfa:ch:"+chHash, defaultMFAAttemptLim, defaultMFAAttemptWin); err != nil {
		return LoginResult{}, fmt.Errorf("%w: %v", domain.ErrUnavailable, err)
	} else if !allowed {
		return LoginResult{}, domain.ErrRateLimited
	}

	chKey := "mfa:ch:" + chHash
	raw, ok, err := s.cache.GetKV(ctx, chKey)
	if err != nil {
		return LoginResult{}, fmt.Errorf("%w: %v", domain.ErrUnavailable, err)
	}
	if !ok {
		return LoginResult{}, domain.ErrUnauthenticated
	}
	var payload mfaChallengePayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return LoginResult{}, domain.ErrUnauthenticated
	}

	u, err := s.primary.GetUserByID(ctx, payload.UserID)
	if err != nil {
		return LoginResult{}, domain.ErrUnauthenticated
	}
	if !u.IsActive || !u.MFAEnabled {
		return LoginResult{}, domain.ErrUnauthenticated
	}

	if err := s.verifyUserSecondFactor(ctx, u, req.Code); err != nil {
		s.recordAudit(ctx, domain.AuditEvent{
			EventType:   "LOGIN_MFA_FAILED",
			ActorUserID: &u.ID,
			ActorEmail:  u.Email,
			ClientIP:    ip,
			UserAgent:   req.UserAgent,
			TargetHost:  s.cfg.AuthHost,
			TargetPath:  "/api/auth/mfa/verify",
			HTTPMethod:  "POST",
			Decision:    domain.AuditDeny,
			Reason:      "invalid_mfa_code",
			RequestID:   reqID,
		})
		return LoginResult{}, err
	}

	// Atomically consume the challenge so parallel replay fails cleanly.
	if _, consumed, err := s.cache.ConsumeKV(ctx, chKey); err != nil {
		return LoginResult{}, fmt.Errorf("%w: %v", domain.ErrUnavailable, err)
	} else if !consumed {
		return LoginResult{}, domain.ErrUnauthenticated
	}

	now := s.clock.Now()
	return s.issueSessionForUser(ctx, u, payload.RedirectTo, &now, ip, req.UserAgent, reqID, "LOGIN_SUCCESS", "authenticated_mfa")
}

func (s *Service) VerifyStepUpMFA(ctx context.Context, rawSessionToken, code, redirectURL, clientIP, userAgent, reqID string) (StepUpResult, error) {
	reqID = fallbackReqID(reqID)
	cs, err := s.AuthenticateSession(ctx, rawSessionToken)
	if err != nil {
		return StepUpResult{}, err
	}
	ip := strings.TrimSpace(clientIP)
	if ip == "" {
		ip = "unknown"
	}
	if allowed, _, _, err := s.cache.AllowRate(ctx, "mfa:stepup:"+cs.UserID+":"+ip, defaultMFAAttemptLim, defaultMFAAttemptWin); err != nil {
		return StepUpResult{}, fmt.Errorf("%w: %v", domain.ErrUnavailable, err)
	} else if !allowed {
		return StepUpResult{}, domain.ErrRateLimited
	}

	u, err := s.primary.GetUserByID(ctx, cs.UserID)
	if err != nil {
		return StepUpResult{}, err
	}
	if !u.IsActive {
		return StepUpResult{}, domain.ErrUnauthenticated
	}
	if !u.MFAEnabled {
		return StepUpResult{}, fmt.Errorf("%w: two-factor authentication must be enrolled in portal security settings before step-up verification", domain.ErrForbidden)
	}

	if err := s.verifyUserSecondFactor(ctx, u, code); err != nil {
		s.recordAudit(ctx, domain.AuditEvent{
			EventType:   "MFA_STEP_UP_FAILED",
			ActorUserID: &u.ID,
			ActorEmail:  u.Email,
			ClientIP:    ip,
			UserAgent:   userAgent,
			TargetHost:  s.cfg.AuthHost,
			TargetPath:  "/api/auth/mfa/step-up",
			HTTPMethod:  "POST",
			Decision:    domain.AuditDeny,
			Reason:      "invalid_mfa_code",
			RequestID:   reqID,
		})
		return StepUpResult{}, err
	}

	now := s.clock.Now()
	if err := s.primary.UpdateSessionMFAVerifiedAt(ctx, cs.SessionID, now); err != nil {
		return StepUpResult{}, err
	}
	cs.MFAEnabled = true
	verified := now
	cs.MFAVerifiedAt = &verified
	rem := cs.ExpiresAt.Sub(now)
	if ttl := minDuration(s.cfg.CacheSessionTTL, rem); ttl > 0 {
		_ = s.cache.SetCachedSession(ctx, HashToken(rawSessionToken), *cs, ttl)
	}

	safeRD := s.resolveSafeRedirect(ctx, redirectURL)
	s.recordAudit(ctx, domain.AuditEvent{
		EventType:   "MFA_STEP_UP_SUCCESS",
		ActorUserID: &u.ID,
		ActorEmail:  u.Email,
		ClientIP:    ip,
		UserAgent:   userAgent,
		TargetHost:  s.cfg.AuthHost,
		TargetPath:  "/api/auth/mfa/step-up",
		HTTPMethod:  "POST",
		Decision:    domain.AuditInfo,
		Reason:      "step_up_mfa_verified",
		RequestID:   reqID,
	})
	return StepUpResult{
		RedirectTo:    safeRD,
		MFAVerifiedAt: now,
	}, nil
}

func (s *Service) verifyUserSecondFactor(ctx context.Context, u domain.User, rawCode string) error {
	trimmed := strings.TrimSpace(rawCode)
	if trimmed == "" {
		return domain.ErrInvalidInput
	}

	secret, err := s.secretBox.Decrypt(u.TOTPSecretEncrypted)
	if err != nil {
		return err
	}
	now := s.clock.Now()
	if step, ok := VerifyTOTPCode(secret, trimmed, now); ok {
		replayed, err := s.checkAndMarkTOTPUsed(ctx, u.ID, step)
		if err != nil {
			return err
		}
		if replayed {
			return fmt.Errorf("%w: authenticator code already used", domain.ErrUnauthenticated)
		}
		return nil
	}

	rcHash := HashRecoveryCode(trimmed)
	used, err := s.primary.ConsumeUserRecoveryCode(ctx, u.ID, rcHash, now)
	if err != nil {
		return fmt.Errorf("%w: %v", domain.ErrUnavailable, err)
	}
	if used {
		return nil
	}
	return domain.ErrUnauthenticated
}

func (s *Service) checkAndMarkTOTPUsed(ctx context.Context, userID string, step int64) (replayed bool, err error) {
	key := "totp:used:" + userID + ":" + strconv.FormatInt(step, 10)
	_, used, err := s.cache.GetKV(ctx, key)
	if err != nil {
		return false, fmt.Errorf("%w: %v", domain.ErrUnavailable, err)
	}
	if used {
		return true, nil
	}
	if err := s.cache.SetKV(ctx, key, []byte("1"), totpReplayTTL); err != nil {
		return false, fmt.Errorf("%w: %v", domain.ErrUnavailable, err)
	}
	return false, nil
}
