package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/arifkurniawan200/asgard/internal/config"
	"github.com/arifkurniawan200/asgard/internal/domain"
	"github.com/arifkurniawan200/asgard/internal/policy"
	"github.com/arifkurniawan200/asgard/internal/port"
)

const (
	defaultLoginIPLimit    = 20
	defaultLoginIdentLimit = 10
	defaultLoginWindow     = 5 * time.Minute
	negativeBundleCacheTTL = 10 * time.Second
)

type Option func(*Service)

func WithLoginRateLimits(ipLimit, identLimit int, window time.Duration) Option {
	return func(s *Service) {
		if ipLimit > 0 {
			s.loginIPLimit = ipLimit
		}
		if identLimit > 0 {
			s.loginIdentLimit = identLimit
		}
		if window > 0 {
			s.loginWindow = window
		}
	}
}

func WithHTTPClient(c *http.Client) Option {
	return func(s *Service) {
		if c != nil {
			s.httpClient = c
		}
	}
}

type LoginRequest struct {
	Identifier  string
	Password    string
	RedirectURL string
	ClientIP    string
	UserAgent   string
	RequestID   string
}

type LoginResult struct {
	RawSessionToken   string
	Session           domain.Session
	User              domain.User
	Groups            []string
	RedirectTo        string
	MFARequired       bool
	MFAChallengeToken string
}

type VerifyRequest struct {
	ForwardedHost   string
	ForwardedURI    string
	ForwardedMethod string
	ForwardedProto  string
	ClientIP        string
	UserAgent       string
	Accept          string
	RequestedWith   string
	RawSessionToken string
	RawServiceToken string
	RequestID       string
}

type VerifyResult struct {
	StatusCode       int
	RedirectLocation string
	Reason           string
	Headers          *domain.TrustedHeaders
	RequestID        string
}

// Service encapsulates centralized authentication, server-side session cache management,
// instant session revocation, audit recording, MFA/Step-Up, OIDC, Service Tokens, and Traefik ForwardAuth.
type Service struct {
	primary         port.PrimaryStore
	cache           port.EphemeralStore
	cfg             config.Config
	logger          *slog.Logger
	clock           port.Clock
	secretBox       *SecretBox
	httpClient      *http.Client
	dummyHash       string
	loginIPLimit    int
	loginIdentLimit int
	loginWindow     time.Duration
}

func NewService(
	primary port.PrimaryStore,
	cache port.EphemeralStore,
	cfg config.Config,
	logger *slog.Logger,
	clock port.Clock,
	opts ...Option,
) *Service {
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	if clock == nil {
		clock = port.RealClock{}
	}
	// Precompute dummy Argon2id hash to equalize login latency on unknown usernames.
	dummyHash, _ := HashPassword("asgard-dummy-timing-equalizer-secret")

	box, _, err := NewSecretBoxFromConfig(cfg)
	if err != nil {
		logger.Error("invalid ASGARD_ENCRYPTION_KEY, falling back to ephemeral dev key", "error", err)
		fallbackCfg := cfg
		fallbackCfg.EncryptionKey = ""
		box, _, _ = NewSecretBoxFromConfig(fallbackCfg)
	}

	s := &Service{
		primary:         primary,
		cache:           cache,
		cfg:             cfg,
		logger:          logger,
		clock:           clock,
		secretBox:       box,
		httpClient:      &http.Client{Timeout: 10 * time.Second},
		dummyHash:       dummyHash,
		loginIPLimit:    defaultLoginIPLimit,
		loginIdentLimit: defaultLoginIdentLimit,
		loginWindow:     defaultLoginWindow,
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// BootstrapSuperadmin idempotently creates the initial admins group and Superadmin user
// when the database has no existing users and bootstrap credentials are configured.
func (s *Service) BootstrapSuperadmin(ctx context.Context, email, password string) error {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" || password == "" {
		return nil
	}

	users, err := s.primary.ListUsers(ctx)
	if err != nil {
		return fmt.Errorf("check existing users for bootstrap: %w", err)
	}
	if len(users) > 0 {
		return nil
	}

	now := s.clock.Now()
	adminsGroupID := ""
	groups, err := s.primary.ListGroups(ctx)
	if err != nil {
		return fmt.Errorf("list groups for bootstrap: %w", err)
	}
	for _, g := range groups {
		if g.Name == "admins" {
			adminsGroupID = g.ID
			break
		}
	}
	if adminsGroupID == "" {
		adminsGroupID = uuid.NewString()
		if err := s.primary.CreateGroup(ctx, domain.Group{
			ID:          adminsGroupID,
			Name:        "admins",
			Description: "Asgard platform administrators",
			CreatedAt:   now,
		}); err != nil {
			return fmt.Errorf("create admins group: %w", err)
		}
	}

	pwHash, err := HashPassword(password)
	if err != nil {
		return fmt.Errorf("hash bootstrap password: %w", err)
	}

	username := email
	if at := strings.Index(email, "@"); at > 0 {
		username = email[:at]
	}

	adminUser := domain.User{
		ID:           uuid.NewString(),
		Email:        email,
		Username:     username,
		DisplayName:  "Asgard Superadmin",
		PasswordHash: pwHash,
		IsActive:     true,
		IsSuperadmin: true,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := s.primary.CreateUser(ctx, adminUser); err != nil {
		return fmt.Errorf("create bootstrap superadmin: %w", err)
	}
	if err := s.primary.SetUserGroups(ctx, adminUser.ID, []string{adminsGroupID}); err != nil {
		return fmt.Errorf("assign admins group to bootstrap superadmin: %w", err)
	}

	s.recordAudit(ctx, domain.AuditEvent{
		EventType:   "BOOTSTRAP_SUPERADMIN",
		ActorUserID: &adminUser.ID,
		ActorEmail:  adminUser.Email,
		Decision:    domain.AuditInfo,
		Reason:      "initial_bootstrap",
		RequestID:   NewULID(),
	})
	return nil
}

func (s *Service) Login(ctx context.Context, req LoginRequest) (LoginResult, error) {
	reqID := req.RequestID
	if reqID == "" {
		reqID = NewULID()
	}
	ident := strings.ToLower(strings.TrimSpace(req.Identifier))
	ip := strings.TrimSpace(req.ClientIP)
	if ip == "" {
		ip = "unknown"
	}

	// Enforce IP and identifier rate limits before database lookup.
	ipAllowed, _, _, err := s.cache.AllowRate(ctx, "login:ip:"+ip, s.loginIPLimit, s.loginWindow)
	if err != nil {
		return LoginResult{}, fmt.Errorf("%w: %v", domain.ErrUnavailable, err)
	}
	if !ipAllowed {
		s.recordAudit(ctx, domain.AuditEvent{
			EventType:  "LOGIN_RATE_LIMITED",
			ActorEmail: ident,
			ClientIP:   ip,
			UserAgent:  req.UserAgent,
			TargetHost: s.cfg.AuthHost,
			TargetPath: "/api/auth/login",
			HTTPMethod: "POST",
			Decision:   domain.AuditDeny,
			Reason:     "ip_rate_limit_exceeded",
			RequestID:  reqID,
		})
		return LoginResult{}, domain.ErrRateLimited
	}

	if ident != "" {
		identAllowed, _, _, err := s.cache.AllowRate(ctx, "login:id:"+ident, s.loginIdentLimit, s.loginWindow)
		if err != nil {
			return LoginResult{}, fmt.Errorf("%w: %v", domain.ErrUnavailable, err)
		}
		if !identAllowed {
			s.recordAudit(ctx, domain.AuditEvent{
				EventType:  "LOGIN_RATE_LIMITED",
				ActorEmail: ident,
				ClientIP:   ip,
				UserAgent:  req.UserAgent,
				TargetHost: s.cfg.AuthHost,
				TargetPath: "/api/auth/login",
				HTTPMethod: "POST",
				Decision:   domain.AuditDeny,
				Reason:     "identifier_rate_limit_exceeded",
				RequestID:  reqID,
			})
			return LoginResult{}, domain.ErrRateLimited
		}
	}

	if ident == "" || req.Password == "" {
		return LoginResult{}, domain.ErrInvalidInput
	}

	user, err := s.primary.GetUserByEmailOrUsername(ctx, ident)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			_, _ = VerifyPassword(req.Password, s.dummyHash)
			s.recordAudit(ctx, domain.AuditEvent{
				EventType:  "LOGIN_FAILED",
				ActorEmail: ident,
				ClientIP:   ip,
				UserAgent:  req.UserAgent,
				TargetHost: s.cfg.AuthHost,
				TargetPath: "/api/auth/login",
				HTTPMethod: "POST",
				Decision:   domain.AuditDeny,
				Reason:     "invalid_credentials",
				RequestID:  reqID,
			})
			return LoginResult{}, domain.ErrUnauthenticated
		}
		return LoginResult{}, fmt.Errorf("%w: %v", domain.ErrUnavailable, err)
	}

	ok, err := VerifyPassword(req.Password, user.PasswordHash)
	if err != nil || !ok {
		s.recordAudit(ctx, domain.AuditEvent{
			EventType:   "LOGIN_FAILED",
			ActorUserID: &user.ID,
			ActorEmail:  user.Email,
			ClientIP:    ip,
			UserAgent:   req.UserAgent,
			TargetHost:  s.cfg.AuthHost,
			TargetPath:  "/api/auth/login",
			HTTPMethod:  "POST",
			Decision:    domain.AuditDeny,
			Reason:      "invalid_credentials",
			RequestID:   reqID,
		})
		return LoginResult{}, domain.ErrUnauthenticated
	}

	if !user.IsActive {
		s.recordAudit(ctx, domain.AuditEvent{
			EventType:   "LOGIN_FAILED",
			ActorUserID: &user.ID,
			ActorEmail:  user.Email,
			ClientIP:    ip,
			UserAgent:   req.UserAgent,
			TargetHost:  s.cfg.AuthHost,
			TargetPath:  "/api/auth/login",
			HTTPMethod:  "POST",
			Decision:    domain.AuditDeny,
			Reason:      "user_inactive",
			RequestID:   reqID,
		})
		return LoginResult{}, domain.ErrUnauthenticated
	}

	redirectTo := s.resolveSafeRedirect(ctx, req.RedirectURL)

	if user.MFAEnabled {
		chToken, chHash, err := GenerateSessionToken()
		if err != nil {
			return LoginResult{}, err
		}
		payload, err := json.Marshal(mfaChallengePayload{
			UserID:     user.ID,
			Email:      user.Email,
			RedirectTo: redirectTo,
		})
		if err != nil {
			return LoginResult{}, err
		}
		if err := s.cache.SetKV(ctx, "mfa:ch:"+chHash, payload, mfaChallengeTTL); err != nil {
			return LoginResult{}, fmt.Errorf("%w: %v", domain.ErrUnavailable, err)
		}
		s.recordAudit(ctx, domain.AuditEvent{
			EventType:   "LOGIN_MFA_CHALLENGE",
			ActorUserID: &user.ID,
			ActorEmail:  user.Email,
			ClientIP:    ip,
			UserAgent:   req.UserAgent,
			TargetHost:  s.cfg.AuthHost,
			TargetPath:  "/api/auth/login",
			HTTPMethod:  "POST",
			Decision:    domain.AuditInfo,
			Reason:      "mfa_challenge_issued",
			RequestID:   reqID,
		})
		return LoginResult{
			User:              user,
			RedirectTo:        redirectTo,
			MFARequired:       true,
			MFAChallengeToken: chToken,
		}, nil
	}

	return s.issueSessionForUser(ctx, user, redirectTo, nil, ip, req.UserAgent, reqID, "LOGIN_SUCCESS", "authenticated")
}

func (s *Service) issueSessionForUser(
	ctx context.Context,
	user domain.User,
	redirectTo string,
	mfaVerifiedAt *time.Time,
	clientIP string,
	userAgent string,
	reqID string,
	auditEventType string,
	auditReason string,
) (LoginResult, error) {
	groups, err := s.primary.ListUserGroups(ctx, user.ID)
	if err != nil {
		return LoginResult{}, fmt.Errorf("%w: %v", domain.ErrUnavailable, err)
	}
	groupNames := make([]string, 0, len(groups))
	groupIDs := make([]string, 0, len(groups))
	for _, g := range groups {
		groupNames = append(groupNames, g.Name)
		groupIDs = append(groupIDs, g.ID)
	}

	rawToken, tokenHash, err := GenerateSessionToken()
	if err != nil {
		return LoginResult{}, err
	}

	now := s.clock.Now()
	sess := domain.Session{
		ID:            uuid.NewString(),
		UserID:        user.ID,
		TokenHash:     tokenHash,
		IPAddress:     clientIP,
		UserAgent:     userAgent,
		MFAVerifiedAt: mfaVerifiedAt,
		ExpiresAt:     now.Add(s.cfg.SessionTTL),
		LastSeenAt:    now,
		CreatedAt:     now,
	}
	if err := s.primary.CreateSession(ctx, sess); err != nil {
		return LoginResult{}, fmt.Errorf("%w: %v", domain.ErrUnavailable, err)
	}

	user.LastLoginAt = &now
	user.UpdatedAt = now
	if err := s.primary.UpdateUser(ctx, user); err != nil {
		s.logger.Warn("failed updating user last_login_at", "user_id", user.ID, "error", err)
	}

	cs := domain.CachedSession{
		SessionID:     sess.ID,
		UserID:        user.ID,
		Email:         user.Email,
		Username:      user.Username,
		DisplayName:   user.DisplayName,
		IsActive:      user.IsActive,
		IsSuperadmin:  user.IsSuperadmin,
		MFAEnabled:    user.MFAEnabled,
		MFAVerifiedAt: mfaVerifiedAt,
		Groups:        groupNames,
		GroupIDs:      groupIDs,
		ExpiresAt:     sess.ExpiresAt,
	}
	cacheTTL := minDuration(s.cfg.CacheSessionTTL, s.cfg.SessionTTL)
	if err := s.cache.SetCachedSession(ctx, tokenHash, cs, cacheTTL); err != nil {
		s.logger.Warn("failed caching session on login", "session_id", sess.ID, "error", err)
	}

	safeRedirect := s.resolveSafeRedirect(ctx, redirectTo)

	s.recordAudit(ctx, domain.AuditEvent{
		EventType:   auditEventType,
		ActorUserID: &user.ID,
		ActorEmail:  user.Email,
		ClientIP:    clientIP,
		UserAgent:   userAgent,
		TargetHost:  s.cfg.AuthHost,
		TargetPath:  "/api/auth/login",
		HTTPMethod:  "POST",
		Decision:    domain.AuditInfo,
		Reason:      auditReason,
		RequestID:   reqID,
	})

	return LoginResult{
		RawSessionToken: rawToken,
		Session:         sess,
		User:            user,
		Groups:          groupNames,
		RedirectTo:      safeRedirect,
	}, nil
}

func (s *Service) Logout(ctx context.Context, rawToken, clientIP, userAgent, requestID string) error {
	if strings.TrimSpace(rawToken) == "" {
		return nil
	}
	if requestID == "" {
		requestID = NewULID()
	}

	tokenHash := HashToken(rawToken)
	swu, err := s.primary.GetSessionByTokenHash(ctx, tokenHash)
	if err != nil {
		_ = s.cache.DeleteCachedSession(ctx, tokenHash)
		if errors.Is(err, domain.ErrNotFound) {
			return nil
		}
		return fmt.Errorf("%w: %v", domain.ErrUnavailable, err)
	}

	if err := s.primary.RevokeSession(ctx, swu.Session.ID, s.clock.Now()); err != nil && !errors.Is(err, domain.ErrNotFound) {
		return fmt.Errorf("%w: %v", domain.ErrUnavailable, err)
	}
	if err := s.cache.DeleteCachedSession(ctx, tokenHash); err != nil {
		s.logger.Warn("failed purging cached session on logout", "session_id", swu.Session.ID, "error", err)
	}

	s.recordAudit(ctx, domain.AuditEvent{
		EventType:   "LOGOUT",
		ActorUserID: &swu.User.ID,
		ActorEmail:  swu.User.Email,
		ClientIP:    clientIP,
		UserAgent:   userAgent,
		TargetHost:  s.cfg.AuthHost,
		TargetPath:  "/api/auth/logout",
		HTTPMethod:  "POST",
		Decision:    domain.AuditInfo,
		Reason:      "user_logout",
		RequestID:   requestID,
	})
	return nil
}

func (s *Service) AuthenticateSession(ctx context.Context, rawToken string) (*domain.CachedSession, error) {
	if strings.TrimSpace(rawToken) == "" {
		return nil, domain.ErrUnauthenticated
	}
	tokenHash := HashToken(rawToken)
	now := s.clock.Now()

	if cs, ok, err := s.cache.GetCachedSession(ctx, tokenHash); err == nil && ok && cs != nil {
		if !cs.IsActive || !cs.ExpiresAt.After(now) {
			_ = s.cache.DeleteCachedSession(ctx, tokenHash)
			return nil, domain.ErrUnauthenticated
		}
		return cs, nil
	}

	swu, err := s.primary.GetSessionByTokenHash(ctx, tokenHash)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, domain.ErrUnauthenticated
		}
		return nil, fmt.Errorf("%w: %v", domain.ErrUnavailable, err)
	}

	if swu.Session.RevokedAt != nil || !swu.Session.ExpiresAt.After(now) || !swu.User.IsActive {
		_ = s.cache.DeleteCachedSession(ctx, tokenHash)
		return nil, domain.ErrUnauthenticated
	}

	cs := domain.CachedSession{
		SessionID:     swu.Session.ID,
		UserID:        swu.User.ID,
		Email:         swu.User.Email,
		Username:      swu.User.Username,
		DisplayName:   swu.User.DisplayName,
		IsActive:      swu.User.IsActive,
		IsSuperadmin:  swu.User.IsSuperadmin,
		MFAEnabled:    swu.User.MFAEnabled,
		MFAVerifiedAt: swu.Session.MFAVerifiedAt,
		Groups:        swu.Groups,
		GroupIDs:      swu.GroupIDs,
		ExpiresAt:     swu.Session.ExpiresAt,
	}
	remaining := swu.Session.ExpiresAt.Sub(now)
	cacheTTL := minDuration(s.cfg.CacheSessionTTL, remaining)
	if cacheTTL > 0 {
		_ = s.cache.SetCachedSession(ctx, tokenHash, cs, cacheTTL)
	}

	return &cs, nil
}

// RevokeSession revokes a single session in PrimaryStore and purges its cache entry immediately.
func (s *Service) RevokeSession(ctx context.Context, sessionID, tokenHash, actorUserID, actorEmail, clientIP, requestID string) error {
	if err := s.primary.RevokeSession(ctx, sessionID, s.clock.Now()); err != nil {
		return err
	}
	if tokenHash != "" {
		_ = s.cache.DeleteCachedSession(ctx, tokenHash)
	}
	var actorPtr *string
	if actorUserID != "" {
		actorPtr = &actorUserID
	}
	s.recordAudit(ctx, domain.AuditEvent{
		EventType:   "SESSION_REVOKED",
		ActorUserID: actorPtr,
		ActorEmail:  actorEmail,
		ClientIP:    clientIP,
		TargetHost:  s.cfg.AuthHost,
		Decision:    domain.AuditInfo,
		Reason:      "session_revoked:" + sessionID,
		RequestID:   fallbackReqID(requestID),
	})
	return nil
}

// RevokeAllUserSessions revokes every active session of targetUserID and purges all cache entries immediately.
func (s *Service) RevokeAllUserSessions(ctx context.Context, targetUserID, actorUserID, actorEmail, clientIP, requestID string) error {
	hashes, err := s.primary.RevokeAllUserSessions(ctx, targetUserID, s.clock.Now())
	if err != nil {
		return err
	}
	_ = s.cache.DeleteCachedSessionsByUser(ctx, targetUserID)
	for _, h := range hashes {
		_ = s.cache.DeleteCachedSession(ctx, h)
	}

	var actorPtr *string
	if actorUserID != "" {
		actorPtr = &actorUserID
	}
	s.recordAudit(ctx, domain.AuditEvent{
		EventType:   "SESSION_REVOKED",
		ActorUserID: actorPtr,
		ActorEmail:  actorEmail,
		ClientIP:    clientIP,
		TargetHost:  s.cfg.AuthHost,
		Decision:    domain.AuditInfo,
		Reason:      "all_sessions_revoked:" + targetUserID,
		RequestID:   fallbackReqID(requestID),
	})
	return nil
}

// VerifyForwardAuth implements the Traefik v3 ForwardAuth decision boundary.
func (s *Service) VerifyForwardAuth(ctx context.Context, req VerifyRequest) VerifyResult {
	start := time.Now()
	reqID := fallbackReqID(req.RequestID)
	host := normalizeRequestHost(req.ForwardedHost)
	method := strings.ToUpper(strings.TrimSpace(req.ForwardedMethod))
	if method == "" {
		method = "GET"
	}

	bundle, err := s.getHostBundle(ctx, host)
	if err != nil {
		return VerifyResult{
			StatusCode: 503,
			Reason:     "dependency_unavailable",
			RequestID:  reqID,
		}
	}

	// Explicitly configured bypass paths skip session verification and NEVER emit user identity headers.
	if policy.IsBypassed(bundle, req.ForwardedURI) {
		s.recordAudit(ctx, domain.AuditEvent{
			EventType:  "ACCESS_ALLOWED",
			ClientIP:   req.ClientIP,
			UserAgent:  req.UserAgent,
			TargetHost: host,
			TargetPath: req.ForwardedURI,
			HTTPMethod: method,
			Decision:   domain.AuditAllow,
			Reason:     "bypass_path",
			RequestID:  reqID,
			LatencyMS:  int(time.Since(start).Milliseconds()),
		})
		return VerifyResult{
			StatusCode: 200,
			Reason:     "bypass_path",
			RequestID:  reqID,
			Headers: &domain.TrustedHeaders{
				RequestID: reqID,
			},
		}
	}

	if strings.TrimSpace(req.RawServiceToken) != "" {
		return s.verifyServiceToken(ctx, req, bundle, host, method, start, reqID)
	}

	cs, err := s.AuthenticateSession(ctx, req.RawSessionToken)
	if err != nil {
		if errors.Is(err, domain.ErrUnavailable) {
			return VerifyResult{
				StatusCode: 503,
				Reason:     "dependency_unavailable",
				RequestID:  reqID,
			}
		}

		s.recordAudit(ctx, domain.AuditEvent{
			EventType:  "AUTH_DENIED_UNAUTHENTICATED",
			ClientIP:   req.ClientIP,
			UserAgent:  req.UserAgent,
			TargetHost: host,
			TargetPath: req.ForwardedURI,
			HTTPMethod: method,
			Decision:   domain.AuditDeny,
			Reason:     "unauthenticated",
			RequestID:  reqID,
			LatencyMS:  int(time.Since(start).Milliseconds()),
		})

		if IsBrowserRequest(req.Accept, req.RequestedWith) {
			loginURL := s.buildLoginRedirectURL(ctx, req)
			return VerifyResult{
				StatusCode:       302,
				RedirectLocation: loginURL,
				Reason:           "unauthenticated",
				RequestID:        reqID,
			}
		}
		return VerifyResult{
			StatusCode: 401,
			Reason:     "unauthenticated",
			RequestID:  reqID,
		}
	}

	dec := policy.EvaluateWithContext(policy.Subject{
		UserID:       cs.UserID,
		GroupIDs:     cs.GroupIDs,
		IsSuperadmin: cs.IsSuperadmin,
	}, bundle, req.ForwardedURI, method, policy.EvalContext{
		ClientIP:      req.ClientIP,
		Now:           s.clock.Now(),
		MFAVerifiedAt: cs.MFAVerifiedAt,
	})

	if dec.Outcome == domain.DecisionAllow {
		s.recordAudit(ctx, domain.AuditEvent{
			EventType:       "ACCESS_ALLOWED",
			ActorUserID:     &cs.UserID,
			ActorEmail:      cs.Email,
			ClientIP:        req.ClientIP,
			UserAgent:       req.UserAgent,
			TargetHost:      host,
			TargetPath:      req.ForwardedURI,
			HTTPMethod:      method,
			Decision:        domain.AuditAllow,
			Reason:          dec.Reason,
			MatchedPolicyID: dec.MatchedPolicyID,
			RequestID:       reqID,
			LatencyMS:       int(time.Since(start).Milliseconds()),
		})
		return VerifyResult{
			StatusCode: 200,
			Reason:     dec.Reason,
			RequestID:  reqID,
			Headers: &domain.TrustedHeaders{
				User:      cs.Username,
				Email:     cs.Email,
				Name:      cs.DisplayName,
				Groups:    strings.Join(cs.Groups, ","),
				RequestID: reqID,
			},
		}
	}

	if dec.Outcome == domain.DecisionStepUpRequired {
		s.recordAudit(ctx, domain.AuditEvent{
			EventType:       "ACCESS_DENIED_STEP_UP_REQUIRED",
			ActorUserID:     &cs.UserID,
			ActorEmail:      cs.Email,
			ClientIP:        req.ClientIP,
			UserAgent:       req.UserAgent,
			TargetHost:      host,
			TargetPath:      req.ForwardedURI,
			HTTPMethod:      method,
			Decision:        domain.AuditDeny,
			Reason:          dec.Reason,
			MatchedPolicyID: dec.MatchedPolicyID,
			RequestID:       reqID,
			LatencyMS:       int(time.Since(start).Milliseconds()),
		})
		if IsBrowserRequest(req.Accept, req.RequestedWith) {
			return VerifyResult{
				StatusCode:       302,
				RedirectLocation: s.buildStepUpRedirectURL(ctx, req),
				Reason:           dec.Reason,
				RequestID:        reqID,
			}
		}
		return VerifyResult{
			StatusCode: 403,
			Reason:     dec.Reason,
			RequestID:  reqID,
		}
	}

	s.recordAudit(ctx, domain.AuditEvent{
		EventType:       "ACCESS_DENIED_POLICY",
		ActorUserID:     &cs.UserID,
		ActorEmail:      cs.Email,
		ClientIP:        req.ClientIP,
		UserAgent:       req.UserAgent,
		TargetHost:      host,
		TargetPath:      req.ForwardedURI,
		HTTPMethod:      method,
		Decision:        domain.AuditDeny,
		Reason:          dec.Reason,
		MatchedPolicyID: dec.MatchedPolicyID,
		RequestID:       reqID,
		LatencyMS:       int(time.Since(start).Milliseconds()),
	})
	return VerifyResult{
		StatusCode: 403,
		Reason:     dec.Reason,
		RequestID:  reqID,
	}
}

func (s *Service) getHostBundle(ctx context.Context, host string) (domain.HostPolicyBundle, error) {
	if host == "" {
		return domain.HostPolicyBundle{AppFound: false}, nil
	}

	if cached, ok, err := s.cache.GetCachedHostBundle(ctx, host); err == nil && ok && cached != nil {
		return *cached, nil
	}

	app, err := s.primary.GetAppByHost(ctx, host)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			neg := domain.HostPolicyBundle{AppFound: false}
			_ = s.cache.SetCachedHostBundle(ctx, host, neg, minDuration(s.cfg.CachePolicyTTL, negativeBundleCacheTTL))
			return neg, nil
		}
		return domain.HostPolicyBundle{}, fmt.Errorf("%w: %v", domain.ErrUnavailable, err)
	}

	policies, err := s.primary.ListActivePoliciesForHost(ctx, host)
	if err != nil {
		return domain.HostPolicyBundle{}, fmt.Errorf("%w: %v", domain.ErrUnavailable, err)
	}

	bundle := domain.HostPolicyBundle{
		AppFound: true,
		App:      app,
		Policies: policies,
	}
	_ = s.cache.SetCachedHostBundle(ctx, host, bundle, s.cfg.CachePolicyTTL)
	return bundle, nil
}

func (s *Service) resolveSafeRedirect(ctx context.Context, rawRD string) string {
	apps, err := s.primary.ListApps(ctx)
	var allowedHosts []string
	if err == nil {
		for _, app := range apps {
			if app.IsEnabled {
				allowedHosts = append(allowedHosts, app.Host)
			}
		}
	}
	allowHTTP := s.cfg.Env == "development" && !s.cfg.CookieSecure
	safeURL, _ := ValidateRedirectURL(rawRD, s.cfg.AuthHost, allowedHosts, allowHTTP)
	return safeURL
}

func (s *Service) buildLoginRedirectURL(ctx context.Context, req VerifyRequest) string {
	return s.buildAuthPathRedirectURL(ctx, req, "/login")
}

func (s *Service) buildStepUpRedirectURL(ctx context.Context, req VerifyRequest) string {
	return s.buildAuthPathRedirectURL(ctx, req, "/mfa-step-up")
}

func (s *Service) buildAuthPathRedirectURL(ctx context.Context, req VerifyRequest, targetPath string) string {
	loginScheme := "https"
	if !s.cfg.CookieSecure && strings.EqualFold(req.ForwardedProto, "http") {
		loginScheme = "http"
	}
	baseURL := fmt.Sprintf("%s://%s%s", loginScheme, s.cfg.AuthHost, targetPath)

	host := strings.TrimSpace(req.ForwardedHost)
	if host == "" {
		return baseURL
	}
	proto := strings.ToLower(strings.TrimSpace(req.ForwardedProto))
	if proto != "http" && proto != "https" {
		proto = "https"
	}
	uri := req.ForwardedURI
	if uri == "" {
		uri = "/"
	}
	if !strings.HasPrefix(uri, "/") {
		uri = "/" + uri
	}
	candidateRD := fmt.Sprintf("%s://%s%s", proto, host, uri)
	safeRD := s.resolveSafeRedirect(ctx, candidateRD)
	if safeRD == DefaultPortalRedirect {
		return baseURL
	}
	return baseURL + "?rd=" + url.QueryEscape(safeRD)
}

func (s *Service) recordAudit(ctx context.Context, ev domain.AuditEvent) {
	if ev.ID == "" {
		ev.ID = NewULID()
	}
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = s.clock.Now()
	}
	if err := s.primary.InsertAuditEvent(ctx, ev); err != nil {
		s.logger.Warn("failed persisting audit event", "event_type", ev.EventType, "error", err)
	}
	s.logger.Info("audit_event",
		"event_id", ev.ID,
		"event_type", ev.EventType,
		"actor_email", ev.ActorEmail,
		"target_host", ev.TargetHost,
		"target_path", ev.TargetPath,
		"method", ev.HTTPMethod,
		"decision", ev.Decision,
		"reason", ev.Reason,
		"request_id", ev.RequestID,
		"latency_ms", ev.LatencyMS,
	)
}

// IsBrowserRequest distinguishes interactive browser navigation from API/XHR callers.
func IsBrowserRequest(accept, requestedWith string) bool {
	if strings.EqualFold(strings.TrimSpace(requestedWith), "XMLHttpRequest") {
		return false
	}
	return strings.Contains(strings.ToLower(accept), "text/html")
}

func normalizeRequestHost(rawHost string) string {
	h := strings.ToLower(strings.TrimSpace(rawHost))
	if h == "" {
		return ""
	}
	if parsedHost, _, err := net.SplitHostPort(h); err == nil {
		return parsedHost
	}
	return h
}

func fallbackReqID(reqID string) string {
	if strings.TrimSpace(reqID) != "" {
		return reqID
	}
	return NewULID()
}

func minDuration(a, b time.Duration) time.Duration {
	if a <= 0 {
		return b
	}
	if b <= 0 || a < b {
		return a
	}
	return b
}
