package admin

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/arifkurniawan200/asgard/internal/auth"
	"github.com/arifkurniawan200/asgard/internal/domain"
	"github.com/arifkurniawan200/asgard/internal/policy"
	"github.com/arifkurniawan200/asgard/internal/port"
)

const (
	minPasswordLength = 8
	exportURLExpiry   = 5 * time.Minute
	maxExportRows     = 10000
)

type Actor struct {
	UserID   string
	Email    string
	ClientIP string
	ReqID    string
}

type UserWithGroups struct {
	domain.User
	Groups   []string `json:"groups"`
	GroupIDs []string `json:"group_ids"`
}

type CreateUserInput struct {
	Email        string   `json:"email"`
	Username     string   `json:"username"`
	DisplayName  string   `json:"display_name"`
	Password     string   `json:"password"`
	IsActive     bool     `json:"is_active"`
	IsSuperadmin bool     `json:"is_superadmin"`
	GroupIDs     []string `json:"group_ids"`
}

type UpdateUserInput struct {
	Email        *string   `json:"email,omitempty"`
	Username     *string   `json:"username,omitempty"`
	DisplayName  *string   `json:"display_name,omitempty"`
	Password     *string   `json:"password,omitempty"`
	IsActive     *bool     `json:"is_active,omitempty"`
	IsSuperadmin *bool     `json:"is_superadmin,omitempty"`
	GroupIDs     *[]string `json:"group_ids,omitempty"`
}

type GroupInput struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

type AppInput struct {
	Slug        string   `json:"slug"`
	Name        string   `json:"name"`
	Host        string   `json:"host"`
	Description string   `json:"description"`
	Category    string   `json:"category"`
	BypassPaths []string `json:"bypass_paths"`
	IsEnabled   bool     `json:"is_enabled"`
}

type PolicyInput struct {
	Name                    string              `json:"name"`
	AppID                   *string             `json:"app_id"`
	SubjectType             domain.SubjectType  `json:"subject_type"`
	SubjectID               string              `json:"subject_id"`
	PathPattern             string              `json:"path_pattern"`
	Methods                 []string            `json:"methods"`
	Effect                  domain.PolicyEffect `json:"effect"`
	Priority                int                 `json:"priority"`
	IsEnabled               bool                `json:"is_enabled"`
	AllowedCIDRs            []string            `json:"allowed_cidrs,omitempty"`
	TimeWindow              *domain.TimeWindow  `json:"time_window,omitempty"`
	ExpiresAt               *time.Time          `json:"expires_at,omitempty"`
	RequireRecentMFASeconds int                 `json:"require_recent_mfa_seconds,omitempty"`
}

type SimulateRequest struct {
	UserID                string `json:"user_id"`
	Host                  string `json:"host"`
	Path                  string `json:"path"`
	Method                string `json:"method"`
	ClientIP              string `json:"client_ip,omitempty"`
	AtTime                string `json:"at_time,omitempty"`
	MFAVerifiedAgoSeconds *int   `json:"mfa_verified_ago_seconds,omitempty"`
}

type PortalAppEntry struct {
	domain.ProtectedApp
	RequiresStepUp bool `json:"requires_step_up"`
}

type SessionSummary struct {
	domain.Session
	UserEmail       string `json:"user_email"`
	Username        string `json:"username"`
	UserDisplayName string `json:"user_display_name"`
}

type AuditExportResult struct {
	ObjectKey   string              `json:"object_key"`
	DownloadURL string              `json:"download_url"`
	Format      domain.ExportFormat `json:"format"`
	RowCount    int                 `json:"row_count"`
	ExpiresIn   int                 `json:"expires_in_seconds"`
}

// Service orchestrates Portal self-service operations, Admin Console CRUD,
// active cache invalidation, Policy Simulation, and S3 asset/export workflows.
type Service struct {
	primary port.PrimaryStore
	cache   port.EphemeralStore
	storage port.ObjectStore
	authSvc *auth.Service
	logger  *slog.Logger
	clock   port.Clock
}

func NewService(
	primary port.PrimaryStore,
	cache port.EphemeralStore,
	storage port.ObjectStore,
	authSvc *auth.Service,
	logger *slog.Logger,
	clock port.Clock,
) *Service {
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	if clock == nil {
		clock = port.RealClock{}
	}
	return &Service{
		primary: primary,
		cache:   cache,
		storage: storage,
		authSvc: authSvc,
		logger:  logger,
		clock:   clock,
	}
}

// --- Portal Operations (Authenticated End User) ---

// ListPortalApps returns strictly the enabled ProtectedApp entries the caller is allowed
// to access under current RBAC Policy rules (zero leakage of unauthorized apps).
func (s *Service) ListPortalApps(ctx context.Context, cs *domain.CachedSession) ([]domain.ProtectedApp, error) {
	entries, err := s.ListPortalAppsWithContext(ctx, cs, "")
	if err != nil {
		return nil, err
	}
	out := make([]domain.ProtectedApp, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.ProtectedApp)
	}
	return out, nil
}

// ListPortalAppsWithContext evaluates portal visibility using the caller's client IP, current time,
// and MFA verification freshness, tagging apps that currently require MFA step-up.
func (s *Service) ListPortalAppsWithContext(ctx context.Context, cs *domain.CachedSession, clientIP string) ([]PortalAppEntry, error) {
	if cs == nil {
		return nil, domain.ErrUnauthenticated
	}
	apps, err := s.primary.ListApps(ctx)
	if err != nil {
		return nil, err
	}
	allPolicies, err := s.primary.ListPolicies(ctx)
	if err != nil {
		return nil, err
	}

	subj := policy.Subject{
		UserID:       cs.UserID,
		GroupIDs:     cs.GroupIDs,
		IsSuperadmin: cs.IsSuperadmin,
	}
	evalCtx := policy.EvalContext{
		ClientIP:      clientIP,
		Now:           s.clock.Now(),
		MFAVerifiedAt: cs.MFAVerifiedAt,
	}

	var visible []PortalAppEntry
	for _, app := range apps {
		if !app.IsEnabled {
			continue
		}
		var scoped []domain.Policy
		for _, p := range allPolicies {
			if p.IsEnabled && (p.AppID == nil || *p.AppID == app.ID) {
				scoped = append(scoped, p)
			}
		}
		bundle := domain.HostPolicyBundle{
			AppFound: true,
			App:      app,
			Policies: scoped,
		}
		if ok, requiresStepUp := canAccessAppInPortal(subj, bundle, evalCtx); ok {
			visible = append(visible, PortalAppEntry{
				ProtectedApp:   app,
				RequiresStepUp: requiresStepUp,
			})
		}
	}
	return visible, nil
}

func (s *Service) GetAppIcon(ctx context.Context, appID string) (io.ReadCloser, string, error) {
	app, err := s.primary.GetAppByID(ctx, appID)
	if err != nil {
		return nil, "", err
	}
	if strings.TrimSpace(app.IconKey) == "" {
		return nil, "", domain.ErrNotFound
	}
	if s.storage == nil {
		return nil, "", domain.ErrUnavailable
	}
	return s.storage.GetObject(ctx, app.IconKey)
}

func (s *Service) ListOwnSessions(ctx context.Context, userID string) ([]domain.Session, error) {
	return s.primary.ListActiveSessions(ctx, userID)
}

func (s *Service) RevokeOwnSession(ctx context.Context, userID, sessionID string, actor Actor) error {
	sess, err := s.primary.GetSessionByID(ctx, sessionID)
	if err != nil {
		return err
	}
	if sess.UserID != userID {
		return domain.ErrForbidden
	}
	return s.authSvc.RevokeSession(ctx, sess.ID, sess.TokenHash, actor.UserID, actor.Email, actor.ClientIP, actor.ReqID)
}

func (s *Service) ChangeOwnPassword(ctx context.Context, userID, currentPassword, newPassword string, actor Actor) error {
	if len(newPassword) < minPasswordLength {
		return fmt.Errorf("%w: new password must be at least %d characters", domain.ErrInvalidInput, minPasswordLength)
	}
	user, err := s.primary.GetUserByID(ctx, userID)
	if err != nil {
		return err
	}
	ok, err := auth.VerifyPassword(currentPassword, user.PasswordHash)
	if err != nil || !ok {
		return domain.ErrUnauthenticated
	}

	newHash, err := auth.HashPassword(newPassword)
	if err != nil {
		return err
	}
	user.PasswordHash = newHash
	user.UpdatedAt = s.clock.Now()
	if err := s.primary.UpdateUser(ctx, user); err != nil {
		return err
	}
	if err := s.authSvc.RevokeAllUserSessions(ctx, userID, actor.UserID, actor.Email, actor.ClientIP, actor.ReqID); err != nil {
		return err
	}
	s.recordAudit(ctx, domain.AuditEvent{
		EventType:  "PASSWORD_CHANGED",
		Decision:   domain.AuditInfo,
		Reason:     "self_service_password_rotation",
		TargetPath: "/api/portal/password",
		HTTPMethod: "POST",
	}, actor)
	return nil
}

// --- Admin Console Operations (Superadmin Only) ---

func (s *Service) ListUsers(ctx context.Context) ([]UserWithGroups, error) {
	users, err := s.primary.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]UserWithGroups, 0, len(users))
	for _, u := range users {
		grps, err := s.primary.ListUserGroups(ctx, u.ID)
		if err != nil {
			return nil, err
		}
		out = append(out, toUserWithGroups(u, grps))
	}
	return out, nil
}

func (s *Service) CreateUser(ctx context.Context, in CreateUserInput, actor Actor) (UserWithGroups, error) {
	email := strings.ToLower(strings.TrimSpace(in.Email))
	username := strings.ToLower(strings.TrimSpace(in.Username))
	displayName := strings.TrimSpace(in.DisplayName)
	if email == "" || !strings.Contains(email, "@") {
		return UserWithGroups{}, fmt.Errorf("%w: valid email is required", domain.ErrInvalidInput)
	}
	if username == "" {
		return UserWithGroups{}, fmt.Errorf("%w: username is required", domain.ErrInvalidInput)
	}
	if displayName == "" {
		displayName = username
	}
	if len(in.Password) < minPasswordLength {
		return UserWithGroups{}, fmt.Errorf("%w: password must be at least %d characters", domain.ErrInvalidInput, minPasswordLength)
	}

	pwHash, err := auth.HashPassword(in.Password)
	if err != nil {
		return UserWithGroups{}, err
	}
	now := s.clock.Now()
	u := domain.User{
		ID:           uuid.NewString(),
		Email:        email,
		Username:     username,
		DisplayName:  displayName,
		PasswordHash: pwHash,
		IsActive:     in.IsActive,
		IsSuperadmin: in.IsSuperadmin,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := s.primary.CreateUser(ctx, u); err != nil {
		return UserWithGroups{}, err
	}
	if len(in.GroupIDs) > 0 {
		if err := s.primary.SetUserGroups(ctx, u.ID, in.GroupIDs); err != nil {
			return UserWithGroups{}, err
		}
	}
	grps, _ := s.primary.ListUserGroups(ctx, u.ID)
	s.recordAudit(ctx, domain.AuditEvent{
		EventType: "USER_CREATED",
		Decision:  domain.AuditInfo,
		Reason:    "created_user:" + u.Email,
	}, actor)
	return toUserWithGroups(u, grps), nil
}

func (s *Service) UpdateUser(ctx context.Context, userID string, in UpdateUserInput, actor Actor) (UserWithGroups, error) {
	u, err := s.primary.GetUserByID(ctx, userID)
	if err != nil {
		return UserWithGroups{}, err
	}
	wasActive := u.IsActive
	passwordReset := false

	if in.Email != nil {
		email := strings.ToLower(strings.TrimSpace(*in.Email))
		if email == "" || !strings.Contains(email, "@") {
			return UserWithGroups{}, fmt.Errorf("%w: valid email is required", domain.ErrInvalidInput)
		}
		u.Email = email
	}
	if in.Username != nil {
		uname := strings.ToLower(strings.TrimSpace(*in.Username))
		if uname == "" {
			return UserWithGroups{}, fmt.Errorf("%w: username cannot be empty", domain.ErrInvalidInput)
		}
		u.Username = uname
	}
	if in.DisplayName != nil {
		u.DisplayName = strings.TrimSpace(*in.DisplayName)
	}
	if in.IsActive != nil {
		u.IsActive = *in.IsActive
	}
	if in.IsSuperadmin != nil {
		u.IsSuperadmin = *in.IsSuperadmin
	}
	if in.Password != nil && *in.Password != "" {
		if len(*in.Password) < minPasswordLength {
			return UserWithGroups{}, fmt.Errorf("%w: password must be at least %d characters", domain.ErrInvalidInput, minPasswordLength)
		}
		pwHash, err := auth.HashPassword(*in.Password)
		if err != nil {
			return UserWithGroups{}, err
		}
		u.PasswordHash = pwHash
		passwordReset = true
	}
	u.UpdatedAt = s.clock.Now()

	if err := s.primary.UpdateUser(ctx, u); err != nil {
		return UserWithGroups{}, err
	}
	if in.GroupIDs != nil {
		if err := s.primary.SetUserGroups(ctx, u.ID, *in.GroupIDs); err != nil {
			return UserWithGroups{}, err
		}
	}

	// Ensure instant enforcement on deactivation, password reset, or group/role change.
	if (!u.IsActive && wasActive) || passwordReset {
		_ = s.authSvc.RevokeAllUserSessions(ctx, u.ID, actor.UserID, actor.Email, actor.ClientIP, actor.ReqID)
	} else {
		_ = s.cache.DeleteCachedSessionsByUser(ctx, u.ID)
	}

	grps, _ := s.primary.ListUserGroups(ctx, u.ID)
	s.recordAudit(ctx, domain.AuditEvent{
		EventType: "USER_UPDATED",
		Decision:  domain.AuditInfo,
		Reason:    "updated_user:" + u.Email,
	}, actor)
	return toUserWithGroups(u, grps), nil
}

func (s *Service) RevokeUserSessions(ctx context.Context, targetUserID string, actor Actor) error {
	if _, err := s.primary.GetUserByID(ctx, targetUserID); err != nil {
		return err
	}
	return s.authSvc.RevokeAllUserSessions(ctx, targetUserID, actor.UserID, actor.Email, actor.ClientIP, actor.ReqID)
}

func (s *Service) ListGroups(ctx context.Context) ([]domain.Group, error) {
	return s.primary.ListGroups(ctx)
}

func (s *Service) CreateGroup(ctx context.Context, in GroupInput, actor Actor) (domain.Group, error) {
	name := strings.ToLower(strings.TrimSpace(in.Name))
	if name == "" {
		return domain.Group{}, fmt.Errorf("%w: group name is required", domain.ErrInvalidInput)
	}
	g := domain.Group{
		ID:          uuid.NewString(),
		Name:        name,
		Description: strings.TrimSpace(in.Description),
		CreatedAt:   s.clock.Now(),
	}
	if err := s.primary.CreateGroup(ctx, g); err != nil {
		return domain.Group{}, err
	}
	s.recordAudit(ctx, domain.AuditEvent{
		EventType: "GROUP_CREATED",
		Decision:  domain.AuditInfo,
		Reason:    "created_group:" + g.Name,
	}, actor)
	return g, nil
}

func (s *Service) UpdateGroup(ctx context.Context, groupID string, in GroupInput, actor Actor) (domain.Group, error) {
	name := strings.ToLower(strings.TrimSpace(in.Name))
	if name == "" {
		return domain.Group{}, fmt.Errorf("%w: group name is required", domain.ErrInvalidInput)
	}
	g := domain.Group{
		ID:          groupID,
		Name:        name,
		Description: strings.TrimSpace(in.Description),
	}
	if err := s.primary.UpdateGroup(ctx, g); err != nil {
		return domain.Group{}, err
	}
	s.recordAudit(ctx, domain.AuditEvent{
		EventType: "GROUP_UPDATED",
		Decision:  domain.AuditInfo,
		Reason:    "updated_group:" + g.Name,
	}, actor)
	return g, nil
}

func (s *Service) DeleteGroup(ctx context.Context, groupID string, actor Actor) error {
	if err := s.primary.DeleteGroup(ctx, groupID); err != nil {
		return err
	}
	_ = s.cache.InvalidateAllHostBundles(ctx)
	s.recordAudit(ctx, domain.AuditEvent{
		EventType: "GROUP_DELETED",
		Decision:  domain.AuditInfo,
		Reason:    "deleted_group:" + groupID,
	}, actor)
	return nil
}

func (s *Service) ListApps(ctx context.Context) ([]domain.ProtectedApp, error) {
	return s.primary.ListApps(ctx)
}

func (s *Service) CreateApp(ctx context.Context, in AppInput, actor Actor) (domain.ProtectedApp, error) {
	slug := strings.ToLower(strings.TrimSpace(in.Slug))
	name := strings.TrimSpace(in.Name)
	host := strings.ToLower(strings.TrimSpace(in.Host))
	if slug == "" || name == "" || host == "" {
		return domain.ProtectedApp{}, fmt.Errorf("%w: slug, name, and host are required", domain.ErrInvalidInput)
	}
	cat := strings.TrimSpace(in.Category)
	if cat == "" {
		cat = "General"
	}
	now := s.clock.Now()
	app := domain.ProtectedApp{
		ID:          uuid.NewString(),
		Slug:        slug,
		Name:        name,
		Host:        host,
		Description: strings.TrimSpace(in.Description),
		Category:    cat,
		BypassPaths: cleanStringSlice(in.BypassPaths),
		IsEnabled:   in.IsEnabled,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := s.primary.CreateApp(ctx, app); err != nil {
		return domain.ProtectedApp{}, err
	}
	_ = s.cache.InvalidateHostBundle(ctx, app.Host)
	s.recordAudit(ctx, domain.AuditEvent{
		EventType:  "APP_CREATED",
		TargetHost: app.Host,
		Decision:   domain.AuditInfo,
		Reason:     "created_app:" + app.Slug,
	}, actor)
	return app, nil
}

func (s *Service) UpdateApp(ctx context.Context, appID string, in AppInput, actor Actor) (domain.ProtectedApp, error) {
	existing, err := s.primary.GetAppByID(ctx, appID)
	if err != nil {
		return domain.ProtectedApp{}, err
	}
	slug := strings.ToLower(strings.TrimSpace(in.Slug))
	name := strings.TrimSpace(in.Name)
	host := strings.ToLower(strings.TrimSpace(in.Host))
	if slug == "" || name == "" || host == "" {
		return domain.ProtectedApp{}, fmt.Errorf("%w: slug, name, and host are required", domain.ErrInvalidInput)
	}
	cat := strings.TrimSpace(in.Category)
	if cat == "" {
		cat = "General"
	}

	oldHost := existing.Host
	existing.Slug = slug
	existing.Name = name
	existing.Host = host
	existing.Description = strings.TrimSpace(in.Description)
	existing.Category = cat
	existing.BypassPaths = cleanStringSlice(in.BypassPaths)
	existing.IsEnabled = in.IsEnabled
	existing.UpdatedAt = s.clock.Now()

	if err := s.primary.UpdateApp(ctx, existing); err != nil {
		return domain.ProtectedApp{}, err
	}
	_ = s.cache.InvalidateHostBundle(ctx, oldHost)
	_ = s.cache.InvalidateHostBundle(ctx, existing.Host)
	s.recordAudit(ctx, domain.AuditEvent{
		EventType:  "APP_UPDATED",
		TargetHost: existing.Host,
		Decision:   domain.AuditInfo,
		Reason:     "updated_app:" + existing.Slug,
	}, actor)
	return existing, nil
}

func (s *Service) DeleteApp(ctx context.Context, appID string, actor Actor) error {
	app, err := s.primary.GetAppByID(ctx, appID)
	if err != nil {
		return err
	}
	if err := s.primary.DeleteApp(ctx, appID); err != nil {
		return err
	}
	if app.IconKey != "" && s.storage != nil {
		_ = s.storage.DeleteObject(ctx, app.IconKey)
	}
	_ = s.cache.InvalidateAllHostBundles(ctx)
	s.recordAudit(ctx, domain.AuditEvent{
		EventType:  "APP_DELETED",
		TargetHost: app.Host,
		Decision:   domain.AuditInfo,
		Reason:     "deleted_app:" + app.Slug,
	}, actor)
	return nil
}

func (s *Service) UploadAppIcon(ctx context.Context, appID string, raw []byte, actor Actor) (domain.ProtectedApp, error) {
	if s.storage == nil {
		return domain.ProtectedApp{}, domain.ErrUnavailable
	}
	contentType, ext, err := ValidateAndDetectIcon(raw)
	if err != nil {
		return domain.ProtectedApp{}, err
	}
	app, err := s.primary.GetAppByID(ctx, appID)
	if err != nil {
		return domain.ProtectedApp{}, err
	}

	oldKey := app.IconKey
	newKey := fmt.Sprintf("icons/%s/%s.%s", app.ID, uuid.NewString(), ext)
	if err := s.storage.PutObject(ctx, newKey, contentType, bytes.NewReader(raw), int64(len(raw))); err != nil {
		return domain.ProtectedApp{}, fmt.Errorf("%w: upload icon to object store: %v", domain.ErrUnavailable, err)
	}

	app.IconKey = newKey
	app.UpdatedAt = s.clock.Now()
	if err := s.primary.UpdateApp(ctx, app); err != nil {
		_ = s.storage.DeleteObject(ctx, newKey)
		return domain.ProtectedApp{}, err
	}

	if oldKey != "" && oldKey != newKey {
		_ = s.storage.DeleteObject(ctx, oldKey)
	}
	_ = s.cache.InvalidateHostBundle(ctx, app.Host)
	s.recordAudit(ctx, domain.AuditEvent{
		EventType:  "APP_ICON_UPDATED",
		TargetHost: app.Host,
		Decision:   domain.AuditInfo,
		Reason:     "uploaded_icon:" + newKey,
	}, actor)
	return app, nil
}

func (s *Service) DeleteAppIcon(ctx context.Context, appID string, actor Actor) (domain.ProtectedApp, error) {
	app, err := s.primary.GetAppByID(ctx, appID)
	if err != nil {
		return domain.ProtectedApp{}, err
	}
	oldKey := app.IconKey
	if oldKey == "" {
		return app, nil
	}
	app.IconKey = ""
	app.UpdatedAt = s.clock.Now()
	if err := s.primary.UpdateApp(ctx, app); err != nil {
		return domain.ProtectedApp{}, err
	}
	if s.storage != nil {
		_ = s.storage.DeleteObject(ctx, oldKey)
	}
	_ = s.cache.InvalidateHostBundle(ctx, app.Host)
	s.recordAudit(ctx, domain.AuditEvent{
		EventType:  "APP_ICON_DELETED",
		TargetHost: app.Host,
		Decision:   domain.AuditInfo,
		Reason:     "deleted_icon:" + oldKey,
	}, actor)
	return app, nil
}

func (s *Service) ListPolicies(ctx context.Context) ([]domain.Policy, error) {
	return s.primary.ListPolicies(ctx)
}

func (s *Service) CreatePolicy(ctx context.Context, in PolicyInput, actor Actor) (domain.Policy, error) {
	p, err := validatePolicyInput("", in, s.clock.Now(), true)
	if err != nil {
		return domain.Policy{}, err
	}
	if err := s.primary.CreatePolicy(ctx, p); err != nil {
		return domain.Policy{}, err
	}
	_ = s.cache.InvalidateAllHostBundles(ctx)
	s.recordAudit(ctx, domain.AuditEvent{
		EventType: "POLICY_UPDATED",
		Decision:  domain.AuditInfo,
		Reason:    "created_policy:" + p.Name,
	}, actor)
	return p, nil
}

func (s *Service) UpdatePolicy(ctx context.Context, policyID string, in PolicyInput, actor Actor) (domain.Policy, error) {
	p, err := validatePolicyInput(policyID, in, s.clock.Now(), false)
	if err != nil {
		return domain.Policy{}, err
	}
	if err := s.primary.UpdatePolicy(ctx, p); err != nil {
		return domain.Policy{}, err
	}
	_ = s.cache.InvalidateAllHostBundles(ctx)
	s.recordAudit(ctx, domain.AuditEvent{
		EventType: "POLICY_UPDATED",
		Decision:  domain.AuditInfo,
		Reason:    "updated_policy:" + p.Name,
	}, actor)
	return p, nil
}

func (s *Service) DeletePolicy(ctx context.Context, policyID string, actor Actor) error {
	if err := s.primary.DeletePolicy(ctx, policyID); err != nil {
		return err
	}
	_ = s.cache.InvalidateAllHostBundles(ctx)
	s.recordAudit(ctx, domain.AuditEvent{
		EventType: "POLICY_UPDATED",
		Decision:  domain.AuditInfo,
		Reason:    "deleted_policy:" + policyID,
	}, actor)
	return nil
}

func (s *Service) SimulatePolicy(ctx context.Context, req SimulateRequest) (domain.SimulationResult, error) {
	if strings.TrimSpace(req.UserID) == "" || strings.TrimSpace(req.Host) == "" {
		return domain.SimulationResult{}, fmt.Errorf("%w: user_id and host are required", domain.ErrInvalidInput)
	}
	user, err := s.primary.GetUserByID(ctx, req.UserID)
	if err != nil {
		return domain.SimulationResult{}, err
	}
	groups, err := s.primary.ListUserGroups(ctx, user.ID)
	if err != nil {
		return domain.SimulationResult{}, err
	}
	groupIDs := make([]string, 0, len(groups))
	for _, g := range groups {
		groupIDs = append(groupIDs, g.ID)
	}

	normHost := strings.ToLower(strings.TrimSpace(req.Host))
	var bundle domain.HostPolicyBundle
	app, err := s.primary.GetAppByHost(ctx, normHost)
	if err != nil {
		if !errors.Is(err, domain.ErrNotFound) {
			return domain.SimulationResult{}, err
		}
		bundle = domain.HostPolicyBundle{
			AppFound: false,
			App:      domain.ProtectedApp{Host: normHost},
		}
	} else {
		policies, err := s.primary.ListActivePoliciesForHost(ctx, normHost)
		if err != nil {
			return domain.SimulationResult{}, err
		}
		bundle = domain.HostPolicyBundle{
			AppFound: true,
			App:      app,
			Policies: policies,
		}
	}

	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = "GET"
	}
	path := strings.TrimSpace(req.Path)
	if path == "" {
		path = "/"
	}

	evalTime := s.clock.Now()
	if rawAt := strings.TrimSpace(req.AtTime); rawAt != "" {
		parsedAt, err := time.Parse(time.RFC3339, rawAt)
		if err != nil {
			return domain.SimulationResult{}, fmt.Errorf("%w: at_time must be RFC3339 timestamp", domain.ErrInvalidInput)
		}
		evalTime = parsedAt.UTC()
	}

	var mfaVerifiedAt *time.Time
	if req.MFAVerifiedAgoSeconds != nil && *req.MFAVerifiedAgoSeconds >= 0 {
		t := evalTime.Add(-time.Duration(*req.MFAVerifiedAgoSeconds) * time.Second)
		mfaVerifiedAt = &t
	}

	return policy.SimulateWithContext(policy.Subject{
		UserID:       user.ID,
		GroupIDs:     groupIDs,
		IsSuperadmin: user.IsSuperadmin,
	}, bundle, path, method, policy.EvalContext{
		ClientIP:      strings.TrimSpace(req.ClientIP),
		Now:           evalTime,
		MFAVerifiedAt: mfaVerifiedAt,
	}), nil
}

func (s *Service) ListAllActiveSessions(ctx context.Context) ([]SessionSummary, error) {
	sessions, err := s.primary.ListActiveSessions(ctx, "")
	if err != nil {
		return nil, err
	}
	users, err := s.primary.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	userMap := make(map[string]domain.User, len(users))
	for _, u := range users {
		userMap[u.ID] = u
	}

	out := make([]SessionSummary, 0, len(sessions))
	for _, sess := range sessions {
		u := userMap[sess.UserID]
		out = append(out, SessionSummary{
			Session:         sess,
			UserEmail:       u.Email,
			Username:        u.Username,
			UserDisplayName: u.DisplayName,
		})
	}
	return out, nil
}

func (s *Service) RevokeSessionByID(ctx context.Context, sessionID string, actor Actor) error {
	sess, err := s.primary.GetSessionByID(ctx, sessionID)
	if err != nil {
		return err
	}
	return s.authSvc.RevokeSession(ctx, sess.ID, sess.TokenHash, actor.UserID, actor.Email, actor.ClientIP, actor.ReqID)
}

func (s *Service) QueryAuditLogs(ctx context.Context, filter domain.AuditFilter) ([]domain.AuditEvent, error) {
	return s.primary.QueryAuditEvents(ctx, filter)
}

func (s *Service) ExportAuditLogs(ctx context.Context, filter domain.AuditFilter, format domain.ExportFormat, actor Actor) (AuditExportResult, error) {
	if s.storage == nil {
		return AuditExportResult{}, domain.ErrUnavailable
	}
	filter.Offset = 0
	if filter.Limit <= 0 || filter.Limit > maxExportRows {
		filter.Limit = maxExportRows
	}
	events, err := s.primary.QueryAuditEvents(ctx, filter)
	if err != nil {
		return AuditExportResult{}, err
	}

	raw, contentType, ext, err := EncodeAuditEvents(events, format)
	if err != nil {
		return AuditExportResult{}, err
	}

	now := s.clock.Now().UTC()
	key := fmt.Sprintf("exports/audit/%04d/%02d/%s.%s", now.Year(), now.Month(), auth.NewULID(), ext)
	if err := s.storage.PutObject(ctx, key, contentType, bytes.NewReader(raw), int64(len(raw))); err != nil {
		return AuditExportResult{}, fmt.Errorf("%w: upload audit export: %v", domain.ErrUnavailable, err)
	}

	presigned, err := s.storage.PresignGet(ctx, key, exportURLExpiry)
	if err != nil {
		return AuditExportResult{}, fmt.Errorf("%w: presign audit export: %v", domain.ErrUnavailable, err)
	}

	s.recordAudit(ctx, domain.AuditEvent{
		EventType: "AUDIT_EXPORTED",
		Decision:  domain.AuditInfo,
		Reason:    fmt.Sprintf("exported_%s_rows:%d", ext, len(events)),
	}, actor)

	return AuditExportResult{
		ObjectKey:   key,
		DownloadURL: presigned,
		Format:      format,
		RowCount:    len(events),
		ExpiresIn:   int(exportURLExpiry.Seconds()),
	}, nil
}

// --- Helpers ---

func canAccessAppInPortal(subj policy.Subject, bundle domain.HostPolicyBundle, evalCtx policy.EvalContext) (allowed bool, requiresStepUp bool) {
	decRoot := policy.EvaluateWithContext(subj, bundle, "/", "GET", evalCtx)
	if decRoot.Outcome == domain.DecisionAllow {
		return true, false
	}
	sawStepUp := decRoot.Outcome == domain.DecisionStepUpRequired

	for _, p := range bundle.Policies {
		if !p.IsEnabled || p.Effect != domain.EffectAllow {
			continue
		}
		if p.SubjectType == domain.SubjectUser && p.SubjectID != subj.UserID {
			continue
		}
		if p.SubjectType == domain.SubjectGroup && !slices.Contains(subj.GroupIDs, p.SubjectID) {
			continue
		}
		probePath := samplePathForPattern(p.PathPattern)
		probeMethod := "GET"
		if len(p.Methods) > 0 && p.Methods[0] != "*" {
			probeMethod = p.Methods[0]
		}
		dec := policy.EvaluateWithContext(subj, bundle, probePath, probeMethod, evalCtx)
		if dec.Outcome == domain.DecisionAllow {
			return true, false
		}
		if dec.Outcome == domain.DecisionStepUpRequired {
			sawStepUp = true
		}
	}
	if sawStepUp {
		return true, true
	}
	return false, false
}

func samplePathForPattern(pat string) string {
	p := strings.TrimSpace(pat)
	p = strings.ReplaceAll(p, "/**", "")
	p = strings.ReplaceAll(p, "/*", "/item")
	if p == "" || !strings.HasPrefix(p, "/") {
		return "/"
	}
	return p
}

func validatePolicyInput(existingID string, in PolicyInput, now time.Time, isCreate bool) (domain.Policy, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return domain.Policy{}, fmt.Errorf("%w: policy name is required", domain.ErrInvalidInput)
	}
	if in.SubjectType != domain.SubjectGroup && in.SubjectType != domain.SubjectUser {
		return domain.Policy{}, fmt.Errorf("%w: subject_type must be group or user", domain.ErrInvalidInput)
	}
	if strings.TrimSpace(in.SubjectID) == "" {
		return domain.Policy{}, fmt.Errorf("%w: subject_id is required", domain.ErrInvalidInput)
	}
	if in.Effect != domain.EffectAllow && in.Effect != domain.EffectDeny {
		return domain.Policy{}, fmt.Errorf("%w: effect must be allow or deny", domain.ErrInvalidInput)
	}
	pathPat := strings.TrimSpace(in.PathPattern)
	if pathPat == "" {
		pathPat = "/**"
	}
	methods := cleanUpperSlice(in.Methods)
	if len(methods) == 0 {
		methods = []string{"*"}
	}
	priority := in.Priority
	if priority == 0 {
		priority = 100
	}
	if in.RequireRecentMFASeconds < 0 {
		return domain.Policy{}, fmt.Errorf("%w: require_recent_mfa_seconds cannot be negative", domain.ErrInvalidInput)
	}
	cidrs := cleanStringSlice(in.AllowedCIDRs)
	if err := policy.ValidateCIDRs(cidrs); err != nil {
		return domain.Policy{}, fmt.Errorf("%w: %v", domain.ErrInvalidInput, err)
	}
	var twCopy *domain.TimeWindow
	if in.TimeWindow != nil {
		tw := *in.TimeWindow
		tw.Days = cleanStringSlice(tw.Days)
		tw.Start = strings.TrimSpace(tw.Start)
		tw.End = strings.TrimSpace(tw.End)
		tw.Timezone = strings.TrimSpace(tw.Timezone)
		if tw.Timezone == "" {
			tw.Timezone = "UTC"
		}
		if err := policy.ValidateTimeWindow(&tw); err != nil {
			return domain.Policy{}, fmt.Errorf("%w: %v", domain.ErrInvalidInput, err)
		}
		twCopy = &tw
	}
	var expCopy *time.Time
	if in.ExpiresAt != nil && !in.ExpiresAt.IsZero() {
		t := in.ExpiresAt.UTC()
		expCopy = &t
	}

	id := existingID
	if isCreate {
		id = uuid.NewString()
	}
	var appID *string
	if in.AppID != nil && strings.TrimSpace(*in.AppID) != "" {
		trimmed := strings.TrimSpace(*in.AppID)
		appID = &trimmed
	}
	return domain.Policy{
		ID:                      id,
		Name:                    name,
		AppID:                   appID,
		SubjectType:             in.SubjectType,
		SubjectID:               strings.TrimSpace(in.SubjectID),
		PathPattern:             pathPat,
		Methods:                 methods,
		Effect:                  in.Effect,
		Priority:                priority,
		IsEnabled:               in.IsEnabled,
		AllowedCIDRs:            cidrs,
		TimeWindow:              twCopy,
		ExpiresAt:               expCopy,
		RequireRecentMFASeconds: in.RequireRecentMFASeconds,
		CreatedAt:               now,
		UpdatedAt:               now,
	}, nil
}

func toUserWithGroups(u domain.User, grps []domain.Group) UserWithGroups {
	names := make([]string, 0, len(grps))
	ids := make([]string, 0, len(grps))
	for _, g := range grps {
		names = append(names, g.Name)
		ids = append(ids, g.ID)
	}
	return UserWithGroups{
		User:     u,
		Groups:   names,
		GroupIDs: ids,
	}
}

func cleanStringSlice(in []string) []string {
	out := make([]string, 0, len(in))
	for _, item := range in {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func cleanUpperSlice(in []string) []string {
	out := make([]string, 0, len(in))
	for _, item := range in {
		if trimmed := strings.ToUpper(strings.TrimSpace(item)); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func (s *Service) recordAudit(ctx context.Context, ev domain.AuditEvent, actor Actor) {
	ev.ID = auth.NewULID()
	if actor.UserID != "" {
		uid := actor.UserID
		ev.ActorUserID = &uid
	}
	ev.ActorEmail = actor.Email
	ev.ClientIP = actor.ClientIP
	ev.RequestID = actor.ReqID
	if ev.RequestID == "" {
		ev.RequestID = auth.NewULID()
	}
	ev.CreatedAt = s.clock.Now()

	if err := s.primary.InsertAuditEvent(ctx, ev); err != nil {
		s.logger.Warn("failed persisting admin audit event", "event_type", ev.EventType, "error", err)
	}
}
