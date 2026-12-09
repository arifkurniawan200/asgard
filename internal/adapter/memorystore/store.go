package memorystore

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/arifkurniawan200/asgard/internal/domain"
	"github.com/arifkurniawan200/asgard/internal/port"
)

var _ port.PrimaryStore = (*Store)(nil)

// Store is an in-memory PrimaryStore adapter for deterministic module & HTTP tests.
type Store struct {
	mu             sync.RWMutex
	users          map[string]domain.User
	groups         map[string]domain.Group
	userGroups     map[string]map[string]struct{}
	apps           map[string]domain.ProtectedApp
	policies       map[string]domain.Policy
	sessions       map[string]domain.Session
	recoveryCodes  map[string][]domain.RecoveryCode
	oidcProviders  map[string]domain.OIDCProvider
	oidcIdentities map[string]domain.OIDCIdentity
	serviceTokens  map[string]domain.ServiceToken
	audits         []domain.AuditEvent

	ForceErr error
}

func New() *Store {
	return &Store{
		users:          make(map[string]domain.User),
		groups:         make(map[string]domain.Group),
		userGroups:     make(map[string]map[string]struct{}),
		apps:           make(map[string]domain.ProtectedApp),
		policies:       make(map[string]domain.Policy),
		sessions:       make(map[string]domain.Session),
		recoveryCodes:  make(map[string][]domain.RecoveryCode),
		oidcProviders:  make(map[string]domain.OIDCProvider),
		oidcIdentities: make(map[string]domain.OIDCIdentity),
		serviceTokens:  make(map[string]domain.ServiceToken),
	}
}

func (s *Store) Ping(context.Context) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ForceErr
}

func (s *Store) Close() {}

func (s *Store) GetUserByID(_ context.Context, id string) (domain.User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ForceErr != nil {
		return domain.User{}, s.ForceErr
	}
	u, ok := s.users[id]
	if !ok {
		return domain.User{}, domain.ErrNotFound
	}
	return u, nil
}

func (s *Store) GetUserByEmailOrUsername(_ context.Context, identifier string) (domain.User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ForceErr != nil {
		return domain.User{}, s.ForceErr
	}
	norm := strings.ToLower(strings.TrimSpace(identifier))
	for _, u := range s.users {
		if strings.EqualFold(u.Email, norm) || strings.EqualFold(u.Username, norm) {
			return u, nil
		}
	}
	return domain.User{}, domain.ErrNotFound
}

func (s *Store) ListUsers(context.Context) ([]domain.User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ForceErr != nil {
		return nil, s.ForceErr
	}
	out := make([]domain.User, 0, len(s.users))
	for _, u := range s.users {
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (s *Store) CreateUser(_ context.Context, u domain.User) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ForceErr != nil {
		return s.ForceErr
	}
	u.Email = strings.ToLower(strings.TrimSpace(u.Email))
	u.Username = strings.ToLower(strings.TrimSpace(u.Username))
	for _, existing := range s.users {
		if existing.ID == u.ID || existing.Email == u.Email || existing.Username == u.Username {
			return domain.ErrConflict
		}
	}
	s.users[u.ID] = u
	return nil
}

func (s *Store) UpdateUser(_ context.Context, u domain.User) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ForceErr != nil {
		return s.ForceErr
	}
	if _, ok := s.users[u.ID]; !ok {
		return domain.ErrNotFound
	}
	u.Email = strings.ToLower(strings.TrimSpace(u.Email))
	u.Username = strings.ToLower(strings.TrimSpace(u.Username))
	for _, existing := range s.users {
		if existing.ID != u.ID && (existing.Email == u.Email || existing.Username == u.Username) {
			return domain.ErrConflict
		}
	}
	s.users[u.ID] = u
	return nil
}

func (s *Store) SetUserGroups(_ context.Context, userID string, groupIDs []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ForceErr != nil {
		return s.ForceErr
	}
	set := make(map[string]struct{}, len(groupIDs))
	for _, gid := range groupIDs {
		if _, ok := s.groups[gid]; !ok {
			return domain.ErrInvalidInput
		}
		set[gid] = struct{}{}
	}
	s.userGroups[userID] = set
	return nil
}

func (s *Store) ListUserGroups(_ context.Context, userID string) ([]domain.Group, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ForceErr != nil {
		return nil, s.ForceErr
	}
	set := s.userGroups[userID]
	out := make([]domain.Group, 0, len(set))
	for gid := range set {
		if g, ok := s.groups[gid]; ok {
			out = append(out, g)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (s *Store) ListGroups(context.Context) ([]domain.Group, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ForceErr != nil {
		return nil, s.ForceErr
	}
	out := make([]domain.Group, 0, len(s.groups))
	for _, g := range s.groups {
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (s *Store) CreateGroup(_ context.Context, g domain.Group) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ForceErr != nil {
		return s.ForceErr
	}
	g.Name = strings.ToLower(strings.TrimSpace(g.Name))
	for _, existing := range s.groups {
		if existing.ID == g.ID || existing.Name == g.Name {
			return domain.ErrConflict
		}
	}
	s.groups[g.ID] = g
	return nil
}

func (s *Store) UpdateGroup(_ context.Context, g domain.Group) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ForceErr != nil {
		return s.ForceErr
	}
	if _, ok := s.groups[g.ID]; !ok {
		return domain.ErrNotFound
	}
	g.Name = strings.ToLower(strings.TrimSpace(g.Name))
	for _, existing := range s.groups {
		if existing.ID != g.ID && existing.Name == g.Name {
			return domain.ErrConflict
		}
	}
	s.groups[g.ID] = g
	return nil
}

func (s *Store) DeleteGroup(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ForceErr != nil {
		return s.ForceErr
	}
	if _, ok := s.groups[id]; !ok {
		return domain.ErrNotFound
	}
	delete(s.groups, id)
	for _, set := range s.userGroups {
		delete(set, id)
	}
	return nil
}

func (s *Store) GetAppByHost(_ context.Context, host string) (domain.ProtectedApp, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ForceErr != nil {
		return domain.ProtectedApp{}, s.ForceErr
	}
	norm := strings.ToLower(strings.TrimSpace(host))
	for _, app := range s.apps {
		if app.Host == norm {
			return cloneApp(app), nil
		}
	}
	return domain.ProtectedApp{}, domain.ErrNotFound
}

func (s *Store) GetAppByID(_ context.Context, id string) (domain.ProtectedApp, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ForceErr != nil {
		return domain.ProtectedApp{}, s.ForceErr
	}
	app, ok := s.apps[id]
	if !ok {
		return domain.ProtectedApp{}, domain.ErrNotFound
	}
	return cloneApp(app), nil
}

func (s *Store) ListApps(context.Context) ([]domain.ProtectedApp, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ForceErr != nil {
		return nil, s.ForceErr
	}
	out := make([]domain.ProtectedApp, 0, len(s.apps))
	for _, app := range s.apps {
		out = append(out, cloneApp(app))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (s *Store) CreateApp(_ context.Context, app domain.ProtectedApp) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ForceErr != nil {
		return s.ForceErr
	}
	app.Slug = strings.ToLower(strings.TrimSpace(app.Slug))
	app.Host = strings.ToLower(strings.TrimSpace(app.Host))
	for _, existing := range s.apps {
		if existing.ID == app.ID || existing.Slug == app.Slug || existing.Host == app.Host {
			return domain.ErrConflict
		}
	}
	s.apps[app.ID] = cloneApp(app)
	return nil
}

func (s *Store) UpdateApp(_ context.Context, app domain.ProtectedApp) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ForceErr != nil {
		return s.ForceErr
	}
	if _, ok := s.apps[app.ID]; !ok {
		return domain.ErrNotFound
	}
	app.Slug = strings.ToLower(strings.TrimSpace(app.Slug))
	app.Host = strings.ToLower(strings.TrimSpace(app.Host))
	for _, existing := range s.apps {
		if existing.ID != app.ID && (existing.Slug == app.Slug || existing.Host == app.Host) {
			return domain.ErrConflict
		}
	}
	s.apps[app.ID] = cloneApp(app)
	return nil
}

func (s *Store) DeleteApp(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ForceErr != nil {
		return s.ForceErr
	}
	if _, ok := s.apps[id]; !ok {
		return domain.ErrNotFound
	}
	delete(s.apps, id)
	for pid, p := range s.policies {
		if p.AppID != nil && *p.AppID == id {
			delete(s.policies, pid)
		}
	}
	return nil
}

func (s *Store) ListPolicies(context.Context) ([]domain.Policy, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ForceErr != nil {
		return nil, s.ForceErr
	}
	out := make([]domain.Policy, 0, len(s.policies))
	for _, p := range s.policies {
		out = append(out, clonePolicy(p))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Priority == out[j].Priority {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].Priority < out[j].Priority
	})
	return out, nil
}

func (s *Store) ListActivePoliciesForHost(_ context.Context, host string) ([]domain.Policy, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ForceErr != nil {
		return nil, s.ForceErr
	}
	norm := strings.ToLower(strings.TrimSpace(host))
	var hostAppID string
	for _, app := range s.apps {
		if app.Host == norm {
			hostAppID = app.ID
			break
		}
	}
	var out []domain.Policy
	for _, p := range s.policies {
		if !p.IsEnabled {
			continue
		}
		if p.AppID == nil || (hostAppID != "" && *p.AppID == hostAppID) {
			out = append(out, clonePolicy(p))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Priority == out[j].Priority {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].Priority < out[j].Priority
	})
	return out, nil
}

func (s *Store) CreatePolicy(_ context.Context, p domain.Policy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ForceErr != nil {
		return s.ForceErr
	}
	if _, ok := s.policies[p.ID]; ok {
		return domain.ErrConflict
	}
	s.policies[p.ID] = clonePolicy(p)
	return nil
}

func (s *Store) UpdatePolicy(_ context.Context, p domain.Policy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ForceErr != nil {
		return s.ForceErr
	}
	if _, ok := s.policies[p.ID]; !ok {
		return domain.ErrNotFound
	}
	s.policies[p.ID] = clonePolicy(p)
	return nil
}

func (s *Store) DeletePolicy(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ForceErr != nil {
		return s.ForceErr
	}
	if _, ok := s.policies[id]; !ok {
		return domain.ErrNotFound
	}
	delete(s.policies, id)
	return nil
}

func (s *Store) CreateSession(_ context.Context, sess domain.Session) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ForceErr != nil {
		return s.ForceErr
	}
	s.sessions[sess.ID] = sess
	return nil
}

func (s *Store) GetSessionByTokenHash(_ context.Context, tokenHash string) (domain.SessionWithUser, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ForceErr != nil {
		return domain.SessionWithUser{}, s.ForceErr
	}
	for _, sess := range s.sessions {
		if sess.TokenHash == tokenHash {
			u, ok := s.users[sess.UserID]
			if !ok {
				return domain.SessionWithUser{}, domain.ErrNotFound
			}
			var groups, groupIDs []string
			for gid := range s.userGroups[u.ID] {
				if g, ok := s.groups[gid]; ok {
					groups = append(groups, g.Name)
					groupIDs = append(groupIDs, g.ID)
				}
			}
			sort.Strings(groups)
			return domain.SessionWithUser{
				Session:  sess,
				User:     u,
				Groups:   groups,
				GroupIDs: groupIDs,
			}, nil
		}
	}
	return domain.SessionWithUser{}, domain.ErrNotFound
}

func (s *Store) GetSessionByID(_ context.Context, sessionID string) (domain.Session, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ForceErr != nil {
		return domain.Session{}, s.ForceErr
	}
	sess, ok := s.sessions[sessionID]
	if !ok {
		return domain.Session{}, domain.ErrNotFound
	}
	return sess, nil
}

func (s *Store) ListActiveSessions(_ context.Context, userID string) ([]domain.Session, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ForceErr != nil {
		return nil, s.ForceErr
	}
	now := time.Now().UTC()
	var out []domain.Session
	for _, sess := range s.sessions {
		if sess.RevokedAt != nil || !sess.ExpiresAt.After(now) {
			continue
		}
		if userID != "" && sess.UserID != userID {
			continue
		}
		out = append(out, sess)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (s *Store) RevokeSession(_ context.Context, sessionID string, revokedAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ForceErr != nil {
		return s.ForceErr
	}
	sess, ok := s.sessions[sessionID]
	if !ok {
		return domain.ErrNotFound
	}
	if sess.RevokedAt == nil {
		t := revokedAt
		sess.RevokedAt = &t
		s.sessions[sessionID] = sess
	}
	return nil
}

func (s *Store) RevokeAllUserSessions(_ context.Context, userID string, revokedAt time.Time) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ForceErr != nil {
		return nil, s.ForceErr
	}
	var hashes []string
	for id, sess := range s.sessions {
		if sess.UserID == userID && sess.RevokedAt == nil {
			t := revokedAt
			sess.RevokedAt = &t
			s.sessions[id] = sess
			hashes = append(hashes, sess.TokenHash)
		}
	}
	return hashes, nil
}

func (s *Store) InsertAuditEvent(_ context.Context, ev domain.AuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ForceErr != nil {
		return s.ForceErr
	}
	s.audits = append(s.audits, ev)
	return nil
}

func (s *Store) QueryAuditEvents(_ context.Context, filter domain.AuditFilter) ([]domain.AuditEvent, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ForceErr != nil {
		return nil, s.ForceErr
	}
	var filtered []domain.AuditEvent
	for i := len(s.audits) - 1; i >= 0; i-- {
		ev := s.audits[i]
		if filter.ActorUserID != nil && *filter.ActorUserID != "" {
			if ev.ActorUserID == nil || *ev.ActorUserID != *filter.ActorUserID {
				continue
			}
		}
		if filter.TargetHost != "" && !strings.EqualFold(ev.TargetHost, filter.TargetHost) {
			continue
		}
		if filter.Decision != nil && ev.Decision != *filter.Decision {
			continue
		}
		if filter.EventType != "" && ev.EventType != filter.EventType {
			continue
		}
		if filter.From != nil && ev.CreatedAt.Before(*filter.From) {
			continue
		}
		if filter.To != nil && ev.CreatedAt.After(*filter.To) {
			continue
		}
		filtered = append(filtered, ev)
	}
	if filter.Offset > 0 {
		if filter.Offset >= len(filtered) {
			return nil, nil
		}
		filtered = filtered[filter.Offset:]
	}
	if filter.Limit > 0 && len(filtered) > filter.Limit {
		filtered = filtered[:filter.Limit]
	}
	return filtered, nil
}

func cloneApp(in domain.ProtectedApp) domain.ProtectedApp {
	cp := in
	if in.BypassPaths != nil {
		cp.BypassPaths = append([]string(nil), in.BypassPaths...)
	}
	return cp
}

func clonePolicy(in domain.Policy) domain.Policy {
	cp := in
	if in.Methods != nil {
		cp.Methods = append([]string(nil), in.Methods...)
	}
	if in.AllowedCIDRs != nil {
		cp.AllowedCIDRs = append([]string(nil), in.AllowedCIDRs...)
	}
	if in.TimeWindow != nil {
		tw := *in.TimeWindow
		if in.TimeWindow.Days != nil {
			tw.Days = append([]string(nil), in.TimeWindow.Days...)
		}
		cp.TimeWindow = &tw
	}
	if in.ExpiresAt != nil {
		t := *in.ExpiresAt
		cp.ExpiresAt = &t
	}
	return cp
}
