package memory

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/arifkurniawan200/asgard/internal/domain"
	"github.com/arifkurniawan200/asgard/internal/port"
)

var _ port.EphemeralStore = (*Store)(nil)

type sessionEntry struct {
	data      domain.CachedSession
	expiresAt time.Time
}

type bundleEntry struct {
	data      domain.HostPolicyBundle
	expiresAt time.Time
}

type rateEntry struct {
	count   int
	resetAt time.Time
}

type kvEntry struct {
	data      []byte
	expiresAt time.Time
}

// Store is an in-memory EphemeralStore adapter for fast deterministic tests.
type Store struct {
	mu       sync.Mutex
	sessions map[string]sessionEntry
	bundles  map[string]bundleEntry
	rates    map[string]rateEntry
	kvs      map[string]kvEntry
	nowFunc  func() time.Time
}

func New() *Store {
	return &Store{
		sessions: make(map[string]sessionEntry),
		bundles:  make(map[string]bundleEntry),
		rates:    make(map[string]rateEntry),
		kvs:      make(map[string]kvEntry),
		nowFunc:  func() time.Time { return time.Now().UTC() },
	}
}

func (s *Store) Ping(context.Context) error { return nil }
func (s *Store) Close() error              { return nil }

func (s *Store) GetCachedSession(_ context.Context, tokenHash string) (*domain.CachedSession, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.sessions[tokenHash]
	if !ok {
		return nil, false, nil
	}
	if !s.nowFunc().Before(entry.expiresAt) {
		delete(s.sessions, tokenHash)
		return nil, false, nil
	}
	cp := cloneSession(entry.data)
	return &cp, true, nil
}

func (s *Store) SetCachedSession(_ context.Context, tokenHash string, cs domain.CachedSession, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if ttl <= 0 {
		delete(s.sessions, tokenHash)
		return nil
	}
	s.sessions[tokenHash] = sessionEntry{
		data:      cloneSession(cs),
		expiresAt: s.nowFunc().Add(ttl),
	}
	return nil
}

func (s *Store) DeleteCachedSession(_ context.Context, tokenHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, tokenHash)
	return nil
}

func (s *Store) DeleteCachedSessionsByUser(_ context.Context, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.sessions {
		if v.data.UserID == userID {
			delete(s.sessions, k)
		}
	}
	return nil
}

func (s *Store) GetCachedHostBundle(_ context.Context, host string) (*domain.HostPolicyBundle, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	norm := normalizeHost(host)
	entry, ok := s.bundles[norm]
	if !ok {
		return nil, false, nil
	}
	if !s.nowFunc().Before(entry.expiresAt) {
		delete(s.bundles, norm)
		return nil, false, nil
	}
	cp := cloneBundle(entry.data)
	return &cp, true, nil
}

func (s *Store) SetCachedHostBundle(_ context.Context, host string, bundle domain.HostPolicyBundle, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	norm := normalizeHost(host)
	if ttl <= 0 {
		delete(s.bundles, norm)
		return nil
	}
	s.bundles[norm] = bundleEntry{
		data:      cloneBundle(bundle),
		expiresAt: s.nowFunc().Add(ttl),
	}
	return nil
}

func (s *Store) InvalidateHostBundle(_ context.Context, host string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.bundles, normalizeHost(host))
	return nil
}

func (s *Store) InvalidateAllHostBundles(_ context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.bundles)
	return nil
}

func (s *Store) AllowRate(_ context.Context, key string, limit int, window time.Duration) (bool, int, time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.nowFunc()
	entry, ok := s.rates[key]
	if !ok || !now.Before(entry.resetAt) {
		entry = rateEntry{
			count:   1,
			resetAt: now.Add(window),
		}
		s.rates[key] = entry
		if limit < 1 {
			return false, 0, entry.resetAt, nil
		}
		return true, limit - 1, entry.resetAt, nil
	}

	entry.count++
	s.rates[key] = entry
	if entry.count > limit {
		return false, 0, entry.resetAt, nil
	}
	return true, limit - entry.count, entry.resetAt, nil
}

func (s *Store) GetKV(_ context.Context, key string) ([]byte, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.kvs[key]
	if !ok {
		return nil, false, nil
	}
	if !s.nowFunc().Before(entry.expiresAt) {
		delete(s.kvs, key)
		return nil, false, nil
	}
	return append([]byte(nil), entry.data...), true, nil
}

func (s *Store) SetKV(_ context.Context, key string, value []byte, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if ttl <= 0 {
		delete(s.kvs, key)
		return nil
	}
	s.kvs[key] = kvEntry{
		data:      append([]byte(nil), value...),
		expiresAt: s.nowFunc().Add(ttl),
	}
	return nil
}

func (s *Store) DeleteKV(_ context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.kvs, key)
	return nil
}

func (s *Store) ConsumeKV(_ context.Context, key string) ([]byte, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.kvs[key]
	if !ok {
		return nil, false, nil
	}
	delete(s.kvs, key)
	if !s.nowFunc().Before(entry.expiresAt) {
		return nil, false, nil
	}
	return append([]byte(nil), entry.data...), true, nil
}

func normalizeHost(h string) string {
	return strings.ToLower(strings.TrimSpace(h))
}

func cloneSession(in domain.CachedSession) domain.CachedSession {
	cp := in
	if in.Groups != nil {
		cp.Groups = append([]string(nil), in.Groups...)
	}
	if in.GroupIDs != nil {
		cp.GroupIDs = append([]string(nil), in.GroupIDs...)
	}
	if in.MFAVerifiedAt != nil {
		t := *in.MFAVerifiedAt
		cp.MFAVerifiedAt = &t
	}
	return cp
}

func cloneBundle(in domain.HostPolicyBundle) domain.HostPolicyBundle {
	cp := in
	if in.App.BypassPaths != nil {
		cp.App.BypassPaths = append([]string(nil), in.App.BypassPaths...)
	}
	if in.Policies != nil {
		cp.Policies = make([]domain.Policy, len(in.Policies))
		for i, p := range in.Policies {
			cp.Policies[i] = p
			if p.Methods != nil {
				cp.Policies[i].Methods = append([]string(nil), p.Methods...)
			}
			if p.AllowedCIDRs != nil {
				cp.Policies[i].AllowedCIDRs = append([]string(nil), p.AllowedCIDRs...)
			}
			if p.TimeWindow != nil {
				tw := *p.TimeWindow
				if p.TimeWindow.Days != nil {
					tw.Days = append([]string(nil), p.TimeWindow.Days...)
				}
				cp.Policies[i].TimeWindow = &tw
			}
			if p.ExpiresAt != nil {
				t := *p.ExpiresAt
				cp.Policies[i].ExpiresAt = &t
			}
		}
	}
	return cp
}
