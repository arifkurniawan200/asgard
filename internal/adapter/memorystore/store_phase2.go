package memorystore

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/arifkurniawan200/asgard/internal/domain"
)

func (s *Store) UpdateSessionMFAVerifiedAt(_ context.Context, sessionID string, verifiedAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ForceErr != nil {
		return s.ForceErr
	}
	sess, ok := s.sessions[sessionID]
	if !ok || sess.RevokedAt != nil {
		return domain.ErrNotFound
	}
	t := verifiedAt
	sess.MFAVerifiedAt = &t
	s.sessions[sessionID] = sess
	return nil
}

func (s *Store) ReplaceUserRecoveryCodes(_ context.Context, userID string, codes []domain.RecoveryCode) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ForceErr != nil {
		return s.ForceErr
	}
	copied := make([]domain.RecoveryCode, len(codes))
	copy(copied, codes)
	s.recoveryCodes[userID] = copied
	return nil
}

func (s *Store) ConsumeUserRecoveryCode(_ context.Context, userID, codeHash string, usedAt time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ForceErr != nil {
		return false, s.ForceErr
	}
	list := s.recoveryCodes[userID]
	for i := range list {
		if list[i].CodeHash == codeHash && list[i].UsedAt == nil {
			t := usedAt
			list[i].UsedAt = &t
			s.recoveryCodes[userID] = list
			return true, nil
		}
	}
	return false, nil
}

func (s *Store) CountUnusedRecoveryCodes(_ context.Context, userID string) (int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ForceErr != nil {
		return 0, s.ForceErr
	}
	count := 0
	for _, rc := range s.recoveryCodes[userID] {
		if rc.UsedAt == nil {
			count++
		}
	}
	return count, nil
}

func (s *Store) DeleteUserRecoveryCodes(_ context.Context, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ForceErr != nil {
		return s.ForceErr
	}
	delete(s.recoveryCodes, userID)
	return nil
}

func (s *Store) ListOIDCProviders(_ context.Context) ([]domain.OIDCProvider, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ForceErr != nil {
		return nil, s.ForceErr
	}
	out := make([]domain.OIDCProvider, 0, len(s.oidcProviders))
	for _, p := range s.oidcProviders {
		out = append(out, cloneOIDCProvider(p))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (s *Store) GetOIDCProviderByID(_ context.Context, id string) (domain.OIDCProvider, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ForceErr != nil {
		return domain.OIDCProvider{}, s.ForceErr
	}
	p, ok := s.oidcProviders[id]
	if !ok {
		return domain.OIDCProvider{}, domain.ErrNotFound
	}
	return cloneOIDCProvider(p), nil
}

func (s *Store) GetOIDCProviderBySlug(_ context.Context, slug string) (domain.OIDCProvider, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ForceErr != nil {
		return domain.OIDCProvider{}, s.ForceErr
	}
	norm := strings.ToLower(strings.TrimSpace(slug))
	for _, p := range s.oidcProviders {
		if p.Slug == norm {
			return cloneOIDCProvider(p), nil
		}
	}
	return domain.OIDCProvider{}, domain.ErrNotFound
}

func (s *Store) CreateOIDCProvider(_ context.Context, p domain.OIDCProvider) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ForceErr != nil {
		return s.ForceErr
	}
	p.Slug = strings.ToLower(strings.TrimSpace(p.Slug))
	for _, existing := range s.oidcProviders {
		if existing.ID == p.ID || existing.Slug == p.Slug {
			return domain.ErrConflict
		}
	}
	p.HasClientSecret = p.ClientSecretEncrypted != ""
	s.oidcProviders[p.ID] = cloneOIDCProvider(p)
	return nil
}

func (s *Store) UpdateOIDCProvider(_ context.Context, p domain.OIDCProvider) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ForceErr != nil {
		return s.ForceErr
	}
	if _, ok := s.oidcProviders[p.ID]; !ok {
		return domain.ErrNotFound
	}
	p.Slug = strings.ToLower(strings.TrimSpace(p.Slug))
	for _, existing := range s.oidcProviders {
		if existing.ID != p.ID && existing.Slug == p.Slug {
			return domain.ErrConflict
		}
	}
	p.HasClientSecret = p.ClientSecretEncrypted != ""
	s.oidcProviders[p.ID] = cloneOIDCProvider(p)
	return nil
}

func (s *Store) DeleteOIDCProvider(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ForceErr != nil {
		return s.ForceErr
	}
	if _, ok := s.oidcProviders[id]; !ok {
		return domain.ErrNotFound
	}
	delete(s.oidcProviders, id)
	for k, ident := range s.oidcIdentities {
		if ident.ProviderID == id {
			delete(s.oidcIdentities, k)
		}
	}
	return nil
}

func (s *Store) GetOIDCIdentity(_ context.Context, providerID, subject string) (domain.OIDCIdentity, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ForceErr != nil {
		return domain.OIDCIdentity{}, s.ForceErr
	}
	ident, ok := s.oidcIdentities[providerID+"\x00"+subject]
	if !ok {
		return domain.OIDCIdentity{}, domain.ErrNotFound
	}
	return ident, nil
}

func (s *Store) UpsertOIDCIdentity(_ context.Context, ident domain.OIDCIdentity) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ForceErr != nil {
		return s.ForceErr
	}
	s.oidcIdentities[ident.ProviderID+"\x00"+ident.Subject] = ident
	return nil
}

func (s *Store) ListServiceTokens(_ context.Context) ([]domain.ServiceToken, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ForceErr != nil {
		return nil, s.ForceErr
	}
	out := make([]domain.ServiceToken, 0, len(s.serviceTokens))
	for _, tok := range s.serviceTokens {
		out = append(out, cloneServiceToken(tok))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (s *Store) GetServiceTokenByID(_ context.Context, id string) (domain.ServiceToken, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ForceErr != nil {
		return domain.ServiceToken{}, s.ForceErr
	}
	tok, ok := s.serviceTokens[id]
	if !ok {
		return domain.ServiceToken{}, domain.ErrNotFound
	}
	return cloneServiceToken(tok), nil
}

func (s *Store) GetServiceTokenByHash(_ context.Context, tokenHash string) (domain.ServiceToken, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ForceErr != nil {
		return domain.ServiceToken{}, s.ForceErr
	}
	for _, tok := range s.serviceTokens {
		if tok.TokenHash == tokenHash {
			return cloneServiceToken(tok), nil
		}
	}
	return domain.ServiceToken{}, domain.ErrNotFound
}

func (s *Store) CreateServiceToken(_ context.Context, tok domain.ServiceToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ForceErr != nil {
		return s.ForceErr
	}
	for _, existing := range s.serviceTokens {
		if existing.ID == tok.ID || existing.Name == tok.Name || existing.TokenHash == tok.TokenHash {
			return domain.ErrConflict
		}
	}
	s.serviceTokens[tok.ID] = cloneServiceToken(tok)
	return nil
}

func (s *Store) RevokeServiceToken(_ context.Context, id string, revokedAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ForceErr != nil {
		return s.ForceErr
	}
	tok, ok := s.serviceTokens[id]
	if !ok {
		return domain.ErrNotFound
	}
	if tok.RevokedAt == nil {
		t := revokedAt
		tok.RevokedAt = &t
		s.serviceTokens[id] = tok
	}
	return nil
}

func (s *Store) TouchServiceTokenLastUsed(_ context.Context, id string, usedAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ForceErr != nil {
		return s.ForceErr
	}
	tok, ok := s.serviceTokens[id]
	if !ok {
		return domain.ErrNotFound
	}
	t := usedAt
	tok.LastUsedAt = &t
	s.serviceTokens[id] = tok
	return nil
}

func cloneOIDCProvider(p domain.OIDCProvider) domain.OIDCProvider {
	cp := p
	cp.HasClientSecret = cp.ClientSecretEncrypted != ""
	if p.Scopes != nil {
		cp.Scopes = append([]string(nil), p.Scopes...)
	}
	if p.GroupMapping != nil {
		cp.GroupMapping = make(map[string]string, len(p.GroupMapping))
		for k, v := range p.GroupMapping {
			cp.GroupMapping[k] = v
		}
	}
	return cp
}

func cloneServiceToken(tok domain.ServiceToken) domain.ServiceToken {
	cp := tok
	if tok.AllowedAppIDs != nil {
		cp.AllowedAppIDs = append([]string(nil), tok.AllowedAppIDs...)
	}
	if tok.AllowedPaths != nil {
		cp.AllowedPaths = append([]string(nil), tok.AllowedPaths...)
	}
	if tok.AllowedMethods != nil {
		cp.AllowedMethods = append([]string(nil), tok.AllowedMethods...)
	}
	if tok.AllowedCIDRs != nil {
		cp.AllowedCIDRs = append([]string(nil), tok.AllowedCIDRs...)
	}
	if tok.RevokedAt != nil {
		t := *tok.RevokedAt
		cp.RevokedAt = &t
	}
	if tok.LastUsedAt != nil {
		t := *tok.LastUsedAt
		cp.LastUsedAt = &t
	}
	return cp
}
