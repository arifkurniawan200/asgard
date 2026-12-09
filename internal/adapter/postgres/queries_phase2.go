package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/arifkurniawan200/asgard/internal/domain"
)

func (s *Store) UpdateSessionMFAVerifiedAt(ctx context.Context, sessionID string, verifiedAt time.Time) error {
	tag, err := s.pool.Exec(ctx,
		`UPDATE sessions SET mfa_verified_at = $2 WHERE id = $1 AND revoked_at IS NULL`,
		sessionID, verifiedAt,
	)
	if err != nil {
		return mapPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (s *Store) ReplaceUserRecoveryCodes(ctx context.Context, userID string, codes []domain.RecoveryCode) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return mapPGError(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `DELETE FROM user_recovery_codes WHERE user_id = $1`, userID); err != nil {
		return mapPGError(err)
	}
	for _, rc := range codes {
		if _, err := tx.Exec(ctx,
			`INSERT INTO user_recovery_codes (id, user_id, code_hash, used_at, created_at) VALUES ($1, $2, $3, $4, $5)`,
			rc.ID, userID, rc.CodeHash, rc.UsedAt, rc.CreatedAt,
		); err != nil {
			return mapPGError(err)
		}
	}
	return mapPGError(tx.Commit(ctx))
}

func (s *Store) ConsumeUserRecoveryCode(ctx context.Context, userID, codeHash string, usedAt time.Time) (bool, error) {
	tag, err := s.pool.Exec(ctx,
		`UPDATE user_recovery_codes SET used_at = $3 WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL`,
		userID, codeHash, usedAt,
	)
	if err != nil {
		return false, mapPGError(err)
	}
	return tag.RowsAffected() > 0, nil
}

func (s *Store) CountUnusedRecoveryCodes(ctx context.Context, userID string) (int, error) {
	var count int
	err := s.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM user_recovery_codes WHERE user_id = $1 AND used_at IS NULL`,
		userID,
	).Scan(&count)
	return count, mapPGError(err)
}

func (s *Store) DeleteUserRecoveryCodes(ctx context.Context, userID string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM user_recovery_codes WHERE user_id = $1`, userID)
	return mapPGError(err)
}

func (s *Store) ListOIDCProviders(ctx context.Context) ([]domain.OIDCProvider, error) {
	const q = `
SELECT id::text, slug, name, issuer_url, client_id, client_secret_encrypted, scopes, group_claim, group_mapping, auto_provision, is_enabled, created_at, updated_at
FROM oidc_providers ORDER BY name ASC`
	rows, err := s.pool.Query(ctx, q)
	if err != nil {
		return nil, mapPGError(err)
	}
	defer rows.Close()

	var out []domain.OIDCProvider
	for rows.Next() {
		p, err := scanOIDCProvider(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, mapPGError(rows.Err())
}

func (s *Store) GetOIDCProviderByID(ctx context.Context, id string) (domain.OIDCProvider, error) {
	const q = `
SELECT id::text, slug, name, issuer_url, client_id, client_secret_encrypted, scopes, group_claim, group_mapping, auto_provision, is_enabled, created_at, updated_at
FROM oidc_providers WHERE id = $1`
	return scanOIDCProvider(s.pool.QueryRow(ctx, q, id))
}

func (s *Store) GetOIDCProviderBySlug(ctx context.Context, slug string) (domain.OIDCProvider, error) {
	norm := strings.ToLower(strings.TrimSpace(slug))
	const q = `
SELECT id::text, slug, name, issuer_url, client_id, client_secret_encrypted, scopes, group_claim, group_mapping, auto_provision, is_enabled, created_at, updated_at
FROM oidc_providers WHERE slug = $1`
	return scanOIDCProvider(s.pool.QueryRow(ctx, q, norm))
}

func scanOIDCProvider(row pgx.Row) (domain.OIDCProvider, error) {
	var p domain.OIDCProvider
	var scopesRaw, mappingRaw []byte
	err := row.Scan(
		&p.ID, &p.Slug, &p.Name, &p.IssuerURL, &p.ClientID, &p.ClientSecretEncrypted,
		&scopesRaw, &p.GroupClaim, &mappingRaw, &p.AutoProvision, &p.IsEnabled, &p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		return domain.OIDCProvider{}, mapPGError(err)
	}
	p.HasClientSecret = p.ClientSecretEncrypted != ""
	if len(scopesRaw) > 0 {
		if err := json.Unmarshal(scopesRaw, &p.Scopes); err != nil {
			return domain.OIDCProvider{}, fmt.Errorf("unmarshal oidc scopes: %w", err)
		}
	}
	if len(mappingRaw) > 0 {
		if err := json.Unmarshal(mappingRaw, &p.GroupMapping); err != nil {
			return domain.OIDCProvider{}, fmt.Errorf("unmarshal oidc group_mapping: %w", err)
		}
	}
	return p, nil
}

func (s *Store) CreateOIDCProvider(ctx context.Context, p domain.OIDCProvider) error {
	scopesRaw, err := json.Marshal(nonNilSlice(p.Scopes))
	if err != nil {
		return err
	}
	mapping := p.GroupMapping
	if mapping == nil {
		mapping = map[string]string{}
	}
	mappingRaw, err := json.Marshal(mapping)
	if err != nil {
		return err
	}
	const q = `
INSERT INTO oidc_providers (id, slug, name, issuer_url, client_id, client_secret_encrypted, scopes, group_claim, group_mapping, auto_provision, is_enabled, created_at, updated_at)
VALUES ($1, lower($2), $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`
	_, err = s.pool.Exec(ctx, q,
		p.ID, strings.TrimSpace(p.Slug), p.Name, p.IssuerURL, p.ClientID, p.ClientSecretEncrypted,
		scopesRaw, p.GroupClaim, mappingRaw, p.AutoProvision, p.IsEnabled, p.CreatedAt, p.UpdatedAt,
	)
	return mapPGError(err)
}

func (s *Store) UpdateOIDCProvider(ctx context.Context, p domain.OIDCProvider) error {
	scopesRaw, err := json.Marshal(nonNilSlice(p.Scopes))
	if err != nil {
		return err
	}
	mapping := p.GroupMapping
	if mapping == nil {
		mapping = map[string]string{}
	}
	mappingRaw, err := json.Marshal(mapping)
	if err != nil {
		return err
	}
	const q = `
UPDATE oidc_providers
SET slug = lower($2), name = $3, issuer_url = $4, client_id = $5, client_secret_encrypted = $6,
    scopes = $7, group_claim = $8, group_mapping = $9, auto_provision = $10, is_enabled = $11, updated_at = $12
WHERE id = $1`
	tag, err := s.pool.Exec(ctx, q,
		p.ID, strings.TrimSpace(p.Slug), p.Name, p.IssuerURL, p.ClientID, p.ClientSecretEncrypted,
		scopesRaw, p.GroupClaim, mappingRaw, p.AutoProvision, p.IsEnabled, p.UpdatedAt,
	)
	if err != nil {
		return mapPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (s *Store) DeleteOIDCProvider(ctx context.Context, id string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM oidc_providers WHERE id = $1`, id)
	if err != nil {
		return mapPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (s *Store) GetOIDCIdentity(ctx context.Context, providerID, subject string) (domain.OIDCIdentity, error) {
	const q = `
SELECT id::text, provider_id::text, subject, user_id::text, email, created_at, updated_at
FROM oidc_identities WHERE provider_id = $1 AND subject = $2`
	var ident domain.OIDCIdentity
	err := s.pool.QueryRow(ctx, q, providerID, subject).Scan(
		&ident.ID, &ident.ProviderID, &ident.Subject, &ident.UserID, &ident.Email, &ident.CreatedAt, &ident.UpdatedAt,
	)
	if err != nil {
		return domain.OIDCIdentity{}, mapPGError(err)
	}
	return ident, nil
}

func (s *Store) UpsertOIDCIdentity(ctx context.Context, ident domain.OIDCIdentity) error {
	const q = `
INSERT INTO oidc_identities (id, provider_id, subject, user_id, email, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (provider_id, subject) DO UPDATE SET
	user_id = excluded.user_id,
	email = excluded.email,
	updated_at = excluded.updated_at`
	_, err := s.pool.Exec(ctx, q,
		ident.ID, ident.ProviderID, ident.Subject, ident.UserID, ident.Email, ident.CreatedAt, ident.UpdatedAt,
	)
	return mapPGError(err)
}

func (s *Store) ListServiceTokens(ctx context.Context) ([]domain.ServiceToken, error) {
	const q = `
SELECT id::text, name, description, token_prefix, token_hash, allowed_app_ids, allowed_paths, allowed_methods, allowed_cidrs, created_by_user_id::text, expires_at, revoked_at, last_used_at, created_at
FROM service_tokens ORDER BY created_at DESC`
	rows, err := s.pool.Query(ctx, q)
	if err != nil {
		return nil, mapPGError(err)
	}
	defer rows.Close()

	var out []domain.ServiceToken
	for rows.Next() {
		tok, err := scanServiceToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, tok)
	}
	return out, mapPGError(rows.Err())
}

func (s *Store) GetServiceTokenByID(ctx context.Context, id string) (domain.ServiceToken, error) {
	const q = `
SELECT id::text, name, description, token_prefix, token_hash, allowed_app_ids, allowed_paths, allowed_methods, allowed_cidrs, created_by_user_id::text, expires_at, revoked_at, last_used_at, created_at
FROM service_tokens WHERE id = $1`
	return scanServiceToken(s.pool.QueryRow(ctx, q, id))
}

func (s *Store) GetServiceTokenByHash(ctx context.Context, tokenHash string) (domain.ServiceToken, error) {
	const q = `
SELECT id::text, name, description, token_prefix, token_hash, allowed_app_ids, allowed_paths, allowed_methods, allowed_cidrs, created_by_user_id::text, expires_at, revoked_at, last_used_at, created_at
FROM service_tokens WHERE token_hash = $1`
	return scanServiceToken(s.pool.QueryRow(ctx, q, tokenHash))
}

func scanServiceToken(row pgx.Row) (domain.ServiceToken, error) {
	var tok domain.ServiceToken
	var appIDsRaw, pathsRaw, methodsRaw, cidrsRaw []byte
	var createdBy *string
	err := row.Scan(
		&tok.ID, &tok.Name, &tok.Description, &tok.TokenPrefix, &tok.TokenHash,
		&appIDsRaw, &pathsRaw, &methodsRaw, &cidrsRaw,
		&createdBy, &tok.ExpiresAt, &tok.RevokedAt, &tok.LastUsedAt, &tok.CreatedAt,
	)
	if err != nil {
		return domain.ServiceToken{}, mapPGError(err)
	}
	if createdBy != nil {
		tok.CreatedByUserID = *createdBy
	}
	if len(appIDsRaw) > 0 {
		if err := json.Unmarshal(appIDsRaw, &tok.AllowedAppIDs); err != nil {
			return domain.ServiceToken{}, fmt.Errorf("unmarshal allowed_app_ids: %w", err)
		}
	}
	if len(pathsRaw) > 0 {
		if err := json.Unmarshal(pathsRaw, &tok.AllowedPaths); err != nil {
			return domain.ServiceToken{}, fmt.Errorf("unmarshal allowed_paths: %w", err)
		}
	}
	if len(methodsRaw) > 0 {
		if err := json.Unmarshal(methodsRaw, &tok.AllowedMethods); err != nil {
			return domain.ServiceToken{}, fmt.Errorf("unmarshal allowed_methods: %w", err)
		}
	}
	if len(cidrsRaw) > 0 {
		if err := json.Unmarshal(cidrsRaw, &tok.AllowedCIDRs); err != nil {
			return domain.ServiceToken{}, fmt.Errorf("unmarshal allowed_cidrs: %w", err)
		}
	}
	return tok, nil
}

func (s *Store) CreateServiceToken(ctx context.Context, tok domain.ServiceToken) error {
	appIDsRaw, err := json.Marshal(nonNilSlice(tok.AllowedAppIDs))
	if err != nil {
		return err
	}
	pathsRaw, err := json.Marshal(nonNilSlice(tok.AllowedPaths))
	if err != nil {
		return err
	}
	methodsRaw, err := json.Marshal(nonNilSlice(tok.AllowedMethods))
	if err != nil {
		return err
	}
	cidrsRaw, err := json.Marshal(nonNilSlice(tok.AllowedCIDRs))
	if err != nil {
		return err
	}
	var createdBy *string
	if strings.TrimSpace(tok.CreatedByUserID) != "" {
		v := tok.CreatedByUserID
		createdBy = &v
	}
	const q = `
INSERT INTO service_tokens (id, name, description, token_prefix, token_hash, allowed_app_ids, allowed_paths, allowed_methods, allowed_cidrs, created_by_user_id, expires_at, revoked_at, last_used_at, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`
	_, err = s.pool.Exec(ctx, q,
		tok.ID, tok.Name, tok.Description, tok.TokenPrefix, tok.TokenHash,
		appIDsRaw, pathsRaw, methodsRaw, cidrsRaw,
		createdBy, tok.ExpiresAt, tok.RevokedAt, tok.LastUsedAt, tok.CreatedAt,
	)
	return mapPGError(err)
}

func (s *Store) RevokeServiceToken(ctx context.Context, id string, revokedAt time.Time) error {
	tag, err := s.pool.Exec(ctx,
		`UPDATE service_tokens SET revoked_at = COALESCE(revoked_at, $2) WHERE id = $1`,
		id, revokedAt,
	)
	if err != nil {
		return mapPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (s *Store) TouchServiceTokenLastUsed(ctx context.Context, id string, usedAt time.Time) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE service_tokens SET last_used_at = $2 WHERE id = $1`,
		id, usedAt,
	)
	return mapPGError(err)
}
