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

func (s *Store) GetUserByID(ctx context.Context, id string) (domain.User, error) {
	const q = `
SELECT id::text, email, username, display_name, password_hash, is_active, is_superadmin,
       mfa_enabled, totp_secret_encrypted, mfa_enrolled_at, last_login_at, created_at, updated_at
FROM users WHERE id = $1`
	var u domain.User
	err := s.pool.QueryRow(ctx, q, id).Scan(
		&u.ID, &u.Email, &u.Username, &u.DisplayName, &u.PasswordHash,
		&u.IsActive, &u.IsSuperadmin, &u.MFAEnabled, &u.TOTPSecretEncrypted, &u.MFAEnrolledAt,
		&u.LastLoginAt, &u.CreatedAt, &u.UpdatedAt,
	)
	if err != nil {
		return domain.User{}, mapPGError(err)
	}
	return u, nil
}

func (s *Store) GetUserByEmailOrUsername(ctx context.Context, identifier string) (domain.User, error) {
	norm := strings.ToLower(strings.TrimSpace(identifier))
	const q = `
SELECT id::text, email, username, display_name, password_hash, is_active, is_superadmin,
       mfa_enabled, totp_secret_encrypted, mfa_enrolled_at, last_login_at, created_at, updated_at
FROM users WHERE lower(email) = $1 OR lower(username) = $1 LIMIT 1`
	var u domain.User
	err := s.pool.QueryRow(ctx, q, norm).Scan(
		&u.ID, &u.Email, &u.Username, &u.DisplayName, &u.PasswordHash,
		&u.IsActive, &u.IsSuperadmin, &u.MFAEnabled, &u.TOTPSecretEncrypted, &u.MFAEnrolledAt,
		&u.LastLoginAt, &u.CreatedAt, &u.UpdatedAt,
	)
	if err != nil {
		return domain.User{}, mapPGError(err)
	}
	return u, nil
}

func (s *Store) ListUsers(ctx context.Context) ([]domain.User, error) {
	const q = `
SELECT id::text, email, username, display_name, password_hash, is_active, is_superadmin,
       mfa_enabled, totp_secret_encrypted, mfa_enrolled_at, last_login_at, created_at, updated_at
FROM users ORDER BY created_at DESC`
	rows, err := s.pool.Query(ctx, q)
	if err != nil {
		return nil, mapPGError(err)
	}
	defer rows.Close()

	var out []domain.User
	for rows.Next() {
		var u domain.User
		if err := rows.Scan(
			&u.ID, &u.Email, &u.Username, &u.DisplayName, &u.PasswordHash,
			&u.IsActive, &u.IsSuperadmin, &u.MFAEnabled, &u.TOTPSecretEncrypted, &u.MFAEnrolledAt,
			&u.LastLoginAt, &u.CreatedAt, &u.UpdatedAt,
		); err != nil {
			return nil, mapPGError(err)
		}
		out = append(out, u)
	}
	return out, mapPGError(rows.Err())
}

func (s *Store) CreateUser(ctx context.Context, u domain.User) error {
	const q = `
INSERT INTO users (id, email, username, display_name, password_hash, is_active, is_superadmin, mfa_enabled, totp_secret_encrypted, mfa_enrolled_at, last_login_at, created_at, updated_at)
VALUES ($1, lower($2), lower($3), $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`
	_, err := s.pool.Exec(ctx, q,
		u.ID, strings.TrimSpace(u.Email), strings.TrimSpace(u.Username), u.DisplayName,
		u.PasswordHash, u.IsActive, u.IsSuperadmin, u.MFAEnabled, u.TOTPSecretEncrypted, u.MFAEnrolledAt,
		u.LastLoginAt, u.CreatedAt, u.UpdatedAt,
	)
	return mapPGError(err)
}

func (s *Store) UpdateUser(ctx context.Context, u domain.User) error {
	const q = `
UPDATE users
SET email = lower($2), username = lower($3), display_name = $4, password_hash = $5,
    is_active = $6, is_superadmin = $7, mfa_enabled = $8, totp_secret_encrypted = $9, mfa_enrolled_at = $10,
    last_login_at = $11, updated_at = $12
WHERE id = $1`
	tag, err := s.pool.Exec(ctx, q,
		u.ID, strings.TrimSpace(u.Email), strings.TrimSpace(u.Username), u.DisplayName,
		u.PasswordHash, u.IsActive, u.IsSuperadmin, u.MFAEnabled, u.TOTPSecretEncrypted, u.MFAEnrolledAt,
		u.LastLoginAt, u.UpdatedAt,
	)
	if err != nil {
		return mapPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (s *Store) SetUserGroups(ctx context.Context, userID string, groupIDs []string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return mapPGError(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `DELETE FROM user_groups WHERE user_id = $1`, userID); err != nil {
		return mapPGError(err)
	}
	for _, gid := range groupIDs {
		if _, err := tx.Exec(ctx,
			`INSERT INTO user_groups (user_id, group_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
			userID, gid,
		); err != nil {
			return mapPGError(err)
		}
	}
	return mapPGError(tx.Commit(ctx))
}

func (s *Store) ListUserGroups(ctx context.Context, userID string) ([]domain.Group, error) {
	const q = `
SELECT g.id::text, g.name, g.description, g.created_at
FROM groups g
JOIN user_groups ug ON ug.group_id = g.id
WHERE ug.user_id = $1
ORDER BY g.name ASC`
	rows, err := s.pool.Query(ctx, q, userID)
	if err != nil {
		return nil, mapPGError(err)
	}
	defer rows.Close()

	var out []domain.Group
	for rows.Next() {
		var g domain.Group
		if err := rows.Scan(&g.ID, &g.Name, &g.Description, &g.CreatedAt); err != nil {
			return nil, mapPGError(err)
		}
		out = append(out, g)
	}
	return out, mapPGError(rows.Err())
}

func (s *Store) ListGroups(ctx context.Context) ([]domain.Group, error) {
	const q = `SELECT id::text, name, description, created_at FROM groups ORDER BY name ASC`
	rows, err := s.pool.Query(ctx, q)
	if err != nil {
		return nil, mapPGError(err)
	}
	defer rows.Close()

	var out []domain.Group
	for rows.Next() {
		var g domain.Group
		if err := rows.Scan(&g.ID, &g.Name, &g.Description, &g.CreatedAt); err != nil {
			return nil, mapPGError(err)
		}
		out = append(out, g)
	}
	return out, mapPGError(rows.Err())
}

func (s *Store) CreateGroup(ctx context.Context, g domain.Group) error {
	const q = `INSERT INTO groups (id, name, description, created_at) VALUES ($1, lower($2), $3, $4)`
	_, err := s.pool.Exec(ctx, q, g.ID, strings.TrimSpace(g.Name), g.Description, g.CreatedAt)
	return mapPGError(err)
}

func (s *Store) UpdateGroup(ctx context.Context, g domain.Group) error {
	const q = `UPDATE groups SET name = lower($2), description = $3 WHERE id = $1`
	tag, err := s.pool.Exec(ctx, q, g.ID, strings.TrimSpace(g.Name), g.Description)
	if err != nil {
		return mapPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (s *Store) DeleteGroup(ctx context.Context, id string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM groups WHERE id = $1`, id)
	if err != nil {
		return mapPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (s *Store) GetAppByHost(ctx context.Context, host string) (domain.ProtectedApp, error) {
	norm := strings.ToLower(strings.TrimSpace(host))
	const q = `
SELECT id::text, slug, name, host, description, category, icon_key, bypass_paths, is_enabled, created_at, updated_at
FROM apps WHERE host = $1`
	return scanApp(s.pool.QueryRow(ctx, q, norm))
}

func (s *Store) GetAppByID(ctx context.Context, id string) (domain.ProtectedApp, error) {
	const q = `
SELECT id::text, slug, name, host, description, category, icon_key, bypass_paths, is_enabled, created_at, updated_at
FROM apps WHERE id = $1`
	return scanApp(s.pool.QueryRow(ctx, q, id))
}

func (s *Store) ListApps(ctx context.Context) ([]domain.ProtectedApp, error) {
	const q = `
SELECT id::text, slug, name, host, description, category, icon_key, bypass_paths, is_enabled, created_at, updated_at
FROM apps ORDER BY name ASC`
	rows, err := s.pool.Query(ctx, q)
	if err != nil {
		return nil, mapPGError(err)
	}
	defer rows.Close()

	var out []domain.ProtectedApp
	for rows.Next() {
		app, err := scanApp(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, app)
	}
	return out, mapPGError(rows.Err())
}

func scanApp(row pgx.Row) (domain.ProtectedApp, error) {
	var app domain.ProtectedApp
	var bypassRaw []byte
	err := row.Scan(
		&app.ID, &app.Slug, &app.Name, &app.Host, &app.Description, &app.Category,
		&app.IconKey, &bypassRaw, &app.IsEnabled, &app.CreatedAt, &app.UpdatedAt,
	)
	if err != nil {
		return domain.ProtectedApp{}, mapPGError(err)
	}
	if len(bypassRaw) > 0 {
		if err := json.Unmarshal(bypassRaw, &app.BypassPaths); err != nil {
			return domain.ProtectedApp{}, fmt.Errorf("unmarshal bypass_paths: %w", err)
		}
	}
	return app, nil
}

func (s *Store) CreateApp(ctx context.Context, app domain.ProtectedApp) error {
	bypassRaw, err := json.Marshal(nonNilSlice(app.BypassPaths))
	if err != nil {
		return err
	}
	const q = `
INSERT INTO apps (id, slug, name, host, description, category, icon_key, bypass_paths, is_enabled, created_at, updated_at)
VALUES ($1, lower($2), $3, lower($4), $5, $6, $7, $8, $9, $10, $11)`
	_, err = s.pool.Exec(ctx, q,
		app.ID, strings.TrimSpace(app.Slug), app.Name, strings.TrimSpace(app.Host),
		app.Description, app.Category, app.IconKey, bypassRaw, app.IsEnabled, app.CreatedAt, app.UpdatedAt,
	)
	return mapPGError(err)
}

func (s *Store) UpdateApp(ctx context.Context, app domain.ProtectedApp) error {
	bypassRaw, err := json.Marshal(nonNilSlice(app.BypassPaths))
	if err != nil {
		return err
	}
	const q = `
UPDATE apps
SET slug = lower($2), name = $3, host = lower($4), description = $5, category = $6,
    icon_key = $7, bypass_paths = $8, is_enabled = $9, updated_at = $10
WHERE id = $1`
	tag, err := s.pool.Exec(ctx, q,
		app.ID, strings.TrimSpace(app.Slug), app.Name, strings.TrimSpace(app.Host),
		app.Description, app.Category, app.IconKey, bypassRaw, app.IsEnabled, app.UpdatedAt,
	)
	if err != nil {
		return mapPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (s *Store) DeleteApp(ctx context.Context, id string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM apps WHERE id = $1`, id)
	if err != nil {
		return mapPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (s *Store) ListPolicies(ctx context.Context) ([]domain.Policy, error) {
	const q = `
SELECT id::text, name, app_id::text, subject_type, subject_id::text, path_pattern, methods, effect, priority, is_enabled,
       allowed_cidrs, time_window, expires_at, require_recent_mfa_seconds, created_at, updated_at
FROM policies ORDER BY priority ASC, created_at ASC`
	return s.queryPolicies(ctx, q)
}

func (s *Store) ListActivePoliciesForHost(ctx context.Context, host string) ([]domain.Policy, error) {
	norm := strings.ToLower(strings.TrimSpace(host))
	const q = `
SELECT p.id::text, p.name, p.app_id::text, p.subject_type, p.subject_id::text, p.path_pattern, p.methods, p.effect, p.priority, p.is_enabled,
       p.allowed_cidrs, p.time_window, p.expires_at, p.require_recent_mfa_seconds, p.created_at, p.updated_at
FROM policies p
LEFT JOIN apps a ON p.app_id = a.id
WHERE p.is_enabled = TRUE
  AND (p.app_id IS NULL OR a.host = $1)
ORDER BY p.priority ASC, p.created_at ASC`
	return s.queryPolicies(ctx, q, norm)
}

func (s *Store) queryPolicies(ctx context.Context, q string, args ...any) ([]domain.Policy, error) {
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, mapPGError(err)
	}
	defer rows.Close()

	var out []domain.Policy
	for rows.Next() {
		var p domain.Policy
		var methodsRaw, cidrsRaw, twRaw []byte
		if err := rows.Scan(
			&p.ID, &p.Name, &p.AppID, &p.SubjectType, &p.SubjectID, &p.PathPattern,
			&methodsRaw, &p.Effect, &p.Priority, &p.IsEnabled,
			&cidrsRaw, &twRaw, &p.ExpiresAt, &p.RequireRecentMFASeconds,
			&p.CreatedAt, &p.UpdatedAt,
		); err != nil {
			return nil, mapPGError(err)
		}
		if len(methodsRaw) > 0 {
			if err := json.Unmarshal(methodsRaw, &p.Methods); err != nil {
				return nil, fmt.Errorf("unmarshal methods: %w", err)
			}
		}
		if len(cidrsRaw) > 0 {
			if err := json.Unmarshal(cidrsRaw, &p.AllowedCIDRs); err != nil {
				return nil, fmt.Errorf("unmarshal allowed_cidrs: %w", err)
			}
		}
		if len(twRaw) > 0 && string(twRaw) != "null" {
			var tw domain.TimeWindow
			if err := json.Unmarshal(twRaw, &tw); err != nil {
				return nil, fmt.Errorf("unmarshal time_window: %w", err)
			}
			p.TimeWindow = &tw
		}
		out = append(out, p)
	}
	return out, mapPGError(rows.Err())
}

func (s *Store) CreatePolicy(ctx context.Context, p domain.Policy) error {
	methodsRaw, err := json.Marshal(nonNilSlice(p.Methods))
	if err != nil {
		return err
	}
	cidrsRaw, err := json.Marshal(nonNilSlice(p.AllowedCIDRs))
	if err != nil {
		return err
	}
	var twArg any
	if p.TimeWindow != nil {
		twBytes, err := json.Marshal(p.TimeWindow)
		if err != nil {
			return err
		}
		twArg = twBytes
	}
	const q = `
INSERT INTO policies (id, name, app_id, subject_type, subject_id, path_pattern, methods, effect, priority, is_enabled, allowed_cidrs, time_window, expires_at, require_recent_mfa_seconds, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)`
	_, err = s.pool.Exec(ctx, q,
		p.ID, p.Name, p.AppID, p.SubjectType, p.SubjectID, p.PathPattern,
		methodsRaw, p.Effect, p.Priority, p.IsEnabled,
		cidrsRaw, twArg, p.ExpiresAt, p.RequireRecentMFASeconds,
		p.CreatedAt, p.UpdatedAt,
	)
	return mapPGError(err)
}

func (s *Store) UpdatePolicy(ctx context.Context, p domain.Policy) error {
	methodsRaw, err := json.Marshal(nonNilSlice(p.Methods))
	if err != nil {
		return err
	}
	cidrsRaw, err := json.Marshal(nonNilSlice(p.AllowedCIDRs))
	if err != nil {
		return err
	}
	var twArg any
	if p.TimeWindow != nil {
		twBytes, err := json.Marshal(p.TimeWindow)
		if err != nil {
			return err
		}
		twArg = twBytes
	}
	const q = `
UPDATE policies
SET name = $2, app_id = $3, subject_type = $4, subject_id = $5, path_pattern = $6,
    methods = $7, effect = $8, priority = $9, is_enabled = $10,
    allowed_cidrs = $11, time_window = $12, expires_at = $13, require_recent_mfa_seconds = $14, updated_at = $15
WHERE id = $1`
	tag, err := s.pool.Exec(ctx, q,
		p.ID, p.Name, p.AppID, p.SubjectType, p.SubjectID, p.PathPattern,
		methodsRaw, p.Effect, p.Priority, p.IsEnabled,
		cidrsRaw, twArg, p.ExpiresAt, p.RequireRecentMFASeconds, p.UpdatedAt,
	)
	if err != nil {
		return mapPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (s *Store) DeletePolicy(ctx context.Context, id string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM policies WHERE id = $1`, id)
	if err != nil {
		return mapPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (s *Store) CreateSession(ctx context.Context, sess domain.Session) error {
	const q = `
INSERT INTO sessions (id, user_id, token_hash, ip_address, user_agent, mfa_verified_at, expires_at, revoked_at, last_seen_at, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`
	_, err := s.pool.Exec(ctx, q,
		sess.ID, sess.UserID, sess.TokenHash, sess.IPAddress, sess.UserAgent,
		sess.MFAVerifiedAt, sess.ExpiresAt, sess.RevokedAt, sess.LastSeenAt, sess.CreatedAt,
	)
	return mapPGError(err)
}

func (s *Store) GetSessionByTokenHash(ctx context.Context, tokenHash string) (domain.SessionWithUser, error) {
	const q = `
SELECT
	s.id::text, s.user_id::text, s.token_hash, s.ip_address, s.user_agent, s.mfa_verified_at, s.expires_at, s.revoked_at, s.last_seen_at, s.created_at,
	u.id::text, u.email, u.username, u.display_name, u.password_hash, u.is_active, u.is_superadmin,
	u.mfa_enabled, u.totp_secret_encrypted, u.mfa_enrolled_at, u.last_login_at, u.created_at, u.updated_at
FROM sessions s
JOIN users u ON u.id = s.user_id
WHERE s.token_hash = $1`
	var res domain.SessionWithUser
	err := s.pool.QueryRow(ctx, q, tokenHash).Scan(
		&res.Session.ID, &res.Session.UserID, &res.Session.TokenHash, &res.Session.IPAddress,
		&res.Session.UserAgent, &res.Session.MFAVerifiedAt, &res.Session.ExpiresAt, &res.Session.RevokedAt,
		&res.Session.LastSeenAt, &res.Session.CreatedAt,
		&res.User.ID, &res.User.Email, &res.User.Username, &res.User.DisplayName,
		&res.User.PasswordHash, &res.User.IsActive, &res.User.IsSuperadmin,
		&res.User.MFAEnabled, &res.User.TOTPSecretEncrypted, &res.User.MFAEnrolledAt,
		&res.User.LastLoginAt, &res.User.CreatedAt, &res.User.UpdatedAt,
	)
	if err != nil {
		return domain.SessionWithUser{}, mapPGError(err)
	}

	groups, err := s.ListUserGroups(ctx, res.User.ID)
	if err != nil {
		return domain.SessionWithUser{}, err
	}
	res.Groups = make([]string, 0, len(groups))
	res.GroupIDs = make([]string, 0, len(groups))
	for _, g := range groups {
		res.Groups = append(res.Groups, g.Name)
		res.GroupIDs = append(res.GroupIDs, g.ID)
	}
	return res, nil
}

func (s *Store) GetSessionByID(ctx context.Context, sessionID string) (domain.Session, error) {
	const q = `
SELECT id::text, user_id::text, token_hash, ip_address, user_agent, mfa_verified_at, expires_at, revoked_at, last_seen_at, created_at
FROM sessions WHERE id = $1`
	var sess domain.Session
	err := s.pool.QueryRow(ctx, q, sessionID).Scan(
		&sess.ID, &sess.UserID, &sess.TokenHash, &sess.IPAddress, &sess.UserAgent,
		&sess.MFAVerifiedAt, &sess.ExpiresAt, &sess.RevokedAt, &sess.LastSeenAt, &sess.CreatedAt,
	)
	if err != nil {
		return domain.Session{}, mapPGError(err)
	}
	return sess, nil
}

func (s *Store) ListActiveSessions(ctx context.Context, userID string) ([]domain.Session, error) {
	var rows pgx.Rows
	var err error
	if strings.TrimSpace(userID) == "" {
		rows, err = s.pool.Query(ctx, `
SELECT id::text, user_id::text, token_hash, ip_address, user_agent, mfa_verified_at, expires_at, revoked_at, last_seen_at, created_at
FROM sessions WHERE revoked_at IS NULL AND expires_at > NOW()
ORDER BY created_at DESC`)
	} else {
		rows, err = s.pool.Query(ctx, `
SELECT id::text, user_id::text, token_hash, ip_address, user_agent, mfa_verified_at, expires_at, revoked_at, last_seen_at, created_at
FROM sessions WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > NOW()
ORDER BY created_at DESC`, userID)
	}
	if err != nil {
		return nil, mapPGError(err)
	}
	defer rows.Close()

	var out []domain.Session
	for rows.Next() {
		var sess domain.Session
		if err := rows.Scan(
			&sess.ID, &sess.UserID, &sess.TokenHash, &sess.IPAddress, &sess.UserAgent,
			&sess.MFAVerifiedAt, &sess.ExpiresAt, &sess.RevokedAt, &sess.LastSeenAt, &sess.CreatedAt,
		); err != nil {
			return nil, mapPGError(err)
		}
		out = append(out, sess)
	}
	return out, mapPGError(rows.Err())
}

func (s *Store) RevokeSession(ctx context.Context, sessionID string, revokedAt time.Time) error {
	tag, err := s.pool.Exec(ctx,
		`UPDATE sessions SET revoked_at = COALESCE(revoked_at, $2) WHERE id = $1`,
		sessionID, revokedAt,
	)
	if err != nil {
		return mapPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (s *Store) RevokeAllUserSessions(ctx context.Context, userID string, revokedAt time.Time) ([]string, error) {
	rows, err := s.pool.Query(ctx,
		`UPDATE sessions SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL RETURNING token_hash`,
		userID, revokedAt,
	)
	if err != nil {
		return nil, mapPGError(err)
	}
	defer rows.Close()

	var hashes []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, mapPGError(err)
		}
		hashes = append(hashes, h)
	}
	return hashes, mapPGError(rows.Err())
}

func (s *Store) InsertAuditEvent(ctx context.Context, ev domain.AuditEvent) error {
	const q = `
INSERT INTO audit_logs (
	id, event_type, actor_user_id, actor_email, client_ip, user_agent,
	target_host, target_path, http_method, decision, reason, matched_policy_id,
	request_id, latency_ms, created_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)`
	_, err := s.pool.Exec(ctx, q,
		ev.ID, ev.EventType, ev.ActorUserID, ev.ActorEmail, ev.ClientIP, ev.UserAgent,
		ev.TargetHost, ev.TargetPath, ev.HTTPMethod, ev.Decision, ev.Reason,
		ev.MatchedPolicyID, ev.RequestID, ev.LatencyMS, ev.CreatedAt,
	)
	return mapPGError(err)
}

func (s *Store) QueryAuditEvents(ctx context.Context, filter domain.AuditFilter) ([]domain.AuditEvent, error) {
	var conds []string
	var args []any
	argIdx := 1

	if filter.ActorUserID != nil && *filter.ActorUserID != "" {
		conds = append(conds, fmt.Sprintf("actor_user_id = $%d", argIdx))
		args = append(args, *filter.ActorUserID)
		argIdx++
	}
	if filter.TargetHost != "" {
		conds = append(conds, fmt.Sprintf("target_host = $%d", argIdx))
		args = append(args, strings.ToLower(strings.TrimSpace(filter.TargetHost)))
		argIdx++
	}
	if filter.Decision != nil {
		conds = append(conds, fmt.Sprintf("decision = $%d", argIdx))
		args = append(args, string(*filter.Decision))
		argIdx++
	}
	if filter.EventType != "" {
		conds = append(conds, fmt.Sprintf("event_type = $%d", argIdx))
		args = append(args, filter.EventType)
		argIdx++
	}
	if filter.From != nil {
		conds = append(conds, fmt.Sprintf("created_at >= $%d", argIdx))
		args = append(args, *filter.From)
		argIdx++
	}
	if filter.To != nil {
		conds = append(conds, fmt.Sprintf("created_at <= $%d", argIdx))
		args = append(args, *filter.To)
		argIdx++
	}

	limit := filter.Limit
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}

	q := `
SELECT id, event_type, actor_user_id::text, actor_email, client_ip, user_agent,
       target_host, target_path, http_method, decision, reason, matched_policy_id::text,
       request_id, latency_ms, created_at
FROM audit_logs`
	if len(conds) > 0 {
		q += " WHERE " + strings.Join(conds, " AND ")
	}
	q += fmt.Sprintf(" ORDER BY created_at DESC LIMIT $%d OFFSET $%d", argIdx, argIdx+1)
	args = append(args, limit, offset)

	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, mapPGError(err)
	}
	defer rows.Close()

	var out []domain.AuditEvent
	for rows.Next() {
		var ev domain.AuditEvent
		if err := rows.Scan(
			&ev.ID, &ev.EventType, &ev.ActorUserID, &ev.ActorEmail, &ev.ClientIP, &ev.UserAgent,
			&ev.TargetHost, &ev.TargetPath, &ev.HTTPMethod, &ev.Decision, &ev.Reason,
			&ev.MatchedPolicyID, &ev.RequestID, &ev.LatencyMS, &ev.CreatedAt,
		); err != nil {
			return nil, mapPGError(err)
		}
		out = append(out, ev)
	}
	return out, mapPGError(rows.Err())
}

func nonNilSlice(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}
