-- 0002_phase2.sql: Asgard Phase 2 Schema (TOTP MFA, Step-Up Auth, OIDC Federation, Context-Aware Policies, Service Tokens)

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS mfa_enabled           BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS totp_secret_encrypted TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS mfa_enrolled_at       TIMESTAMPTZ;

ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS mfa_verified_at TIMESTAMPTZ;

ALTER TABLE policies
    ADD COLUMN IF NOT EXISTS allowed_cidrs               JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS time_window                 JSONB,
    ADD COLUMN IF NOT EXISTS expires_at                  TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS require_recent_mfa_seconds  INTEGER NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS user_recovery_codes (
    id         UUID PRIMARY KEY,
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash  TEXT NOT NULL,
    used_at    TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (user_id, code_hash)
);
CREATE INDEX IF NOT EXISTS idx_recovery_codes_user ON user_recovery_codes (user_id) WHERE used_at IS NULL;

CREATE TABLE IF NOT EXISTS oidc_providers (
    id                      UUID PRIMARY KEY,
    slug                    TEXT NOT NULL UNIQUE,
    name                    TEXT NOT NULL,
    issuer_url              TEXT NOT NULL,
    client_id               TEXT NOT NULL,
    client_secret_encrypted TEXT NOT NULL DEFAULT '',
    scopes                  JSONB NOT NULL DEFAULT '["openid","profile","email"]'::jsonb,
    group_claim             TEXT NOT NULL DEFAULT 'groups',
    group_mapping           JSONB NOT NULL DEFAULT '{}'::jsonb,
    auto_provision          BOOLEAN NOT NULL DEFAULT TRUE,
    is_enabled              BOOLEAN NOT NULL DEFAULT TRUE,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS oidc_identities (
    id          UUID PRIMARY KEY,
    provider_id UUID NOT NULL REFERENCES oidc_providers(id) ON DELETE CASCADE,
    subject     TEXT NOT NULL,
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    email       TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (provider_id, subject)
);
CREATE INDEX IF NOT EXISTS idx_oidc_identities_user ON oidc_identities (user_id);

CREATE TABLE IF NOT EXISTS service_tokens (
    id                 UUID PRIMARY KEY,
    name               TEXT NOT NULL UNIQUE,
    description        TEXT NOT NULL DEFAULT '',
    token_prefix       TEXT NOT NULL,
    token_hash         TEXT NOT NULL UNIQUE,
    allowed_app_ids    JSONB NOT NULL DEFAULT '[]'::jsonb,
    allowed_paths      JSONB NOT NULL DEFAULT '["/**"]'::jsonb,
    allowed_methods    JSONB NOT NULL DEFAULT '["*"]'::jsonb,
    allowed_cidrs      JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    expires_at         TIMESTAMPTZ NOT NULL,
    revoked_at         TIMESTAMPTZ,
    last_used_at       TIMESTAMPTZ,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_service_tokens_active ON service_tokens (token_hash) WHERE revoked_at IS NULL;
