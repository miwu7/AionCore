-- Migration 013: Single-tenant multi-account foundations.
--
-- Adds user role/status fields and an external identity binding table for
-- DingTalk and future enterprise identity providers.

ALTER TABLE users
    ADD COLUMN role TEXT NOT NULL DEFAULT 'member'
    CHECK(role IN ('admin', 'member'));

ALTER TABLE users
    ADD COLUMN disabled_at INTEGER;

UPDATE users
SET role = 'admin'
WHERE id = 'system_default_user';

CREATE TABLE IF NOT EXISTS external_identities (
    id                TEXT PRIMARY KEY NOT NULL,
    user_id           TEXT NOT NULL,
    provider          TEXT NOT NULL,
    provider_user_id  TEXT NOT NULL,
    provider_union_id TEXT,
    provider_org_id   TEXT,
    display_name      TEXT,
    email             TEXT,
    mobile            TEXT,
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    UNIQUE(provider, provider_user_id, provider_org_id)
);
CREATE INDEX IF NOT EXISTS idx_external_identities_user_id ON external_identities(user_id);
CREATE INDEX IF NOT EXISTS idx_external_identities_provider_org ON external_identities(provider, provider_org_id);

