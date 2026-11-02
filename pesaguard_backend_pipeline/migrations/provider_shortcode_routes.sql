CREATE TABLE IF NOT EXISTS provider_shortcode_routes (
    id VARCHAR(64) PRIMARY KEY,
    shortcode VARCHAR(32) NOT NULL,
    tenant_id VARCHAR(128) NOT NULL,
    provider_id VARCHAR(64) NOT NULL REFERENCES payment_providers(id) ON DELETE CASCADE,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_provider_shortcode_routes_shortcode UNIQUE (shortcode),
    CONSTRAINT uq_provider_shortcode_routes_provider UNIQUE (provider_id)
);

CREATE INDEX IF NOT EXISTS ix_provider_shortcode_routes_tenant
    ON provider_shortcode_routes (tenant_id);

-- Callback processing needs a global, read-only lookup before tenant-scoped
-- transaction ingestion. Application code must only write mappings through
-- the authenticated provider verification workflow.
REVOKE ALL ON TABLE provider_shortcode_routes FROM PUBLIC;
