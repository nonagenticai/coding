-- Per-tenant GitHub App configuration, tenant-scoped repository allowlists and an append-only
-- access audit (U14).
--
-- One multi-tenant coding deployment: a tenant (the trusted `X-Tenant-Id` header) configures its
-- own GitHub App installation and source/output/admin/create-org allowlists. The legacy
-- deployment environment variables act as the `default` tenant's configuration for compatibility.
-- `private_key_ref` is a secret reference (a mounted file path or `env:NAME`), never key material;
-- installation tokens are minted service-side and cached in process memory, never stored here.

CREATE TABLE tenant_github_apps (
    tenant_id       text PRIMARY KEY CHECK (char_length(tenant_id) BETWEEN 1 AND 128),
    app_id          text NOT NULL CHECK (app_id ~ '^[0-9]{1,20}$'),
    installation_id text NOT NULL CHECK (installation_id ~ '^[0-9]{1,20}$'),
    private_key_ref text NOT NULL CHECK (char_length(private_key_ref) BETWEEN 1 AND 512),
    state           text NOT NULL CHECK (state IN ('active', 'disabled')),
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE tenant_github_allowlists (
    tenant_id    text PRIMARY KEY CHECK (char_length(tenant_id) BETWEEN 1 AND 128),
    source_repos text[] NOT NULL DEFAULT '{}',
    output_repos text[] NOT NULL DEFAULT '{}',
    admin_repos  text[] NOT NULL DEFAULT '{}',
    create_orgs  text[] NOT NULL DEFAULT '{}',
    updated_at   timestamptz NOT NULL DEFAULT now()
);

-- One row per GitHub-facing access outcome: tenant, operation, repository `owner/name` (or the
-- organisation for a listing), outcome and the typed error code. Payloads, bodies and secrets
-- are never recorded.
CREATE TABLE github_access_audit (
    id         bigserial PRIMARY KEY,
    tenant_id  text NOT NULL CHECK (char_length(tenant_id) BETWEEN 1 AND 128),
    op         text NOT NULL CHECK (char_length(op) BETWEEN 1 AND 128),
    repo       text NOT NULL DEFAULT '' CHECK (char_length(repo) <= 200),
    outcome    text NOT NULL CHECK (outcome IN ('allowed', 'denied', 'error')),
    code       text CHECK (code IS NULL OR char_length(code) <= 64),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX github_access_audit_tenant_idx
    ON github_access_audit (tenant_id, created_at DESC, id DESC);
