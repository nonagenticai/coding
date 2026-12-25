-- Strict tenant-scoped GitHub access (U21): explicit-empty admin allowlist, per-tenant user-scoped
-- token option and rows-only App configuration (an App row may instead carry a user-token
-- reference for a tenant that cannot install an App). Secret references never hold plaintext.

-- `admin_repos` is nullable: NULL means "unset" (elevated writes inherit `output_repos`), while
-- an explicitly empty array denies every elevated write instead of falling back.
ALTER TABLE tenant_github_allowlists
    ALTER COLUMN admin_repos DROP NOT NULL,
    ALTER COLUMN admin_repos DROP DEFAULT;

-- A user-token-only tenant has no App identity. The App columns become nullable and
-- `user_token_ref` is the secret reference (same confinement rules as `private_key_ref`).
ALTER TABLE tenant_github_apps
    ALTER COLUMN app_id DROP NOT NULL,
    ALTER COLUMN installation_id DROP NOT NULL,
    ALTER COLUMN private_key_ref DROP NOT NULL;

ALTER TABLE tenant_github_apps
    ADD COLUMN user_token_ref text CHECK (
        user_token_ref IS NULL
        OR char_length(user_token_ref) BETWEEN 1 AND 512
    );

ALTER TABLE tenant_github_apps
    ADD CONSTRAINT tenant_github_apps_auth_kind CHECK (
        (
            app_id IS NOT NULL
            AND installation_id IS NOT NULL
            AND private_key_ref IS NOT NULL
            AND user_token_ref IS NULL
        )
        OR (
            app_id IS NULL
            AND installation_id IS NULL
            AND private_key_ref IS NULL
            AND user_token_ref IS NOT NULL
        )
    );
