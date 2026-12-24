-- Dev environments: the resolved `coding.dev_env_spec/1` record for one workspace plus the
-- tenant-scoped, content-addressed image-build cache.
--
-- `workspace_dev_envs` holds one active row per workspace (tenant-scoped): the resolved spec
-- JSON, where it came from (`repository` manifest, `caller` definition or `detected` profile),
-- the manifest path/hash, the override reason, the pinned image digest and the lifecycle state.
-- U9 only resolves and records (`stopped`); U10 owns starting and running the container.
--
-- `dev_env_image_builds` caches a Containerfile build by content hash: the first resolution
-- records the digest with `builds = 1`, every later resolution for the same content returns the
-- cached digest without rebuilding (the `builds` counter never increments on conflict).

CREATE TABLE workspace_dev_envs (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        text NOT NULL,
    workspace_id     uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    revision         bigint NOT NULL CHECK (revision >= 0),
    spec             jsonb NOT NULL,
    provenance       text NOT NULL CHECK (provenance IN ('repository', 'caller', 'detected')),
    manifest_path    text,
    manifest_hash    text,
    override_reason  text,
    image            text NOT NULL,
    image_digest     text NOT NULL,
    resource_profile jsonb NOT NULL DEFAULT '{}'::jsonb,
    state            text NOT NULL CHECK (state IN ('stopped', 'starting', 'running', 'failed', 'reaped')),
    pod_name         text,
    pod_namespace    text,
    last_error       text,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    last_used        timestamptz,
    expires_at       timestamptz
);

CREATE UNIQUE INDEX workspace_dev_envs_workspace_idx
    ON workspace_dev_envs (tenant_id, workspace_id);

CREATE TABLE dev_env_image_builds (
    tenant_id     text NOT NULL,
    content_hash  text NOT NULL,
    image_digest  text NOT NULL,
    base_image    text NOT NULL,
    containerfile text NOT NULL,
    builds        integer NOT NULL DEFAULT 1 CHECK (builds >= 1),
    created_at    timestamptz NOT NULL DEFAULT now(),
    last_used_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, content_hash)
);
