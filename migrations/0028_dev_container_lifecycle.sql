-- Workspace-bound persistent dev container lifecycle (U10).
--
-- U9 created `workspace_dev_envs` with the resolved spec and the lifecycle state column for one
-- active row per workspace. U10 owns starting, running and tearing down the container: the
-- container's pinned workspace revision, last synced revision, start/close/teardown state and
-- timestamps, plus the bounded server-side bare mirror the checkout is materialised from.
--
-- State is `stopped` (resolved, never opened), `starting`, `running`, `failed`, `closed`
-- (explicit close) or `reaped` (idle/max lifetime). `closed` is added here to the original
-- check so a closed container is distinguishable from a resolved-only row.

ALTER TABLE workspace_dev_envs
    DROP CONSTRAINT IF EXISTS workspace_dev_envs_state_check;

ALTER TABLE workspace_dev_envs
    ADD CONSTRAINT workspace_dev_envs_state_check
    CHECK (state IN ('stopped', 'starting', 'running', 'failed', 'closed', 'reaped'));

ALTER TABLE workspace_dev_envs
    ADD COLUMN IF NOT EXISTS container_revision bigint
        CHECK (container_revision IS NULL OR container_revision >= 0),
    ADD COLUMN IF NOT EXISTS synced_revision bigint
        CHECK (synced_revision IS NULL OR synced_revision >= 0),
    ADD COLUMN IF NOT EXISTS started_at timestamptz,
    ADD COLUMN IF NOT EXISTS closed_at timestamptz,
    ADD COLUMN IF NOT EXISTS teardown jsonb,
    ADD COLUMN IF NOT EXISTS teardown_verified boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS close_reason text;

CREATE INDEX IF NOT EXISTS workspace_dev_envs_due_idx
    ON workspace_dev_envs (tenant_id, expires_at)
    WHERE state IN ('starting', 'running');

-- The bounded bare mirror imported server-side from the workspace base repository (fetched with
-- the tenant App token when one is configured; never with a Pod credential). One mirror per
-- workspace; the archive is a gzip tar of a bare git repository bounded by the workspace caps.
CREATE TABLE IF NOT EXISTS workspace_dev_mirrors (
    tenant_id         text NOT NULL,
    workspace_id      uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    source_key        text NOT NULL,
    repo              text,
    base_ref          text NOT NULL,
    base_commit_meta  text,
    branch            text NOT NULL,
    base_commit       text NOT NULL,
    tree_sha          text NOT NULL,
    entries           integer NOT NULL CHECK (entries >= 0),
    size_bytes        bigint NOT NULL CHECK (size_bytes >= 0),
    archive           bytea NOT NULL,
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, workspace_id)
);
