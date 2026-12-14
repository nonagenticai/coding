-- Durable editable working trees.
--
-- The placeholder `workspaces` table (0002) had no creator and no reader; a job could name a
-- `workspace_id` that did not exist. A workspace is now the agent's editable tree: a tenant-scoped,
-- revisioned set of files stored in Postgres, created empty or snapshotted from an upload or a
-- git repository, mutated atomically through `POST /api/workspaces/apply`, and snapshotted into
-- the existing upload transport when a job runs against it.
--
-- Blobs are content-addressed per tenant so repeated revisions and the immutable base snapshot
-- share bytes. `workspace_base_files` is the tree as it was created, which is what `/diff`
-- compares the current tree against.

ALTER TABLE jobs DROP CONSTRAINT IF EXISTS jobs_workspace_fk;
DROP TABLE IF EXISTS workspaces;

CREATE TABLE workspaces (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   text NOT NULL,
    name        text,
    base_kind   text NOT NULL CHECK (base_kind IN ('empty', 'upload', 'git')),
    base_repo   text,
    base_ref    text,
    base_commit text,
    revision    bigint NOT NULL DEFAULT 1,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz
);

CREATE INDEX workspaces_tenant_idx ON workspaces (tenant_id, created_at DESC);
CREATE INDEX workspaces_expiry_idx ON workspaces (expires_at) WHERE expires_at IS NOT NULL;

CREATE TABLE workspace_blobs (
    tenant_id text NOT NULL,
    sha256    text NOT NULL,
    bytes     bytea NOT NULL,
    PRIMARY KEY (tenant_id, sha256)
);

CREATE TABLE workspace_files (
    tenant_id    text NOT NULL,
    workspace_id uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    path         text NOT NULL,
    sha256       text NOT NULL,
    size         bigint NOT NULL CHECK (size >= 0),
    mode         integer NOT NULL DEFAULT 420 CHECK (mode IN (420, 493)),
    is_binary    boolean NOT NULL DEFAULT false,
    updated_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, path)
);

CREATE INDEX workspace_files_tenant_idx ON workspace_files (tenant_id, workspace_id);

CREATE TABLE workspace_base_files (
    tenant_id    text NOT NULL,
    workspace_id uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    path         text NOT NULL,
    sha256       text NOT NULL,
    size         bigint NOT NULL CHECK (size >= 0),
    mode         integer NOT NULL DEFAULT 420 CHECK (mode IN (420, 493)),
    is_binary    boolean NOT NULL DEFAULT false,
    PRIMARY KEY (workspace_id, path)
);

ALTER TABLE jobs
    ADD CONSTRAINT jobs_workspace_fk
    FOREIGN KEY (workspace_id) REFERENCES workspaces (id) ON DELETE SET NULL;
