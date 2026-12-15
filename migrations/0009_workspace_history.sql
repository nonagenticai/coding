-- Immutable workspace revision history.
--
-- Every mutation of a workspace records the resulting tree as an immutable manifest in
-- `workspace_revisions` + `workspace_revision_files`, in the same transaction as the mutation,
-- referencing the tenant-scoped content-addressed `workspace_blobs` rows. Revision 0 is always
-- the creation/base snapshot (`workspace_base_files`); the initial workspace revision (1) records
-- the same tree with cause `create`, and every apply/import/restore records the new revision with
-- its cause. `label` is the optional name set by `POST /api/workspaces/checkpoint`.
--
-- Blob garbage collection must keep blobs referenced by revision files as well as by the current
-- tree and base snapshot.

CREATE TABLE workspace_revisions (
    tenant_id    text NOT NULL,
    workspace_id uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    revision     bigint NOT NULL CHECK (revision >= 0),
    cause        text NOT NULL CHECK (cause IN ('base', 'create', 'apply', 'import', 'restore', 'snapshot')),
    label        text,
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, revision)
);

CREATE INDEX workspace_revisions_tenant_idx
    ON workspace_revisions (tenant_id, workspace_id, revision);

-- Mode 40960 (0o120000) records an in-tree symlink, matching `0010_workspace_symlinks.sql`.
CREATE TABLE workspace_revision_files (
    tenant_id    text NOT NULL,
    workspace_id uuid NOT NULL,
    revision     bigint NOT NULL,
    path         text NOT NULL,
    sha256       text NOT NULL,
    size         bigint NOT NULL CHECK (size >= 0),
    mode         integer NOT NULL DEFAULT 420 CHECK (mode IN (420, 493, 40960)),
    is_binary    boolean NOT NULL DEFAULT false,
    PRIMARY KEY (workspace_id, revision, path),
    FOREIGN KEY (workspace_id, revision)
        REFERENCES workspace_revisions (workspace_id, revision) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, sha256)
        REFERENCES workspace_blobs (tenant_id, sha256)
);

CREATE INDEX workspace_revision_files_tenant_idx
    ON workspace_revision_files (tenant_id, workspace_id, revision);

CREATE INDEX workspace_revision_files_blob_idx
    ON workspace_revision_files (tenant_id, sha256);

-- Backfill existing workspaces: revision 0 from the base snapshot and a `snapshot` manifest for
-- the current tree, so every pre-existing workspace has a restorable history immediately.
INSERT INTO workspace_revisions (tenant_id, workspace_id, revision, cause)
SELECT tenant_id, id, 0, 'base'
FROM workspaces
ON CONFLICT (workspace_id, revision) DO NOTHING;

INSERT INTO workspace_revision_files
    (tenant_id, workspace_id, revision, path, sha256, size, mode, is_binary)
SELECT b.tenant_id, b.workspace_id, 0, b.path, b.sha256, b.size, b.mode, b.is_binary
FROM workspace_base_files b
ON CONFLICT (workspace_id, revision, path) DO NOTHING;

INSERT INTO workspace_revisions (tenant_id, workspace_id, revision, cause)
SELECT tenant_id, id, revision, 'snapshot'
FROM workspaces
WHERE revision > 0
ON CONFLICT (workspace_id, revision) DO NOTHING;

INSERT INTO workspace_revision_files
    (tenant_id, workspace_id, revision, path, sha256, size, mode, is_binary)
SELECT f.tenant_id, f.workspace_id, w.revision, f.path, f.sha256, f.size, f.mode, f.is_binary
FROM workspace_files f
JOIN workspaces w ON w.id = f.workspace_id AND w.tenant_id = f.tenant_id
ON CONFLICT (workspace_id, revision, path) DO NOTHING;
