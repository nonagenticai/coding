-- Workspace roots: where each root of a multi-repository workspace came from and whether it is
-- read-only.
--
-- A workspace created empty, from an upload or from a git repository has root '' (the whole
-- tree). `POST /api/workspaces/import` adds a root at its destination prefix (for example
-- `sources/billing`) with the origin of the imported tree. A root may be marked `read_only`: a
-- mutating workspace operation (apply, evaluate changes, restore, delivery or another import)
-- targeting a path under it is refused with `path_protected` before any revision is written.
--
-- `workspace_bases` remains the git delivery pin/prune record; this table is the origin and
-- protection surface returned by workspace status.

CREATE TABLE workspace_roots (
    tenant_id     text NOT NULL,
    workspace_id  uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    root          text NOT NULL DEFAULT '',
    origin_kind   text NOT NULL CHECK (origin_kind IN ('empty', 'upload', 'git')),
    origin_repo   text,
    origin_ref    text,
    origin_commit text,
    read_only     boolean NOT NULL DEFAULT false,
    created_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, root)
);

CREATE INDEX workspace_roots_tenant_idx ON workspace_roots (tenant_id, workspace_id);

-- Backfill existing workspaces: the whole-tree root from the base, then every git base root.
INSERT INTO workspace_roots
    (tenant_id, workspace_id, root, origin_kind, origin_repo, origin_ref, origin_commit, read_only)
SELECT tenant_id, id, '', base_kind, base_repo, base_ref, base_commit, false
FROM workspaces
ON CONFLICT (workspace_id, root) DO NOTHING;

INSERT INTO workspace_roots
    (tenant_id, workspace_id, root, origin_kind, origin_repo, origin_ref, origin_commit, read_only)
SELECT tenant_id, workspace_id, root, 'git', repo, git_ref, commit, false
FROM workspace_bases
WHERE root <> ''
ON CONFLICT (workspace_id, root) DO NOTHING;
