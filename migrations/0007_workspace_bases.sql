-- Per-repository bases stored in a workspace.
--
-- A workspace may be created from one GitHub repository and then have several more imported
-- under roots (`sources/a`, `sources/b`). Delivery pins each target repository to the commit its
-- subtree was copied from, and prunes only paths that were recorded as imported from that base.
-- One `workspaces.base_*` triple cannot express that, so the per-repo bases live here.

CREATE TABLE workspace_bases (
    tenant_id    text NOT NULL,
    workspace_id uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    repo         text NOT NULL,
    root         text NOT NULL DEFAULT '',
    git_ref      text,
    commit       text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, repo, root)
);

CREATE INDEX workspace_bases_tenant_idx ON workspace_bases (tenant_id, workspace_id);

-- Paths that came from a repository base, relative to that root. Delivery deletion candidates
-- are exactly these paths; an upstream file the workspace never imported is never touched.
CREATE TABLE workspace_base_entries (
    tenant_id    text NOT NULL,
    workspace_id uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    repo         text NOT NULL,
    root         text NOT NULL DEFAULT '',
    path         text NOT NULL,
    PRIMARY KEY (workspace_id, repo, root, path)
);

CREATE INDEX workspace_base_entries_tenant_idx
    ON workspace_base_entries (tenant_id, workspace_id);

INSERT INTO workspace_bases (tenant_id, workspace_id, repo, root, git_ref, commit)
SELECT tenant_id, id, base_repo, '', base_ref, base_commit
FROM workspaces
WHERE base_kind = 'git' AND base_repo IS NOT NULL AND base_commit IS NOT NULL;

INSERT INTO workspace_base_entries (tenant_id, workspace_id, repo, root, path)
SELECT f.tenant_id, f.workspace_id, w.base_repo, '', f.path
FROM workspace_files f
JOIN workspaces w ON w.id = f.workspace_id
WHERE w.base_kind = 'git' AND w.base_repo IS NOT NULL AND w.base_commit IS NOT NULL;
