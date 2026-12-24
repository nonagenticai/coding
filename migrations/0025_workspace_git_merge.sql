-- Workspace git parity (U15): multi-parent commits, committer/trailers and in-progress
-- merge/rebase state over the durable workspace revision tree.

ALTER TABLE workspace_git_commits
    ADD COLUMN IF NOT EXISTS parents jsonb NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS committer text,
    ADD COLUMN IF NOT EXISTS trailers jsonb NOT NULL DEFAULT '[]'::jsonb;

UPDATE workspace_git_commits
SET parents = jsonb_build_array(parent_commit)
WHERE parent_commit IS NOT NULL
  AND parents = '[]'::jsonb;

-- One in-progress merge or rebase per workspace. The conflict tree is already materialised in
-- workspace_files (and recorded as a workspace revision); this row remembers the operation
-- metadata and the bounded conflict report needed by continue/abort.
CREATE TABLE IF NOT EXISTS workspace_git_operations (
    tenant_id    text NOT NULL,
    workspace_id uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    kind         text NOT NULL CHECK (kind IN ('merge', 'rebase')),
    branch       text NOT NULL CHECK (char_length(branch) BETWEEN 1 AND 255),
    state        jsonb NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id)
);

CREATE INDEX IF NOT EXISTS workspace_git_operations_tenant_idx
    ON workspace_git_operations (tenant_id, workspace_id);
