-- Real upstream ancestry for workspace git.
--
-- A fetch used to record GitHub's tree under a synthetic commit whose only parent was the old
-- local head, so nothing connected the workspace history to the remote one and a push after a
-- fetch could never be a fast-forward. A fetched commit is now stored under its real SHA with its
-- real parents.
--
-- `upstream_repo` marks a commit that exists on GitHub and was not authored in the workspace
-- (NULL = authored here); `upstream_ref` is the ref it was last fetched from.
-- Bound the wait for locks: while this statement queues behind a running transaction, every
-- later query on `workspace_git_commits` queues behind it.
SET LOCAL lock_timeout = '10s';

ALTER TABLE workspace_git_commits
    ADD COLUMN upstream_repo text,
    ADD COLUMN upstream_ref text;

-- Ancestor facts between commits whose connecting history is not stored in the workspace. Each
-- row was answered by GitHub's compare API: `ancestor` is reachable from `descendant`.
CREATE TABLE workspace_git_ancestry (
    tenant_id    text NOT NULL,
    workspace_id uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    descendant   text NOT NULL CHECK (char_length(descendant) BETWEEN 40 AND 64),
    ancestor     text NOT NULL CHECK (char_length(ancestor) BETWEEN 40 AND 64),
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, descendant, ancestor),
    CHECK (descendant <> ancestor)
);

CREATE INDEX workspace_git_ancestry_tenant_idx
    ON workspace_git_ancestry (tenant_id, workspace_id);
