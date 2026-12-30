-- What a workspace really took in from Git, and what GitHub's branches last held.
--
-- A push and a delivery write on top of live branches and may only change what the workspace
-- changed, so the service has to know three things it did not record before.
--
-- Bound the wait for locks: these statements lock `workspaces` and `workspace_bases`, and every
-- later query on those tables queues behind the wait.
SET LOCAL lock_timeout = '10s';

-- The descent of the working files. A revision normally follows the one before it. A row says
-- otherwise: `follows` is the revision whose files it continues (NULL = none, the tree was only
-- stored, or starts anew), and `commit_id` a commit whose files went into it. A branch pointer
-- does not say this: moving one changes no file.
CREATE TABLE workspace_git_lineage (
    tenant_id    text NOT NULL,
    workspace_id uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    revision     bigint NOT NULL CHECK (revision >= 0),
    follows      bigint CHECK (follows >= 0 AND follows < revision),
    commit_id    text CHECK (commit_id <> ''),
    PRIMARY KEY (workspace_id, revision)
);

CREATE INDEX workspace_git_lineage_tenant_idx
    ON workspace_git_lineage (tenant_id, workspace_id);

-- The workspace revision that took the base in. A restore to an older revision leaves the pin
-- behind, and a delivery must not compare with a base its files never held. NULL = recorded
-- before this column existed.
ALTER TABLE workspace_bases ADD COLUMN revision bigint;

-- The head of a remote branch when the workspace last saw it. If the branch no longer contains
-- that commit, somebody rewound it on purpose, and a push must not bring the removed commits back.
CREATE TABLE workspace_git_remotes (
    tenant_id    text NOT NULL,
    workspace_id uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    repo         text NOT NULL,
    branch       text NOT NULL,
    commit_id    text NOT NULL CHECK (commit_id <> ''),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, repo, branch)
);

CREATE INDEX workspace_git_remotes_tenant_idx
    ON workspace_git_remotes (tenant_id, workspace_id);

-- Whether the files that an import stored at `revision` are those of its commit. `differs` lists
-- the paths that are missing or different (submodules, files over the size limit, export
-- attributes), at most 50; an empty array means the import is exact. No row = not checked.
CREATE TABLE workspace_git_import_checks (
    tenant_id    text NOT NULL,
    workspace_id uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    revision     bigint NOT NULL,
    commit_id    text NOT NULL CHECK (commit_id <> ''),
    repo         text NOT NULL,
    -- The import was the whole commit, not a part of it below a root.
    whole        boolean NOT NULL,
    differs      text[] NOT NULL DEFAULT '{}',
    PRIMARY KEY (workspace_id, revision, commit_id)
);

CREATE INDEX workspace_git_import_checks_tenant_idx
    ON workspace_git_import_checks (tenant_id, workspace_id);

-- The commit this service last delivered to a branch, for any source. An upload or inline source
-- keeps no record of what the branch held; it may replace files there only while the branch is
-- still at this commit, because then no one else has written to it.
CREATE TABLE delivered_branch_heads (
    tenant_id  text NOT NULL,
    repo       text NOT NULL,
    branch     text NOT NULL,
    commit_id  text NOT NULL CHECK (commit_id <> ''),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, repo, branch)
);

-- The revisions that a merge or rebase wrote conflict markers into. `settled` is the revision whose
-- commit finished that operation; NULL = still open, or aborted. Files that descend from the first
-- and not from the second are half-merged and must not be committed or delivered.
CREATE TABLE workspace_git_conflicts (
    tenant_id    text NOT NULL,
    workspace_id uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    revision     bigint NOT NULL,
    settled      bigint CHECK (settled >= revision),
    PRIMARY KEY (workspace_id, revision)
);

CREATE INDEX workspace_git_conflicts_tenant_idx
    ON workspace_git_conflicts (tenant_id, workspace_id);
