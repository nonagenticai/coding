-- Workspace git metadata, PR validation support and GitHub App webhook intake.
--
-- A workspace keeps its durable tree and immutable revision history in the existing
-- `workspaces`/`workspace_files`/`workspace_revisions`/`workspace_blobs` tables. Git state is
-- metadata over those revisions: branches point at local commits, each commit maps to one
-- workspace revision (a checkpoint/snapshot), and each branch remembers the remote base and the
-- last explicitly pushed commit. No hidden remote write is implied by a commit or a restore.

CREATE TABLE workspace_git_state (
    tenant_id      text NOT NULL,
    workspace_id   uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    current_branch text NOT NULL CHECK (char_length(current_branch) BETWEEN 1 AND 255),
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id)
);

CREATE INDEX workspace_git_state_tenant_idx
    ON workspace_git_state (tenant_id, workspace_id);

CREATE TABLE workspace_git_branches (
    tenant_id      text NOT NULL,
    workspace_id   uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    name           text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 255),
    head_commit    text,
    base_repo      text,
    base_ref       text,
    base_commit    text,
    pushed_commit  text,
    pushed_revision bigint CHECK (pushed_revision IS NULL OR pushed_revision >= 0),
    pushed_at      timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, name)
);

CREATE INDEX workspace_git_branches_tenant_idx
    ON workspace_git_branches (tenant_id, workspace_id, created_at);

CREATE TABLE workspace_git_commits (
    tenant_id        text NOT NULL,
    workspace_id     uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    commit_id        text NOT NULL CHECK (char_length(commit_id) = 64),
    branch           text NOT NULL CHECK (char_length(branch) BETWEEN 1 AND 255),
    parent_commit    text,
    revision         bigint NOT NULL CHECK (revision >= 0),
    message          text NOT NULL CHECK (char_length(message) BETWEEN 1 AND 10000),
    author           text,
    pushed_commit    text,
    created_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, commit_id)
);

CREATE INDEX workspace_git_commits_tenant_idx
    ON workspace_git_commits (tenant_id, workspace_id, created_at);

CREATE INDEX workspace_git_commits_branch_idx
    ON workspace_git_commits (workspace_id, branch, created_at DESC);

-- GitHub App webhook deliveries, stored idempotently per tenant + delivery id. The unique
-- primary key makes a redelivery a no-op: the handler returns success without re-processing.
CREATE TABLE github_webhook_events (
    tenant_id     text NOT NULL,
    delivery_id   text NOT NULL CHECK (char_length(delivery_id) BETWEEN 1 AND 128),
    event         text NOT NULL CHECK (char_length(event) BETWEEN 1 AND 128),
    action        text,
    payload       jsonb NOT NULL,
    payload_bytes bigint NOT NULL CHECK (payload_bytes >= 0),
    received_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, delivery_id)
);

CREATE INDEX github_webhook_events_tenant_received_idx
    ON github_webhook_events (tenant_id, received_at DESC);
