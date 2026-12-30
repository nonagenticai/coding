-- The last delivery of a workspace to a branch.
--
-- A delivery adds its commit on top of the branch head instead of replacing the branch, so it has
-- to tell the workspace's own earlier changes from commits other people pushed there. `revision`
-- is the workspace revision that `commit` carried; the difference between it and the current
-- revision is what the next delivery applies. `include`/`exclude` are that delivery's filters: a
-- path they left out was not delivered.
-- Bound the wait for locks: while this statement queues behind a running transaction, every
-- later query on `workspaces` queues behind it.
SET LOCAL lock_timeout = '10s';

CREATE TABLE workspace_deliveries (
    tenant_id    text NOT NULL,
    workspace_id uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    repo         text NOT NULL,
    branch       text NOT NULL,
    root         text NOT NULL DEFAULT '',
    commit       text NOT NULL,
    revision     bigint NOT NULL CHECK (revision >= 0),
    include      text[] NOT NULL DEFAULT '{}',
    exclude      text[] NOT NULL DEFAULT '{}',
    updated_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, repo, branch, root)
);

CREATE INDEX workspace_deliveries_tenant_idx
    ON workspace_deliveries (tenant_id, workspace_id);
