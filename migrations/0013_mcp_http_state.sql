-- HTTP MCP adapter state (issue #130).
--
-- Identifiers only: aliases, the current workspace, known revisions, deleted workspaces, job
-- metadata, idempotency keys and SEP-2663 task records. No repository content and no tokens.
-- Every row is scoped by tenant_id and every query binds that tenant.

CREATE TABLE mcp_aliases (
    tenant_id    text NOT NULL,
    alias        text NOT NULL,
    workspace_id text NOT NULL,
    updated_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, alias)
);

CREATE TABLE mcp_current_workspaces (
    tenant_id    text PRIMARY KEY,
    workspace_id text NOT NULL,
    updated_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE mcp_workspace_revisions (
    tenant_id    text NOT NULL,
    workspace_id text NOT NULL,
    revision     bigint NOT NULL,
    updated_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, workspace_id)
);

CREATE TABLE mcp_deleted_workspaces (
    tenant_id    text NOT NULL,
    workspace_id text NOT NULL,
    deleted_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, workspace_id)
);

CREATE TABLE mcp_jobs (
    tenant_id       text NOT NULL,
    job_id          text NOT NULL,
    kind            text NOT NULL,
    workspace_id    text,
    revision        bigint,
    idempotency_key text,
    created_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, job_id)
);

CREATE TABLE mcp_idempotency (
    tenant_id    text NOT NULL,
    key          text NOT NULL,
    action       text NOT NULL,
    workspace_id text,
    job_id       text,
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, key)
);

CREATE TABLE mcp_tasks (
    tenant_id     text NOT NULL,
    task_id       text NOT NULL,
    tool          text NOT NULL,
    created_at    text NOT NULL,
    created_at_ts timestamptz NOT NULL DEFAULT now(),
    ttl_ms        bigint NOT NULL
                  CHECK (ttl_ms BETWEEN 60000 AND 31536000000),
    snapshot      jsonb,
    PRIMARY KEY (tenant_id, task_id)
);

CREATE INDEX mcp_tasks_created_at_idx ON mcp_tasks (created_at_ts);
