-- Security scan tasks and stored scan results.
--
-- Async source scans are durable: `POST /api/security/scan/async` inserts a `queued` row, the
-- in-process worker claims it atomically (`queued` -> `running`), runs the deterministic scan over
-- the tenant's workspace snapshot and completes it in one transaction that also records the stored
-- result. Every row is tenant-scoped, and polling enforces the tenant predicate. Records carry an
-- expiry timestamp; a task past its expiry is reported as expired rather than as pending/clean.

CREATE TABLE security_scan_tasks (
    task_id      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    text NOT NULL,
    workspace_id uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    scan_type    text NOT NULL CHECK (scan_type IN ('full', 'quick', 'targeted')),
    request      jsonb NOT NULL DEFAULT '{}'::jsonb,
    status       text NOT NULL DEFAULT 'queued'
                 CHECK (status IN ('queued', 'running', 'completed', 'failed', 'expired')),
    result       jsonb,
    error        text,
    created_at   timestamptz NOT NULL DEFAULT now(),
    started_at   timestamptz,
    completed_at timestamptz,
    expires_at   timestamptz NOT NULL
);

CREATE INDEX security_scan_tasks_tenant_idx
    ON security_scan_tasks (tenant_id, created_at DESC);
CREATE INDEX security_scan_tasks_expiry_idx
    ON security_scan_tasks (expires_at);

CREATE TABLE security_scan_results (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    text NOT NULL,
    workspace_id uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    task_id      uuid REFERENCES security_scan_tasks (task_id) ON DELETE SET NULL,
    scan_type    text NOT NULL,
    status       text NOT NULL,
    result       jsonb NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz
);

CREATE INDEX security_scan_results_tenant_idx
    ON security_scan_results (tenant_id, workspace_id, created_at DESC);
CREATE INDEX security_scan_results_expiry_idx
    ON security_scan_results (expires_at) WHERE expires_at IS NOT NULL;
