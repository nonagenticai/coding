-- Job idempotency: compare the request and stop replaying a terminal failure forever.
--
-- A key deduplicates a request while its job is live or after it succeeded. Once a job ends in
-- any non-succeeded terminal state the caller may retry with the same key as a new job. The
-- request hash turns reusing a live/succeeded key for a different request into a conflict.

ALTER TABLE jobs ADD COLUMN IF NOT EXISTS request_hash text;

DROP INDEX IF EXISTS jobs_tenant_idempotency_uniq;

CREATE UNIQUE INDEX jobs_tenant_active_idempotency_uniq
    ON jobs (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL AND status IN ('queued', 'running', 'succeeded');
