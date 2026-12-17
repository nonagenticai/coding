-- Complete report artifacts returned through the job artifact transport.
--
-- An analyze job (for example the `duplication` family in `artifact` report mode) may produce a
-- report larger than the bounded NDJSON result line. The runner Pod uploads the gzip+JSON
-- report with a per-job capability token and the tenant fetches it through
-- `POST /api/jobs/artifacts`. One row per (job, kind, source_key); a retry replaces the
-- deterministic report. `source_key` is the empty string for a single-source job and the named
-- source for a multi-source job.

CREATE TABLE job_artifacts (
    tenant_id        text NOT NULL,
    job_id           uuid NOT NULL REFERENCES jobs (id) ON DELETE CASCADE,
    kind             text NOT NULL,
    source_key       text NOT NULL DEFAULT '',
    format           text NOT NULL,
    encoding         text NOT NULL,
    sha256           text NOT NULL,
    bytes            bigint NOT NULL CHECK (bytes >= 0),
    compressed_bytes bigint NOT NULL CHECK (compressed_bytes >= 0),
    data             text NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (job_id, kind, source_key)
);

CREATE INDEX job_artifacts_tenant_job_idx ON job_artifacts (tenant_id, job_id, kind);

-- The capability token the worker mints for one job's Pod to upload a report artifact.
-- Idempotent per job while live, like a source download token.
CREATE TABLE job_artifact_tokens (
    job_id     uuid PRIMARY KEY REFERENCES jobs (id) ON DELETE CASCADE,
    tenant_id  text NOT NULL,
    token      text NOT NULL UNIQUE,
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
