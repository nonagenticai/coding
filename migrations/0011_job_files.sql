-- Changed files returned through the job artifact transport.
--
-- A mutating job (`format`, `lock`, `dependency_upgrade` apply) may change more files than fit
-- the runner's bounded NDJSON result line. Those files are uploaded by the Pod with a per-job
-- capability token and paged back to the tenant through `POST /api/jobs/files`. Rows follow the
-- job's lifecycle (ON DELETE CASCADE) and keep their upload order in `ordinal`.

CREATE TABLE job_files (
    tenant_id  text NOT NULL,
    job_id     uuid NOT NULL REFERENCES jobs (id) ON DELETE CASCADE,
    ordinal    integer NOT NULL CHECK (ordinal >= 1),
    path       text NOT NULL,
    sha256     text NOT NULL,
    size       bigint NOT NULL CHECK (size >= 0),
    encoding   text NOT NULL DEFAULT 'gzip+base64',
    data       text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (job_id, ordinal)
);

CREATE INDEX job_files_tenant_job_idx ON job_files (tenant_id, job_id, ordinal);

-- The capability token the worker mints for one job's Pod to upload changed files. Idempotent
-- per job while live, like a source download token, so a reattached Pod keeps its credential.
CREATE TABLE job_file_tokens (
    job_id     uuid PRIMARY KEY REFERENCES jobs (id) ON DELETE CASCADE,
    tenant_id  text NOT NULL,
    token      text NOT NULL UNIQUE,
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
