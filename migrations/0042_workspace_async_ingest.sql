ALTER TABLE workspaces
    ADD COLUMN state text NOT NULL DEFAULT 'ready'
        CHECK (state IN ('creating', 'ready', 'failed')),
    ADD COLUMN error_code text,
    ADD COLUMN error_message text;

CREATE TABLE workspace_ingests (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     text NOT NULL,
    workspace_id  uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    kind          text NOT NULL CHECK (kind IN ('create', 'import')),
    source        jsonb NOT NULL,
    skipped       jsonb NOT NULL DEFAULT '[]',
    state         text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'running', 'done', 'failed')),
    files_done    bigint NOT NULL DEFAULT 0,
    bytes_done    bigint NOT NULL DEFAULT 0,
    error_code    text,
    error_message text,
    lease_until   timestamptz,
    attempts      integer NOT NULL DEFAULT 0,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    finished_at   timestamptz
);
CREATE UNIQUE INDEX workspace_ingests_one_active ON workspace_ingests (workspace_id) WHERE state IN ('queued', 'running');
CREATE INDEX workspace_ingests_due_idx ON workspace_ingests (state, lease_until, created_at);

CREATE TABLE workspace_ingest_files (
    ingest_id  uuid NOT NULL REFERENCES workspace_ingests (id) ON DELETE CASCADE,
    tenant_id  text NOT NULL,
    path       text NOT NULL,
    sha256     text NOT NULL,
    size       bigint NOT NULL,
    mode       integer NOT NULL,
    is_binary  boolean NOT NULL,
    PRIMARY KEY (ingest_id, path)
);
CREATE TABLE workspace_ingest_blobs (
    ingest_id uuid NOT NULL REFERENCES workspace_ingests (id) ON DELETE CASCADE,
    tenant_id text NOT NULL,
    sha256    text NOT NULL,
    PRIMARY KEY (ingest_id, sha256)
);
