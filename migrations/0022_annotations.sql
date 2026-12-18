-- AI-boundary annotations: append-only, tenant-scoped records attached to a workspace revision
-- or a job. No model call writes here: callers record notes, reviews, evidence summaries and
-- ArchiMate classification proposals. Rows are never overwritten in place: the only updates are
-- the explicit lifecycle transitions `active -> superseded` (set `superseded_by`) and
-- `active -> deleted` (set `deleted_at`), each guarded on `status = 'active'`.
--
-- `target_kind = 'workspace_revision'` requires a workspace and revision and forbids `job_id`;
-- `target_kind = 'job'` requires `job_id` and forbids `revision` (a job annotation may also
-- carry the workspace id the job ran against, when known).

CREATE TABLE annotations (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     text NOT NULL,
    target_kind   text NOT NULL CHECK (target_kind IN ('workspace_revision', 'job')),
    workspace_id  uuid REFERENCES workspaces (id) ON DELETE CASCADE,
    revision      bigint CHECK (revision IS NULL OR revision >= 0),
    job_id        uuid REFERENCES jobs (id) ON DELETE SET NULL,
    kind          text NOT NULL CHECK (kind IN ('note', 'review', 'proposal', 'evidence')),
    title         text NOT NULL CHECK (char_length(title) BETWEEN 1 AND 200),
    body          text NOT NULL DEFAULT '' CHECK (char_length(body) <= 20000),
    content       jsonb NOT NULL DEFAULT '{}'::jsonb
                  CHECK (jsonb_typeof(content) = 'object' AND pg_column_size(content) <= 65536),
    author        text NOT NULL CHECK (char_length(author) BETWEEN 1 AND 200),
    source        text NOT NULL DEFAULT 'api' CHECK (char_length(source) BETWEEN 1 AND 100),
    status        text NOT NULL DEFAULT 'active'
                  CHECK (status IN ('active', 'superseded', 'deleted')),
    supersedes    uuid REFERENCES annotations (id) ON DELETE SET NULL,
    superseded_by uuid REFERENCES annotations (id) ON DELETE SET NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    deleted_at    timestamptz,
    CHECK (
        (target_kind = 'workspace_revision'
            AND workspace_id IS NOT NULL
            AND revision IS NOT NULL
            AND job_id IS NULL)
        OR
        (target_kind = 'job'
            AND job_id IS NOT NULL
            AND revision IS NULL)
    ),
    CHECK (supersedes IS NULL OR supersedes <> id),
    CHECK (superseded_by IS NULL OR superseded_by <> id),
    CHECK (
        (status = 'active' AND superseded_by IS NULL AND deleted_at IS NULL)
        OR (status = 'superseded' AND superseded_by IS NOT NULL AND deleted_at IS NULL)
        OR (status = 'deleted' AND deleted_at IS NOT NULL AND superseded_by IS NULL)
    )
);

CREATE INDEX annotations_tenant_workspace_idx
    ON annotations (tenant_id, workspace_id, revision, created_at DESC, id DESC);

CREATE INDEX annotations_tenant_job_idx
    ON annotations (tenant_id, job_id, created_at DESC, id DESC);

CREATE INDEX annotations_tenant_created_idx
    ON annotations (tenant_id, created_at DESC, id DESC);

-- Each annotation may be explicitly superseded at most once.
CREATE UNIQUE INDEX annotations_supersedes_uniq
    ON annotations (supersedes)
    WHERE supersedes IS NOT NULL;
