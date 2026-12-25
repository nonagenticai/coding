-- Real Containerfile builds for dev-environment specs (U16).
--
-- `dev_env_image_builds` becomes a tracked build state machine keyed by
-- `(tenant_id, content_hash)`: `pending` (builder job enqueued), `building` (claimed),
-- `completed` (pushed to the deployment registry, `image` + `image_digest` recorded) or
-- `failed` (`last_error` carries the typed reason). Rows written by the old fabricated-digest
-- path are marked failed rather than completed, so no caller ever receives a digest no registry
-- holds.
--
-- `workspace_dev_envs.image`/`image_digest` become nullable: a build spec resolved before its
-- build completed records no image reference at all.
--
-- `dev_env_build_tokens` is the per-job capability token the builder Pod presents to upload its
-- OCI archive (`POST /api/jobs/dev-env-build/upload`). Idempotent per job while live, the same
-- pattern as `job_file_tokens` and `job_artifact_tokens`.

ALTER TABLE dev_env_image_builds
    ALTER COLUMN image_digest DROP NOT NULL,
    ADD COLUMN IF NOT EXISTS image text,
    ADD COLUMN IF NOT EXISTS state text NOT NULL DEFAULT 'failed',
    ADD COLUMN IF NOT EXISTS job_id uuid,
    ADD COLUMN IF NOT EXISTS last_error text,
    ADD COLUMN IF NOT EXISTS updated_at timestamptz NOT NULL DEFAULT now();

ALTER TABLE dev_env_image_builds
    ADD CONSTRAINT dev_env_image_builds_state_check
        CHECK (state IN ('pending', 'building', 'completed', 'failed'));

ALTER TABLE dev_env_image_builds ALTER COLUMN state SET DEFAULT 'pending';

-- Legacy rows carry a fabricated `sha256:<content-hash>` digest that no registry serves.
UPDATE dev_env_image_builds
SET state = 'failed',
    last_error = 'legacy fabricated digest; rebuild required'
WHERE state = 'failed' AND image IS NULL;

CREATE INDEX IF NOT EXISTS dev_env_image_builds_job_idx
    ON dev_env_image_builds (tenant_id, job_id)
    WHERE job_id IS NOT NULL;

ALTER TABLE workspace_dev_envs
    ALTER COLUMN image DROP NOT NULL,
    ALTER COLUMN image_digest DROP NOT NULL;

CREATE TABLE dev_env_build_tokens (
    job_id     uuid PRIMARY KEY REFERENCES jobs (id) ON DELETE CASCADE,
    tenant_id  text NOT NULL,
    token      text NOT NULL UNIQUE,
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
