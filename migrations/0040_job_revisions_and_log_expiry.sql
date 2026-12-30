-- The workspace revisions a job runs on, as {workspace id: revision}. The first attempt records
-- them and every later attempt uses them, so the verdict of an adopted Pod is never reported for a
-- revision it did not see.
-- Bound the wait for locks: while this statement queues behind a running transaction, every
-- later query on `jobs` queues behind it.
SET LOCAL lock_timeout = '10s';

ALTER TABLE jobs ADD COLUMN workspace_revisions jsonb NOT NULL DEFAULT '{}'::jsonb;

-- Runner logs whose content has not expired yet, oldest first, for the reaper's bounded sweep.
CREATE INDEX job_artifacts_live_runner_log_idx ON job_artifacts (created_at)
    WHERE kind = 'runner_log' AND data <> '';
