-- Honest terminal job statuses.
--
-- A job's `status` used to be able to say `succeeded` while its result said `unsupported` or
-- `timeout`: the runner's verdict lived only inside `result`, and every consumer keying on the
-- row read a non-run as green. `complete_job` now maps `result.status` onto this column, and the
-- two new values are terminal non-passes, never successes.
ALTER TABLE jobs DROP CONSTRAINT IF EXISTS jobs_status_check;

ALTER TABLE jobs
    ADD CONSTRAINT jobs_status_check
    CHECK (status IN (
        'queued',
        'running',
        'succeeded',
        'failed',
        'cancelled',
        'unsupported',
        'timed_out'
    ));
