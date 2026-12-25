-- Dev-environment runtime truth (U17): setup execution records and the persisted caller
-- definition used to re-resolve a dev environment on open/reopen.
--
-- `setup_state` is `pending` until the first successful container start runs the resolved
-- `setup` commands (`completed`) or one fails (`failed`); `setup_result` holds the bounded
-- per-command outcomes (argv, cwd, exit code, signal, duration, bounded stdout/stderr and
-- truncation flags). A new Pod start resets both to pending/NULL.
--
-- `definition` stores the caller-supplied definition JSON when the row's provenance is `caller`,
-- so open/reopen can re-resolve the same source at a newer workspace revision. Repository
-- manifests are re-read from the workspace tree and detection is re-run from its root markers;
-- both leave this column NULL.

ALTER TABLE workspace_dev_envs
    ADD COLUMN IF NOT EXISTS definition jsonb,
    ADD COLUMN IF NOT EXISTS setup_state text NOT NULL DEFAULT 'pending'
        CHECK (setup_state IN ('pending', 'completed', 'failed')),
    ADD COLUMN IF NOT EXISTS setup_result jsonb;
