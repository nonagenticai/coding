-- What is known about a job's source when the job is submitted.
-- Bound the wait for locks: while this statement queues behind a running transaction, every
-- later query on the table queues behind it.
SET LOCAL lock_timeout = '10s';

-- The marker files and symlinks of an uploaded archive, for the profile check at submission. NULL
-- means not known: the row is older than this column, or the archive has too many of them.
ALTER TABLE sources ADD COLUMN landmarks text[];

-- The dependency-cache ref of the workspace revision a job was submitted with. The workspace may be
-- on another ref by the time the job starts.
ALTER TABLE jobs ADD COLUMN workspace_ref text;

-- What a recorded test run covered: `build_scope` of its job's result. NULL means the whole tree.
ALTER TABLE test_runs ADD COLUMN build_scope jsonb;
