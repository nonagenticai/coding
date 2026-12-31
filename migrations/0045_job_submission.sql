-- What is known about a job's source when the job is submitted, and what a recorded run covered.
-- Bound the wait for locks: while this statement queues behind a running transaction, every
-- later query on the table queues behind it.
SET LOCAL lock_timeout = '10s';

-- What a recorded test run covered: `build_scope` of its job's result. NULL means the whole tree.
-- Before `jobs`: recording a run locks `test_runs` first and then, for its foreign key, `jobs`. The
-- other order could deadlock with it.
ALTER TABLE test_runs ADD COLUMN build_scope jsonb;

-- The marker files and symlinks of an uploaded archive, for the profile check at submission. NULL
-- means not known: the row is older than this column, or the archive has too many of them.
ALTER TABLE sources ADD COLUMN landmarks text[];

-- The dependency-cache ref of the workspace revision a job was submitted with. The workspace may be
-- on another ref by the time the job starts.
ALTER TABLE jobs ADD COLUMN workspace_ref text;
