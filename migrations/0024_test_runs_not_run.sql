-- A run that executed zero tests is `not_run`, a third value beside passed/failed/cancelled:
-- neither a pass nor a dressed-up failure. Widens the closed status check on test_runs.
ALTER TABLE test_runs DROP CONSTRAINT test_runs_status_check;
ALTER TABLE test_runs
    ADD CONSTRAINT test_runs_status_check
    CHECK (status IN ('passed', 'failed', 'cancelled', 'not_run'));
