-- The resource tier of a job, what a worker shutdown did to it, and its one retry in a larger Pod.
-- Bound the wait for locks: while this statement queues behind a running transaction, every
-- later query on `jobs` queues behind it.
SET LOCAL lock_timeout = '10s';

-- tier:        `light` jobs run in light slots, `heavy` ones under the heavy cap, `wait` ones
--              (ci_wait) in slots of their own. NULL: the job ended before tiers existed.
-- escalation:  set when a light job ran out of memory and was retried once as a heavy job.
-- interrupted: the worker running this claim was told to stop; the next claim uses no attempt.
-- shutdowns:   how often that happened. The worker stops counting, and forgiving, at its limit.
ALTER TABLE jobs
    ADD COLUMN tier text CHECK (tier IN ('light', 'heavy', 'wait')),
    ADD COLUMN escalation jsonb,
    ADD COLUMN interrupted boolean NOT NULL DEFAULT false,
    ADD COLUMN shutdowns integer NOT NULL DEFAULT 0;

-- An API of the previous build inserts no tier while a rollout is under way.
ALTER TABLE jobs ALTER COLUMN tier SET DEFAULT 'heavy';

UPDATE jobs
SET tier = CASE
    WHEN kind IN ('format', 'lock', 'scan', 'sbom', 'sbom_vulns', 'image_scan',
                  'dependency_upgrade', 'crate_map', 'contract', 'github_op', 'github',
                  'repo_create', 'repo_tree', 'repo_file') THEN 'light'
    WHEN kind = 'ci_wait' THEN 'wait'
    ELSE 'heavy'
END
WHERE status IN ('queued', 'running');
