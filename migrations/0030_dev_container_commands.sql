-- Dev-container commands, background commands and loopback services (U11).
--
-- `workspace_dev_envs` already carries the U10 lifecycle. U11 adds the bounded per-container
-- runtime state: background command records (`cmd-1`, ...) and started service records
-- (built-in `postgres`/`redis` and custom spec services). Records hold ids, argv, ports, pids,
-- states, exit codes/signals and timestamps — never environment values or DSNs, which are
-- injected into the commanding child only and never persisted.
--
-- The state is in-memory state of the running Pod: clearing it on reconstruct/close/reap matches
-- the U10 contract that a reconstructed container reports lost in-memory state and services.

ALTER TABLE workspace_dev_envs
    ADD COLUMN IF NOT EXISTS runtime_commands jsonb NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS runtime_services jsonb NOT NULL DEFAULT '[]'::jsonb;
