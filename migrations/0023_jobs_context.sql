-- Job context metadata: display-only project, repository and action provenance attached to a
-- job. Callers supply an optional bounded object at submit time (`project_id`, `project_name`,
-- `repo`, `action_id`, `workspace_id`); the Jobs history UI reads it from every job response and
-- the list route may filter on `context->>'project_id'` / `context->>'action_id'`.
--
-- Context is metadata only: no authorization or execution decision reads it. Existing rows
-- default to an empty object, which the API serializes as no `context` field at all.

ALTER TABLE jobs ADD COLUMN IF NOT EXISTS context jsonb NOT NULL DEFAULT '{}'::jsonb;
