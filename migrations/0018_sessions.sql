-- Interactive workspace sessions: opt-in, TTL-bounded sandbox Pods that hold one pinned
-- workspace revision across calls so long-running dev services and commands can stay alive.
--
-- A session is tenant-scoped. `revision` is the workspace revision pinned when the session
-- opened; `synced_revision` is the workspace revision last synced back into the workspace via
-- `POST /api/sessions/sync` (starts equal to `revision`). `services` stores the bounded list of
-- long-running processes started in the Pod (id, argv, port, pid, state and timestamps).
-- `teardown` stores the last Pod deletion/verification report, and `teardown_verified` says
-- whether the Pod was observed absent; the reaper retries rows whose teardown failed.

CREATE TABLE workspace_sessions (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id         text NOT NULL,
    workspace_id      uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    revision          bigint NOT NULL CHECK (revision >= 0),
    synced_revision   bigint NOT NULL CHECK (synced_revision >= 0),
    status            text NOT NULL CHECK (status IN ('opening', 'open', 'closed', 'expired', 'failed')),
    pod_name          text NOT NULL,
    pod_namespace     text NOT NULL,
    ttl_seconds       integer NOT NULL CHECK (ttl_seconds > 0),
    expires_at        timestamptz NOT NULL,
    created_by        text,
    services          jsonb NOT NULL DEFAULT '[]'::jsonb,
    teardown          jsonb,
    teardown_verified boolean NOT NULL DEFAULT false,
    close_reason      text,
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    closed_at         timestamptz
);

CREATE INDEX workspace_sessions_tenant_idx ON workspace_sessions (tenant_id, created_at DESC);
CREATE INDEX workspace_sessions_workspace_idx ON workspace_sessions (tenant_id, workspace_id);
CREATE INDEX workspace_sessions_expiry_idx ON workspace_sessions (tenant_id, expires_at)
    WHERE status IN ('opening', 'open', 'expired');
CREATE UNIQUE INDEX workspace_sessions_pod_idx ON workspace_sessions (pod_namespace, pod_name);
