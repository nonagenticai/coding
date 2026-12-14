-- Idempotency keys for mutating workspace routes.
--
-- A conveyor tool call carries an Idempotency-Key; a retried call with the same key and request
-- replays the stored response instead of applying the batch twice. A claim row with a null body
-- is a request in flight; a claim older than two minutes is treated as abandoned and reclaimed.

CREATE TABLE workspace_idempotency (
    tenant_id    text NOT NULL,
    key          text NOT NULL,
    action       text NOT NULL,
    request_hash text NOT NULL,
    status       integer,
    body         jsonb,
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, key)
);

CREATE INDEX workspace_idempotency_created_idx ON workspace_idempotency (tenant_id, created_at);
