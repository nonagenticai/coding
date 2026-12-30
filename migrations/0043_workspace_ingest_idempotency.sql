-- Idempotency crash window: a git create or git import accepted under an Idempotency-Key
-- records that key on its workspace ingest, so a retry after a crash between acceptance and the
-- idempotency response store returns the same workspace/ingest instead of creating a second one.
-- The key is tenant-scoped and unique only when present.

ALTER TABLE workspace_ingests
    ADD COLUMN idempotency_key text;

CREATE UNIQUE INDEX workspace_ingests_idempotency
    ON workspace_ingests (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;
