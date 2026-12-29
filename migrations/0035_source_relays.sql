-- Source archives a worker holds in memory instead of storing in `sources`.
--
-- A packed workspace can be over 100 MB. Storing it means sending it to Postgres and reading it
-- back for the runner, both over the link between the worker and the database. A relay row holds
-- only the address of the worker that has the archive: `GET /api/sources/{id}/blob` looks the id
-- and token up here when `sources` has no match and streams the archive from that worker.
--
-- The token is the same kind of capability as `sources.token`, and it is bound to one job. Rows
-- are small; every new relay deletes the expired ones.

CREATE TABLE source_relays (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   text NOT NULL,
    job_id      uuid NOT NULL,
    worker_addr text NOT NULL,
    sha256      text NOT NULL,
    bytes       bigint NOT NULL CHECK (bytes > 0),
    token       text NOT NULL,
    expires_at  timestamptz NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX source_relays_expires_at_idx ON source_relays (expires_at);
