-- Git blob SHA-1 for workspace blobs, for metadata-only git tree hashing.
--
-- Git addresses a file blob as sha1("blob <byte-length>\0" || content). That value cannot be
-- derived from the stored sha256, so push and commit compute it once per blob inside Postgres
-- with pgcrypto and cache it on the blob row; `state::load_tree_meta` can then list a whole tree
-- (path, mode, sha256, blob SHA-1) without transferring blob payloads to the service.
--
-- pgcrypto is installed once into `public` (it is a trusted extension, installable by the
-- database owner) so schema-isolated test databases share one database-global copy. The helper
-- function is created in the migration's current schema and refers to the schema the extension
-- actually lives in.
--
-- `lock_timeout` bounds every lock wait this migration takes (the ALTER TABLE and the extension
-- install) so it fails and rolls back rather than queueing readers and writers behind a long
-- query; change migrations run at deploy time and can be retried.

SET LOCAL lock_timeout = '10s';

DO $$
BEGIN
    PERFORM pg_advisory_xact_lock(4204171002);
END
$$;
CREATE EXTENSION IF NOT EXISTS pgcrypto SCHEMA public;

ALTER TABLE workspace_blobs
    ADD COLUMN IF NOT EXISTS git_sha1 text;

DO $$
DECLARE
    ext_schema text;
BEGIN
    SELECT n.nspname INTO ext_schema
    FROM pg_extension e
    JOIN pg_namespace n ON n.oid = e.extnamespace
    WHERE e.extname = 'pgcrypto';
    EXECUTE format(
        $sql$
        CREATE OR REPLACE FUNCTION coding_git_blob_sha1(data bytea)
        RETURNS text
        LANGUAGE sql
        IMMUTABLE
        STRICT
        AS $fn$
            SELECT encode(
                %I.digest(
                    convert_to('blob ' || octet_length(data)::text, 'UTF8')
                        || decode('00', 'hex')
                        || data,
                    'sha1'
                ),
                'hex'
            )
        $fn$
        $sql$,
        ext_schema
    );
END
$$;
