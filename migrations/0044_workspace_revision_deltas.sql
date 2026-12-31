-- Sparse revision manifests: a revision may be a delta over an earlier revision.
--
-- A fetch that moves a branch touches a handful of files of a large tree. Writing a full copy of
-- every path into `workspace_revision_files` for the new revision is unbounded work, so a new
-- revision may instead name a `base_revision` (always a smaller revision of the same workspace)
-- and carry only its changed paths in `workspace_revision_files` plus its removed paths in
-- `workspace_revision_removed`. `base_revision IS NULL` is a full manifest; every existing row
-- keeps that meaning.
--
-- Every reader resolves a revision through `workspace_revision_tree(tenant, workspace, revision)`,
-- which overlays the chain of deltas over its full base and returns the complete file set. All
-- physical rows of a revision stay in `workspace_revision_files`, so blob GC (which keeps any blob
-- referenced by any physical revision row) keeps every blob a sparse chain references, and older
-- revisions stay restorable.

ALTER TABLE workspace_revisions
    ADD COLUMN base_revision bigint;

ALTER TABLE workspace_revisions
    ADD CONSTRAINT workspace_revisions_base_fk
    FOREIGN KEY (workspace_id, base_revision)
        REFERENCES workspace_revisions (workspace_id, revision) ON DELETE CASCADE,
    ADD CONSTRAINT workspace_revisions_base_before
    CHECK (base_revision IS NULL OR base_revision < revision);

CREATE TABLE workspace_revision_removed (
    tenant_id    text NOT NULL,
    workspace_id uuid NOT NULL,
    revision     bigint NOT NULL,
    path         text NOT NULL,
    PRIMARY KEY (workspace_id, revision, path),
    FOREIGN KEY (workspace_id, revision)
        REFERENCES workspace_revisions (workspace_id, revision) ON DELETE CASCADE
);

CREATE INDEX workspace_revision_removed_tenant_idx
    ON workspace_revision_removed (tenant_id, workspace_id, revision);

-- The complete tree of one recorded revision: the revision's own rows, then its base revision's
-- rows for every path the newer side neither carries nor removed, walking the base chain.
-- Depth 0 is the requested revision. A removed path hides every row of a deeper (older) revision;
-- a newer row wins over a base row.
CREATE OR REPLACE FUNCTION workspace_revision_tree(
    p_tenant text,
    p_workspace uuid,
    p_revision bigint
)
RETURNS TABLE (path text, sha256 text, size bigint, mode integer, is_binary boolean)
LANGUAGE sql
STABLE
AS $$
    WITH RECURSIVE chain AS (
        SELECT p_revision AS revision, 0::integer AS depth
        UNION ALL
        SELECT r.base_revision, c.depth + 1
        FROM chain c
        JOIN workspace_revisions r
          ON r.tenant_id = p_tenant
         AND r.workspace_id = p_workspace
         AND r.revision = c.revision
        WHERE r.base_revision IS NOT NULL
    ),
    candidates AS (
        SELECT f.path, f.sha256, f.size, f.mode, f.is_binary, c.depth
        FROM chain c
        JOIN workspace_revision_files f
          ON f.tenant_id = p_tenant
         AND f.workspace_id = p_workspace
         AND f.revision = c.revision
    ),
    removals AS (
        SELECT x.path, min(c.depth) AS depth
        FROM chain c
        JOIN workspace_revision_removed x
          ON x.tenant_id = p_tenant
         AND x.workspace_id = p_workspace
         AND x.revision = c.revision
        GROUP BY x.path
    )
    SELECT DISTINCT ON (c.path) c.path, c.sha256, c.size, c.mode, c.is_binary
    FROM candidates c
    LEFT JOIN removals m ON m.path = c.path
    WHERE m.depth IS NULL OR m.depth >= c.depth
    ORDER BY c.path, c.depth
$$;
