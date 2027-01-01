//! Postgres access for workspace trees.
//!
//! Like [`crate::store`], every query is tenant-scoped and uses runtime queries only. A
//! workspace's files are stored as content-addressed blobs plus per-file metadata; mutations run
//! in one transaction under the workspace's row lock, so concurrent applies are serialised and an
//! optional `expected_revision` turns a lost update into a `409 revision_conflict` instead of a
//! silent clobber. Each mutation also records an immutable revision manifest in
//! `workspace_revisions` + `workspace_revision_files` in that same transaction, with revision 0
//! holding the creation/base snapshot.

use std::collections::{BTreeSet, HashMap, HashSet};

use axum::http::StatusCode;
use serde::Serialize;
use sqlx::PgPool;
use tokio::sync::mpsc;
use utoipa::ToSchema;

use crate::dev_container::git_checkout;
use crate::error::AppError;
use crate::source_archive::SkippedEntry;
use crate::workspace::{
    EditOp, OpOutcome, Tree, TreeFile, WorkspaceError, apply_bounded_ops, apply_ops, is_binary,
    op_paths, path_under_root, sha256_hex, validate_path,
};
use crate::workspace_git::lineage;

/// Metadata of one workspace as the API returns it.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WorkspaceMeta {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub base_kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_repo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_commit: Option<String>,
    pub revision: i64,
    pub files: i64,
    pub bytes: i64,
    /// `creating`, `ready` or `failed`.
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    /// Progress of the workspace's latest git ingest, if it had one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ingest: Option<IngestProgress>,
    pub created_at: String,
    pub updated_at: String,
    /// The workspace's roots with their origin and protection; populated by
    /// [`get`], empty on list pages.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roots: Vec<WorkspaceRoot>,
}

/// Progress of one git-sourced workspace ingest.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct IngestProgress {
    /// `create` or `import`.
    pub kind: String,
    /// `queued`, `running`, `done` or `failed`.
    pub state: String,
    pub files_done: i64,
    pub bytes_done: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    /// Source entries the tarball stream skipped, once it finished streaming (always an
    /// array; `[]` when nothing was skipped).
    #[serde(default)]
    pub skipped: Vec<crate::source_archive::SkippedEntry>,
}

/// One root of a workspace: its prefix, where its tree came from, and whether it is read-only.
#[derive(Debug, Clone, Serialize, ToSchema, sqlx::FromRow)]
pub struct WorkspaceRoot {
    /// Prefix without a trailing slash; `""` covers the whole workspace.
    pub root: String,
    /// `empty`, `upload` or `git`.
    pub origin_kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin_repo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin_commit: Option<String>,
    pub read_only: bool,
}

/// The read-only root covering `path`, if any.
#[must_use]
pub fn protected_root<'a>(roots: &'a [WorkspaceRoot], path: &str) -> Option<&'a WorkspaceRoot> {
    roots
        .iter()
        .find(|root| root.read_only && path_under_root(path, &root.root))
}

/// The root that owns `path`: the most specific (longest prefix) root covering it.
///
/// A workspace can hold a writable whole-tree root `""` beside protected descendant roots such
/// as `sources/a`; a file under `sources/a` belongs to that protected root, not to `""`. The
/// empty root covers the whole tree and therefore loses to any non-empty root that also matches.
#[must_use]
pub fn owning_root<'a>(roots: &'a [WorkspaceRoot], path: &str) -> Option<&'a WorkspaceRoot> {
    roots
        .iter()
        .filter(|root| path_under_root(path, &root.root))
        .max_by_key(|root| root.root.len())
}

/// Refuse a path that lies inside a read-only root.
///
/// # Errors
///
/// `WorkspaceError::PathProtected` naming the path and the protecting root.
pub fn check_writable(roots: &[WorkspaceRoot], path: &str) -> Result<(), WorkspaceError> {
    if let Some(root) = protected_root(roots, path) {
        return Err(WorkspaceError::PathProtected(format!(
            "path {path:?} is inside the read-only workspace root {:?}",
            root.root
        )));
    }
    Ok(())
}

/// Refuse an edit operation path that overlaps a read-only root: either the path lies inside
/// the root, or the path is the root itself or an ancestor of it (a directory delete/move over
/// that path would remove the protected files beneath it).
///
/// # Errors
///
/// `WorkspaceError::PathProtected` naming the path and the protecting root.
pub fn check_op_writable(roots: &[WorkspaceRoot], path: &str) -> Result<(), WorkspaceError> {
    if let Some(root) = protected_root(roots, path) {
        return Err(WorkspaceError::PathProtected(format!(
            "path {path:?} is inside the read-only workspace root {:?}",
            root.root
        )));
    }
    if let Some(root) = roots
        .iter()
        .find(|root| root.read_only && !root.root.is_empty() && path_under_root(&root.root, path))
    {
        return Err(WorkspaceError::PathProtected(format!(
            "path {path:?} contains the read-only workspace root {:?}",
            root.root
        )));
    }
    Ok(())
}

/// Load a workspace's roots.
///
/// # Errors
///
/// `AppError::Database` when the query fails.
pub async fn roots(
    pool: &PgPool,
    tenant: &str,
    workspace_id: &str,
) -> Result<Vec<WorkspaceRoot>, AppError> {
    let rows: Vec<WorkspaceRoot> = sqlx::query_as(
        r"
        SELECT root, origin_kind, origin_repo, origin_ref, origin_commit, read_only
        FROM workspace_roots
        WHERE tenant_id = $1 AND workspace_id = $2::uuid
        ORDER BY root
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

async fn roots_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    workspace_id: &str,
) -> Result<Vec<WorkspaceRoot>, AppError> {
    let rows: Vec<WorkspaceRoot> = sqlx::query_as(
        r"
        SELECT root, origin_kind, origin_repo, origin_ref, origin_commit, read_only
        FROM workspace_roots
        WHERE tenant_id = $1 AND workspace_id = $2::uuid
        ORDER BY root
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows)
}

#[allow(clippy::too_many_arguments)]
async fn upsert_root(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    workspace_id: &str,
    root: &str,
    origin_kind: &str,
    origin_repo: Option<&str>,
    origin_ref: Option<&str>,
    origin_commit: Option<&str>,
    read_only: bool,
) -> Result<(), AppError> {
    sqlx::query(
        r"
        INSERT INTO workspace_roots
            (tenant_id, workspace_id, root, origin_kind, origin_repo, origin_ref, origin_commit, read_only)
        VALUES ($1, $2::uuid, $3, $4, $5, $6, $7, $8)
        ON CONFLICT (workspace_id, root) DO UPDATE SET
            origin_kind = EXCLUDED.origin_kind,
            origin_repo = EXCLUDED.origin_repo,
            origin_ref = EXCLUDED.origin_ref,
            origin_commit = EXCLUDED.origin_commit,
            read_only = EXCLUDED.read_only
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(root)
    .bind(origin_kind)
    .bind(origin_repo)
    .bind(origin_ref)
    .bind(origin_commit)
    .bind(read_only)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[derive(Debug, sqlx::FromRow)]
struct MetaRow {
    id: String,
    name: Option<String>,
    base_kind: String,
    base_repo: Option<String>,
    base_ref: Option<String>,
    base_commit: Option<String>,
    revision: i64,
    files: i64,
    bytes: i64,
    state: String,
    error_code: Option<String>,
    error_message: Option<String>,
    ingest_kind: Option<String>,
    ingest_state: Option<String>,
    ingest_files_done: Option<i64>,
    ingest_bytes_done: Option<i64>,
    ingest_error_code: Option<String>,
    ingest_error_message: Option<String>,
    ingest_skipped: Option<String>,
    created_at: String,
    updated_at: String,
}

impl From<MetaRow> for WorkspaceMeta {
    fn from(row: MetaRow) -> Self {
        let MetaRow {
            id,
            name,
            base_kind,
            base_repo,
            base_ref,
            base_commit,
            revision,
            files,
            bytes,
            state,
            error_code,
            error_message,
            ingest_kind,
            ingest_state,
            ingest_files_done,
            ingest_bytes_done,
            ingest_error_code,
            ingest_error_message,
            ingest_skipped,
            created_at,
            updated_at,
        } = row;
        let ingest = ingest_state.map(|state| IngestProgress {
            kind: ingest_kind.unwrap_or_default(),
            state,
            files_done: ingest_files_done.unwrap_or(0),
            bytes_done: ingest_bytes_done.unwrap_or(0),
            error_code: ingest_error_code,
            error_message: ingest_error_message,
            skipped: ingest_skipped
                .as_deref()
                .and_then(|text| serde_json::from_str(text).ok())
                .unwrap_or_default(),
        });
        Self {
            id,
            name,
            base_kind,
            base_repo,
            base_ref,
            base_commit,
            revision,
            files,
            bytes,
            state,
            error_code,
            error_message,
            ingest,
            created_at,
            updated_at,
            roots: Vec::new(),
        }
    }
}

/// One file's stored metadata (no content).
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct FileMeta {
    pub path: String,
    pub sha256: String,
    pub size: i64,
    pub mode: i32,
    pub binary: bool,
}

impl FileMeta {
    /// Whether the stored mode carries the executable bit.
    #[must_use]
    pub fn executable(&self) -> bool {
        self.mode & 0o111 != 0
    }

    /// Whether the stored mode marks a symlink entry (git mode `120000`).
    #[must_use]
    pub fn is_symlink(&self) -> bool {
        self.mode == crate::workspace::SYMLINK_MODE
    }
}

fn file_mode(file: &TreeFile) -> i32 {
    mode_of(file.executable, file.symlink)
}

fn file_binary(file: &TreeFile) -> bool {
    binary_of(&file.data, file.symlink)
}

/// The stored file mode for a landed entry: symlink (`120000`), executable (`0755`) or regular.
fn mode_of(executable: bool, symlink: bool) -> i32 {
    if symlink {
        crate::workspace::SYMLINK_MODE
    } else if executable {
        493
    } else {
        420
    }
}

/// Whether a landed entry is binary: a symlink is text (its target), a file is sniffed.
fn binary_of(data: &[u8], symlink: bool) -> bool {
    !symlink && is_binary(data)
}

fn ws_err(error: &WorkspaceError) -> AppError {
    AppError::coded(error.status(), error.code(), error.to_string())
}

pub(crate) fn map_uuid(error: sqlx::Error, what: &str, id: &str) -> AppError {
    match error {
        sqlx::Error::Database(ref db) if db.code().as_deref() == Some("22P02") => {
            AppError::BadRequest(format!("invalid {what} id: {id}"))
        }
        other => AppError::Database(other),
    }
}

pub(crate) fn workspace_not_found(id: &str) -> AppError {
    AppError::coded(
        StatusCode::NOT_FOUND,
        "workspace_not_found",
        format!("workspace {id}"),
    )
}

/// Blob GC is serialized against workspace mutations: every transaction that adds a blob
/// reference takes the shared lock and holds it until commit, and the garbage collection takes
/// the exclusive lock around the delete of the orphan blobs.
///
/// The collector does not queue behind readers or writers. It reads the orphan candidates
/// without the lock and then takes the lock with `pg_try_advisory_xact_lock`, skipping the
/// collection for this pass when any reader or writer holds the shared lock. An unconditional
/// wait would queue the collector ahead of every later shared request (PostgreSQL grants
/// advisory locks in request order), so one long snapshot read or streamed import stalled every
/// workspace write behind the waiting collector — measured live on a 561 MB workspace: 66-209 s
/// shared-lock waits and a workspace write blocked for over 6 minutes. After
/// [`BLOB_GC_SKIP_LIMIT`] skipped passes in a row one pass makes a short bounded wait
/// ([`BLOB_GC_LOCK_TIMEOUT_MS`]) so continuous load cannot defer the collection without end.
const BLOB_GC_LOCK: i64 = 4_204_171_001;

async fn lock_blobs_shared(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>) -> Result<(), AppError> {
    sqlx::query("SELECT pg_advisory_xact_lock_shared($1)")
        .bind(BLOB_GC_LOCK)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Take the exclusive blob-GC lock only when it is free right now. `false` means a reader or
/// writer holds the shared lock: the collector skips this pass and the next pass collects the
/// orphans, so it never queues behind a long reader and never blocks a later reader or writer
/// behind itself.
async fn try_lock_blobs_exclusive(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> Result<bool, AppError> {
    let (locked,): (bool,) = sqlx::query_as("SELECT pg_try_advisory_xact_lock($1)")
        .bind(BLOB_GC_LOCK)
        .fetch_one(&mut **tx)
        .await?;
    Ok(locked)
}

/// How many consecutive passes may skip the orphan-blob collection while readers or writers hold
/// the shared lock before one pass makes a short bounded attempt to take the exclusive lock. At
/// the reaper's 30 s tick this is about five minutes of continuous load.
pub const BLOB_GC_SKIP_LIMIT: u32 = 10;

/// The bound on that attempt's wait, in milliseconds. A waiting exclusive request queues later
/// shared requests behind it (PostgreSQL grants advisory locks in request order), so the wait is
/// kept short: a pass that cannot take the lock within this budget gives up and the skip count
/// starts again.
pub const BLOB_GC_LOCK_TIMEOUT_MS: u64 = 500;

/// Consecutive passes that skipped the collection while readers or writers held the shared lock.
/// Reset by any pass that collects, finds nothing to collect, or makes the bounded attempt.
static BLOB_GC_SKIPPED_PASSES: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// The current run of skipped blob-GC passes (0 when the last pass collected or had nothing to
/// collect). Exposed so the skip run is observable and testable.
#[must_use]
pub fn blob_gc_skipped_passes() -> u32 {
    BLOB_GC_SKIPPED_PASSES.load(std::sync::atomic::Ordering::Relaxed)
}

/// Reset the skipped-pass counter. Tests call this to start from a known run length.
#[doc(hidden)]
pub fn reset_blob_gc_skipped_passes_for_test() {
    BLOB_GC_SKIPPED_PASSES.store(0, std::sync::atomic::Ordering::Relaxed);
}

/// Take the exclusive blob-GC lock with a bounded wait: at most [`BLOB_GC_LOCK_TIMEOUT_MS`].
/// Returns `false` when the wait timed out. The attempt runs inside a savepoint so a timeout
/// leaves the caller's transaction usable.
async fn bounded_lock_blobs_exclusive(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> Result<bool, AppError> {
    let (previous,): (String,) = sqlx::query_as("SELECT current_setting('lock_timeout')")
        .fetch_one(&mut **tx)
        .await?;
    sqlx::query("SAVEPOINT blob_gc_lock_attempt")
        .execute(&mut **tx)
        .await?;
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(format!("{BLOB_GC_LOCK_TIMEOUT_MS}ms"))
        .execute(&mut **tx)
        .await?;
    let waited = sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(BLOB_GC_LOCK)
        .execute(&mut **tx)
        .await;
    let locked = match waited {
        Ok(_) => {
            sqlx::query("RELEASE SAVEPOINT blob_gc_lock_attempt")
                .execute(&mut **tx)
                .await?;
            true
        }
        Err(sqlx::Error::Database(error)) if error.code().as_deref() == Some("55P03") => {
            sqlx::query("ROLLBACK TO SAVEPOINT blob_gc_lock_attempt")
                .execute(&mut **tx)
                .await?;
            sqlx::query("RELEASE SAVEPOINT blob_gc_lock_attempt")
                .execute(&mut **tx)
                .await?;
            false
        }
        Err(error) => return Err(error.into()),
    };
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(&previous)
        .execute(&mut **tx)
        .await?;
    Ok(locked)
}

/// The blobs no file table references — the GC's candidates. `$1` is an optional tenant filter
/// (`NULL` = every tenant). Read without the GC lock; [`collect_orphan_blobs`] re-checks every
/// candidate under the lock before deleting it.
const ORPHAN_BLOB_SELECT: &str = r"
    SELECT b.tenant_id, b.sha256
    FROM workspace_blobs b
    WHERE ($1::text IS NULL OR b.tenant_id = $1)
      AND NOT EXISTS (
          SELECT 1 FROM workspace_files f
          WHERE f.tenant_id = b.tenant_id AND f.sha256 = b.sha256
      )
      AND NOT EXISTS (
          SELECT 1 FROM workspace_base_files f
          WHERE f.tenant_id = b.tenant_id AND f.sha256 = b.sha256
      )
      AND NOT EXISTS (
          SELECT 1 FROM workspace_revision_files f
          WHERE f.tenant_id = b.tenant_id AND f.sha256 = b.sha256
      )
";

/// Delete the candidate blobs that are still unreferenced, inside the caller's transaction, and
/// return how many were deleted.
///
/// The candidates come from an unlocked scan and may be stale: a mutation can commit a reference
/// to one of them between the scan and this call. Every candidate is therefore re-checked with
/// `NOT EXISTS` under the exclusive lock — while it is held no transaction that could add a
/// reference is in flight — so a blob that came back into use is kept.
///
/// The lock is taken with [`try_lock_blobs_exclusive`] first, so a pass does not make a reader
/// or writer wait. A run of skips is counted ([`BLOB_GC_SKIPPED_PASSES`]) and logged; after
/// [`BLOB_GC_SKIP_LIMIT`] skips in a row one pass makes the short bounded attempt of
/// [`bounded_lock_blobs_exclusive`] instead, so continuous load cannot defer the collection
/// without end. That one attempt queues later shared requests behind it for at most
/// [`BLOB_GC_LOCK_TIMEOUT_MS`], by design and bounded.
async fn delete_orphan_candidates_in(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    candidates: &[(String, String)],
) -> Result<u64, AppError> {
    use std::sync::atomic::Ordering;

    if candidates.is_empty() {
        BLOB_GC_SKIPPED_PASSES.store(0, Ordering::Relaxed);
        return Ok(0);
    }
    if try_lock_blobs_exclusive(tx).await? {
        BLOB_GC_SKIPPED_PASSES.store(0, Ordering::Relaxed);
        return delete_candidate_blobs(tx, candidates).await;
    }
    let skipped = BLOB_GC_SKIPPED_PASSES
        .fetch_add(1, Ordering::Relaxed)
        .saturating_add(1);
    if skipped < BLOB_GC_SKIP_LIMIT {
        tracing::info!(
            skipped_passes = skipped,
            candidates = candidates.len(),
            "blob GC: skipped this pass; readers or writers hold the shared lock"
        );
        return Ok(0);
    }
    // Continuous load: one short bounded attempt, then the skip count starts again.
    BLOB_GC_SKIPPED_PASSES.store(0, Ordering::Relaxed);
    tracing::warn!(
        skipped_passes = skipped,
        candidates = candidates.len(),
        timeout_ms = BLOB_GC_LOCK_TIMEOUT_MS,
        "blob GC: bounded exclusive-lock attempt after repeated skips"
    );
    if !bounded_lock_blobs_exclusive(tx).await? {
        tracing::warn!(
            candidates = candidates.len(),
            "blob GC: bounded exclusive-lock attempt timed out; the next pass retries"
        );
        return Ok(0);
    }
    delete_candidate_blobs(tx, candidates).await
}

/// Delete the candidate blobs that are still unreferenced, under the exclusive lock the caller
/// already holds, and return how many were deleted.
async fn delete_candidate_blobs(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    candidates: &[(String, String)],
) -> Result<u64, AppError> {
    let tenants: Vec<String> = candidates
        .iter()
        .map(|(tenant, _)| tenant.clone())
        .collect();
    let shas: Vec<String> = candidates.iter().map(|(_, sha)| sha.clone()).collect();
    let deleted = sqlx::query(
        r"
        DELETE FROM workspace_blobs b
        WHERE (b.tenant_id, b.sha256) IN (SELECT * FROM unnest($1::text[], $2::text[]))
          AND NOT EXISTS (
              SELECT 1 FROM workspace_files f
              WHERE f.tenant_id = b.tenant_id AND f.sha256 = b.sha256
          )
          AND NOT EXISTS (
              SELECT 1 FROM workspace_base_files f
              WHERE f.tenant_id = b.tenant_id AND f.sha256 = b.sha256
          )
          AND NOT EXISTS (
              SELECT 1 FROM workspace_revision_files f
              WHERE f.tenant_id = b.tenant_id AND f.sha256 = b.sha256
          )
          AND NOT EXISTS (
              SELECT 1 FROM workspace_ingest_blobs ib
              JOIN workspace_ingests i ON i.id = ib.ingest_id
              WHERE ib.tenant_id = b.tenant_id AND ib.sha256 = b.sha256
                AND i.state IN ('queued', 'running')
          )
        ",
    )
    .bind(&tenants)
    .bind(&shas)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    Ok(deleted)
}

/// Delete the candidate blobs that are still unreferenced, under the exclusive blob-GC lock, and
/// return how many were deleted.
///
/// The candidates are normally read by [`collect_orphan_blobs`] without the lock; this entry
/// point takes a candidate list as given (it may be stale) and is the under-lock re-check that
/// keeps a blob which came back into use between the scan and the delete. It skips without
/// waiting when any reader or writer holds the shared lock (returning 0), except that a run of
/// [`BLOB_GC_SKIP_LIMIT`] skipped passes is followed by one short bounded attempt
/// ([`BLOB_GC_LOCK_TIMEOUT_MS`]); the next [`reap_expired`] pass collects the orphans.
///
/// # Errors
///
/// `AppError::Database` when a query fails.
pub async fn delete_orphan_candidates(
    pool: &PgPool,
    candidates: &[(String, String)],
) -> Result<u64, AppError> {
    let mut tx = pool.begin().await?;
    let deleted = delete_orphan_candidates_in(&mut tx, candidates).await?;
    tx.commit().await?;
    Ok(deleted)
}

/// Collect the orphan blobs (for one tenant when `tenant` is `Some`, every tenant otherwise) and
/// return how many were deleted.
///
/// The candidates are read without the lock. The delete itself runs only when the exclusive
/// lock is free right now ([`try_lock_blobs_exclusive`]); while it is held no transaction that
/// could add a reference is in flight, and the `NOT EXISTS` re-check drops any candidate a
/// transaction referenced between the scan and the lock. A skipped pass deletes nothing and the
/// next [`reap_expired`] pass collects the orphans.
async fn collect_orphan_blobs(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Option<&str>,
) -> Result<u64, AppError> {
    let candidates: Vec<(String, String)> = sqlx::query_as(ORPHAN_BLOB_SELECT)
        .bind(tenant)
        .fetch_all(&mut **tx)
        .await?;
    delete_orphan_candidates_in(tx, &candidates).await
}

/// What a new workspace's base snapshot came from.
pub struct NewWorkspaceBase<'a> {
    /// `empty`, `upload` or `git`.
    pub kind: &'a str,
    pub repo: Option<&'a str>,
    pub git_ref: Option<&'a str>,
    pub commit: Option<&'a str>,
}

/// Where an imported subtree came from, so delivery can pin and prune against it.
pub struct ImportBase<'a> {
    /// `owner/name` of the repository the source tree was copied from.
    pub repo: &'a str,
    pub git_ref: Option<&'a str>,
    /// The commit the source tree was resolved at.
    pub commit: &'a str,
    /// The workspace prefix the subtree was written under (`""` for the root).
    pub root: &'a str,
    /// Repo-relative paths the import carried; they are the only deletion candidates.
    pub entries: &'a [String],
}

/// One repository base stored for a workspace.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct WorkspaceBase {
    pub repo: String,
    pub root: String,
    pub git_ref: Option<String>,
    pub commit: String,
    /// The workspace revision that took the commit in (`None` = recorded before this was kept).
    pub revision: Option<i64>,
}

/// Insert (or refresh) the base record for one repository/root pair.
async fn insert_base(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    workspace_id: &str,
    base: &ImportBase<'_>,
    revision: i64,
) -> Result<(), AppError> {
    sqlx::query(
        r"
        INSERT INTO workspace_bases (tenant_id, workspace_id, repo, root, git_ref, commit, revision)
        VALUES ($1, $2::uuid, $3, $4, $5, $6, $7)
        ON CONFLICT (workspace_id, repo, root) DO UPDATE
          SET git_ref = EXCLUDED.git_ref, commit = EXCLUDED.commit, created_at = now(),
              revision = EXCLUDED.revision
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(base.repo)
    .bind(base.root)
    .bind(base.git_ref)
    .bind(base.commit)
    .bind(revision)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        r"
        DELETE FROM workspace_base_entries
        WHERE tenant_id = $1 AND workspace_id = $2::uuid AND repo = $3 AND root = $4
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(base.repo)
    .bind(base.root)
    .execute(&mut **tx)
    .await?;
    if !base.entries.is_empty() {
        sqlx::query(
            r"
            INSERT INTO workspace_base_entries (tenant_id, workspace_id, repo, root, path)
            SELECT $1, $2::uuid, $3, $4, p
            FROM unnest($5::text[]) AS p
            ON CONFLICT (workspace_id, repo, root, path) DO NOTHING
            ",
        )
        .bind(tenant)
        .bind(workspace_id)
        .bind(base.repo)
        .bind(base.root)
        .bind(base.entries)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

/// The stored base for one repository/root pair, if the workspace has one.
///
/// # Errors
///
/// `AppError::Database` when the query fails.
pub async fn base_for(
    pool: &PgPool,
    tenant: &str,
    workspace_id: &str,
    repo: &str,
    root: &str,
) -> Result<Option<WorkspaceBase>, AppError> {
    sqlx::query_as(
        r"
        SELECT repo, root, git_ref, commit, revision FROM workspace_bases
        WHERE tenant_id = $1 AND workspace_id = $2::uuid AND repo = $3 AND root = $4
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(repo)
    .bind(root)
    .fetch_optional(pool)
    .await
    .map_err(|error| map_uuid(error, "workspace", workspace_id))
}

/// The repo-relative paths recorded as imported from one base; delivery deletion candidates.
///
/// # Errors
///
/// `AppError::Database` when the query fails.
pub async fn base_entries(
    pool: &PgPool,
    tenant: &str,
    workspace_id: &str,
    repo: &str,
    root: &str,
) -> Result<BTreeSet<String>, AppError> {
    let rows: Vec<(String,)> = sqlx::query_as(
        r"
        SELECT path FROM workspace_base_entries
        WHERE tenant_id = $1 AND workspace_id = $2::uuid AND repo = $3 AND root = $4
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(repo)
    .bind(root)
    .fetch_all(pool)
    .await
    .map_err(|error| map_uuid(error, "workspace", workspace_id))?;
    Ok(rows.into_iter().map(|(path,)| path).collect())
}

/// Store content-addressed blobs, sending Postgres only the contents it does not have yet.
///
/// Most files of a tree are usually stored already, and the database can be behind a slow link,
/// so the hashes are asked for first. The caller must hold the shared blob lock
/// ([`BLOB_GC_LOCK`]) since before this call and until it commits: the collector deletes blobs only
/// under the exclusive lock, so a blob found here cannot go away before the caller's file rows
/// refer to it. Another transaction may store the same blob at the same moment; `ON CONFLICT`
/// covers that.
pub(crate) async fn store_blobs_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    blobs: &[(&str, &[u8])],
) -> Result<(), AppError> {
    if blobs.is_empty() {
        return Ok(());
    }
    let asked: Vec<&str> = blobs.iter().map(|(sha, _)| *sha).collect();
    let missing: HashSet<String> = sqlx::query_scalar(
        r"
        SELECT t.sha256
        FROM unnest($2::text[]) AS t(sha256)
        WHERE NOT EXISTS (
            SELECT 1 FROM workspace_blobs b
            WHERE b.tenant_id = $1 AND b.sha256 = t.sha256
        )
        ",
    )
    .bind(tenant)
    .bind(&asked)
    .fetch_all(&mut **tx)
    .await?
    .into_iter()
    .collect();
    if missing.is_empty() {
        return Ok(());
    }
    let (shas, contents): (Vec<&str>, Vec<&[u8]>) = blobs
        .iter()
        .copied()
        .filter(|(sha, _)| missing.contains(*sha))
        .unzip();
    let git_ids: Vec<String> = contents
        .iter()
        .map(|data| git_checkout::object_sha_hex("blob", data))
        .collect();
    sqlx::query(
        r"
        INSERT INTO workspace_blobs (tenant_id, sha256, bytes, git_sha1)
        SELECT $1, t.sha256, t.bytes, t.git_sha1
        FROM unnest($2::text[], $3::bytea[], $4::text[]) AS t(sha256, bytes, git_sha1)
        ON CONFLICT (tenant_id, sha256) DO NOTHING
        ",
    )
    .bind(tenant)
    .bind(&shas)
    .bind(&contents)
    .bind(&git_ids)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Blobs inserted into one import transaction are buffered up to this many bytes (or files)
/// before one batched `unnest` insert, so peak memory is bounded by the batch and never by the
/// size of the tree.
const BLOB_BATCH_BYTES: usize = 8 * 1024 * 1024;
/// The most blobs one batched insert carries.
const BLOB_BATCH_FILES: usize = 512;

/// A bounded batch of content-addressed blobs for one import transaction.
struct BlobBatch {
    shas: Vec<String>,
    bytes: Vec<Vec<u8>>,
    queued_bytes: usize,
    /// Every sha already inserted or queued in this import, so a repeated blob is not bound
    /// twice.
    seen: HashSet<String>,
}

impl BlobBatch {
    fn new() -> Self {
        Self {
            shas: Vec::new(),
            bytes: Vec::new(),
            queued_bytes: 0,
            seen: HashSet::new(),
        }
    }

    /// Queue one blob (skipping a sha already inserted in this import) and flush the batch once
    /// it reaches its byte or file bound.
    async fn push(
        &mut self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        tenant: &str,
        sha: String,
        data: Vec<u8>,
    ) -> Result<(), AppError> {
        if !self.seen.insert(sha.clone()) {
            return Ok(());
        }
        self.queued_bytes = self.queued_bytes.saturating_add(data.len());
        self.shas.push(sha);
        self.bytes.push(data);
        if self.queued_bytes >= BLOB_BATCH_BYTES || self.shas.len() >= BLOB_BATCH_FILES {
            self.flush(tx, tenant).await?;
        }
        Ok(())
    }

    /// Store the queued blobs and release their bytes.
    async fn flush(
        &mut self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        tenant: &str,
    ) -> Result<(), AppError> {
        if self.shas.is_empty() {
            return Ok(());
        }
        let blobs: Vec<(&str, &[u8])> = self
            .shas
            .iter()
            .map(String::as_str)
            .zip(self.bytes.iter().map(Vec::as_slice))
            .collect();
        store_blobs_tx(tx, tenant, &blobs).await?;
        self.shas.clear();
        self.bytes.clear();
        self.queued_bytes = 0;
        Ok(())
    }
}

/// One item from a streaming workspace import: a landed file already at its final workspace
/// path, or the end of the stream with the skipped-entry report.
pub enum StreamItem {
    /// A landed file; `data` is moved into the blob batch and released once it is inserted.
    File {
        path: String,
        data: Vec<u8>,
        executable: bool,
        symlink: bool,
    },
    /// The archive ended cleanly. `skipped` is the per-entry skipped report (already in final
    /// workspace paths); `entries` are the repo-relative source paths the import carried, used
    /// as the base record's deletion candidates.
    Finished {
        skipped: Vec<SkippedEntry>,
        entries: Vec<String>,
    },
}

/// The repository identity of a streaming import's base record; the carried paths arrive with
/// the stream's [`StreamItem::Finished`] item.
pub struct StreamBase<'a> {
    pub repo: &'a str,
    pub git_ref: Option<&'a str>,
    pub commit: &'a str,
    pub root: &'a str,
}

/// The error for a source stream that closed before its archive was complete.
fn stream_incomplete() -> AppError {
    AppError::coded(
        StatusCode::BAD_GATEWAY,
        "workspace_git_unavailable",
        "the source stream ended before the archive was complete",
    )
}

/// Create a workspace with its base snapshot. `tree` is inserted both as the current files and
/// as the immutable base the diff compares against.
///
/// # Errors
///
/// `AppError::coded` (`workspace_too_large` / `workspace_invalid`) when the tree breaks a cap or
/// path rule, and `AppError::Database` when Postgres fails.
#[allow(clippy::too_many_lines)] // reason: one transaction; every step must stay in this order.
pub async fn create(
    pool: &PgPool,
    tenant: &str,
    name: Option<&str>,
    base: NewWorkspaceBase<'_>,
    tree: &Tree,
) -> Result<WorkspaceMeta, AppError> {
    create_with_read_only(pool, tenant, name, base, tree, false).await
}

/// Like [`create`], marking the workspace's whole-tree root (root `""`) read-only when asked.
///
/// # Errors
///
/// The same classes as [`create`].
#[allow(clippy::too_many_lines)] // reason: one creation transaction over blobs, files, revision and root.
pub async fn create_with_read_only(
    pool: &PgPool,
    tenant: &str,
    name: Option<&str>,
    base: NewWorkspaceBase<'_>,
    tree: &Tree,
    read_only: bool,
) -> Result<WorkspaceMeta, AppError> {
    let mut rows: Vec<(String, String, i64, i32, bool)> = Vec::with_capacity(tree.len());
    let mut total_bytes: u64 = 0;
    for (path, file) in tree {
        validate_path(path).map_err(|error| ws_err(&error))?;
        let size = u64::try_from(file.data.len()).unwrap_or(u64::MAX);
        if size > crate::workspace::MAX_WORKSPACE_FILE_BYTES as u64 {
            let error = WorkspaceError::TooLarge(format!(
                "{path}: {size} bytes is over the {}-byte file cap",
                crate::workspace::MAX_WORKSPACE_FILE_BYTES
            ));
            return Err(ws_err(&error));
        }
        total_bytes = total_bytes.saturating_add(size);
        rows.push((
            path.clone(),
            sha256_hex(&file.data),
            i64::try_from(size).unwrap_or(i64::MAX),
            file_mode(file),
            file_binary(file),
        ));
    }
    if rows.len() > crate::workspace::MAX_WORKSPACE_FILES {
        let error = WorkspaceError::TooLarge(format!(
            "the tree carries {} files, over the {}-file cap",
            rows.len(),
            crate::workspace::MAX_WORKSPACE_FILES
        ));
        return Err(ws_err(&error));
    }
    if total_bytes > crate::workspace::MAX_WORKSPACE_BYTES {
        let error = WorkspaceError::TooLarge(format!(
            "the tree carries {total_bytes} bytes, over the {}-byte cap",
            crate::workspace::MAX_WORKSPACE_BYTES
        ));
        return Err(ws_err(&error));
    }

    let mut tx = pool.begin().await?;
    lock_blobs_shared(&mut tx).await?;
    let (id, initial_revision): (String, i64) = sqlx::query_as(
        r"
        INSERT INTO workspaces (tenant_id, name, base_kind, base_repo, base_ref, base_commit)
        VALUES ($1, $2, $3, $4, $5, $6)
        RETURNING id::text, revision
        ",
    )
    .bind(tenant)
    .bind(name)
    .bind(base.kind)
    .bind(base.repo)
    .bind(base.git_ref)
    .bind(base.commit)
    .fetch_one(&mut *tx)
    .await?;
    if base.kind == "git"
        && let (Some(repo), Some(commit)) = (base.repo, base.commit)
    {
        let entries: Vec<String> = rows.iter().map(|row| row.0.clone()).collect();
        let stored = ImportBase {
            repo,
            git_ref: base.git_ref,
            commit,
            root: "",
            entries: &entries,
        };
        insert_base(&mut tx, tenant, &id, &stored, 0).await?;
    }
    upsert_root(
        &mut tx,
        tenant,
        &id,
        "",
        base.kind,
        base.repo,
        base.git_ref,
        base.commit,
        read_only,
    )
    .await?;

    // Content-addressed blobs, copied into the transaction in bounded batches: one statement per
    // batch of distinct shas (array binds, so the workspace id and sha list never go through a
    // per-row string/uuid cast) and the copied bytes released as each batch is inserted.
    let mut batch = BlobBatch::new();
    for (path, sha, _, _, _) in &rows {
        if !batch.seen.contains(sha) {
            batch
                .push(&mut tx, tenant, sha.clone(), tree[path].data.clone())
                .await?;
        }
    }
    batch.flush(&mut tx, tenant).await?;

    let paths: Vec<&str> = rows.iter().map(|row| row.0.as_str()).collect();
    let shas: Vec<&str> = rows.iter().map(|row| row.1.as_str()).collect();
    let sizes: Vec<i64> = rows.iter().map(|row| row.2).collect();
    let modes: Vec<i32> = rows.iter().map(|row| row.3).collect();
    let binaries: Vec<bool> = rows.iter().map(|row| row.4).collect();
    for target in ["workspace_files", "workspace_base_files"] {
        let sql = format!(
            r"
            INSERT INTO {target} (tenant_id, workspace_id, path, sha256, size, mode, is_binary)
            SELECT $1, $2::uuid, t.path, t.sha256, t.size, t.mode, t.is_binary
            FROM unnest($3::text[], $4::text[], $5::bigint[], $6::integer[], $7::boolean[])
                 AS t(path, sha256, size, mode, is_binary)
            "
        );
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(tenant)
            .bind(&id)
            .bind(&paths)
            .bind(&shas)
            .bind(&sizes)
            .bind(&modes)
            .bind(&binaries)
            .execute(&mut *tx)
            .await?;
    }
    // Revision 0 is the immutable creation/base snapshot; the initial workspace revision records
    // the same tree as the first history entry.
    record_revision(&mut tx, tenant, &id, 0, "base").await?;
    record_revision(&mut tx, tenant, &id, initial_revision, "create").await?;
    tx.commit().await?;
    get(pool, tenant, &id).await
}

/// Create a workspace from a streaming source tree (a GitHub tarball): each file's
/// content-addressed blob is inserted in bounded batches inside the creation transaction, so a
/// repository far larger than memory imports without materialising its tree. The result is
/// identical to [`create_with_read_only`] for the same tree. A failed or truncated stream rolls
/// the whole transaction back and leaves no workspace or blob behind.
///
/// # Errors
///
/// The same classes as [`create_with_read_only`], plus `workspace_git_unavailable` when the
/// stream ends before the archive is complete.
#[allow(clippy::too_many_lines)] // reason: one creation transaction over streamed blobs, files, revision and root.
pub async fn create_from_stream(
    pool: &PgPool,
    tenant: &str,
    name: Option<&str>,
    base: NewWorkspaceBase<'_>,
    read_only: bool,
    mut stream: mpsc::Receiver<Result<StreamItem, AppError>>,
) -> Result<(WorkspaceMeta, Vec<SkippedEntry>), AppError> {
    let mut tx = pool.begin().await?;
    lock_blobs_shared(&mut tx).await?;
    let (id, initial_revision): (String, i64) = sqlx::query_as(
        r"
        INSERT INTO workspaces (tenant_id, name, base_kind, base_repo, base_ref, base_commit)
        VALUES ($1, $2, $3, $4, $5, $6)
        RETURNING id::text, revision
        ",
    )
    .bind(tenant)
    .bind(name)
    .bind(base.kind)
    .bind(base.repo)
    .bind(base.git_ref)
    .bind(base.commit)
    .fetch_one(&mut *tx)
    .await?;
    let mut rows: Vec<(String, String, i64, i32, bool)> = Vec::new();
    let mut total_bytes: u64 = 0;
    let mut batch = BlobBatch::new();
    let mut skipped: Vec<SkippedEntry> = Vec::new();
    let mut finished = false;
    while let Some(item) = stream.recv().await {
        match item? {
            StreamItem::File {
                path,
                data,
                executable,
                symlink,
            } => {
                validate_path(&path).map_err(|error| ws_err(&error))?;
                let size = u64::try_from(data.len()).unwrap_or(u64::MAX);
                if size > crate::workspace::MAX_WORKSPACE_FILE_BYTES as u64 {
                    let error = WorkspaceError::TooLarge(format!(
                        "{path}: {size} bytes is over the {}-byte file cap",
                        crate::workspace::MAX_WORKSPACE_FILE_BYTES
                    ));
                    return Err(ws_err(&error));
                }
                total_bytes = total_bytes.saturating_add(size);
                let sha = sha256_hex(&data);
                let binary = binary_of(&data, symlink);
                let mode = mode_of(executable, symlink);
                batch.push(&mut tx, tenant, sha.clone(), data).await?;
                rows.push((
                    path,
                    sha,
                    i64::try_from(size).unwrap_or(i64::MAX),
                    mode,
                    binary,
                ));
            }
            StreamItem::Finished {
                skipped: streamed, ..
            } => {
                skipped = streamed;
                finished = true;
                break;
            }
        }
    }
    if !finished {
        return Err(stream_incomplete());
    }
    batch.flush(&mut tx, tenant).await?;
    if rows.len() > crate::workspace::MAX_WORKSPACE_FILES {
        let error = WorkspaceError::TooLarge(format!(
            "the tree carries {} files, over the {}-file cap",
            rows.len(),
            crate::workspace::MAX_WORKSPACE_FILES
        ));
        return Err(ws_err(&error));
    }
    if total_bytes > crate::workspace::MAX_WORKSPACE_BYTES {
        let error = WorkspaceError::TooLarge(format!(
            "the tree carries {total_bytes} bytes, over the {}-byte cap",
            crate::workspace::MAX_WORKSPACE_BYTES
        ));
        return Err(ws_err(&error));
    }
    if base.kind == "git"
        && let (Some(repo), Some(commit)) = (base.repo, base.commit)
    {
        let entries: Vec<String> = rows.iter().map(|row| row.0.clone()).collect();
        let stored = ImportBase {
            repo,
            git_ref: base.git_ref,
            commit,
            root: "",
            entries: &entries,
        };
        insert_base(&mut tx, tenant, &id, &stored, 0).await?;
    }
    upsert_root(
        &mut tx,
        tenant,
        &id,
        "",
        base.kind,
        base.repo,
        base.git_ref,
        base.commit,
        read_only,
    )
    .await?;
    let paths: Vec<&str> = rows.iter().map(|row| row.0.as_str()).collect();
    let shas: Vec<&str> = rows.iter().map(|row| row.1.as_str()).collect();
    let sizes: Vec<i64> = rows.iter().map(|row| row.2).collect();
    let modes: Vec<i32> = rows.iter().map(|row| row.3).collect();
    let binaries: Vec<bool> = rows.iter().map(|row| row.4).collect();
    for target in ["workspace_files", "workspace_base_files"] {
        let sql = format!(
            r"
            INSERT INTO {target} (tenant_id, workspace_id, path, sha256, size, mode, is_binary)
            SELECT $1, $2::uuid, t.path, t.sha256, t.size, t.mode, t.is_binary
            FROM unnest($3::text[], $4::text[], $5::bigint[], $6::integer[], $7::boolean[])
                 AS t(path, sha256, size, mode, is_binary)
            "
        );
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(tenant)
            .bind(&id)
            .bind(&paths)
            .bind(&shas)
            .bind(&sizes)
            .bind(&modes)
            .bind(&binaries)
            .execute(&mut *tx)
            .await?;
    }
    // Revision 0 is the immutable creation/base snapshot; the initial workspace revision records
    // the same tree as the first history entry.
    record_revision(&mut tx, tenant, &id, 0, "base").await?;
    record_revision(&mut tx, tenant, &id, initial_revision, "create").await?;
    tx.commit().await?;
    Ok((get(pool, tenant, &id).await?, skipped))
}

/// Insert one immutable revision manifest from the workspace's current `workspace_files`, inside
/// the caller's mutation transaction.
async fn record_revision(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    workspace_id: &str,
    revision: i64,
    cause: &str,
) -> Result<(), AppError> {
    sqlx::query(
        r"
        INSERT INTO workspace_revisions (tenant_id, workspace_id, revision, cause)
        VALUES ($1, $2::uuid, $3, $4)
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(revision)
    .bind(cause)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        r"
        INSERT INTO workspace_revision_files
            (tenant_id, workspace_id, revision, path, sha256, size, mode, is_binary)
        SELECT tenant_id, workspace_id, $3, path, sha256, size, mode, is_binary
        FROM workspace_files
        WHERE tenant_id = $1 AND workspace_id = $2::uuid
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(revision)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Read one workspace's metadata, tenant-scoped.
///
/// # Errors
///
/// `AppError::BadRequest` for a malformed id, `workspace_not_found` for a missing or foreign
/// workspace, and `AppError::Database` when the query fails.
pub async fn get(pool: &PgPool, tenant: &str, id: &str) -> Result<WorkspaceMeta, AppError> {
    let sql = r#"
        SELECT w.id::text AS id,
               w.name,
               w.base_kind,
               w.base_repo,
               w.base_ref,
               w.base_commit,
               w.revision,
               COALESCE((SELECT count(*) FROM workspace_files f
                         WHERE f.workspace_id = w.id), 0)::bigint AS files,
               COALESCE((SELECT sum(f.size) FROM workspace_files f
                         WHERE f.workspace_id = w.id), 0)::bigint AS bytes,
               w.state,
               w.error_code,
               w.error_message,
               i.kind AS ingest_kind,
               i.state AS ingest_state,
               i.files_done AS ingest_files_done,
               i.bytes_done AS ingest_bytes_done,
               i.error_code AS ingest_error_code,
               i.error_message AS ingest_error_message,
               i.skipped AS ingest_skipped,
               to_char(w.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
               to_char(w.updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at
        FROM workspaces w
        LEFT JOIN LATERAL (
            SELECT x.kind, x.state, x.files_done, x.bytes_done,
                   x.error_code, x.error_message, x.skipped::text AS skipped
            FROM workspace_ingests x
            WHERE x.workspace_id = w.id AND x.tenant_id = w.tenant_id
            ORDER BY x.created_at DESC, x.id DESC
            LIMIT 1
        ) i ON true
        WHERE w.id = $2::uuid AND w.tenant_id = $1
    "#;
    let row: Option<MetaRow> = sqlx::query_as(sql)
        .bind(tenant)
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(|error| map_uuid(error, "workspace", id))?;
    let Some(mut meta) = row.map(WorkspaceMeta::from) else {
        return Err(workspace_not_found(id));
    };
    meta.roots = roots(pool, tenant, id).await?;
    Ok(meta)
}

/// List workspaces for a tenant, ordered by id, with an id keyset cursor.
///
/// # Errors
///
/// `AppError::BadRequest` for a malformed cursor id and `AppError::Database` on a query failure.
pub async fn list(
    pool: &PgPool,
    tenant: &str,
    limit: u32,
    after: Option<&str>,
) -> Result<(Vec<WorkspaceMeta>, bool), AppError> {
    let sql = r#"
        SELECT w.id::text AS id,
               w.name,
               w.base_kind,
               w.base_repo,
               w.base_ref,
               w.base_commit,
               w.revision,
               COALESCE((SELECT count(*) FROM workspace_files f
                         WHERE f.workspace_id = w.id), 0)::bigint AS files,
               COALESCE((SELECT sum(f.size) FROM workspace_files f
                         WHERE f.workspace_id = w.id), 0)::bigint AS bytes,
               w.state,
               w.error_code,
               w.error_message,
               i.kind AS ingest_kind,
               i.state AS ingest_state,
               i.files_done AS ingest_files_done,
               i.bytes_done AS ingest_bytes_done,
               i.error_code AS ingest_error_code,
               i.error_message AS ingest_error_message,
               i.skipped AS ingest_skipped,
               to_char(w.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
               to_char(w.updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at
        FROM workspaces w
        LEFT JOIN LATERAL (
            SELECT x.kind, x.state, x.files_done, x.bytes_done,
                   x.error_code, x.error_message, x.skipped::text AS skipped
            FROM workspace_ingests x
            WHERE x.workspace_id = w.id AND x.tenant_id = w.tenant_id
            ORDER BY x.created_at DESC, x.id DESC
            LIMIT 1
        ) i ON true
        WHERE w.tenant_id = $1
          AND ($3::uuid IS NULL OR w.id > $3::uuid)
        ORDER BY w.id ASC
        LIMIT $2
    "#;
    let rows: Vec<MetaRow> = sqlx::query_as(sql)
        .bind(tenant)
        .bind(i64::from(limit) + 1)
        .bind(after)
        .fetch_all(pool)
        .await
        .map_err(|error| {
            if let Some(id) = after {
                map_uuid(error, "workspace cursor", id)
            } else {
                AppError::Database(error)
            }
        })?;
    let has_more = rows.len() > limit as usize;
    let mut metas: Vec<WorkspaceMeta> = rows.into_iter().map(WorkspaceMeta::from).collect();
    if has_more {
        metas.truncate(limit as usize);
    }
    Ok((metas, has_more))
}

/// What a restore changed.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RestoreResult {
    pub revision: i64,
    pub restored: usize,
    pub deleted: usize,
    /// Whether the tree changed (`false` = no-op, the revision did not move).
    pub changed: bool,
}

/// Restore a workspace (all paths, or only the listed ones) to a recorded revision, or to the
/// immutable creation snapshot when `target_revision` is omitted.
///
/// A path in the target tree is restored with its recorded bytes and mode; a path absent from
/// the target is deleted. The revision advances and a `restore` manifest is recorded only when at
/// least one file changed; an identical restore is a no-op.
///
/// # Errors
///
/// `workspace_not_found` (404), `workspace_not_ready` (409), `revision_not_found` (404),
/// `revision_conflict` (409), `path_invalid` (400), or a database error.
#[allow(clippy::too_many_lines)] // reason: one transaction computing the target/current delta.
pub async fn restore(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    expected_revision: Option<i64>,
    target_revision: Option<i64>,
    paths: Option<&[String]>,
) -> Result<RestoreResult, AppError> {
    let filter: Option<BTreeSet<String>> = match paths {
        Some(list) if !list.is_empty() => {
            let mut set = BTreeSet::new();
            for path in list {
                validate_path(path).map_err(|error| ws_err(&error))?;
                set.insert(path.clone());
            }
            Some(set)
        }
        _ => None,
    };
    if let Some(revision) = target_revision
        && revision < 0
    {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "workspace_invalid",
            "revision must be >= 0".to_owned(),
        ));
    }
    let mut tx = pool.begin().await?;
    lock_blobs_shared(&mut tx).await?;
    let locked: Option<(i64, String)> = sqlx::query_as(
        "SELECT revision, state FROM workspaces \
         WHERE id = $2::uuid AND tenant_id = $1 FOR UPDATE",
    )
    .bind(tenant)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|error| map_uuid(error, "workspace", id))?;
    let Some((current_revision, state)) = locked else {
        return Err(workspace_not_found(id));
    };
    if state != "ready" {
        return Err(workspace_not_ready(id, &state));
    }
    if let Some(expected) = expected_revision
        && expected != current_revision
    {
        return Err(AppError::coded(
            StatusCode::CONFLICT,
            "revision_conflict",
            format!(
                "workspace {id} is at revision {current_revision}, not the expected {expected}"
            ),
        )
        .with_details(serde_json::json!({"current_revision": current_revision})));
    }
    // The older files would be committed as the result of the merge or rebase in progress.
    crate::workspace_git::state::ensure_no_operation(&mut *tx, tenant, id).await?;

    let current_rows: Vec<FileMeta> = sqlx::query_as(
        r#"SELECT path, sha256, size, mode, is_binary AS "binary" FROM workspace_files
           WHERE tenant_id = $1 AND workspace_id = $2::uuid ORDER BY path"#,
    )
    .bind(tenant)
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    let target_rows: Vec<FileMeta> = match target_revision {
        None => {
            sqlx::query_as::<_, FileMeta>(
                r#"SELECT path, sha256, size, mode, is_binary AS "binary" FROM workspace_base_files
                   WHERE tenant_id = $1 AND workspace_id = $2::uuid ORDER BY path"#,
            )
            .bind(tenant)
            .bind(id)
            .fetch_all(&mut *tx)
            .await?
        }
        Some(revision) => {
            let exists: Option<(i64,)> = sqlx::query_as(
                "SELECT revision FROM workspace_revisions \
                 WHERE tenant_id = $1 AND workspace_id = $2::uuid AND revision = $3",
            )
            .bind(tenant)
            .bind(id)
            .bind(revision)
            .fetch_optional(&mut *tx)
            .await?;
            if exists.is_none() {
                return Err(AppError::coded(
                    StatusCode::NOT_FOUND,
                    "revision_not_found",
                    format!("workspace {id} has no revision {revision}"),
                ));
            }
            sqlx::query_as::<_, FileMeta>(
                r#"SELECT path, sha256, size, mode, is_binary AS "binary" FROM workspace_revision_tree($1, $2::uuid, $3)
                   ORDER BY path"#,
            )
            .bind(tenant)
            .bind(id)
            .bind(revision)
            .fetch_all(&mut *tx)
            .await?
        }
    };
    let current: HashMap<String, FileMeta> = current_rows
        .into_iter()
        .map(|meta| (meta.path.clone(), meta))
        .collect();
    let target: HashMap<String, FileMeta> = target_rows
        .into_iter()
        .map(|meta| (meta.path.clone(), meta))
        .collect();

    let targets: BTreeSet<String> = if let Some(filter) = &filter {
        filter.clone()
    } else {
        current.keys().chain(target.keys()).cloned().collect()
    };
    let mut to_restore: Vec<(String, FileMeta)> = Vec::new();
    let mut to_delete: Vec<String> = Vec::new();
    for path in &targets {
        let now = current.get(path);
        let target_meta = target.get(path);
        match (now, target_meta) {
            (Some(cur), Some(desired)) => {
                if cur.sha256 != desired.sha256 || cur.mode != desired.mode {
                    to_restore.push((path.clone(), desired.clone()));
                }
            }
            (None, Some(desired)) => to_restore.push((path.clone(), desired.clone())),
            (Some(_), None) => to_delete.push(path.clone()),
            (None, None) => {}
        }
    }
    if to_restore.is_empty() && to_delete.is_empty() {
        tx.rollback().await?;
        return Ok(RestoreResult {
            revision: current_revision,
            restored: 0,
            deleted: 0,
            changed: false,
        });
    }
    let workspace_roots = roots_in_tx(&mut tx, tenant, id).await?;
    for path in to_restore
        .iter()
        .map(|(path, _)| path.as_str())
        .chain(to_delete.iter().map(String::as_str))
    {
        check_writable(&workspace_roots, path).map_err(|error| ws_err(&error))?;
    }
    if !to_delete.is_empty() {
        sqlx::query(
            "DELETE FROM workspace_files \
             WHERE tenant_id = $1 AND workspace_id = $2::uuid AND path = ANY($3)",
        )
        .bind(tenant)
        .bind(id)
        .bind(&to_delete)
        .execute(&mut *tx)
        .await?;
    }
    if !to_restore.is_empty() {
        let mut paths: Vec<String> = Vec::with_capacity(to_restore.len());
        let mut shas: Vec<String> = Vec::with_capacity(to_restore.len());
        let mut sizes: Vec<i64> = Vec::with_capacity(to_restore.len());
        let mut modes: Vec<i32> = Vec::with_capacity(to_restore.len());
        let mut binaries: Vec<bool> = Vec::with_capacity(to_restore.len());
        for (path, meta) in &to_restore {
            paths.push(path.clone());
            shas.push(meta.sha256.clone());
            sizes.push(meta.size);
            modes.push(meta.mode);
            binaries.push(meta.binary);
        }
        sqlx::query(
            r"
            INSERT INTO workspace_files
                (tenant_id, workspace_id, path, sha256, size, mode, is_binary)
            SELECT $1, $2::uuid, t.path, t.sha256, t.size, t.mode, t.is_binary
            FROM unnest($3::text[], $4::text[], $5::bigint[], $6::integer[], $7::boolean[])
                 AS t(path, sha256, size, mode, is_binary)
            ON CONFLICT (workspace_id, path) DO UPDATE SET
                sha256 = EXCLUDED.sha256, size = EXCLUDED.size, mode = EXCLUDED.mode,
                is_binary = EXCLUDED.is_binary, updated_at = now()
            ",
        )
        .bind(tenant)
        .bind(id)
        .bind(&paths)
        .bind(&shas)
        .bind(&sizes)
        .bind(&modes)
        .bind(&binaries)
        .execute(&mut *tx)
        .await?;
    }
    let (revision,): (i64,) = sqlx::query_as(
        "UPDATE workspaces SET revision = revision + 1, updated_at = now() \
         WHERE id = $2::uuid AND tenant_id = $1 RETURNING revision",
    )
    .bind(tenant)
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    record_revision(&mut tx, tenant, id, revision, "restore").await?;
    if filter.is_none() {
        // The files are those of an older revision again: what later revisions took in from Git
        // is gone from them, whatever the branch and the recorded base say.
        let follows = Some(target_revision.unwrap_or(0));
        lineage::jump(&mut tx, tenant, id, revision, follows, None).await?;
    }
    tx.commit().await?;
    Ok(RestoreResult {
        revision,
        restored: to_restore.len(),
        deleted: to_delete.len(),
        changed: true,
    })
}

/// One entry of a workspace's immutable revision history.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WorkspaceRevision {
    pub revision: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub cause: String,
    pub files: i64,
    pub bytes: i64,
    pub created_at: String,
}

#[derive(Debug, sqlx::FromRow)]
struct RevisionRow {
    revision: i64,
    label: Option<String>,
    cause: String,
    files: i64,
    bytes: i64,
    created_at: String,
}

impl From<RevisionRow> for WorkspaceRevision {
    fn from(row: RevisionRow) -> Self {
        Self {
            revision: row.revision,
            label: row.label,
            cause: row.cause,
            files: row.files,
            bytes: row.bytes,
            created_at: row.created_at,
        }
    }
}

const REVISION_SELECT: &str = r#"
    SELECT r.revision,
           r.label,
           r.cause,
           (SELECT count(*) FROM workspace_revision_tree($1, r.workspace_id, r.revision))::bigint AS files,
           COALESCE((SELECT sum(f.size) FROM workspace_revision_tree($1, r.workspace_id, r.revision) f), 0)::bigint AS bytes,
           to_char(r.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at
    FROM workspace_revisions r
"#;

/// List one workspace's recorded revisions in ascending revision order, strictly after `after`.
///
/// # Errors
///
/// `workspace_not_found` (404) for a missing or foreign workspace, `AppError::BadRequest` for a
/// malformed id, and `AppError::Database` when the query fails.
pub async fn list_revisions(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    limit: u32,
    after: Option<i64>,
) -> Result<Vec<WorkspaceRevision>, AppError> {
    if !exists(pool, tenant, id).await? {
        return Err(workspace_not_found(id));
    }
    let sql = format!(
        "{REVISION_SELECT} \
         WHERE r.tenant_id = $1 AND r.workspace_id = $2::uuid \
           AND ($4::bigint IS NULL OR r.revision > $4) \
         ORDER BY r.revision ASC LIMIT $3"
    );
    let rows: Vec<RevisionRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(tenant)
        .bind(id)
        .bind(i64::from(limit))
        .bind(after)
        .fetch_all(pool)
        .await
        .map_err(|error| map_uuid(error, "workspace", id))?;
    Ok(rows.into_iter().map(WorkspaceRevision::from).collect())
}

/// Label a recorded revision (default: the workspace's current revision) without changing the
/// workspace revision or any manifest files.
///
/// # Errors
///
/// `workspace_not_found` (404), `revision_not_found` (404), `workspace_invalid` (400) for a blank
/// or oversized label, and `AppError::Database` when the transaction fails.
pub async fn checkpoint(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    revision: Option<i64>,
    label: &str,
) -> Result<WorkspaceRevision, AppError> {
    let label = label.trim();
    if label.is_empty() || label.len() > 200 || label.chars().any(char::is_control) {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "workspace_invalid",
            "label must be 1..=200 characters with no control characters".to_owned(),
        ));
    }
    if let Some(revision) = revision
        && revision < 0
    {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "workspace_invalid",
            "revision must be >= 0".to_owned(),
        ));
    }
    let mut tx = pool.begin().await?;
    let locked: Option<(i64,)> = sqlx::query_as(
        "SELECT revision FROM workspaces WHERE id = $2::uuid AND tenant_id = $1 FOR UPDATE",
    )
    .bind(tenant)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|error| map_uuid(error, "workspace", id))?;
    let Some((current_revision,)) = locked else {
        return Err(workspace_not_found(id));
    };
    let target = revision.unwrap_or(current_revision);
    let updated = sqlx::query(
        "UPDATE workspace_revisions SET label = $4 \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND revision = $3",
    )
    .bind(tenant)
    .bind(id)
    .bind(target)
    .bind(label)
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() == 0 {
        return Err(AppError::coded(
            StatusCode::NOT_FOUND,
            "revision_not_found",
            format!("workspace {id} has no revision {target}"),
        ));
    }
    let sql = format!(
        "{REVISION_SELECT} WHERE r.tenant_id = $1 AND r.workspace_id = $2::uuid AND r.revision = $3"
    );
    let row: RevisionRow = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(tenant)
        .bind(id)
        .bind(target)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(WorkspaceRevision::from(row))
}

/// Whether this tenant owns this workspace.
///
/// # Errors
///
/// `AppError::BadRequest` for a malformed id and `AppError::Database` when the query fails.
pub async fn exists(pool: &PgPool, tenant: &str, id: &str) -> Result<bool, AppError> {
    let row: Option<(i32,)> =
        sqlx::query_as("SELECT 1 FROM workspaces WHERE id = $2::uuid AND tenant_id = $1")
            .bind(tenant)
            .bind(id)
            .fetch_optional(pool)
            .await
            .map_err(|error| map_uuid(error, "workspace", id))?;
    Ok(row.is_some())
}

async fn list_meta_table(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    table: &'static str,
) -> Result<Vec<FileMeta>, AppError> {
    let sql = format!(
        "SELECT path, sha256, size, mode, is_binary AS \"binary\" FROM {table} \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid ORDER BY path"
    );
    sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(tenant)
        .bind(id)
        .fetch_all(pool)
        .await
        .map_err(|error| map_uuid(error, "workspace", id))
}

/// List the current files' metadata, sorted by path.
///
/// # Errors
///
/// `AppError::BadRequest` for a malformed id and `AppError::Database` when the query fails.
pub async fn list_files(pool: &PgPool, tenant: &str, id: &str) -> Result<Vec<FileMeta>, AppError> {
    list_meta_table(pool, tenant, id, "workspace_files").await
}

/// List one recorded revision's metadata, sorted by path.
///
/// Revision numbers are the workspace revision ids (`0` is the creation/base snapshot, the
/// initial manifest is `1`, and each mutation records the next integer), matching
/// `/api/workspaces/revisions`, `/api/workspaces/restore` and `/api/git/diff`.
///
/// # Errors
///
/// `workspace_not_found` (404) for a missing or foreign workspace, `revision_not_found` (404)
/// when the workspace has no recorded revision with that number, `AppError::BadRequest` for a
/// malformed id, and `AppError::Database` when the query fails.
pub async fn list_revision_files(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    revision: i64,
) -> Result<Vec<FileMeta>, AppError> {
    if !exists(pool, tenant, id).await? {
        return Err(workspace_not_found(id));
    }
    let recorded: Option<(i64,)> = sqlx::query_as(
        "SELECT revision FROM workspace_revisions \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND revision = $3",
    )
    .bind(tenant)
    .bind(id)
    .bind(revision)
    .fetch_optional(pool)
    .await
    .map_err(|error| map_uuid(error, "workspace", id))?;
    if recorded.is_none() {
        return Err(AppError::coded(
            StatusCode::NOT_FOUND,
            "revision_not_found",
            format!("workspace {id} has no revision {revision}"),
        ));
    }
    let rows: Vec<FileMeta> = sqlx::query_as(
        r#"SELECT path, sha256, size, mode, is_binary AS "binary" FROM workspace_revision_tree($1, $2::uuid, $3)
           ORDER BY path"#,
    )
    .bind(tenant)
    .bind(id)
    .bind(revision)
    .fetch_all(pool)
    .await
    .map_err(|error| map_uuid(error, "workspace", id))?;
    Ok(rows)
}

/// List the immutable base snapshot's metadata, sorted by path.
///
/// # Errors
///
/// `AppError::BadRequest` for a malformed id and `AppError::Database` when the query fails.
pub async fn list_base_files(
    pool: &PgPool,
    tenant: &str,
    id: &str,
) -> Result<Vec<FileMeta>, AppError> {
    list_meta_table(pool, tenant, id, "workspace_base_files").await
}

/// Fetch content for a set of blob hashes. A missing hash is simply absent from the map.
///
/// # Errors
///
/// `AppError::Database` when the query fails.
pub async fn load_blobs(
    pool: &PgPool,
    tenant: &str,
    shas: &BTreeSet<String>,
) -> Result<HashMap<String, Vec<u8>>, AppError> {
    if shas.is_empty() {
        return Ok(HashMap::new());
    }
    let list: Vec<String> = shas.iter().cloned().collect();
    let rows: Vec<(String, Vec<u8>)> = sqlx::query_as(
        "SELECT sha256, bytes FROM workspace_blobs WHERE tenant_id = $1 AND sha256 = ANY($2)",
    )
    .bind(tenant)
    .bind(&list)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().collect())
}

/// Return one referenced blob hash that is absent from `workspace_blobs`, if any.
///
/// Used before a streaming route starts its 200 response, so a missing blob is the same
/// deterministic `409 workspace_blob_missing` the single-file routes answer instead of a
/// truncated stream.
///
/// # Errors
///
/// `AppError::Database` when the query fails.
pub async fn missing_blob(
    pool: &PgPool,
    tenant: &str,
    shas: &BTreeSet<String>,
) -> Result<Option<String>, AppError> {
    if shas.is_empty() {
        return Ok(None);
    }
    let list: Vec<String> = shas.iter().cloned().collect();
    let row: Option<(String,)> = sqlx::query_as(
        r"
        SELECT t.sha
        FROM unnest($2::text[]) AS t(sha)
        LEFT JOIN workspace_blobs b
          ON b.tenant_id = $1 AND b.sha256 = t.sha
        WHERE b.sha256 IS NULL
        LIMIT 1
        ",
    )
    .bind(tenant)
    .bind(&list)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|(sha,)| sha))
}

/// A deterministic missing-blob refusal: the workspace's stored tree references a
/// content-addressed blob absent from `workspace_blobs`. Retrying the same revision can never
/// succeed, so it is a coded `409 workspace_blob_missing` (non-retryable), not
/// `AppError::Unavailable` (503, classified `infra_transient`).
#[must_use]
pub fn blob_missing(workspace_id: &str, sha256: Option<&str>, path: &str) -> AppError {
    let message = match sha256 {
        Some(sha) => format!("workspace {workspace_id}: blob {sha} for {path} is missing"),
        None => format!("workspace {workspace_id}: blob for {path} is missing"),
    };
    AppError::coded(StatusCode::CONFLICT, "workspace_blob_missing", message)
}

/// Assemble a workspace tree from one revision's file metadata and its loaded blobs.
///
/// Blobs are content-addressed: two files with identical content share one hash. A blob is moved
/// out of the map only when exactly one file uses that hash; a hash several files share is cloned
/// for each of them (moving it would leave every later file looking for a blob already consumed).
///
/// # Errors
///
/// `workspace_blob_missing` (409, non-retryable) when a referenced blob is absent from `blobs`.
/// A missing blob is deterministic — retrying the same revision can never succeed — so it is a
/// coded conflict, not `AppError::Unavailable` (which would answer 503 and classify as
/// `infra_transient`, inviting a retry loop).
pub fn tree_from_files<S: std::hash::BuildHasher>(
    workspace_id: &str,
    files: Vec<FileMeta>,
    mut blobs: HashMap<String, Vec<u8>, S>,
) -> Result<Tree, AppError> {
    let mut uses: HashMap<String, usize> = HashMap::new();
    for file in &files {
        *uses.entry(file.sha256.clone()).or_insert(0) += 1;
    }
    let mut tree = Tree::new();
    for file in files {
        let shared = uses.get(&file.sha256).copied().unwrap_or(0) > 1;
        let data = if shared {
            blobs.get(&file.sha256).cloned()
        } else {
            blobs.remove(&file.sha256)
        }
        .ok_or_else(|| blob_missing(workspace_id, Some(&file.sha256), &file.path))?;
        let executable = file.executable();
        let symlink = file.is_symlink();
        tree.insert(
            file.path,
            TreeFile {
                data,
                executable,
                symlink,
            },
        );
    }
    Ok(tree)
}

/// A consistent snapshot of one workspace's file metadata, held open so its blobs can be read in
/// bounded batches instead of all at once.
///
/// The workspace row is locked `FOR SHARE` for the duration of the reading transaction and the
/// blob-GC advisory lock is held shared, so a concurrent `apply` cannot move the revision and a
/// concurrent delete/reap cannot drop a referenced blob while the caller streams the tree. The
/// caller MUST call [`finish`](Self::finish) on success; dropping the value rolls the snapshot
/// back.
pub struct SnapshotStream {
    pool: PgPool,
    tx: sqlx::Transaction<'static, sqlx::Postgres>,
    tenant: String,
    workspace_id: String,
    /// Workspace metadata at the snapshot's revision.
    pub meta: WorkspaceMeta,
    /// File metadata sorted by path in Rust byte order, the same order
    /// [`crate::source_archive::pack`] uses.
    pub files: Vec<FileMeta>,
}

impl SnapshotStream {
    /// Open a consistent snapshot of the workspace's current revision.
    ///
    /// # Errors
    ///
    /// `workspace_not_found` for a missing or foreign workspace, `AppError::BadRequest` for a
    /// malformed id, and `AppError::Database` when a query fails.
    pub async fn open(pool: &PgPool, tenant: &str, id: &str) -> Result<Self, AppError> {
        let mut tx = pool.begin().await?;
        lock_blobs_shared(&mut tx).await?;
        let row: Option<(i64,)> = sqlx::query_as(
            "SELECT revision FROM workspaces WHERE id = $2::uuid AND tenant_id = $1 FOR SHARE",
        )
        .bind(tenant)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|error| map_uuid(error, "workspace", id))?;
        if row.is_none() {
            return Err(workspace_not_found(id));
        }
        let mut files: Vec<FileMeta> = sqlx::query_as(
            r#"
            SELECT path, sha256, size, mode, is_binary AS "binary" FROM workspace_files
            WHERE tenant_id = $1 AND workspace_id = $2::uuid ORDER BY path
            "#,
        )
        .bind(tenant)
        .bind(id)
        .fetch_all(&mut *tx)
        .await?;
        // Postgres orders by the database collation; `pack` sorts by Rust's byte order. Sort here
        // so a streamed archive has exactly the bytes `pack` would produce.
        files.sort_by(|a, b| a.path.cmp(&b.path));
        // Read the metadata inside the same locked transaction as its files: a concurrent apply
        // waits for this snapshot's row lock, so revision and files can never disagree.
        let meta_row: Option<MetaRow> = sqlx::query_as(
            r#"
            SELECT w.id::text AS id,
                   w.name,
                   w.base_kind,
                   w.base_repo,
                   w.base_ref,
                   w.base_commit,
                   w.revision,
                   COALESCE((SELECT count(*) FROM workspace_files f
                             WHERE f.workspace_id = w.id), 0)::bigint AS files,
                   COALESCE((SELECT sum(f.size) FROM workspace_files f
                             WHERE f.workspace_id = w.id), 0)::bigint AS bytes,
                   w.state,
                   w.error_code,
                   w.error_message,
                   i.kind AS ingest_kind,
                   i.state AS ingest_state,
                   i.files_done AS ingest_files_done,
                   i.bytes_done AS ingest_bytes_done,
                   i.error_code AS ingest_error_code,
                   i.error_message AS ingest_error_message,
                   i.skipped AS ingest_skipped,
                   to_char(w.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
                   to_char(w.updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at
            FROM workspaces w
            LEFT JOIN LATERAL (
                SELECT x.kind, x.state, x.files_done, x.bytes_done,
                       x.error_code, x.error_message, x.skipped::text AS skipped
                FROM workspace_ingests x
                WHERE x.workspace_id = w.id AND x.tenant_id = w.tenant_id
                ORDER BY x.created_at DESC, x.id DESC
                LIMIT 1
            ) i ON true
            WHERE w.id = $2::uuid AND w.tenant_id = $1
        "#,
        )
        .bind(tenant)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|error| map_uuid(error, "workspace", id))?;
        let meta = meta_row
            .map(WorkspaceMeta::from)
            .ok_or_else(|| workspace_not_found(id))?;
        if meta.state != "ready" {
            return Err(workspace_not_ready(&meta.id, &meta.state));
        }
        Ok(Self {
            pool: pool.clone(),
            tx,
            tenant: tenant.to_owned(),
            workspace_id: id.to_owned(),
            meta,
            files,
        })
    }

    /// Load the blobs for `shas` inside the snapshot transaction.
    ///
    /// # Errors
    ///
    /// `AppError::Database` when the query fails.
    pub async fn load_blobs(
        &mut self,
        shas: &[String],
    ) -> Result<HashMap<String, Vec<u8>>, AppError> {
        if shas.is_empty() {
            return Ok(HashMap::new());
        }
        let list: Vec<String> = shas.to_vec();
        let rows: Vec<(String, Vec<u8>)> = sqlx::query_as(
            "SELECT sha256, bytes FROM workspace_blobs WHERE tenant_id = $1 AND sha256 = ANY($2)",
        )
        .bind(&self.tenant)
        .bind(&list)
        .fetch_all(&mut *self.tx)
        .await?;
        Ok(rows.into_iter().collect())
    }

    /// Commit the snapshot and touch the workspace so the reaper does not reap it.
    ///
    /// # Errors
    ///
    /// `AppError::Database` when the commit or the touch fails.
    pub async fn finish(self) -> Result<(), AppError> {
        let Self {
            pool,
            tx,
            tenant,
            workspace_id,
            ..
        } = self;
        tx.commit().await?;
        touch_workspace(&pool, &tenant, &workspace_id).await
    }
}

/// Touch one workspace's `updated_at` so the reaper leaves it alone.
///
/// A snapshot is a read of the workspace; the touch runs OUTSIDE the snapshot transaction on
/// purpose (a concurrent snapshot holds `FOR SHARE` on the same row, so an in-transaction `UPDATE`
/// would make both readers request the conflicting row lock and deadlock each other — live: the
/// console's parallel Insights fan-out, U37), and `SKIP LOCKED` so a row a writer (or another
/// reader's touch) holds is skipped instead of waited on: an active writer already keeps the
/// workspace alive, and readers must never serialise behind one.
pub(crate) async fn touch_workspace(pool: &PgPool, tenant: &str, id: &str) -> Result<(), AppError> {
    sqlx::query(
        r"
        WITH locked AS (
            SELECT id FROM workspaces
            WHERE id = $2::uuid AND tenant_id = $1
            FOR NO KEY UPDATE SKIP LOCKED
        )
        UPDATE workspaces w SET updated_at = now()
        FROM locked l WHERE w.id = l.id
        ",
    )
    .bind(tenant)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

/// A consistent snapshot of one workspace: its metadata at the same instant as its full tree.
///
/// The workspace row is locked `FOR SHARE` for the duration of the reading transaction so a
/// concurrent `apply` cannot move the revision between reading the metadata and reading the
/// files. The reaper touch (`updated_at`) runs AFTER that transaction commits as its own
/// statement, never inside it (see [`touch_workspace`]).
///
/// # Errors
///
/// `workspace_not_found` for a missing or foreign workspace, and `AppError::Database` when a
/// query fails.
pub async fn load_snapshot(
    pool: &PgPool,
    tenant: &str,
    id: &str,
) -> Result<(WorkspaceMeta, Tree), AppError> {
    let mut snapshot = SnapshotStream::open(pool, tenant, id).await?;
    let shas: BTreeSet<String> = snapshot
        .files
        .iter()
        .map(|file| file.sha256.clone())
        .collect();
    let list: Vec<String> = shas.into_iter().collect();
    let blobs = snapshot.load_blobs(&list).await?;
    let meta = snapshot.meta.clone();
    let files = std::mem::take(&mut snapshot.files);
    snapshot.finish().await?;
    let tree = tree_from_files(id, files, blobs)?;
    Ok((meta, tree))
}

/// Apply one batch of edit operations atomically and advance the workspace revision.
///
/// # Errors
///
/// `workspace_not_found`, `revision_conflict` (409, with `details.current_revision`),
/// `edit_conflict`/`patch_invalid`/`path_invalid`/`workspace_too_large` from the engine, and
/// `AppError::Database` when Postgres fails.
pub async fn apply(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    expected_revision: Option<i64>,
    ops: &[EditOp],
) -> Result<(i64, Vec<OpOutcome>), AppError> {
    apply_batch(pool, tenant, id, expected_revision, ops, false).await
}

/// Apply the whole change set of a job in one transaction, at exactly `expected_revision`.
///
/// The files come from the job artifact transport and are checked against the job's result line
/// first ([`crate::change_set`]); any difference refuses the set and nothing is written.
///
/// # Errors
///
/// `AppError::NotFound` when the tenant has no such job, `edit_conflict` when the job did not
/// succeed or ran on another snapshot, the refusals of [`crate::change_set::Manifest`], and those
/// of [`apply`].
pub async fn apply_job_files(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    expected_revision: i64,
    job_id: &str,
) -> Result<(i64, Vec<OpOutcome>), AppError> {
    let job = crate::store::get_job(pool, tenant, job_id).await?;
    let result = job.result.unwrap_or_default();
    if job.status != crate::domain::JobStatus::Succeeded
        || result.get("status").and_then(serde_json::Value::as_str) != Some("succeeded")
    {
        return Err(ws_err(&WorkspaceError::EditConflict(format!(
            "job {job_id} did not succeed, so its files are not applied"
        ))));
    }
    let manifest = crate::change_set::Manifest::from_result(&result, id, expected_revision)
        .map_err(|error| ws_err(&error))?;
    let limit = u32::try_from(crate::change_set::MAX_FILES).unwrap_or(u32::MAX);
    let (rows, more, _) = crate::store::job_files_page(pool, tenant, job_id, 0, limit).await?;
    if more {
        return Err(ws_err(&WorkspaceError::Invalid(format!(
            "job {job_id} stored more files than its result reports"
        ))));
    }
    let files = rows
        .into_iter()
        .map(
            |(_, path, sha256, size, _, data)| crate::change_set::StoredFile {
                path,
                sha256,
                size: u64::try_from(size).unwrap_or(0),
                data,
            },
        )
        .collect();
    let ops = tokio::task::spawn_blocking(move || manifest.verified_ops(files))
        .await
        .map_err(|_| AppError::Unavailable("the job's files could not be verified".to_owned()))?
        .map_err(|error| ws_err(&error))?;
    apply_batch(pool, tenant, id, Some(expected_revision), &ops, true).await
}

/// `job_files`: the batch is a job's change set, bounded by its own caps, and every path in it
/// names a file, never a directory.
#[allow(clippy::too_many_lines)] // reason: one transaction; every step must stay in this order.
async fn apply_batch(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    expected_revision: Option<i64>,
    ops: &[EditOp],
    job_files: bool,
) -> Result<(i64, Vec<OpOutcome>), AppError> {
    let mut referenced: BTreeSet<String> = BTreeSet::new();
    for op in ops {
        for path in op_paths(op) {
            validate_path(path).map_err(|error| ws_err(&error))?;
            referenced.insert(path.to_owned());
        }
    }

    let mut tx = pool.begin().await?;
    lock_blobs_shared(&mut tx).await?;
    let locked: Option<(i64, String)> = sqlx::query_as(
        "SELECT revision, state FROM workspaces WHERE id = $2::uuid AND tenant_id = $1 FOR UPDATE",
    )
    .bind(tenant)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|error| map_uuid(error, "workspace", id))?;
    let Some((current_revision, state)) = locked else {
        return Err(workspace_not_found(id));
    };
    if state != "ready" {
        return Err(workspace_not_ready(id, &state));
    }
    if let Some(expected) = expected_revision
        && expected != current_revision
    {
        return Err(AppError::coded(
            StatusCode::CONFLICT,
            "revision_conflict",
            format!(
                "workspace {id} is at revision {current_revision}, not the expected {expected}"
            ),
        )
        .with_details(serde_json::json!({"current_revision": current_revision})));
    }

    let workspace_roots = roots_in_tx(&mut tx, tenant, id).await?;
    for op in ops {
        for path in op_paths(op) {
            check_op_writable(&workspace_roots, path).map_err(|error| ws_err(&error))?;
        }
    }

    if job_files {
        let existing: Vec<String> = sqlx::query_scalar(
            "SELECT path FROM workspace_files WHERE tenant_id = $1 AND workspace_id = $2::uuid",
        )
        .bind(tenant)
        .bind(id)
        .fetch_all(&mut *tx)
        .await?;
        if let Some(path) = crate::change_set::collision(&existing.into_iter().collect(), ops) {
            return Err(ws_err(&WorkspaceError::EditConflict(format!(
                "{path:?} would be both a file and a directory: the job replaced something its \
                 result does not report"
            ))));
        }
    }

    let paths: Vec<String> = referenced.into_iter().collect();
    let metas: Vec<FileMeta> = if paths.is_empty() {
        Vec::new()
    } else {
        // A directory delete or move names only the directory path in the op; the engine needs
        // every existing file beneath each referenced path to apply it over the real tree.
        let directories: &[String] = if job_files { &[] } else { &paths };
        sqlx::query_as(
            r#"
            SELECT path, sha256, size, mode, is_binary AS "binary" FROM workspace_files
            WHERE tenant_id = $1 AND workspace_id = $2::uuid
              AND (path = ANY($3)
                   OR EXISTS (SELECT 1 FROM unnest($4::text[]) AS p
                              WHERE starts_with(path, p || '/')))
            "#,
        )
        .bind(tenant)
        .bind(id)
        .bind(&paths)
        .bind(directories)
        .fetch_all(&mut *tx)
        .await?
    };
    let shas: BTreeSet<String> = metas.iter().map(|meta| meta.sha256.clone()).collect();
    let sha_list: Vec<String> = shas.into_iter().collect();
    let blobs: HashMap<String, Vec<u8>> = if sha_list.is_empty() {
        HashMap::new()
    } else {
        sqlx::query_as::<_, (String, Vec<u8>)>(
            "SELECT sha256, bytes FROM workspace_blobs WHERE tenant_id = $1 AND sha256 = ANY($2)",
        )
        .bind(tenant)
        .bind(&sha_list)
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .collect()
    };
    let mut initial = Tree::new();
    for meta in &metas {
        let data = blobs
            .get(&meta.sha256)
            .cloned()
            .ok_or_else(|| blob_missing(id, Some(&meta.sha256), &meta.path))?;
        initial.insert(
            meta.path.clone(),
            TreeFile {
                data,
                executable: meta.executable(),
                symlink: meta.is_symlink(),
            },
        );
    }
    let (base_files, base_bytes): (i64, i64) = sqlx::query_as(
        r"
        SELECT count(*)::bigint, COALESCE(sum(size), 0)::bigint
        FROM workspace_files WHERE tenant_id = $1 AND workspace_id = $2::uuid
        ",
    )
    .bind(tenant)
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;

    let outcome = if job_files {
        apply_bounded_ops(&initial, base_files, base_bytes, ops)
    } else {
        apply_ops(&initial, base_files, base_bytes, ops)
    }
    .map_err(|error| ws_err(&error))?;
    if outcome.writes.is_empty() && outcome.deletes.is_empty() {
        tx.rollback().await?;
        return Ok((current_revision, outcome.outcomes));
    }

    // Persist upserts: new blobs first, then file rows (array binds, with the id cast once).
    let mut blob_shas: Vec<String> = Vec::new();
    let mut blob_bytes: Vec<Vec<u8>> = Vec::new();
    let mut paths: Vec<String> = Vec::new();
    let mut shas: Vec<String> = Vec::new();
    let mut sizes: Vec<i64> = Vec::new();
    let mut modes: Vec<i32> = Vec::new();
    let mut binaries: Vec<bool> = Vec::new();
    for (path, file) in &outcome.writes {
        let sha = sha256_hex(&file.data);
        if !blob_shas.iter().any(|known| known == &sha) {
            blob_shas.push(sha.clone());
            blob_bytes.push(file.data.clone());
        }
        paths.push(path.clone());
        shas.push(sha);
        sizes.push(i64::try_from(file.data.len()).unwrap_or(i64::MAX));
        modes.push(file_mode(file));
        binaries.push(file_binary(file));
    }
    let blobs: Vec<(&str, &[u8])> = blob_shas
        .iter()
        .map(String::as_str)
        .zip(blob_bytes.iter().map(Vec::as_slice))
        .collect();
    store_blobs_tx(&mut tx, tenant, &blobs).await?;
    if !paths.is_empty() {
        sqlx::query(
            r"
            INSERT INTO workspace_files
                (tenant_id, workspace_id, path, sha256, size, mode, is_binary)
            SELECT $1, $2::uuid, t.path, t.sha256, t.size, t.mode, t.is_binary
            FROM unnest($3::text[], $4::text[], $5::bigint[], $6::integer[], $7::boolean[])
                 AS t(path, sha256, size, mode, is_binary)
            ON CONFLICT (workspace_id, path) DO UPDATE SET
                sha256 = EXCLUDED.sha256, size = EXCLUDED.size, mode = EXCLUDED.mode,
                is_binary = EXCLUDED.is_binary, updated_at = now()
            ",
        )
        .bind(tenant)
        .bind(id)
        .bind(&paths)
        .bind(&shas)
        .bind(&sizes)
        .bind(&modes)
        .bind(&binaries)
        .execute(&mut *tx)
        .await?;
    }
    if !outcome.deletes.is_empty() {
        sqlx::query(
            "DELETE FROM workspace_files WHERE tenant_id = $1 AND workspace_id = $2::uuid AND path = ANY($3)",
        )
        .bind(tenant)
        .bind(id)
        .bind(&outcome.deletes)
        .execute(&mut *tx)
        .await?;
    }
    let (revision,): (i64,) = sqlx::query_as(
        r"
        UPDATE workspaces SET revision = revision + 1, updated_at = now()
        WHERE id = $1::uuid AND tenant_id = $2
        RETURNING revision
        ",
    )
    .bind(id)
    .bind(tenant)
    .fetch_one(&mut *tx)
    .await?;
    record_revision(&mut tx, tenant, id, revision, "apply").await?;
    tx.commit().await?;
    Ok((revision, outcome.outcomes))
}

/// What importing a source tree into an existing workspace did.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ImportOutcome {
    /// The workspace revision after the import (unchanged when nothing was written).
    pub revision: i64,
    /// Paths that did not exist before and were added.
    pub imported: usize,
    /// Existing paths overwritten because `replace` was set.
    pub replaced: usize,
    /// Existing paths left untouched because `replace` was unset.
    pub existing_skipped: usize,
    /// Total files in the workspace after the import.
    pub files: i64,
    /// Total bytes in the workspace after the import.
    pub bytes: i64,
}

/// Merge a source tree into an existing workspace under the row lock. Paths in `tree` are the
/// final target paths (any prefix is already applied by the caller).
///
/// Existing paths are left untouched unless `replace` is set. Any cap breach is an error and
/// nothing is written; when no file is written the revision does not move.
///
/// # Errors
///
/// `workspace_not_found`, `workspace_not_ready` (409), `revision_conflict` (409),
/// `path_invalid` / `workspace_invalid`, `workspace_too_large` (413), and `AppError::Database`
/// when Postgres fails.
#[allow(clippy::too_many_lines)] // reason: one transaction; every step must stay in this order.
pub async fn import(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    expected_revision: Option<i64>,
    tree: &Tree,
    replace: bool,
    base: Option<&ImportBase<'_>>,
) -> Result<ImportOutcome, AppError> {
    import_with_root(
        pool,
        tenant,
        id,
        expected_revision,
        tree,
        replace,
        base,
        None,
    )
    .await
}

/// Where an imported root came from and whether it is read-only.
#[derive(Debug, Clone)]
pub struct ImportRoot<'a> {
    pub root: &'a str,
    pub origin_kind: &'a str,
    pub repo: Option<&'a str>,
    pub git_ref: Option<&'a str>,
    pub commit: Option<&'a str>,
    pub read_only: bool,
}

/// Like [`import`], recording the imported root's origin/read-only flag and refusing any path
/// inside an existing read-only root.
///
/// # Errors
///
/// The same classes as [`import`], plus `path_protected` (409) for a path in a read-only root.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub async fn import_with_root(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    expected_revision: Option<i64>,
    tree: &Tree,
    replace: bool,
    base: Option<&ImportBase<'_>>,
    root_meta: Option<&ImportRoot<'_>>,
) -> Result<ImportOutcome, AppError> {
    for (path, file) in tree {
        validate_path(path).map_err(|error| ws_err(&error))?;
        let size = u64::try_from(file.data.len()).unwrap_or(u64::MAX);
        if size > crate::workspace::MAX_WORKSPACE_FILE_BYTES as u64 {
            let error = WorkspaceError::TooLarge(format!(
                "{path}: {size} bytes is over the {}-byte file cap",
                crate::workspace::MAX_WORKSPACE_FILE_BYTES
            ));
            return Err(ws_err(&error));
        }
    }

    let mut tx = pool.begin().await?;
    lock_blobs_shared(&mut tx).await?;
    let locked: Option<(i64, String)> = sqlx::query_as(
        "SELECT revision, state FROM workspaces \
         WHERE id = $2::uuid AND tenant_id = $1 FOR UPDATE",
    )
    .bind(tenant)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|error| map_uuid(error, "workspace", id))?;
    let Some((current_revision, state)) = locked else {
        return Err(workspace_not_found(id));
    };
    if state != "ready" {
        return Err(workspace_not_ready(id, &state));
    }
    if let Some(expected) = expected_revision
        && expected != current_revision
    {
        return Err(AppError::coded(
            StatusCode::CONFLICT,
            "revision_conflict",
            format!(
                "workspace {id} is at revision {current_revision}, not the expected {expected}"
            ),
        )
        .with_details(serde_json::json!({"current_revision": current_revision})));
    }

    let existing_roots = roots_in_tx(&mut tx, tenant, id).await?;
    for path in tree.keys() {
        check_writable(&existing_roots, path).map_err(|error| ws_err(&error))?;
    }

    let existing: Vec<(String, i64)> = sqlx::query_as(
        "SELECT path, size FROM workspace_files WHERE tenant_id = $1 AND workspace_id = $2::uuid",
    )
    .bind(tenant)
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    let existing_by_path: HashMap<&str, i64> = existing
        .iter()
        .map(|(path, size)| (path.as_str(), *size))
        .collect();
    let existing_files = i64::try_from(existing.len()).unwrap_or(i64::MAX);
    let existing_bytes: i64 = existing.iter().map(|(_, size)| *size).sum();

    let mut imported = 0usize;
    let mut replaced = 0usize;
    let mut existing_skipped = 0usize;
    let mut files_delta: i64 = 0;
    let mut bytes_delta: i64 = 0;
    let mut writes: Vec<(&str, &TreeFile)> = Vec::new();
    for (path, file) in tree {
        let size = i64::try_from(file.data.len()).unwrap_or(i64::MAX);
        match existing_by_path.get(path.as_str()) {
            None => {
                imported += 1;
                files_delta += 1;
                bytes_delta = bytes_delta.saturating_add(size);
                writes.push((path.as_str(), file));
            }
            Some(old_size) if replace => {
                replaced += 1;
                bytes_delta = bytes_delta.saturating_add(size.saturating_sub(*old_size));
                writes.push((path.as_str(), file));
            }
            Some(_) => existing_skipped += 1,
        }
    }
    let final_files = existing_files.saturating_add(files_delta);
    let final_bytes = existing_bytes.saturating_add(bytes_delta);
    let final_files_usize = usize::try_from(final_files).unwrap_or(usize::MAX);
    if final_files_usize > crate::workspace::MAX_WORKSPACE_FILES {
        let error = WorkspaceError::TooLarge(format!(
            "the workspace would carry {final_files} files, over the {}-file cap",
            crate::workspace::MAX_WORKSPACE_FILES
        ));
        return Err(ws_err(&error));
    }
    let final_bytes_u64 = u64::try_from(final_bytes).unwrap_or(u64::MAX);
    if final_bytes < 0 || final_bytes_u64 > crate::workspace::MAX_WORKSPACE_BYTES {
        let error = WorkspaceError::TooLarge(format!(
            "the workspace would carry {final_bytes} bytes, over the {}-byte cap",
            crate::workspace::MAX_WORKSPACE_BYTES
        ));
        return Err(ws_err(&error));
    }

    let mut batch = BlobBatch::new();
    let mut paths: Vec<String> = Vec::new();
    let mut shas: Vec<String> = Vec::new();
    let mut sizes: Vec<i64> = Vec::new();
    let mut modes: Vec<i32> = Vec::new();
    let mut binaries: Vec<bool> = Vec::new();
    for (path, file) in &writes {
        let sha = sha256_hex(&file.data);
        if !batch.seen.contains(&sha) {
            batch
                .push(&mut tx, tenant, sha.clone(), file.data.clone())
                .await?;
        }
        paths.push((*path).to_owned());
        shas.push(sha);
        sizes.push(i64::try_from(file.data.len()).unwrap_or(i64::MAX));
        modes.push(file_mode(file));
        binaries.push(file_binary(file));
    }
    batch.flush(&mut tx, tenant).await?;
    let revision = if paths.is_empty() {
        current_revision
    } else {
        sqlx::query(
            r"
            INSERT INTO workspace_files
                (tenant_id, workspace_id, path, sha256, size, mode, is_binary)
            SELECT $1, $2::uuid, t.path, t.sha256, t.size, t.mode, t.is_binary
            FROM unnest($3::text[], $4::text[], $5::bigint[], $6::integer[], $7::boolean[])
                 AS t(path, sha256, size, mode, is_binary)
            ON CONFLICT (workspace_id, path) DO UPDATE SET
                sha256 = EXCLUDED.sha256, size = EXCLUDED.size, mode = EXCLUDED.mode,
                is_binary = EXCLUDED.is_binary, updated_at = now()
            ",
        )
        .bind(tenant)
        .bind(id)
        .bind(&paths)
        .bind(&shas)
        .bind(&sizes)
        .bind(&modes)
        .bind(&binaries)
        .execute(&mut *tx)
        .await?;
        let (revision,): (i64,) = sqlx::query_as(
            r"
            UPDATE workspaces SET revision = revision + 1, updated_at = now()
            WHERE id = $1::uuid AND tenant_id = $2
            RETURNING revision
            ",
        )
        .bind(id)
        .bind(tenant)
        .fetch_one(&mut *tx)
        .await?;
        record_revision(&mut tx, tenant, id, revision, "import").await?;
        revision
    };
    if let Some(base) = base
        && !paths.is_empty()
    {
        insert_base(&mut tx, tenant, id, base, revision).await?;
    }
    if let Some(root) = root_meta {
        upsert_root(
            &mut tx,
            tenant,
            id,
            root.root,
            root.origin_kind,
            root.repo,
            root.git_ref,
            root.commit,
            root.read_only,
        )
        .await?;
    }
    tx.commit().await?;
    Ok(ImportOutcome {
        revision,
        imported,
        replaced,
        existing_skipped,
        files: final_files,
        bytes: final_bytes,
    })
}

/// Like [`import_with_root`], but from a streaming source: files arrive one at a time and
/// their content-addressed blobs are inserted in bounded batches inside the import transaction.
/// The result is identical to [`import_with_root`] for the same tree, while memory stays bounded
/// by one file plus one blob batch instead of the whole tree. A failed or truncated stream rolls
/// the transaction back and leaves the workspace unchanged. Returns the import outcome and the
/// skipped-entry report carried by the stream's terminal item.
///
/// # Errors
///
/// The same classes as [`import_with_root`], plus `workspace_git_unavailable` when the stream
/// ends before the archive is complete.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)] // reason: one transaction; every step must stay in this order.
pub async fn import_from_stream(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    expected_revision: Option<i64>,
    replace: bool,
    base: Option<StreamBase<'_>>,
    root_meta: Option<&ImportRoot<'_>>,
    mut stream: mpsc::Receiver<Result<StreamItem, AppError>>,
) -> Result<(ImportOutcome, Vec<SkippedEntry>), AppError> {
    let mut tx = pool.begin().await?;
    lock_blobs_shared(&mut tx).await?;
    let locked: Option<(i64, String)> = sqlx::query_as(
        "SELECT revision, state FROM workspaces \
         WHERE id = $2::uuid AND tenant_id = $1 FOR UPDATE",
    )
    .bind(tenant)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|error| map_uuid(error, "workspace", id))?;
    let Some((current_revision, state)) = locked else {
        return Err(workspace_not_found(id));
    };
    if state != "ready" {
        return Err(workspace_not_ready(id, &state));
    }
    if let Some(expected) = expected_revision
        && expected != current_revision
    {
        return Err(AppError::coded(
            StatusCode::CONFLICT,
            "revision_conflict",
            format!(
                "workspace {id} is at revision {current_revision}, not the expected {expected}"
            ),
        )
        .with_details(serde_json::json!({"current_revision": current_revision})));
    }

    if replace {
        crate::workspace_git::state::ensure_no_operation(&mut *tx, tenant, id).await?;
    }
    let existing_roots = roots_in_tx(&mut tx, tenant, id).await?;
    let existing: Vec<(String, i64)> = sqlx::query_as(
        "SELECT path, size FROM workspace_files WHERE tenant_id = $1 AND workspace_id = $2::uuid",
    )
    .bind(tenant)
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    let existing_by_path: HashMap<&str, i64> = existing
        .iter()
        .map(|(path, size)| (path.as_str(), *size))
        .collect();
    let existing_files = i64::try_from(existing.len()).unwrap_or(i64::MAX);
    let existing_bytes: i64 = existing.iter().map(|(_, size)| *size).sum();

    let mut imported = 0usize;
    let mut replaced = 0usize;
    let mut existing_skipped = 0usize;
    let mut files_delta: i64 = 0;
    let mut bytes_delta: i64 = 0;
    let mut rows: Vec<(String, String, i64, i32, bool)> = Vec::new();
    let mut batch = BlobBatch::new();
    let mut entries: Vec<String> = Vec::new();
    let mut skipped: Vec<SkippedEntry> = Vec::new();
    let mut finished = false;
    while let Some(item) = stream.recv().await {
        match item? {
            StreamItem::File {
                path,
                data,
                executable,
                symlink,
            } => {
                validate_path(&path).map_err(|error| ws_err(&error))?;
                let size = u64::try_from(data.len()).unwrap_or(u64::MAX);
                if size > crate::workspace::MAX_WORKSPACE_FILE_BYTES as u64 {
                    let error = WorkspaceError::TooLarge(format!(
                        "{path}: {size} bytes is over the {}-byte file cap",
                        crate::workspace::MAX_WORKSPACE_FILE_BYTES
                    ));
                    return Err(ws_err(&error));
                }
                check_writable(&existing_roots, &path).map_err(|error| ws_err(&error))?;
                let size_i64 = i64::try_from(size).unwrap_or(i64::MAX);
                match existing_by_path.get(path.as_str()) {
                    None => {
                        imported += 1;
                        files_delta += 1;
                        bytes_delta = bytes_delta.saturating_add(size_i64);
                    }
                    Some(old_size) if replace => {
                        replaced += 1;
                        bytes_delta =
                            bytes_delta.saturating_add(size_i64.saturating_sub(*old_size));
                    }
                    Some(_) => {
                        existing_skipped += 1;
                        continue;
                    }
                }
                let sha = sha256_hex(&data);
                let binary = binary_of(&data, symlink);
                let mode = mode_of(executable, symlink);
                batch.push(&mut tx, tenant, sha.clone(), data).await?;
                rows.push((path, sha, size_i64, mode, binary));
            }
            StreamItem::Finished {
                skipped: streamed_skipped,
                entries: streamed_entries,
            } => {
                skipped = streamed_skipped;
                entries = streamed_entries;
                finished = true;
                break;
            }
        }
    }
    if !finished {
        return Err(stream_incomplete());
    }
    batch.flush(&mut tx, tenant).await?;
    let final_files = existing_files.saturating_add(files_delta);
    let final_bytes = existing_bytes.saturating_add(bytes_delta);
    let final_files_usize = usize::try_from(final_files).unwrap_or(usize::MAX);
    if final_files_usize > crate::workspace::MAX_WORKSPACE_FILES {
        let error = WorkspaceError::TooLarge(format!(
            "the workspace would carry {final_files} files, over the {}-file cap",
            crate::workspace::MAX_WORKSPACE_FILES
        ));
        return Err(ws_err(&error));
    }
    let final_bytes_u64 = u64::try_from(final_bytes).unwrap_or(u64::MAX);
    if final_bytes < 0 || final_bytes_u64 > crate::workspace::MAX_WORKSPACE_BYTES {
        let error = WorkspaceError::TooLarge(format!(
            "the workspace would carry {final_bytes} bytes, over the {}-byte cap",
            crate::workspace::MAX_WORKSPACE_BYTES
        ));
        return Err(ws_err(&error));
    }

    let paths: Vec<&str> = rows.iter().map(|row| row.0.as_str()).collect();
    let shas: Vec<&str> = rows.iter().map(|row| row.1.as_str()).collect();
    let sizes: Vec<i64> = rows.iter().map(|row| row.2).collect();
    let modes: Vec<i32> = rows.iter().map(|row| row.3).collect();
    let binaries: Vec<bool> = rows.iter().map(|row| row.4).collect();
    let revision = if paths.is_empty() {
        current_revision
    } else {
        sqlx::query(
            r"
            INSERT INTO workspace_files
                (tenant_id, workspace_id, path, sha256, size, mode, is_binary)
            SELECT $1, $2::uuid, t.path, t.sha256, t.size, t.mode, t.is_binary
            FROM unnest($3::text[], $4::text[], $5::bigint[], $6::integer[], $7::boolean[])
                 AS t(path, sha256, size, mode, is_binary)
            ON CONFLICT (workspace_id, path) DO UPDATE SET
                sha256 = EXCLUDED.sha256, size = EXCLUDED.size, mode = EXCLUDED.mode,
                is_binary = EXCLUDED.is_binary, updated_at = now()
            ",
        )
        .bind(tenant)
        .bind(id)
        .bind(&paths)
        .bind(&shas)
        .bind(&sizes)
        .bind(&modes)
        .bind(&binaries)
        .execute(&mut *tx)
        .await?;
        let (revision,): (i64,) = sqlx::query_as(
            r"
            UPDATE workspaces SET revision = revision + 1, updated_at = now()
            WHERE id = $1::uuid AND tenant_id = $2
            RETURNING revision
            ",
        )
        .bind(id)
        .bind(tenant)
        .fetch_one(&mut *tx)
        .await?;
        record_revision(&mut tx, tenant, id, revision, "import").await?;
        revision
    };
    if let Some(base) = base
        && !paths.is_empty()
    {
        let stored = ImportBase {
            repo: base.repo,
            git_ref: base.git_ref,
            commit: base.commit,
            root: base.root,
            entries: &entries,
        };
        insert_base(&mut tx, tenant, id, &stored, revision).await?;
    }
    if let Some(root) = root_meta {
        upsert_root(
            &mut tx,
            tenant,
            id,
            root.root,
            root.origin_kind,
            root.repo,
            root.git_ref,
            root.commit,
            root.read_only,
        )
        .await?;
    }
    tx.commit().await?;
    Ok((
        ImportOutcome {
            revision,
            imported,
            replaced,
            existing_skipped,
            files: final_files,
            bytes: final_bytes,
        },
        skipped,
    ))
}

/// The state of an idempotency key at the start of a mutating workspace request.
#[derive(Debug)]
pub enum IdempotencyState {
    /// The key was newly claimed (or its stale claim reclaimed); run the request.
    Fresh,
    /// The key finished before with the same request: replay this response.
    Replay {
        status: i32,
        body: serde_json::Value,
    },
    /// The key already names a different action or request body.
    Conflict,
    /// The key is claimed by a request still in flight.
    InFlight,
}

#[derive(sqlx::FromRow)]
struct IdempotencyRow {
    action: String,
    request_hash: String,
    status: Option<i32>,
    body: Option<serde_json::Value>,
    stale: bool,
}

/// Claim `(tenant, key)` for a mutating workspace request, or report what the key already means.
///
/// # Errors
///
/// `AppError::Database` when Postgres fails.
pub async fn idempotency_begin(
    pool: &PgPool,
    tenant: &str,
    key: &str,
    action: &str,
    request_hash: &str,
) -> Result<IdempotencyState, AppError> {
    let mut tx = pool.begin().await?;
    let inserted: Option<(i32,)> = sqlx::query_as(
        r"
        INSERT INTO workspace_idempotency (tenant_id, key, action, request_hash)
        VALUES ($1, $2, $3, $4)
        ON CONFLICT (tenant_id, key) DO NOTHING
        RETURNING 1
        ",
    )
    .bind(tenant)
    .bind(key)
    .bind(action)
    .bind(request_hash)
    .fetch_optional(&mut *tx)
    .await?;
    if inserted.is_some() {
        tx.commit().await?;
        return Ok(IdempotencyState::Fresh);
    }
    let row: Option<IdempotencyRow> = sqlx::query_as(
        r"
        SELECT action, request_hash, status, body,
               (body IS NULL AND created_at < now() - interval '2 minutes') AS stale
        FROM workspace_idempotency
        WHERE tenant_id = $1 AND key = $2
        FOR UPDATE
        ",
    )
    .bind(tenant)
    .bind(key)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(IdempotencyRow {
        action: stored_action,
        request_hash: stored_hash,
        status,
        body,
        stale,
    }) = row
    else {
        // The row vanished between the two statements (another caller released it): claim anew.
        tx.commit().await?;
        return Ok(IdempotencyState::Fresh);
    };
    if stored_action != action || stored_hash != request_hash {
        tx.commit().await?;
        return Ok(IdempotencyState::Conflict);
    }
    if let (Some(status), Some(body)) = (status, body) {
        tx.commit().await?;
        return Ok(IdempotencyState::Replay { status, body });
    }
    if stale {
        sqlx::query(
            r"
            UPDATE workspace_idempotency
            SET created_at = now()
            WHERE tenant_id = $1 AND key = $2
            ",
        )
        .bind(tenant)
        .bind(key)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        return Ok(IdempotencyState::Fresh);
    }
    tx.commit().await?;
    Ok(IdempotencyState::InFlight)
}

/// Record the response for a claimed key, so a replay returns it verbatim.
///
/// # Errors
///
/// `AppError::Database` when Postgres fails.
pub async fn idempotency_finish(
    pool: &PgPool,
    tenant: &str,
    key: &str,
    request_hash: &str,
    status: i32,
    body: &serde_json::Value,
) -> Result<(), AppError> {
    sqlx::query(
        r"
        UPDATE workspace_idempotency
        SET status = $4, body = $5
        WHERE tenant_id = $1 AND key = $2 AND request_hash = $3
        ",
    )
    .bind(tenant)
    .bind(key)
    .bind(request_hash)
    .bind(status)
    .bind(body)
    .execute(pool)
    .await?;
    Ok(())
}

/// Release a claimed key after a failed request, so the caller can retry.
///
/// # Errors
///
/// `AppError::Database` when Postgres fails.
pub async fn idempotency_release(
    pool: &PgPool,
    tenant: &str,
    key: &str,
    request_hash: &str,
) -> Result<(), AppError> {
    sqlx::query(
        r"
        DELETE FROM workspace_idempotency
        WHERE tenant_id = $1 AND key = $2 AND request_hash = $3 AND body IS NULL
        ",
    )
    .bind(tenant)
    .bind(key)
    .bind(request_hash)
    .execute(pool)
    .await?;
    Ok(())
}

/// Delete a workspace and its orphaned blobs. Returns `false` when the tenant does not own it.
///
/// The workspace rows are deleted first, without the blob-GC lock; the orphan-blob collection
/// ([`collect_orphan_blobs`]) then runs only when no reader or writer holds the shared lock, so
/// a delete never waits for a long reader and never blocks later readers or writers behind
/// itself. Orphans left behind by a skipped collection are removed by the next
/// [`reap_expired`] pass.
///
/// # Errors
///
/// `AppError::BadRequest` for a malformed id and `AppError::Database` when a query fails.
pub async fn delete(pool: &PgPool, tenant: &str, id: &str) -> Result<bool, AppError> {
    let mut tx = pool.begin().await?;
    let outcome = sqlx::query("DELETE FROM workspaces WHERE id = $2::uuid AND tenant_id = $1")
        .bind(tenant)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(|error| map_uuid(error, "workspace", id))?;
    if outcome.rows_affected() == 0 {
        tx.rollback().await?;
        return Ok(false);
    }
    collect_orphan_blobs(&mut tx, Some(tenant)).await?;
    tx.commit().await?;
    Ok(true)
}

/// An expired workspace the retention sweep kept because it still holds unfinished work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptWorkspace {
    /// The workspace id.
    pub workspace_id: String,
    /// Every protection that matched: `uncommitted changes`,
    /// `unpushed commits on branch(es): <names>`, `open conflict`,
    /// `running operation (<kind>)`, `active ingest` or `not ready (<state>)`.
    pub reasons: Vec<String>,
}

/// What one workspace retention sweep did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReapReport {
    /// How many expired workspaces were deleted.
    pub deleted: u64,
    /// Expired workspaces kept because they still hold unfinished work.
    pub kept: Vec<KeptWorkspace>,
}

#[derive(sqlx::FromRow)]
struct ReapCandidate {
    id: String,
    tenant_id: String,
    state: String,
    revision: i64,
}

/// Whether the working tree differs from the checked-out branch head commit tree, or from the
/// creation/base revision 0 when the branch is unborn or absent. A missing head commit row is
/// doubt and is treated as dirty (kept).
///
/// The head revision is resolved through `workspace_revision_tree`, so a sparse head revision (a
/// delta over an earlier manifest) compares against its complete effective tree rather than its
/// overlay rows alone; a full manifest (`base_revision IS NULL`) resolves to its complete tree
/// the same way. Both sides are materialized and compared with a FULL OUTER JOIN so the planner
/// hashes them, and any path present on one side only or a differing sha256 or mode is a change.
/// A head revision other than 0 that was never recorded is doubt and keeps the workspace.
async fn working_differs_from_head(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    workspace_id: &str,
) -> Result<bool, AppError> {
    let head: Option<(Option<String>, Option<i64>)> = sqlx::query_as(
        r"
        SELECT b.head_commit, c.revision
        FROM workspace_git_state s
        LEFT JOIN workspace_git_branches b
          ON b.tenant_id = s.tenant_id
         AND b.workspace_id = s.workspace_id
         AND b.name = s.current_branch
        LEFT JOIN workspace_git_commits c
          ON c.tenant_id = b.tenant_id
         AND c.workspace_id = b.workspace_id
         AND c.commit_id = b.head_commit
        WHERE s.tenant_id = $1 AND s.workspace_id = $2::uuid
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .fetch_optional(&mut **tx)
    .await?;
    let reference_revision = match head {
        None | Some((None, _)) => 0,
        Some((Some(_), Some(revision))) => revision,
        // A head commit whose commit row is missing is doubt: keep the workspace.
        Some((Some(_), None)) => return Ok(true),
    };
    let revision_recorded: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM workspace_revisions \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND revision = $3)",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(reference_revision)
    .fetch_one(&mut **tx)
    .await?;
    if !revision_recorded && reference_revision != 0 {
        // A head revision that was never recorded is doubt: keep the workspace.
        return Ok(true);
    }
    let differs: bool = sqlx::query_scalar(
        r"
        WITH working AS MATERIALIZED (
            SELECT path, sha256, mode FROM workspace_files
            WHERE tenant_id = $1 AND workspace_id = $2::uuid
        ),
        head_tree AS MATERIALIZED (
            SELECT path, sha256, mode FROM workspace_revision_tree($1, $2::uuid, $3)
        )
        SELECT EXISTS (
            SELECT 1
            FROM working w
            FULL OUTER JOIN head_tree h ON h.path = w.path
            WHERE w.path IS NULL
               OR h.path IS NULL
               OR w.sha256 IS DISTINCT FROM h.sha256
               OR w.mode IS DISTINCT FROM h.mode
        )
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(reference_revision)
    .fetch_one(&mut **tx)
    .await?;
    Ok(differs)
}

/// The branches of the workspace whose head commit is local work not recorded as pushed. A head
/// commit whose row is missing is doubt and protects its branch; an upstream commit
/// (`upstream_repo` set) is on the remote by definition.
async fn unpushed_branches(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    workspace_id: &str,
) -> Result<Vec<String>, AppError> {
    let branches: Vec<String> = sqlx::query_scalar(
        r"
        SELECT b.name
        FROM workspace_git_branches b
        LEFT JOIN workspace_git_commits c
          ON c.tenant_id = b.tenant_id
         AND c.workspace_id = b.workspace_id
         AND c.commit_id = b.head_commit
        WHERE b.tenant_id = $1 AND b.workspace_id = $2::uuid
          AND b.head_commit IS NOT NULL
          AND (
              c.commit_id IS NULL
              OR (c.upstream_repo IS NULL
                  AND b.pushed_commit IS DISTINCT FROM b.head_commit)
          )
        ORDER BY b.name
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .fetch_all(&mut **tx)
    .await?;
    Ok(branches)
}

/// Every reason the expired workspace `candidate` must be kept instead of deleted. Runs after
/// the caller locked the workspace row `FOR UPDATE`, in the same transaction as the delete.
async fn protection_reasons(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    candidate: &ReapCandidate,
) -> Result<Vec<String>, AppError> {
    let tenant = candidate.tenant_id.as_str();
    let id = candidate.id.as_str();
    let mut reasons = Vec::new();
    if candidate.state != "ready" {
        let state = candidate.state.as_str();
        reasons.push(format!("not ready ({state})"));
    }
    let active_ingest: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM workspace_ingests \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND state IN ('queued', 'running'))",
    )
    .bind(tenant)
    .bind(id)
    .fetch_one(&mut **tx)
    .await?;
    if active_ingest {
        reasons.push("active ingest".to_owned());
    }
    let operation: Option<String> = sqlx::query_scalar(
        "SELECT kind FROM workspace_git_operations \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid LIMIT 1",
    )
    .bind(tenant)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some(kind) = operation {
        reasons.push(format!("running operation ({kind})"));
    }
    if lineage::has_open_conflict(&mut *tx, tenant, id, candidate.revision).await? {
        reasons.push("open conflict".to_owned());
    }
    let branches = unpushed_branches(tx, tenant, id).await?;
    if !branches.is_empty() {
        let branch_list = branches.join(", ");
        reasons.push(format!("unpushed commits on branch(es): {branch_list}"));
    }
    if working_differs_from_head(tx, tenant, id).await? {
        reasons.push("uncommitted changes".to_owned());
    }
    Ok(reasons)
}

/// Run one retention sweep over workspaces untouched for `older_than_seconds` that no queued or
/// running job references, returning how many were deleted and which expired workspaces were
/// kept because they still hold unfinished work.
///
/// A workspace is kept when it has uncommitted changes (the working tree differs from the tree of
/// the checked-out branch head commit, or from revision 0 when the branch is unborn or absent),
/// unpushed commits (a branch head commit that is local and not recorded pushed), an open
/// conflict, a running merge or rebase operation, an active ingest, or a non-ready state. Each
/// such candidate is logged with its workspace id and reasons.
///
/// Candidates are selected `FOR UPDATE OF w SKIP LOCKED` in the same transaction as the
/// protection checks and the delete: a workspace a reader or writer is using, or whose row is
/// locked by an edit, is skipped for the next pass; checks read the workspace after its row lock
/// is held, so no edit can slip between check and delete. The orphan-blob collection runs on
/// every pass — it also picks up orphans a [`delete`] left behind when its collection was
/// skipped while a reader or writer was active — and skips the blob-GC lock while readers or
/// writers hold the shared lock (with the bounded fallback described on
/// [`delete_orphan_candidates_in`]).
///
/// # Errors
///
/// `AppError::Database` when a query fails.
pub async fn reap_expired_report(
    pool: &PgPool,
    older_than_seconds: i64,
) -> Result<ReapReport, AppError> {
    let mut tx = pool.begin().await?;
    let candidates: Vec<ReapCandidate> = sqlx::query_as(
        r"
        SELECT w.id::text AS id, w.tenant_id, w.state, w.revision
        FROM workspaces w
        WHERE w.updated_at < now() - make_interval(secs => $1::int)
          AND NOT EXISTS (
              SELECT 1 FROM jobs j
              WHERE j.status IN ('queued', 'running')
                AND (
                    j.workspace_id = w.id
                    OR (j.input->'source'->>'kind' = 'workspace'
                        AND j.input->'source'->>'id' = w.id::text)
                    OR EXISTS (
                        SELECT 1
                        FROM jsonb_array_elements(COALESCE(j.input->'sources', '[]'::jsonb)) s
                        WHERE s->'source'->>'kind' = 'workspace'
                          AND s->'source'->>'id' = w.id::text
                    )
                )
          )
        FOR UPDATE OF w SKIP LOCKED
        ",
    )
    .bind(older_than_seconds)
    .fetch_all(&mut *tx)
    .await?;
    let mut report = ReapReport::default();
    for candidate in candidates {
        let reasons = protection_reasons(&mut tx, &candidate).await?;
        if reasons.is_empty() {
            let deleted =
                sqlx::query("DELETE FROM workspaces WHERE id = $1::uuid AND tenant_id = $2")
                    .bind(&candidate.id)
                    .bind(&candidate.tenant_id)
                    .execute(&mut *tx)
                    .await?
                    .rows_affected();
            report.deleted += deleted;
            continue;
        }
        tracing::info!(
            workspace_id = %candidate.id,
            tenant_id = %candidate.tenant_id,
            reasons = ?reasons,
            "reaper: kept expired workspace; unfinished work is protected"
        );
        report.kept.push(KeptWorkspace {
            workspace_id: candidate.id,
            reasons,
        });
    }
    collect_orphan_blobs(&mut tx, None).await?;
    tx.commit().await?;
    Ok(report)
}

/// Delete workspaces untouched for `older_than_seconds` that no queued or running job references
/// and that hold no unfinished work, then drop blobs no surviving workspace file, base snapshot
/// or revision manifest references. Returns the number deleted.
///
/// A workspace with uncommitted changes, unpushed commits, an open conflict, a running operation,
/// an active ingest or a non-ready state is kept and logged instead of deleted; see
/// [`reap_expired_report`] for the per-workspace report.
///
/// # Errors
///
/// `AppError::Database` when a query fails.
pub async fn reap_expired(pool: &PgPool, older_than_seconds: i64) -> Result<u64, AppError> {
    Ok(reap_expired_report(pool, older_than_seconds).await?.deleted)
}

/// Refresh a claimed idempotency row while its request is still alive.
///
/// # Errors
///
/// `AppError::Database` when the update fails.
pub async fn idempotency_touch(
    pool: &PgPool,
    tenant: &str,
    key: &str,
    request_hash: &str,
) -> Result<(), AppError> {
    sqlx::query(
        r"
        UPDATE workspace_idempotency
        SET created_at = now()
        WHERE tenant_id = $1 AND key = $2 AND request_hash = $3 AND body IS NULL
        ",
    )
    .bind(tenant)
    .bind(key)
    .bind(request_hash)
    .execute(pool)
    .await?;
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Async workspace ingest
// ─────────────────────────────────────────────────────────────────────────────

/// How many times an ingest is claimed before it is abandoned as failed.
pub const MAX_INGEST_ATTEMPTS: i32 = 5;
/// The most bytes one staging batch carries.
pub const INGEST_BATCH_BYTES: usize = BLOB_BATCH_BYTES;
/// The most files one staging batch carries.
pub const INGEST_BATCH_FILES: usize = BLOB_BATCH_FILES;

/// Where an async ingest gets its source tree.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct IngestSource {
    pub repo: String,
    #[serde(alias = "ref")]
    pub git_ref: String,
    pub commit: String,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub prefix: String,
    #[serde(default)]
    pub include: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub replace: bool,
    #[serde(default)]
    pub expected_revision: Option<i64>,
}

/// One claimed ingest row.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct IngestRow {
    pub id: String,
    pub tenant_id: String,
    pub workspace_id: String,
    pub kind: String,
    pub source: String,
    pub state: String,
    pub attempts: i32,
}

/// One file of a staging batch.
pub struct IngestFile {
    pub path: String,
    pub data: Vec<u8>,
    pub executable: bool,
    pub symlink: bool,
}

/// A workspace whose accept-then-ingest has been recorded.
pub struct AcceptedIngest {
    pub workspace_id: String,
    pub ingest_id: String,
    /// `true` when this call inserted the workspace and its ingest; `false` when an earlier
    /// request with the same `Idempotency-Key` had already accepted them.
    pub created: bool,
}

/// A workspace import whose accept-then-ingest has been recorded.
pub struct AcceptedImport {
    pub ingest_id: String,
    pub revision: i64,
    pub files: i64,
    pub bytes: i64,
    /// `true` when this call inserted the ingest and moved the workspace to `creating`; `false`
    /// when an earlier request with the same `Idempotency-Key` had already accepted it.
    pub created: bool,
    /// The workspace state at acceptance: `creating` for a fresh accept, or the current state
    /// when the key is replayed.
    pub state: String,
}

/// Refuse an operation on a workspace that is not `ready`.
#[must_use]
pub fn workspace_not_ready(workspace_id: &str, state: &str) -> AppError {
    AppError::coded_retryable(
        StatusCode::CONFLICT,
        "workspace_not_ready",
        format!(
            "workspace {workspace_id} is {state}; wait until it is ready and retry after 5 seconds"
        ),
    )
    .with_retry_after(5)
}

/// Ensure the workspace exists and is `ready`.
///
/// # Errors
///
/// `workspace_not_found` (404), `workspace_not_ready` (409), `AppError::Database`.
pub async fn ensure_ready(pool: &PgPool, tenant: &str, id: &str) -> Result<(), AppError> {
    let row: Option<(String,)> =
        sqlx::query_as("SELECT state FROM workspaces WHERE id = $2::uuid AND tenant_id = $1")
            .bind(tenant)
            .bind(id)
            .fetch_optional(pool)
            .await
            .map_err(|error| map_uuid(error, "workspace", id))?;
    match row {
        None => Err(workspace_not_found(id)),
        Some((state,)) if state == "ready" => Ok(()),
        Some((state,)) => Err(workspace_not_ready(id, &state)),
    }
}

/// The workspace's state (`creating`, `ready` or `failed`), or `None` when it does not exist.
///
/// # Errors
///
/// `AppError::BadRequest` for a malformed id and `AppError::Database` when the query fails.
pub async fn state(pool: &PgPool, tenant: &str, id: &str) -> Result<Option<String>, AppError> {
    let row: Option<(String,)> =
        sqlx::query_as("SELECT state FROM workspaces WHERE id = $2::uuid AND tenant_id = $1")
            .bind(tenant)
            .bind(id)
            .fetch_optional(pool)
            .await
            .map_err(|error| map_uuid(error, "workspace", id))?;
    Ok(row.map(|(state,)| state))
}

/// Record a git-sourced workspace create and its queued ingest in one transaction.
///
/// When `idempotency_key` is supplied and an ingest with the same tenant and key already
/// exists, the existing workspace and ingest are returned (`created = false`) instead of
/// creating a second workspace.
///
/// # Errors
///
/// `AppError::Database` when Postgres fails.
pub async fn accept_git_create(
    pool: &PgPool,
    tenant: &str,
    name: Option<&str>,
    source: &IngestSource,
    idempotency_key: Option<&str>,
) -> Result<AcceptedIngest, AppError> {
    let source_text = serde_json::to_string(source)
        .map_err(|error| AppError::BadRequest(format!("invalid ingest source: {error}")))?;
    let mut tx = pool.begin().await?;
    if let Some(key) = idempotency_key
        && let Some((workspace_id, ingest_id)) = existing_keyed_ingest(&mut tx, tenant, key).await?
    {
        tx.commit().await?;
        return Ok(AcceptedIngest {
            workspace_id,
            ingest_id,
            created: false,
        });
    }
    let (workspace_id,): (String,) = sqlx::query_as(
        r"
        INSERT INTO workspaces
            (tenant_id, name, base_kind, base_repo, base_ref, base_commit, state, creating_kind)
        VALUES ($1, $2, 'git', $3, $4, $5, 'creating', 'create')
        RETURNING id::text
        ",
    )
    .bind(tenant)
    .bind(name)
    .bind(&source.repo)
    .bind(&source.git_ref)
    .bind(&source.commit)
    .fetch_one(&mut *tx)
    .await?;
    let inserted: Option<(String,)> = sqlx::query_as(
        r"
        INSERT INTO workspace_ingests (tenant_id, workspace_id, kind, source, idempotency_key)
        VALUES ($1, $2::uuid, 'create', $3::text::jsonb, $4)
        ON CONFLICT (tenant_id, idempotency_key) WHERE idempotency_key IS NOT NULL DO NOTHING
        RETURNING id::text
        ",
    )
    .bind(tenant)
    .bind(&workspace_id)
    .bind(&source_text)
    .bind(idempotency_key)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((ingest_id,)) = inserted else {
        // A concurrent request with the same key committed first: drop the workspace row we
        // just inserted and return the winning workspace and ingest.
        tx.rollback().await?;
        let Some(key) = idempotency_key else {
            return Err(AppError::Unavailable(
                "the workspace ingest could not be recorded".to_owned(),
            ));
        };
        let Some((workspace_id, ingest_id)) = existing_keyed_ingest_pool(pool, tenant, key).await?
        else {
            return Err(AppError::Unavailable(
                "the workspace ingest could not be recorded".to_owned(),
            ));
        };
        return Ok(AcceptedIngest {
            workspace_id,
            ingest_id,
            created: false,
        });
    };
    tx.commit().await?;
    Ok(AcceptedIngest {
        workspace_id,
        ingest_id,
        created: true,
    })
}

/// The `(workspace_id, ingest_id)` already recorded under `(tenant, idempotency_key)`, if any.
async fn existing_keyed_ingest(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    key: &str,
) -> Result<Option<(String, String)>, AppError> {
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT workspace_id::text, id::text FROM workspace_ingests \
         WHERE tenant_id = $1 AND idempotency_key = $2",
    )
    .bind(tenant)
    .bind(key)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(row)
}

/// The `(workspace_id, ingest_id)` already recorded under `(tenant, idempotency_key)`, if any.
async fn existing_keyed_ingest_pool(
    pool: &PgPool,
    tenant: &str,
    key: &str,
) -> Result<Option<(String, String)>, AppError> {
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT workspace_id::text, id::text FROM workspace_ingests \
         WHERE tenant_id = $1 AND idempotency_key = $2",
    )
    .bind(tenant)
    .bind(key)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

/// Record a git-sourced import of a ready workspace and its queued ingest in one transaction.
/// Returns the ingest id, the workspace revision, and its file and byte counts at acceptance.
///
/// When `idempotency_key` is supplied and an ingest with the same tenant and key already
/// exists for this workspace, the existing ingest is returned (`created = false`) even though
/// the workspace is already `creating`; a key that names a different workspace is `409
/// idempotency_conflict`.
///
/// # Errors
///
/// `workspace_not_found` (404), `workspace_not_ready` (409), `revision_conflict` (409),
/// `idempotency_conflict` (409).
#[allow(clippy::too_many_lines)] // reason: one transaction covering key replay, validation and accept.
pub async fn accept_git_import(
    pool: &PgPool,
    tenant: &str,
    workspace_id: &str,
    source: &IngestSource,
    idempotency_key: Option<&str>,
) -> Result<AcceptedImport, AppError> {
    let source_text = serde_json::to_string(source)
        .map_err(|error| AppError::BadRequest(format!("invalid ingest source: {error}")))?;
    let mut tx = pool.begin().await?;
    if let Some(key) = idempotency_key
        && let Some((existing_workspace, ingest_id)) =
            existing_keyed_ingest(&mut tx, tenant, key).await?
    {
        tx.commit().await?;
        return replay_keyed_import(pool, tenant, workspace_id, existing_workspace, ingest_id)
            .await;
    }
    let locked: Option<(i64, String)> = sqlx::query_as(
        "SELECT revision, state FROM workspaces WHERE id = $2::uuid AND tenant_id = $1 FOR UPDATE",
    )
    .bind(tenant)
    .bind(workspace_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|error| map_uuid(error, "workspace", workspace_id))?;
    let Some((revision, state)) = locked else {
        return Err(workspace_not_found(workspace_id));
    };
    if state != "ready" {
        return Err(workspace_not_ready(workspace_id, &state));
    }
    if let Some(expected) = source.expected_revision
        && expected != revision
    {
        return Err(AppError::coded(
            StatusCode::CONFLICT,
            "revision_conflict",
            format!(
                "workspace {workspace_id} is at revision {revision}, not the expected {expected}"
            ),
        )
        .with_details(serde_json::json!({"current_revision": revision})));
    }
    let (files, bytes): (i64, i64) = sqlx::query_as(
        r"
        SELECT count(*), COALESCE(sum(size), 0)::bigint
        FROM workspace_files
        WHERE tenant_id = $1 AND workspace_id = $2::uuid
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .fetch_one(&mut *tx)
    .await?;
    let inserted: Option<(String,)> = sqlx::query_as(
        r"
        INSERT INTO workspace_ingests (tenant_id, workspace_id, kind, source, idempotency_key)
        VALUES ($1, $2::uuid, 'import', $3::text::jsonb, $4)
        ON CONFLICT (tenant_id, idempotency_key) WHERE idempotency_key IS NOT NULL DO NOTHING
        RETURNING id::text
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(&source_text)
    .bind(idempotency_key)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((ingest_id,)) = inserted else {
        tx.rollback().await?;
        let Some(key) = idempotency_key else {
            return Err(AppError::Unavailable(
                "the workspace ingest could not be recorded".to_owned(),
            ));
        };
        let Some((existing_workspace, ingest_id)) =
            existing_keyed_ingest_pool(pool, tenant, key).await?
        else {
            return Err(AppError::Unavailable(
                "the workspace ingest could not be recorded".to_owned(),
            ));
        };
        return replay_keyed_import(pool, tenant, workspace_id, existing_workspace, ingest_id)
            .await;
    };
    sqlx::query(
        r"
        UPDATE workspaces
        SET state = 'creating', creating_kind = 'import', error_code = NULL,
            error_message = NULL, updated_at = now()
        WHERE id = $1::uuid AND tenant_id = $2
        ",
    )
    .bind(workspace_id)
    .bind(tenant)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(AcceptedImport {
        ingest_id,
        revision,
        files,
        bytes,
        created: true,
        state: "creating".to_owned(),
    })
}

/// Return the already-accepted import for a replayed `Idempotency-Key`.
async fn replay_keyed_import(
    pool: &PgPool,
    tenant: &str,
    workspace_id: &str,
    existing_workspace: String,
    ingest_id: String,
) -> Result<AcceptedImport, AppError> {
    if existing_workspace != workspace_id {
        return Err(AppError::coded(
            StatusCode::CONFLICT,
            "idempotency_conflict",
            "this Idempotency-Key already names an import into a different workspace".to_owned(),
        ));
    }
    let (revision, files, bytes, state) =
        import_acceptance_state(pool, tenant, workspace_id).await?;
    Ok(AcceptedImport {
        ingest_id,
        revision,
        files,
        bytes,
        created: false,
        state,
    })
}

/// The current acceptance view of a workspace: revision, file count, byte count and state.
async fn import_acceptance_state(
    pool: &PgPool,
    tenant: &str,
    workspace_id: &str,
) -> Result<(i64, i64, i64, String), AppError> {
    let row: Option<(i64, i64, i64, String)> = sqlx::query_as(
        r"
        SELECT w.revision,
               (SELECT count(*) FROM workspace_files f
                WHERE f.tenant_id = w.tenant_id AND f.workspace_id = w.id),
               COALESCE((SELECT sum(f.size) FROM workspace_files f
                         WHERE f.tenant_id = w.tenant_id AND f.workspace_id = w.id), 0)::bigint,
               w.state
        FROM workspaces w
        WHERE w.id = $2::uuid AND w.tenant_id = $1
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| map_uuid(error, "workspace", workspace_id))?;
    row.ok_or_else(|| workspace_not_found(workspace_id))
}

/// Claim a queued or lease-expired ingest row for this worker.
///
/// # Errors
///
/// `AppError::BadRequest` for a malformed id and `AppError::Database` when the update fails.
pub async fn claim_ingest(
    pool: &PgPool,
    tenant: &str,
    ingest_id: &str,
) -> Result<Option<IngestRow>, AppError> {
    sqlx::query_as(
        r"
        UPDATE workspace_ingests
        SET state = 'running', attempts = attempts + 1,
            lease_until = now() + interval '60 minutes', updated_at = now()
        WHERE id = $1::uuid AND tenant_id = $2
          AND state IN ('queued', 'running')
          AND (lease_until IS NULL OR lease_until < now())
          AND EXISTS (
              SELECT 1 FROM workspaces w
              WHERE w.id = workspace_ingests.workspace_id
                AND w.tenant_id = workspace_ingests.tenant_id
                AND w.state = 'creating'
          )
        RETURNING id::text AS id, tenant_id, workspace_id::text AS workspace_id, kind,
                  source::text AS source, state, attempts
        ",
    )
    .bind(ingest_id)
    .bind(tenant)
    .fetch_optional(pool)
    .await
    .map_err(|error| map_uuid(error, "ingest", ingest_id))
}

/// Stage one bounded batch of files: store missing blobs and upsert the staging rows in one short
/// transaction, updating progress and renewing the lease. Returns `false` when the ingest is no
/// longer active (the workspace or ingest row is gone).
///
/// # Errors
///
/// `workspace_too_large`/`path_invalid` for a file over a cap or an invalid path, and
/// `AppError::Database` when Postgres fails.
#[allow(clippy::too_many_lines)] // reason: one staging transaction over blobs, files and progress.
pub async fn stage_files(
    pool: &PgPool,
    tenant: &str,
    ingest_id: &str,
    attempts: i32,
    files: Vec<IngestFile>,
) -> Result<bool, AppError> {
    if files.is_empty() {
        return Ok(true);
    }
    let mut rows: Vec<(String, String, i64, i32, bool)> = Vec::with_capacity(files.len());
    for file in &files {
        validate_path(&file.path).map_err(|error| ws_err(&error))?;
        let size = u64::try_from(file.data.len()).unwrap_or(u64::MAX);
        if size > crate::workspace::MAX_WORKSPACE_FILE_BYTES as u64 {
            let error = WorkspaceError::TooLarge(format!(
                "{}: {size} bytes is over the {}-byte file cap",
                file.path,
                crate::workspace::MAX_WORKSPACE_FILE_BYTES
            ));
            return Err(ws_err(&error));
        }
        rows.push((
            file.path.clone(),
            sha256_hex(&file.data),
            i64::try_from(size).unwrap_or(i64::MAX),
            mode_of(file.executable, file.symlink),
            binary_of(&file.data, file.symlink),
        ));
    }
    let mut tx = pool.begin().await?;
    lock_blobs_shared(&mut tx).await?;
    let claimed: Option<(String,)> = sqlx::query_as(
        r"
        UPDATE workspace_ingests i
        SET lease_until = now() + interval '60 minutes', updated_at = now()
        WHERE i.id = $1::uuid AND i.tenant_id = $2 AND i.state = 'running'
          AND i.attempts = $3
          AND EXISTS (
              SELECT 1 FROM workspaces w
              WHERE w.id = i.workspace_id AND w.tenant_id = i.tenant_id
                AND w.state = 'creating'
          )
        RETURNING i.workspace_id::text
        ",
    )
    .bind(ingest_id)
    .bind(tenant)
    .bind(attempts)
    .fetch_optional(&mut *tx)
    .await?;
    if claimed.is_none() {
        tx.rollback().await?;
        return Ok(false);
    }
    let mut batch = BlobBatch::new();
    for (file, row) in files.iter().zip(rows.iter()) {
        if !batch.seen.contains(&row.1) {
            batch
                .push(&mut tx, tenant, row.1.clone(), file.data.clone())
                .await?;
        }
    }
    batch.flush(&mut tx, tenant).await?;
    let paths: Vec<&str> = rows.iter().map(|row| row.0.as_str()).collect();
    let shas: Vec<&str> = rows.iter().map(|row| row.1.as_str()).collect();
    let sizes: Vec<i64> = rows.iter().map(|row| row.2).collect();
    let modes: Vec<i32> = rows.iter().map(|row| row.3).collect();
    let binaries: Vec<bool> = rows.iter().map(|row| row.4).collect();
    sqlx::query(
        r"
        INSERT INTO workspace_ingest_files (ingest_id, tenant_id, path, sha256, size, mode, is_binary)
        SELECT $1::uuid, $2, t.path, t.sha256, t.size, t.mode, t.is_binary
        FROM unnest($3::text[], $4::text[], $5::bigint[], $6::integer[], $7::boolean[])
             AS t(path, sha256, size, mode, is_binary)
        ON CONFLICT (ingest_id, path) DO UPDATE SET
            sha256 = EXCLUDED.sha256, size = EXCLUDED.size, mode = EXCLUDED.mode,
            is_binary = EXCLUDED.is_binary
        ",
    )
    .bind(ingest_id)
    .bind(tenant)
    .bind(&paths)
    .bind(&shas)
    .bind(&sizes)
    .bind(&modes)
    .bind(&binaries)
    .execute(&mut *tx)
    .await?;
    let unique_shas: Vec<String> = shas
        .iter()
        .map(|sha| (*sha).to_owned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    sqlx::query(
        r"
        INSERT INTO workspace_ingest_blobs (ingest_id, tenant_id, sha256)
        SELECT $1::uuid, $2, s.sha
        FROM unnest($3::text[]) AS s(sha)
        ON CONFLICT (ingest_id, sha256) DO NOTHING
        ",
    )
    .bind(ingest_id)
    .bind(tenant)
    .bind(&unique_shas)
    .execute(&mut *tx)
    .await?;
    let updated = sqlx::query(
        r"
        UPDATE workspace_ingests i
        SET files_done = (SELECT count(*) FROM workspace_ingest_files f WHERE f.ingest_id = i.id),
            bytes_done = (SELECT COALESCE(sum(f.size), 0)::bigint FROM workspace_ingest_files f WHERE f.ingest_id = i.id),
            lease_until = now() + interval '60 minutes',
            updated_at = now()
        WHERE i.id = $1::uuid AND i.tenant_id = $2 AND i.state = 'running'
          AND i.attempts = $3
          AND EXISTS (
              SELECT 1 FROM workspaces w
              WHERE w.id = i.workspace_id AND w.tenant_id = i.tenant_id
                AND w.state = 'creating'
          )
        ",
    )
    .bind(ingest_id)
    .bind(tenant)
    .bind(attempts)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if updated == 0 {
        tx.rollback().await?;
        return Ok(false);
    }
    tx.commit().await?;
    Ok(true)
}

/// Renew the lease of a running ingest whose workspace is still creating.
///
/// # Errors
///
/// `AppError::Database` when the update fails.
pub async fn renew_ingest_lease(
    pool: &PgPool,
    tenant: &str,
    ingest_id: &str,
    attempts: i32,
) -> Result<bool, AppError> {
    let updated = sqlx::query(
        r"
        UPDATE workspace_ingests i
        SET lease_until = now() + interval '60 minutes', updated_at = now()
        WHERE i.id = $1::uuid AND i.tenant_id = $2 AND i.state = 'running' AND i.attempts = $3
          AND EXISTS (
              SELECT 1 FROM workspaces w
              WHERE w.id = i.workspace_id AND w.tenant_id = i.tenant_id
                AND w.state = 'creating'
          )
        ",
    )
    .bind(ingest_id)
    .bind(tenant)
    .bind(attempts)
    .execute(pool)
    .await?
    .rows_affected();
    Ok(updated > 0)
}

/// Persist the skipped entries the tarball stream reported, so status can return them.
///
/// # Errors
///
/// `AppError::Database` when the update fails.
pub async fn record_ingest_skipped(
    pool: &PgPool,
    tenant: &str,
    ingest_id: &str,
    attempts: i32,
    skipped: &[crate::source_archive::SkippedEntry],
) -> Result<(), AppError> {
    let text = serde_json::to_string(skipped)
        .map_err(|error| AppError::BadRequest(format!("invalid skipped list: {error}")))?;
    sqlx::query(
        r"
        UPDATE workspace_ingests
        SET skipped = $4::text::jsonb, updated_at = now()
        WHERE id = $1::uuid AND tenant_id = $2 AND state = 'running' AND attempts = $3
        ",
    )
    .bind(ingest_id)
    .bind(tenant)
    .bind(attempts)
    .bind(&text)
    .execute(pool)
    .await?;
    Ok(())
}

/// The refusal for a worker whose ingest was superseded or is no longer active.
fn ingest_stale(ingest_id: &str) -> AppError {
    AppError::coded(
        StatusCode::CONFLICT,
        "workspace_ingest_stale",
        format!("workspace ingest {ingest_id} is no longer active"),
    )
}

/// Mark the ingest done inside a finalize transaction and lock its creating workspace row.
/// Returns the workspace revision. A superseded worker gets a non-retryable
/// `workspace_ingest_stale` and writes nothing.
async fn claim_finalize_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    ingest_id: &str,
    workspace_id: &str,
    attempts: i32,
) -> Result<i64, AppError> {
    let locked: Option<(i64,)> = sqlx::query_as(
        "SELECT revision FROM workspaces WHERE id = $2::uuid AND tenant_id = $1 AND state = 'creating' FOR UPDATE",
    )
    .bind(tenant)
    .bind(workspace_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| map_uuid(error, "workspace", workspace_id))?;
    let Some((revision,)) = locked else {
        return Err(ingest_stale(ingest_id));
    };
    let done: Option<(String,)> = sqlx::query_as(
        r"
        UPDATE workspace_ingests i
        SET state = 'done', finished_at = now(), updated_at = now(),
            error_code = NULL, error_message = NULL,
            files_done = (SELECT count(*) FROM workspace_ingest_files f WHERE f.ingest_id = i.id),
            bytes_done = (SELECT COALESCE(sum(f.size), 0)::bigint FROM workspace_ingest_files f WHERE f.ingest_id = i.id)
        WHERE i.id = $1::uuid AND i.tenant_id = $2 AND i.state = 'running' AND i.attempts = $3
          AND i.workspace_id = $4::uuid
        RETURNING workspace_id::text
        ",
    )
    .bind(ingest_id)
    .bind(tenant)
    .bind(attempts)
    .bind(workspace_id)
    .fetch_optional(&mut **tx)
    .await?;
    let Some((owner,)) = done else {
        return Err(ingest_stale(ingest_id));
    };
    if owner != workspace_id {
        return Err(ingest_stale(ingest_id));
    }
    Ok(revision)
}

async fn clear_staging(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ingest_id: &str,
) -> Result<(), AppError> {
    sqlx::query("DELETE FROM workspace_ingest_files WHERE ingest_id = $1::uuid")
        .bind(ingest_id)
        .execute(&mut **tx)
        .await?;
    sqlx::query("DELETE FROM workspace_ingest_blobs WHERE ingest_id = $1::uuid")
        .bind(ingest_id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Finalize a git create: copy the staged tree into `workspace_files` and `workspace_base_files`,
/// record the base and revisions, mark the workspace ready and the ingest done, and clear staging.
///
/// # Errors
///
/// `AppError::Database` when Postgres fails.
#[allow(clippy::too_many_lines)] // reason: one finalize transaction; order is load-bearing.
pub async fn finalize_create(
    pool: &PgPool,
    tenant: &str,
    ingest_id: &str,
    workspace_id: &str,
    attempts: i32,
    source: &IngestSource,
) -> Result<(), AppError> {
    let mut tx = pool.begin().await?;
    lock_blobs_shared(&mut tx).await?;
    let revision = match claim_finalize_tx(&mut tx, tenant, ingest_id, workspace_id, attempts).await
    {
        Ok(revision) => revision,
        Err(error) => {
            tx.rollback().await?;
            return Err(error);
        }
    };
    let (staged_files, staged_bytes): (i64, i64) = sqlx::query_as(
        r"
        SELECT count(*), COALESCE(sum(size), 0)::bigint
        FROM workspace_ingest_files
        WHERE ingest_id = $1::uuid AND tenant_id = $2
        ",
    )
    .bind(ingest_id)
    .bind(tenant)
    .fetch_one(&mut *tx)
    .await?;
    if usize::try_from(staged_files).unwrap_or(usize::MAX) > crate::workspace::MAX_WORKSPACE_FILES
        || u64::try_from(staged_bytes).unwrap_or(u64::MAX) > crate::workspace::MAX_WORKSPACE_BYTES
    {
        tx.rollback().await?;
        let error = WorkspaceError::TooLarge(format!(
            "the workspace would carry {staged_files} files and {staged_bytes} bytes, over the workspace cap"
        ));
        return Err(ws_err(&error));
    }
    let entries: Vec<String> = sqlx::query_scalar(
        "SELECT path FROM workspace_ingest_files WHERE ingest_id = $1::uuid ORDER BY path",
    )
    .bind(ingest_id)
    .fetch_all(&mut *tx)
    .await?;
    for target in ["workspace_files", "workspace_base_files"] {
        let sql = format!(
            r"
            INSERT INTO {target} (tenant_id, workspace_id, path, sha256, size, mode, is_binary)
            SELECT tenant_id, $3::uuid, path, sha256, size, mode, is_binary
            FROM workspace_ingest_files
            WHERE ingest_id = $1::uuid AND tenant_id = $2
            ON CONFLICT (workspace_id, path) DO UPDATE SET
                sha256 = EXCLUDED.sha256, size = EXCLUDED.size, mode = EXCLUDED.mode,
                is_binary = EXCLUDED.is_binary
            "
        );
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(ingest_id)
            .bind(tenant)
            .bind(workspace_id)
            .execute(&mut *tx)
            .await?;
    }
    let stored = ImportBase {
        repo: &source.repo,
        git_ref: Some(&source.git_ref),
        commit: &source.commit,
        root: "",
        entries: &entries,
    };
    insert_base(&mut tx, tenant, workspace_id, &stored, 0).await?;
    upsert_root(
        &mut tx,
        tenant,
        workspace_id,
        "",
        "git",
        Some(&source.repo),
        Some(&source.git_ref),
        Some(&source.commit),
        source.read_only,
    )
    .await?;
    record_revision(&mut tx, tenant, workspace_id, 0, "base").await?;
    record_revision(&mut tx, tenant, workspace_id, revision, "create").await?;
    sqlx::query(
        r"
        UPDATE workspaces
        SET state = 'ready', creating_kind = NULL, error_code = NULL,
            error_message = NULL, updated_at = now()
        WHERE id = $1::uuid AND tenant_id = $2 AND state = 'creating'
        ",
    )
    .bind(workspace_id)
    .bind(tenant)
    .execute(&mut *tx)
    .await?;
    clear_staging(&mut tx, ingest_id).await?;
    tx.commit().await?;
    Ok(())
}

fn source_entry(path: &str, prefix: &str) -> String {
    if prefix.is_empty() {
        return path.to_owned();
    }
    path.strip_prefix(prefix)
        .and_then(|rest| rest.strip_prefix('/'))
        .unwrap_or(path)
        .to_owned()
}

/// Finalize a git import: apply the staged rows to `workspace_files` with the existing import
/// semantics, record the root and revision, mark the workspace ready and the ingest done, and clear
/// staging.
///
/// # Errors
///
/// `revision_conflict` (409), `path_protected` (409), `workspace_too_large` (413),
/// `workspace_invalid` (400) and `AppError::Database`.
#[allow(clippy::too_many_lines)] // reason: one finalize transaction; order is load-bearing.
pub async fn finalize_import(
    pool: &PgPool,
    tenant: &str,
    ingest_id: &str,
    workspace_id: &str,
    attempts: i32,
    source: &IngestSource,
) -> Result<(), AppError> {
    let mut tx = pool.begin().await?;
    lock_blobs_shared(&mut tx).await?;
    let current_revision =
        match claim_finalize_tx(&mut tx, tenant, ingest_id, workspace_id, attempts).await {
            Ok(revision) => revision,
            Err(error) => {
                tx.rollback().await?;
                return Err(error);
            }
        };
    if let Some(expected) = source.expected_revision
        && expected != current_revision
    {
        return Err(AppError::coded(
            StatusCode::CONFLICT,
            "revision_conflict",
            format!(
                "workspace {workspace_id} is at revision {current_revision}, not the expected {expected}"
            ),
        )
        .with_details(serde_json::json!({"current_revision": current_revision})));
    }
    if source.replace {
        crate::workspace_git::state::ensure_no_operation(&mut *tx, tenant, workspace_id).await?;
    }
    let existing_roots = roots_in_tx(&mut tx, tenant, workspace_id).await?;
    let staged: Vec<(String, String, i64, i32, bool)> = sqlx::query_as(
        r"
        SELECT path, sha256, size, mode, is_binary
        FROM workspace_ingest_files
        WHERE ingest_id = $1::uuid AND tenant_id = $2
        ORDER BY path
        ",
    )
    .bind(ingest_id)
    .bind(tenant)
    .fetch_all(&mut *tx)
    .await?;
    for (path, ..) in &staged {
        check_writable(&existing_roots, path).map_err(|error| ws_err(&error))?;
    }
    let existing: Vec<(String, i64)> = sqlx::query_as(
        "SELECT path, size FROM workspace_files WHERE tenant_id = $1 AND workspace_id = $2::uuid",
    )
    .bind(tenant)
    .bind(workspace_id)
    .fetch_all(&mut *tx)
    .await?;
    let existing_by_path: HashMap<&str, i64> = existing
        .iter()
        .map(|(path, size)| (path.as_str(), *size))
        .collect();
    let existing_files = i64::try_from(existing.len()).unwrap_or(i64::MAX);
    let existing_bytes: i64 = existing.iter().map(|(_, size)| *size).sum();
    let mut writes: Vec<&(String, String, i64, i32, bool)> = Vec::new();
    let mut files_delta: i64 = 0;
    let mut bytes_delta: i64 = 0;
    for row in &staged {
        match existing_by_path.get(row.0.as_str()) {
            None => {
                files_delta += 1;
                bytes_delta = bytes_delta.saturating_add(row.2);
                writes.push(row);
            }
            Some(old_size) if source.replace => {
                bytes_delta = bytes_delta.saturating_add(row.2.saturating_sub(*old_size));
                writes.push(row);
            }
            Some(_) => {}
        }
    }
    let final_files = existing_files.saturating_add(files_delta);
    let final_bytes = existing_bytes.saturating_add(bytes_delta);
    let final_files_usize = usize::try_from(final_files).unwrap_or(usize::MAX);
    if final_files_usize > crate::workspace::MAX_WORKSPACE_FILES {
        let error = WorkspaceError::TooLarge(format!(
            "the workspace would carry {final_files} files, over the {}-file cap",
            crate::workspace::MAX_WORKSPACE_FILES
        ));
        return Err(ws_err(&error));
    }
    let final_bytes_u64 = u64::try_from(final_bytes).unwrap_or(u64::MAX);
    if final_bytes < 0 || final_bytes_u64 > crate::workspace::MAX_WORKSPACE_BYTES {
        let error = WorkspaceError::TooLarge(format!(
            "the workspace would carry {final_bytes} bytes, over the {}-byte cap",
            crate::workspace::MAX_WORKSPACE_BYTES
        ));
        return Err(ws_err(&error));
    }
    let revision = if writes.is_empty() {
        current_revision
    } else {
        let paths: Vec<&str> = writes.iter().map(|row| row.0.as_str()).collect();
        let shas: Vec<&str> = writes.iter().map(|row| row.1.as_str()).collect();
        let sizes: Vec<i64> = writes.iter().map(|row| row.2).collect();
        let modes: Vec<i32> = writes.iter().map(|row| row.3).collect();
        let binaries: Vec<bool> = writes.iter().map(|row| row.4).collect();
        sqlx::query(
            r"
            INSERT INTO workspace_files
                (tenant_id, workspace_id, path, sha256, size, mode, is_binary)
            SELECT $1, $2::uuid, t.path, t.sha256, t.size, t.mode, t.is_binary
            FROM unnest($3::text[], $4::text[], $5::bigint[], $6::integer[], $7::boolean[])
                 AS t(path, sha256, size, mode, is_binary)
            ON CONFLICT (workspace_id, path) DO UPDATE SET
                sha256 = EXCLUDED.sha256, size = EXCLUDED.size, mode = EXCLUDED.mode,
                is_binary = EXCLUDED.is_binary, updated_at = now()
            ",
        )
        .bind(tenant)
        .bind(workspace_id)
        .bind(&paths)
        .bind(&shas)
        .bind(&sizes)
        .bind(&modes)
        .bind(&binaries)
        .execute(&mut *tx)
        .await?;
        let (revision,): (i64,) = sqlx::query_as(
            r"
            UPDATE workspaces SET revision = revision + 1, updated_at = now()
            WHERE id = $1::uuid AND tenant_id = $2
            RETURNING revision
            ",
        )
        .bind(workspace_id)
        .bind(tenant)
        .fetch_one(&mut *tx)
        .await?;
        record_revision(&mut tx, tenant, workspace_id, revision, "import").await?;
        revision
    };
    if !writes.is_empty() {
        let entries: Vec<String> = staged
            .iter()
            .map(|row| source_entry(&row.0, &source.prefix))
            .collect();
        let stored = ImportBase {
            repo: &source.repo,
            git_ref: Some(&source.git_ref),
            commit: &source.commit,
            root: &source.prefix,
            entries: &entries,
        };
        insert_base(&mut tx, tenant, workspace_id, &stored, revision).await?;
    }
    upsert_root(
        &mut tx,
        tenant,
        workspace_id,
        &source.prefix,
        "git",
        Some(&source.repo),
        Some(&source.git_ref),
        Some(&source.commit),
        source.read_only,
    )
    .await?;
    sqlx::query(
        r"
        UPDATE workspaces
        SET state = 'ready', creating_kind = NULL, error_code = NULL,
            error_message = NULL, updated_at = now()
        WHERE id = $1::uuid AND tenant_id = $2 AND state = 'creating'
        ",
    )
    .bind(workspace_id)
    .bind(tenant)
    .execute(&mut *tx)
    .await?;
    clear_staging(&mut tx, ingest_id).await?;
    tx.commit().await?;
    Ok(())
}

/// Record a failed ingest: mark the ingest failed, fail a create workspace or restore an import
/// workspace to ready (its old tree untouched), and clear staging.
///
/// # Errors
///
/// `AppError::Database` when Postgres fails.
pub async fn fail_ingest(
    pool: &PgPool,
    tenant: &str,
    ingest_id: &str,
    attempts: i32,
    kind: &str,
    workspace_id: &str,
    error: &AppError,
) -> Result<(), AppError> {
    let code = error.code();
    let message = error.to_string();
    let mut tx = pool.begin().await?;
    // Lock the workspace row first (same order as delete/reap cascade), then the ingest row.
    let locked: Option<(String,)> = sqlx::query_as(
        "SELECT id::text FROM workspaces WHERE id = $2::uuid AND tenant_id = $1 FOR UPDATE",
    )
    .bind(tenant)
    .bind(workspace_id)
    .fetch_optional(&mut *tx)
    .await?;
    if locked.is_none() {
        tx.commit().await?;
        return Ok(());
    }
    let matched: Option<(String,)> = sqlx::query_as(
        r"
        UPDATE workspace_ingests
        SET state = 'failed', error_code = $4, error_message = $5,
            updated_at = now(), finished_at = now()
        WHERE id = $1::uuid AND tenant_id = $2 AND state = 'running' AND attempts = $3
          AND workspace_id = $6::uuid
        RETURNING workspace_id::text
        ",
    )
    .bind(ingest_id)
    .bind(tenant)
    .bind(attempts)
    .bind(code)
    .bind(&message)
    .bind(workspace_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((owner,)) = matched else {
        tx.commit().await?;
        return Ok(());
    };
    if owner != workspace_id {
        tx.commit().await?;
        return Ok(());
    }
    clear_staging(&mut tx, ingest_id).await?;
    if kind == "create" {
        sqlx::query(
            r"
            UPDATE workspaces
            SET state = 'failed', creating_kind = NULL, error_code = $3,
                error_message = $4, updated_at = now()
            WHERE id = $1::uuid AND tenant_id = $2 AND state = 'creating'
            ",
        )
        .bind(workspace_id)
        .bind(tenant)
        .bind(code)
        .bind(&message)
        .execute(&mut *tx)
        .await?;
    } else {
        sqlx::query(
            r"
            UPDATE workspaces
            SET state = 'ready', creating_kind = NULL, error_code = NULL,
            error_message = NULL, updated_at = now()
            WHERE id = $1::uuid AND tenant_id = $2 AND state = 'creating'
            ",
        )
        .bind(workspace_id)
        .bind(tenant)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// One ingest row the recovery sweeper should re-drive.
#[derive(Debug, Clone)]
pub struct DueIngest {
    pub id: String,
    pub tenant_id: String,
}

/// Ingest rows that are queued or whose running lease expired.
///
/// # Errors
///
/// `AppError::Database` when the query fails.
pub async fn due_ingests(pool: &PgPool) -> Result<Vec<DueIngest>, AppError> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        r"
        SELECT id::text, tenant_id
        FROM workspace_ingests
        WHERE state = 'queued'
           OR (state = 'running' AND (lease_until IS NULL OR lease_until < now()))
        ORDER BY created_at, id
        ",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, tenant_id)| DueIngest { id, tenant_id })
        .collect())
}

/// Recover workspaces stuck in `creating` with no queued or running ingest row.
///
/// A creating workspace whose `creating_kind` is `import` still holds its old tree and revision
/// (the import had not finalized), so it is restored to `ready` with the error fields cleared
/// even when its ingest row is gone. A creating workspace whose `creating_kind` is `create` —
/// or is unset — is marked `failed` with `workspace_ingest_lost`.
///
/// # Errors
///
/// `AppError::Database` when the update fails.
pub async fn fail_orphaned_creating_workspaces(pool: &PgPool) -> Result<u64, AppError> {
    let updated = sqlx::query(
        r"
        UPDATE workspaces w
        SET state = CASE WHEN w.creating_kind = 'import' THEN 'ready' ELSE 'failed' END,
            creating_kind = NULL,
            error_code = CASE
                WHEN w.creating_kind = 'import' THEN NULL
                ELSE 'workspace_ingest_lost'
            END,
            error_message = CASE
                WHEN w.creating_kind = 'import' THEN NULL
                ELSE 'the workspace ingest record is missing; create the workspace again'
            END,
            updated_at = now()
        WHERE w.state = 'creating'
          AND NOT EXISTS (
              SELECT 1 FROM workspace_ingests i
              WHERE i.workspace_id = w.id AND i.state IN ('queued', 'running')
          )
        ",
    )
    .execute(pool)
    .await?
    .rows_affected();
    Ok(updated)
}
