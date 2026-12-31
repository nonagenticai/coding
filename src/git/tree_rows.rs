//! Workspace trees as metadata rows.
//!
//! A fetch, merge or rebase touches a whole repository tree, but almost every file is the same
//! blob on both sides. Trees are therefore compared and replaced as `path -> (sha256, mode)` rows
//! and only the files that need a content merge are loaded, so the memory an operation needs
//! follows the change and not the repository size.

use std::collections::{BTreeMap, BTreeSet};

use axum::http::StatusCode;

use crate::dev_container::git_checkout::{self, GitTreeFile};
use crate::error::AppError;
use crate::source_archive::SkippedEntry;
use crate::workspace::{
    MAX_WORKSPACE_BYTES, MAX_WORKSPACE_FILES, SYMLINK_MODE, Tree, TreeFile, is_binary, sha256_hex,
    validate_path,
};
use crate::workspace_git::{TarballItem, TarballStream};
use crate::workspace_store::{self, WorkspaceRoot};

use super::lineage;
use super::merge::{self, ConflictEntry, TooManyConflicts};
use super::state::{
    TreeSource, revision_conflict, revision_not_found, workspace_not_found, ws_error,
};

/// Blob GC advisory lock key shared with `workspace_store`.
const BLOB_GC_LOCK: i64 = 4_204_171_001;
/// Bytes of queued blobs that trigger an insert while a stream is stored.
const BLOB_BATCH_BYTES: usize = 8 * 1024 * 1024;
/// Queued blobs that trigger an insert while a stream is stored.
const BLOB_BATCH_FILES: usize = 512;

/// One file of a tree: its content address and the metadata stored beside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RowFile {
    pub(crate) sha256: String,
    pub(crate) size: i64,
    pub(crate) mode: i32,
    pub(crate) binary: bool,
}

impl RowFile {
    fn from_file(file: &TreeFile) -> Self {
        Self {
            sha256: sha256_hex(&file.data),
            size: i64::try_from(file.data.len()).unwrap_or(i64::MAX),
            mode: if file.symlink {
                SYMLINK_MODE
            } else if file.executable {
                0o755
            } else {
                0o644
            },
            binary: !file.symlink && is_binary(&file.data),
        }
    }

    fn git_mode(&self) -> &'static str {
        if self.mode == SYMLINK_MODE {
            "120000"
        } else if self.mode & 0o111 != 0 {
            "100755"
        } else {
            "100644"
        }
    }

    fn same_as(&self, other: &Self) -> bool {
        self.sha256 == other.sha256 && self.git_mode() == other.git_mode()
    }
}

/// A whole tree, by workspace path.
pub(crate) type RowTree = BTreeMap<String, RowFile>;

/// Whether two optional files are the same content with the same git mode.
fn same(left: Option<&RowFile>, right: Option<&RowFile>) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(left), Some(right)) => left.same_as(right),
        _ => false,
    }
}

/// How one tree differs from another.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct TreeChange {
    pub(crate) added: usize,
    pub(crate) modified: usize,
    pub(crate) removed: usize,
}

impl TreeChange {
    pub(crate) fn is_empty(self) -> bool {
        self == Self::default()
    }
}

/// Count what turns `from` into `to`.
pub(crate) fn tree_change(from: &RowTree, to: &RowTree) -> TreeChange {
    let mut change = TreeChange::default();
    for (path, file) in to {
        match from.get(path) {
            None => change.added += 1,
            Some(old) if !old.same_as(file) => change.modified += 1,
            Some(_) => {}
        }
    }
    change.removed = from.keys().filter(|path| !to.contains_key(*path)).count();
    change
}

#[derive(sqlx::FromRow)]
struct StoredRow {
    path: String,
    sha256: String,
    size: i64,
    mode: i32,
    is_binary: bool,
}

/// List one tree of a workspace.
///
/// # Errors
///
/// `revision_not_found` (404) for an unknown revision, or a database error.
pub(crate) async fn load_rows(
    conn: &mut sqlx::PgConnection,
    tenant: &str,
    workspace_id: &str,
    source: TreeSource,
) -> Result<RowTree, AppError> {
    let rows: Vec<StoredRow> = match source {
        TreeSource::Working => {
            sqlx::query_as(
                "SELECT path, sha256, size, mode, is_binary FROM workspace_files \
                 WHERE tenant_id = $1 AND workspace_id = $2::uuid",
            )
            .bind(tenant)
            .bind(workspace_id)
            .fetch_all(&mut *conn)
            .await?
        }
        TreeSource::Revision(revision) => {
            let known: Option<(i32,)> = sqlx::query_as(
                "SELECT 1 FROM workspace_revisions \
                 WHERE tenant_id = $1 AND workspace_id = $2::uuid AND revision = $3",
            )
            .bind(tenant)
            .bind(workspace_id)
            .bind(revision)
            .fetch_optional(&mut *conn)
            .await?;
            if known.is_none() {
                return Err(revision_not_found(workspace_id, revision));
            }
            sqlx::query_as(
                "SELECT path, sha256, size, mode, is_binary FROM workspace_revision_tree($1, $2::uuid, $3)",
            )
            .bind(tenant)
            .bind(workspace_id)
            .bind(revision)
            .fetch_all(&mut *conn)
            .await?
        }
    };
    Ok(rows
        .into_iter()
        .map(|row| {
            (
                row.path,
                RowFile {
                    sha256: row.sha256,
                    size: row.size,
                    mode: row.mode,
                    binary: row.is_binary,
                },
            )
        })
        .collect())
}

/// List one recorded revision. Revision 0 is empty for a workspace that has no creation snapshot.
///
/// # Errors
///
/// `revision_not_found` (404) for another unknown revision, or a database error.
pub(crate) async fn load_revision(
    conn: &mut sqlx::PgConnection,
    tenant: &str,
    workspace_id: &str,
    revision: i64,
) -> Result<RowTree, AppError> {
    match load_rows(conn, tenant, workspace_id, TreeSource::Revision(revision)).await {
        Err(AppError::Coded {
            code: "revision_not_found",
            ..
        }) if revision == 0 => Ok(RowTree::new()),
        other => other,
    }
}

/// Load the content of the named files of `tree`; a path the tree does not hold is left out.
///
/// # Errors
///
/// `workspace_blob_missing` (409) when a stored file has no blob, or a database error.
pub(crate) async fn load_files(
    conn: &mut sqlx::PgConnection,
    tenant: &str,
    workspace_id: &str,
    tree: &RowTree,
    paths: &BTreeSet<String>,
) -> Result<Tree, AppError> {
    let wanted: Vec<(&String, &RowFile)> = paths
        .iter()
        .filter_map(|path| tree.get_key_value(path))
        .collect();
    let shas: BTreeSet<&str> = wanted
        .iter()
        .map(|(_, file)| file.sha256.as_str())
        .collect();
    let shas: Vec<&str> = shas.into_iter().collect();
    let blobs: Vec<(String, Vec<u8>)> = sqlx::query_as(
        "SELECT sha256, bytes FROM workspace_blobs WHERE tenant_id = $1 AND sha256 = ANY($2)",
    )
    .bind(tenant)
    .bind(&shas)
    .fetch_all(&mut *conn)
    .await?;
    let blobs: BTreeMap<String, Vec<u8>> = blobs.into_iter().collect();
    let mut out = Tree::new();
    for (path, file) in wanted {
        let Some(data) = blobs.get(&file.sha256) else {
            return Err(workspace_store::blob_missing(
                workspace_id,
                Some(&file.sha256),
                path,
            ));
        };
        out.insert(
            path.clone(),
            TreeFile {
                data: data.clone(),
                executable: file.mode != SYMLINK_MODE && file.mode & 0o111 != 0,
                symlink: file.mode == SYMLINK_MODE,
            },
        );
    }
    Ok(out)
}

/// The canonical git tree SHA-1 of `tree`. The database hashes a blob whose git id is not cached,
/// so no content is transferred.
///
/// # Errors
///
/// `workspace_blob_missing` (409) when a file has no blob, or a database error.
pub(crate) async fn tree_sha(
    conn: &mut sqlx::PgConnection,
    tenant: &str,
    workspace_id: &str,
    tree: &RowTree,
) -> Result<String, AppError> {
    let shas: BTreeSet<&str> = tree.values().map(|file| file.sha256.as_str()).collect();
    let shas: Vec<&str> = shas.into_iter().collect();
    let ids: Vec<(String, String)> = sqlx::query_as(
        "SELECT sha256, COALESCE(git_sha1, coding_git_blob_sha1(bytes)) FROM workspace_blobs \
         WHERE tenant_id = $1 AND sha256 = ANY($2)",
    )
    .bind(tenant)
    .bind(&shas)
    .fetch_all(&mut *conn)
    .await?;
    let ids: BTreeMap<String, String> = ids.into_iter().collect();
    let mut entries: Vec<GitTreeFile> = Vec::with_capacity(tree.len());
    for (path, file) in tree {
        let Some(id) = ids.get(&file.sha256) else {
            return Err(workspace_store::blob_missing(
                workspace_id,
                Some(&file.sha256),
                path,
            ));
        };
        entries.push((path.clone(), file.git_mode(), id.clone()));
    }
    git_checkout::tree_sha_from_entries(&entries)
}

/// Hold the blob collector off until the transaction ends. Take it before writing any blob.
pub(crate) async fn lock_blobs_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> Result<(), AppError> {
    sqlx::query("SELECT pg_advisory_xact_lock_shared($1)")
        .bind(BLOB_GC_LOCK)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Lock the workspace row and return its revision, refusing one that is not `expected`.
///
/// # Errors
///
/// `workspace_not_found` (404), `revision_conflict` (409) or a database error.
pub(crate) async fn lock_workspace_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    workspace_id: &str,
    expected: Option<i64>,
) -> Result<i64, AppError> {
    let locked: Option<(i64,)> = sqlx::query_as(
        "SELECT revision FROM workspaces WHERE id = $2::uuid AND tenant_id = $1 FOR UPDATE",
    )
    .bind(tenant)
    .bind(workspace_id)
    .fetch_optional(&mut **tx)
    .await?;
    let Some((current,)) = locked else {
        return Err(workspace_not_found(workspace_id));
    };
    if let Some(expected) = expected
        && expected != current
    {
        return Err(revision_conflict(workspace_id, current, expected));
    }
    Ok(current)
}

/// Store content-addressed blobs. The caller holds the blob lock ([`lock_blobs_tx`]).
pub(crate) async fn put_blobs_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    blobs: &BTreeMap<String, Vec<u8>>,
) -> Result<(), AppError> {
    let blobs: Vec<(&str, &[u8])> = blobs
        .iter()
        .map(|(sha, data)| (sha.as_str(), data.as_slice()))
        .collect();
    workspace_store::store_blobs_tx(tx, tenant, &blobs).await
}

/// Store every file of a repository tarball as blobs and return the tree they form. Files are
/// written in bounded batches, so the repository never sits in memory. The caller holds the blob
/// lock and records the tree in the same transaction.
///
/// # Errors
///
/// The stream's own error, `workspace_invalid`/`workspace_too_large`, or a database error.
pub(crate) async fn store_stream_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    stream: TarballStream,
) -> Result<(RowTree, Vec<SkippedEntry>), AppError> {
    let TarballStream {
        mut receiver, task, ..
    } = stream;
    let mut tree = RowTree::new();
    let mut batch: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut queued = 0usize;
    let skipped = loop {
        let Some(item) = receiver.recv().await else {
            return Err(AppError::coded_retryable(
                StatusCode::BAD_GATEWAY,
                "workspace_git_unavailable",
                "the repository stream ended before the archive was complete",
            ));
        };
        match item? {
            TarballItem::File {
                path,
                data,
                executable,
                symlink,
            } => {
                validate_path(&path).map_err(|error| ws_error(&error))?;
                let file = TreeFile {
                    data,
                    executable,
                    symlink,
                };
                let row = RowFile::from_file(&file);
                queued += file.data.len();
                batch.insert(row.sha256.clone(), file.data);
                tree.insert(path, row);
                if queued >= BLOB_BATCH_BYTES || batch.len() >= BLOB_BATCH_FILES {
                    put_blobs_tx(tx, tenant, &batch).await?;
                    batch.clear();
                    queued = 0;
                }
            }
            TarballItem::Finished { skipped } => break skipped,
        }
    };
    put_blobs_tx(tx, tenant, &batch).await?;
    drop(receiver);
    let _ = task.await;
    check_caps(&tree)?;
    Ok((tree, skipped))
}

fn check_caps(tree: &RowTree) -> Result<(), AppError> {
    let too_large = |message: String| {
        AppError::coded(
            StatusCode::PAYLOAD_TOO_LARGE,
            "workspace_too_large",
            message,
        )
    };
    if tree.len() > MAX_WORKSPACE_FILES {
        return Err(too_large(format!(
            "the tree carries {} files, over the {MAX_WORKSPACE_FILES}-file cap",
            tree.len()
        )));
    }
    let total: u64 = tree
        .values()
        .map(|file| u64::try_from(file.size).unwrap_or(0))
        .fold(0, u64::saturating_add);
    if total > MAX_WORKSPACE_BYTES {
        return Err(too_large(format!(
            "the tree carries {total} bytes, over the {MAX_WORKSPACE_BYTES}-byte cap"
        )));
    }
    Ok(())
}

/// Column arrays of a tree, for `unnest` inserts.
struct Columns<'a> {
    paths: Vec<&'a str>,
    shas: Vec<&'a str>,
    sizes: Vec<i64>,
    modes: Vec<i32>,
    binaries: Vec<bool>,
}

fn columns<'a>(files: impl Iterator<Item = (&'a String, &'a RowFile)>) -> Columns<'a> {
    let mut out = Columns {
        paths: Vec::new(),
        shas: Vec::new(),
        sizes: Vec::new(),
        modes: Vec::new(),
        binaries: Vec::new(),
    };
    for (path, file) in files {
        out.paths.push(path);
        out.shas.push(&file.sha256);
        out.sizes.push(file.size);
        out.modes.push(file.mode);
        out.binaries.push(file.binary);
    }
    out
}

async fn insert_revision_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    workspace_id: &str,
    revision: i64,
    cause: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO workspace_revisions (tenant_id, workspace_id, revision, cause) \
         VALUES ($1, $2::uuid, $3, $4)",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(revision)
    .bind(cause)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Record the current working files as `revision` and make it the workspace revision.
async fn record_working_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    workspace_id: &str,
    revision: i64,
    cause: &str,
) -> Result<(), AppError> {
    insert_revision_tx(tx, tenant, workspace_id, revision, cause).await?;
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
    sqlx::query(
        "UPDATE workspaces SET revision = $3, updated_at = now() \
         WHERE id = $2::uuid AND tenant_id = $1",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(revision)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Write only the changed paths of a tree into the working files: `removed` leave, `written`
/// are inserted or updated. Nothing outside those paths is read or written, so a bounded delta
/// costs work proportional to the change and not to the tree.
///
/// # Errors
///
/// `workspace_invalid`, a read-only root that the change would write to, a path cap, or a
/// database error.
pub(crate) async fn write_working_delta_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    workspace_id: &str,
    written: &RowTree,
    removed: &[String],
) -> Result<(), AppError> {
    let roots: Vec<WorkspaceRoot> = sqlx::query_as(
        "SELECT root, origin_kind, origin_repo, origin_ref, origin_commit, read_only \
         FROM workspace_roots \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid ORDER BY root",
    )
    .bind(tenant)
    .bind(workspace_id)
    .fetch_all(&mut **tx)
    .await?;
    let rows = columns(written.iter());
    for path in removed
        .iter()
        .map(String::as_str)
        .chain(rows.paths.iter().copied())
    {
        workspace_store::check_writable(&roots, path).map_err(|error| ws_error(&error))?;
    }
    for path in &rows.paths {
        validate_path(path).map_err(|error| ws_error(&error))?;
    }
    if !removed.is_empty() {
        sqlx::query(
            "DELETE FROM workspace_files \
             WHERE tenant_id = $1 AND workspace_id = $2::uuid AND path = ANY($3)",
        )
        .bind(tenant)
        .bind(workspace_id)
        .bind(removed)
        .execute(&mut **tx)
        .await?;
    }
    if !rows.paths.is_empty() {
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
        .bind(&rows.paths)
        .bind(&rows.shas)
        .bind(&rows.sizes)
        .bind(&rows.modes)
        .bind(&rows.binaries)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

/// Record one immutable revision as a sparse delta: its changed paths in
/// `workspace_revision_files`, its removed paths in `workspace_revision_removed`, and its
/// `base_revision` when it is a delta over an earlier revision (NULL = a full manifest). An
/// empty `rows` and `removed` is a zero-row alias of its base revision.
///
/// # Errors
///
/// A database error.
#[allow(clippy::too_many_arguments)] // reason: one revision manifest write carries its identity, base and rows.
pub(crate) async fn insert_sparse_revision_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    workspace_id: &str,
    revision: i64,
    cause: &str,
    base_revision: Option<i64>,
    rows: &RowTree,
    removed: &[String],
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO workspace_revisions \
             (tenant_id, workspace_id, revision, cause, base_revision) \
         VALUES ($1, $2::uuid, $3, $4, $5)",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(revision)
    .bind(cause)
    .bind(base_revision)
    .execute(&mut **tx)
    .await?;
    let cols = columns(rows.iter());
    if !cols.paths.is_empty() {
        sqlx::query(
            r"
            INSERT INTO workspace_revision_files
                (tenant_id, workspace_id, revision, path, sha256, size, mode, is_binary)
            SELECT $1, $2::uuid, $3::bigint, t.path, t.sha256, t.size, t.mode, t.is_binary
            FROM unnest($4::text[], $5::text[], $6::bigint[], $7::integer[], $8::boolean[])
                 AS t(path, sha256, size, mode, is_binary)
            ",
        )
        .bind(tenant)
        .bind(workspace_id)
        .bind(revision)
        .bind(&cols.paths)
        .bind(&cols.shas)
        .bind(&cols.sizes)
        .bind(&cols.modes)
        .bind(&cols.binaries)
        .execute(&mut **tx)
        .await?;
    }
    if !removed.is_empty() {
        sqlx::query(
            "INSERT INTO workspace_revision_removed \
                 (tenant_id, workspace_id, revision, path) \
             SELECT $1, $2::uuid, $3::bigint, p \
             FROM unnest($4::text[]) AS p \
             ON CONFLICT (workspace_id, revision, path) DO NOTHING",
        )
        .bind(tenant)
        .bind(workspace_id)
        .bind(revision)
        .bind(removed)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

/// Make `revision` the workspace's current revision.
///
/// # Errors
///
/// A database error.
pub(crate) async fn set_workspace_revision_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    workspace_id: &str,
    revision: i64,
) -> Result<(), AppError> {
    sqlx::query(
        "UPDATE workspaces SET revision = $3, updated_at = now() \
         WHERE id = $2::uuid AND tenant_id = $1",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(revision)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Replace the working tree with `tree` and record it as a new revision. The blobs must be
/// stored already. Returns `(new_revision, previous_revision)`.
///
/// # Errors
///
/// `workspace_not_found` (404), `revision_conflict` (409), a cap, a read-only root that the
/// change would write to, or a database error.
pub(crate) async fn materialize_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    workspace_id: &str,
    tree: &RowTree,
    cause: &str,
    expected: Option<i64>,
) -> Result<(i64, i64), AppError> {
    check_caps(tree)?;
    let previous = lock_workspace_tx(tx, tenant, workspace_id, expected).await?;
    let current = load_rows(tx, tenant, workspace_id, TreeSource::Working).await?;
    let removed: Vec<&str> = current
        .keys()
        .filter(|path| !tree.contains_key(*path))
        .map(String::as_str)
        .collect();
    let written = columns(tree.iter().filter(|(path, file)| {
        current
            .get(*path)
            .is_none_or(|old| old.sha256 != file.sha256 || old.mode != file.mode)
    }));
    let roots: Vec<WorkspaceRoot> = sqlx::query_as(
        "SELECT root, origin_kind, origin_repo, origin_ref, origin_commit, read_only \
         FROM workspace_roots \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid ORDER BY root",
    )
    .bind(tenant)
    .bind(workspace_id)
    .fetch_all(&mut **tx)
    .await?;
    for path in removed.iter().chain(&written.paths) {
        workspace_store::check_writable(&roots, path).map_err(|error| ws_error(&error))?;
    }
    for path in &written.paths {
        validate_path(path).map_err(|error| ws_error(&error))?;
    }
    if !removed.is_empty() {
        sqlx::query(
            "DELETE FROM workspace_files \
             WHERE tenant_id = $1 AND workspace_id = $2::uuid AND path = ANY($3)",
        )
        .bind(tenant)
        .bind(workspace_id)
        .bind(&removed)
        .execute(&mut **tx)
        .await?;
    }
    if !written.paths.is_empty() {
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
        .bind(&written.paths)
        .bind(&written.shas)
        .bind(&written.sizes)
        .bind(&written.modes)
        .bind(&written.binaries)
        .execute(&mut **tx)
        .await?;
    }
    let revision = previous + 1;
    record_working_tx(tx, tenant, workspace_id, revision, cause).await?;
    Ok((revision, previous))
}

/// Record `tree` as an immutable revision without touching the working tree. The blobs must be
/// stored already. Returns the revision that holds the tree; the workspace moves one further, to
/// a new snapshot of its unchanged working tree, so its current revision still matches its files.
///
/// # Errors
///
/// `workspace_not_found` (404), `revision_conflict` (409), a cap, or a database error.
pub(crate) async fn snapshot_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    workspace_id: &str,
    tree: &RowTree,
    expected: Option<i64>,
) -> Result<i64, AppError> {
    check_caps(tree)?;
    let current = lock_workspace_tx(tx, tenant, workspace_id, expected).await?;
    let revision = current + 1;
    insert_revision_tx(tx, tenant, workspace_id, revision, "snapshot").await?;
    let rows = columns(tree.iter());
    if !rows.paths.is_empty() {
        sqlx::query(
            r"
            INSERT INTO workspace_revision_files
                (tenant_id, workspace_id, revision, path, sha256, size, mode, is_binary)
            SELECT $1, $2::uuid, $3::bigint, t.path, t.sha256, t.size, t.mode, t.is_binary
            FROM unnest($4::text[], $5::text[], $6::bigint[], $7::integer[], $8::boolean[])
                 AS t(path, sha256, size, mode, is_binary)
            ",
        )
        .bind(tenant)
        .bind(workspace_id)
        .bind(revision)
        .bind(&rows.paths)
        .bind(&rows.shas)
        .bind(&rows.sizes)
        .bind(&rows.modes)
        .bind(&rows.binaries)
        .execute(&mut **tx)
        .await?;
    }
    record_working_tx(tx, tenant, workspace_id, revision + 1, "snapshot").await?;
    lineage::jump(tx, tenant, workspace_id, revision, None, None).await?;
    lineage::jump(tx, tenant, workspace_id, revision + 1, Some(current), None).await?;
    Ok(revision)
}

/// The three-way merge of two trees: the merged tree, the content it introduces, and the paths
/// left in conflict.
pub(crate) struct RowMerge {
    pub(crate) tree: RowTree,
    /// New content by sha256, to be stored before the tree is recorded.
    pub(crate) blobs: BTreeMap<String, Vec<u8>>,
    pub(crate) conflicts: Vec<ConflictEntry>,
    pub(crate) truncated: bool,
}

/// A merge failed before it produced a tree.
pub(crate) enum MergeError {
    TooManyConflicts(TooManyConflicts),
    Load(AppError),
}

/// Merge `ours` and `theirs` against `base`. A path that only one side changed is taken as is;
/// only the paths both sides changed are loaded and merged by content.
pub(crate) async fn merge_rows(
    conn: &mut sqlx::PgConnection,
    tenant: &str,
    workspace_id: &str,
    base: &RowTree,
    ours: &RowTree,
    theirs: &RowTree,
    theirs_label: &str,
) -> Result<RowMerge, MergeError> {
    let (mut tree, contended) = split_paths(base, ours, theirs);
    let mut sides: Vec<Tree> = Vec::with_capacity(3);
    for side in [base, ours, theirs] {
        sides.push(
            load_files(conn, tenant, workspace_id, side, &contended)
                .await
                .map_err(MergeError::Load)?,
        );
    }
    let outcome = merge::merge_trees(&sides[0], &sides[1], &sides[2], theirs_label)
        .map_err(MergeError::TooManyConflicts)?;
    let mut blobs = BTreeMap::new();
    for (path, file) in outcome.tree {
        let row = RowFile::from_file(&file);
        blobs.insert(row.sha256.clone(), file.data);
        tree.insert(path, row);
    }
    Ok(RowMerge {
        tree,
        blobs,
        conflicts: outcome.conflicts,
        truncated: outcome.truncated,
    })
}

/// The part of the merged tree that needs no content, and the paths both sides changed.
fn split_paths(base: &RowTree, ours: &RowTree, theirs: &RowTree) -> (RowTree, BTreeSet<String>) {
    let paths: BTreeSet<&String> = base
        .keys()
        .chain(ours.keys())
        .chain(theirs.keys())
        .collect();
    let mut tree = RowTree::new();
    let mut contended = BTreeSet::new();
    for path in paths {
        let (old, our, their) = (base.get(path), ours.get(path), theirs.get(path));
        let taken = if same(our, their) || same(their, old) {
            our
        } else if same(our, old) {
            their
        } else {
            contended.insert(path.clone());
            continue;
        };
        if let Some(file) = taken {
            tree.insert(path.clone(), file.clone());
        }
    }
    (tree, contended)
}

#[cfg(test)]
mod tests {
    use super::{RowFile, RowTree, split_paths, tree_change};
    use crate::workspace::TreeFile;

    fn tree(entries: &[(&str, &str)]) -> RowTree {
        entries
            .iter()
            .map(|(path, text)| {
                let file = TreeFile::regular(text.as_bytes().to_vec(), false);
                ((*path).to_owned(), RowFile::from_file(&file))
            })
            .collect()
    }

    #[test]
    fn only_paths_changed_on_both_sides_need_content() {
        let base = tree(&[("both", "0"), ("gone", "0"), ("mine", "0"), ("same", "0")]);
        let ours = tree(&[("both", "1"), ("gone", "0"), ("mine", "1"), ("same", "0")]);
        let theirs = tree(&[("both", "2"), ("mine", "0"), ("new", "0"), ("same", "0")]);
        let (merged, contended) = split_paths(&base, &ours, &theirs);
        assert_eq!(contended.into_iter().collect::<Vec<_>>(), ["both"]);
        assert_eq!(merged, tree(&[("mine", "1"), ("new", "0"), ("same", "0")]));
    }

    #[test]
    fn a_mode_change_is_a_change() {
        let plain = tree(&[("run", "x")]);
        let mut executable = plain.clone();
        if let Some(file) = executable.get_mut("run") {
            file.mode = 0o755;
        }
        assert_eq!(tree_change(&plain, &executable).modified, 1);
        assert!(tree_change(&plain, &plain).is_empty());
    }
}
