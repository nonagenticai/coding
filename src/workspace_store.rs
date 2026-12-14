//! Postgres access for workspace trees.
//!
//! Like [`crate::store`], every query is tenant-scoped and uses runtime queries only. A
//! workspace's files are stored as content-addressed blobs plus per-file metadata; mutations run
//! in one transaction under the workspace's row lock, so concurrent applies are serialised and an
//! optional `expected_revision` turns a lost update into a `409 revision_conflict` instead of a
//! silent clobber.

use std::collections::{BTreeSet, HashMap};

use axum::http::StatusCode;
use serde::Serialize;
use sqlx::PgPool;
use utoipa::ToSchema;

use crate::error::AppError;
use crate::workspace::{
    EditOp, OpOutcome, Tree, TreeFile, WorkspaceError, apply_ops, is_binary, op_paths, sha256_hex,
    validate_path,
};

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
    pub created_at: String,
    pub updated_at: String,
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
    created_at: String,
    updated_at: String,
}

impl From<MetaRow> for WorkspaceMeta {
    fn from(row: MetaRow) -> Self {
        Self {
            id: row.id,
            name: row.name,
            base_kind: row.base_kind,
            base_repo: row.base_repo,
            base_ref: row.base_ref,
            base_commit: row.base_commit,
            revision: row.revision,
            files: row.files,
            bytes: row.bytes,
            created_at: row.created_at,
            updated_at: row.updated_at,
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
}

fn ws_err(error: &WorkspaceError) -> AppError {
    AppError::coded(error.status(), error.code(), error.to_string())
}

fn map_uuid(error: sqlx::Error, what: &str, id: &str) -> AppError {
    match error {
        sqlx::Error::Database(ref db) if db.code().as_deref() == Some("22P02") => {
            AppError::BadRequest(format!("invalid {what} id: {id}"))
        }
        other => AppError::Database(other),
    }
}

fn workspace_not_found(id: &str) -> AppError {
    AppError::coded(
        StatusCode::NOT_FOUND,
        "workspace_not_found",
        format!("workspace {id}"),
    )
}

/// What a new workspace's base snapshot came from.
pub struct NewWorkspaceBase<'a> {
    /// `empty`, `upload` or `git`.
    pub kind: &'a str,
    pub repo: Option<&'a str>,
    pub git_ref: Option<&'a str>,
    pub commit: Option<&'a str>,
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
            if file.executable { 493 } else { 420 },
            is_binary(&file.data),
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
    let (id,): (String,) = sqlx::query_as(
        r"
        INSERT INTO workspaces (tenant_id, name, base_kind, base_repo, base_ref, base_commit)
        VALUES ($1, $2, $3, $4, $5, $6)
        RETURNING id::text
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

    // Content-addressed blobs: one statement for every distinct sha (array binds, so the
    // workspace id and sha list never go through a per-row string/uuid cast).
    let mut blob_shas: Vec<String> = Vec::new();
    let mut blob_bytes: Vec<Vec<u8>> = Vec::new();
    let mut blob_seen: BTreeSet<&str> = BTreeSet::new();
    for (path, sha, _, _, _) in &rows {
        if blob_seen.insert(sha.as_str()) {
            blob_shas.push(sha.clone());
            blob_bytes.push(tree[path].data.clone());
        }
    }
    if !blob_shas.is_empty() {
        sqlx::query(
            r"
            INSERT INTO workspace_blobs (tenant_id, sha256, bytes)
            SELECT $1, t.sha256, t.bytes
            FROM unnest($2::text[], $3::bytea[]) AS t(sha256, bytes)
            ON CONFLICT (tenant_id, sha256) DO NOTHING
            ",
        )
        .bind(tenant)
        .bind(&blob_shas)
        .bind(&blob_bytes)
        .execute(&mut *tx)
        .await?;
    }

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
    tx.commit().await?;
    get(pool, tenant, &id).await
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
               to_char(w.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
               to_char(w.updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at
        FROM workspaces w
        WHERE w.id = $2::uuid AND w.tenant_id = $1
    "#;
    let row: Option<MetaRow> = sqlx::query_as(sql)
        .bind(tenant)
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(|error| map_uuid(error, "workspace", id))?;
    row.map(WorkspaceMeta::from)
        .ok_or_else(|| workspace_not_found(id))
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

/// A consistent snapshot of one workspace: its metadata at the same instant as its full tree.
///
/// The workspace row is locked `FOR SHARE` for the duration of the transaction so a concurrent
/// `apply` cannot move the revision between reading the metadata and reading the files.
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
    let mut tx = pool.begin().await?;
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
    let files: Vec<FileMeta> = sqlx::query_as(
        r#"
        SELECT path, sha256, size, mode, is_binary AS "binary" FROM workspace_files
        WHERE tenant_id = $1 AND workspace_id = $2::uuid ORDER BY path
        "#,
    )
    .bind(tenant)
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    let shas: BTreeSet<String> = files.iter().map(|file| file.sha256.clone()).collect();
    let list: Vec<String> = shas.into_iter().collect();
    let blobs: HashMap<String, Vec<u8>> = if list.is_empty() {
        HashMap::new()
    } else {
        sqlx::query_as::<_, (String, Vec<u8>)>(
            "SELECT sha256, bytes FROM workspace_blobs WHERE tenant_id = $1 AND sha256 = ANY($2)",
        )
        .bind(tenant)
        .bind(&list)
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .collect()
    };
    // Commit the read before the metadata query below (the row lock already pinned the revision;
    // releasing it now is enough for a consistent read of the same revision).
    tx.commit().await?;

    let mut tree = Tree::new();
    for file in files {
        let data = blobs.get(&file.sha256).cloned().ok_or_else(|| {
            AppError::Unavailable(format!(
                "workspace {id}: blob {} for {} is missing",
                file.sha256, file.path
            ))
        })?;
        let executable = file.executable();
        tree.insert(file.path, TreeFile { data, executable });
    }
    let meta = get(pool, tenant, id).await?;
    Ok((meta, tree))
}

/// Apply one batch of edit operations atomically and advance the workspace revision.
///
/// # Errors
///
/// `workspace_not_found`, `revision_conflict` (409, with `details.current_revision`),
/// `edit_conflict`/`patch_invalid`/`path_invalid`/`workspace_too_large` from the engine, and
/// `AppError::Database` when Postgres fails.
#[allow(clippy::too_many_lines)] // reason: one transaction; every step must stay in this order.
pub async fn apply(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    expected_revision: Option<i64>,
    ops: &[EditOp],
) -> Result<(i64, Vec<OpOutcome>), AppError> {
    let mut referenced: BTreeSet<String> = BTreeSet::new();
    for op in ops {
        for path in op_paths(op) {
            validate_path(path).map_err(|error| ws_err(&error))?;
            referenced.insert(path.to_owned());
        }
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

    let paths: Vec<String> = referenced.into_iter().collect();
    let metas: Vec<FileMeta> = if paths.is_empty() {
        Vec::new()
    } else {
        sqlx::query_as(
            r#"
            SELECT path, sha256, size, mode, is_binary AS "binary" FROM workspace_files
            WHERE tenant_id = $1 AND workspace_id = $2::uuid AND path = ANY($3)
            "#,
        )
        .bind(tenant)
        .bind(id)
        .bind(&paths)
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
        let data = blobs.get(&meta.sha256).cloned().ok_or_else(|| {
            AppError::Unavailable(format!(
                "workspace {id}: blob {} for {} is missing",
                meta.sha256, meta.path
            ))
        })?;
        initial.insert(
            meta.path.clone(),
            TreeFile {
                data,
                executable: meta.executable(),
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

    let outcome =
        apply_ops(&initial, base_files, base_bytes, ops).map_err(|error| ws_err(&error))?;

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
        modes.push(if file.executable { 493 } else { 420 });
        binaries.push(is_binary(&file.data));
    }
    if !blob_shas.is_empty() {
        sqlx::query(
            r"
            INSERT INTO workspace_blobs (tenant_id, sha256, bytes)
            SELECT $1, t.sha256, t.bytes
            FROM unnest($2::text[], $3::bytea[]) AS t(sha256, bytes)
            ON CONFLICT (tenant_id, sha256) DO NOTHING
            ",
        )
        .bind(tenant)
        .bind(&blob_shas)
        .bind(&blob_bytes)
        .execute(&mut *tx)
        .await?;
    }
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
    tx.commit().await?;
    Ok((revision, outcome.outcomes))
}

/// Delete a workspace and its orphaned blobs. Returns `false` when the tenant does not own it.
///
/// # Errors
///
/// `AppError::BadRequest` for a malformed id and `AppError::Database` when a query fails.
pub async fn delete(pool: &PgPool, tenant: &str, id: &str) -> Result<bool, AppError> {
    let outcome = sqlx::query("DELETE FROM workspaces WHERE id = $2::uuid AND tenant_id = $1")
        .bind(tenant)
        .bind(id)
        .execute(pool)
        .await
        .map_err(|error| map_uuid(error, "workspace", id))?;
    if outcome.rows_affected() == 0 {
        return Ok(false);
    }
    sqlx::query(
        r"
        DELETE FROM workspace_blobs b
        WHERE b.tenant_id = $1
          AND NOT EXISTS (
              SELECT 1 FROM workspace_files f
              WHERE f.tenant_id = b.tenant_id AND f.sha256 = b.sha256
          )
          AND NOT EXISTS (
              SELECT 1 FROM workspace_base_files f
              WHERE f.tenant_id = b.tenant_id AND f.sha256 = b.sha256
          )
        ",
    )
    .bind(tenant)
    .execute(pool)
    .await?;
    Ok(true)
}

/// Delete workspaces untouched for `older_than_seconds` that no queued or running job references,
/// then drop blobs no surviving workspace file or base snapshot references.
///
/// # Errors
///
/// `AppError::Database` when either query fails.
pub async fn reap_expired(pool: &PgPool, older_than_seconds: i64) -> Result<u64, AppError> {
    let deleted = sqlx::query(
        r"
        DELETE FROM workspaces w
        WHERE w.updated_at < now() - make_interval(secs => $1::int)
          AND NOT EXISTS (
              SELECT 1 FROM jobs j
              WHERE j.workspace_id = w.id
                AND j.status IN ('queued', 'running')
          )
        ",
    )
    .bind(older_than_seconds)
    .execute(pool)
    .await?
    .rows_affected();
    if deleted > 0 {
        sqlx::query(
            r"
            DELETE FROM workspace_blobs b
            WHERE NOT EXISTS (
                SELECT 1 FROM workspace_files f
                WHERE f.tenant_id = b.tenant_id AND f.sha256 = b.sha256
            )
              AND NOT EXISTS (
                SELECT 1 FROM workspace_base_files f
                WHERE f.tenant_id = b.tenant_id AND f.sha256 = b.sha256
            )
            ",
        )
        .execute(pool)
        .await?;
    }
    Ok(deleted)
}
