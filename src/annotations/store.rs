//! Tenant-scoped Postgres storage for append-only annotations.
//!
//! Every SQL statement is a static literal and carries an explicit `tenant_id` predicate. Rows
//! are never updated in place except for the guarded `active -> superseded` and
//! `active -> deleted` transitions.

use axum::http::StatusCode;
use sqlx::PgPool;

use crate::error::AppError;
use crate::routes::annotations::engine::archimate;
use crate::routes::annotations::engine::types::{
    Annotation, AnnotationKind, AnnotationTargetKind, CreateAnnotationRequest,
    DeleteAnnotationResponse, ListAnnotationsRequest, ListAnnotationsResponse,
    MAX_ANNOTATIONS_PER_TARGET, SupersedeAnnotationRequest,
};
use crate::routes::annotations::engine::validate::{
    ValidatedAnnotationContent, validate_annotation_content, validate_annotation_id,
    validate_create_request, validate_list_request, validate_proposal_grounding,
    validate_supersede_request, validate_workspace_id,
};
use crate::store;
use crate::workspace_store;

macro_rules! annotation_columns {
    () => {
        r#"
        id::text AS id,
        target_kind,
        workspace_id::text AS workspace_id,
        revision,
        job_id::text AS job_id,
        kind,
        title,
        body,
        content,
        author,
        source,
        status,
        supersedes::text AS supersedes,
        superseded_by::text AS superseded_by,
        to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
        to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at,
        to_char(deleted_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS deleted_at
        "#
    };
}

fn map_uuid(error: sqlx::Error, what: &str) -> AppError {
    match error {
        sqlx::Error::Database(ref db) if db.code().as_deref() == Some("22P02") => {
            AppError::BadRequest(format!("invalid {what} id"))
        }
        sqlx::Error::Database(ref db) if db.code().as_deref() == Some("23505") => AppError::coded(
            StatusCode::CONFLICT,
            "annotation_conflict",
            format!("{what} annotation conflicted with an existing row"),
        ),
        other => AppError::Database(other),
    }
}

fn annotation_not_found(id: &str) -> AppError {
    AppError::coded(
        StatusCode::NOT_FOUND,
        "annotation_not_found",
        format!("annotation {id} was not found"),
    )
}

fn workspace_not_found(id: &str) -> AppError {
    AppError::coded(
        StatusCode::NOT_FOUND,
        "workspace_not_found",
        format!("workspace {id}"),
    )
}

fn revision_not_found(workspace_id: &str, revision: i64) -> AppError {
    AppError::coded(
        StatusCode::NOT_FOUND,
        "revision_not_found",
        format!("workspace {workspace_id} has no revision {revision}"),
    )
}

fn limit_exceeded(target: &str) -> AppError {
    AppError::coded(
        StatusCode::CONFLICT,
        "annotation_limit_exceeded",
        format!("target {target} already holds {MAX_ANNOTATIONS_PER_TARGET} annotations"),
    )
}

async fn lock_target(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    key: &str,
) -> Result<(), AppError> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1)::bigint)")
        .bind(key)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn check_revision_exists(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    workspace_id: &str,
    revision: i64,
) -> Result<(), AppError> {
    let row: Option<(i64,)> = sqlx::query_as(
        "SELECT revision FROM workspace_revisions \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND revision = $3",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(revision)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| map_uuid(error, "workspace"))?;
    if row.is_none() {
        return Err(revision_not_found(workspace_id, revision));
    }
    Ok(())
}

async fn count_target_rows(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &str,
    target_kind: AnnotationTargetKind,
    workspace_id: Option<&str>,
    revision: Option<i64>,
    job_id: Option<&str>,
) -> Result<i64, AppError> {
    let count: (i64,) = match target_kind {
        AnnotationTargetKind::WorkspaceRevision => sqlx::query_as(
            "SELECT count(*) FROM annotations \
                 WHERE tenant_id = $1 AND target_kind = 'workspace_revision' \
                   AND workspace_id = $2::uuid AND revision = $3 AND status <> 'deleted'",
        )
        .bind(tenant)
        .bind(workspace_id)
        .bind(revision)
        .fetch_one(&mut **tx)
        .await
        .map_err(|error| map_uuid(error, "workspace"))?,
        AnnotationTargetKind::Job => sqlx::query_as(
            "SELECT count(*) FROM annotations \
                 WHERE tenant_id = $1 AND target_kind = 'job' \
                   AND job_id = $2::uuid AND status <> 'deleted'",
        )
        .bind(tenant)
        .bind(job_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(|error| map_uuid(error, "job"))?,
    };
    Ok(count.0)
}

struct ResolvedTarget {
    target_kind: AnnotationTargetKind,
    workspace_id: Option<String>,
    revision: Option<i64>,
    job_id: Option<String>,
}

async fn resolve_target(
    pool: &PgPool,
    tenant: &str,
    workspace_id: Option<&str>,
    revision: Option<i64>,
    job_id: Option<&str>,
    target_kind: AnnotationTargetKind,
) -> Result<ResolvedTarget, AppError> {
    match target_kind {
        AnnotationTargetKind::WorkspaceRevision => {
            let Some(workspace_id) = workspace_id else {
                return Err(AppError::BadRequest(
                    "workspace_id is required for target_kind workspace_revision".to_owned(),
                ));
            };
            let meta = workspace_store::get(pool, tenant, workspace_id).await?;
            let resolved = revision.unwrap_or(meta.revision);
            Ok(ResolvedTarget {
                target_kind,
                workspace_id: Some(workspace_id.to_owned()),
                revision: Some(resolved),
                job_id: None,
            })
        }
        AnnotationTargetKind::Job => {
            let Some(job_id) = job_id else {
                return Err(AppError::BadRequest(
                    "job_id is required for target_kind job".to_owned(),
                ));
            };
            let job = store::get_job(pool, tenant, job_id).await?;
            let effective_workspace = match (workspace_id, job.workspace_id.as_deref()) {
                (Some(requested), Some(job_workspace)) if requested != job_workspace => {
                    return Err(AppError::BadRequest(
                        "workspace_id does not match the job's workspace_id".to_owned(),
                    ));
                }
                (Some(requested), _) => {
                    if !workspace_store::exists(pool, tenant, requested).await? {
                        return Err(workspace_not_found(requested));
                    }
                    Some(requested.to_owned())
                }
                (None, job_workspace) => job_workspace.map(str::to_owned),
            };
            Ok(ResolvedTarget {
                target_kind,
                workspace_id: effective_workspace,
                revision: None,
                job_id: Some(job_id.to_owned()),
            })
        }
    }
}

/// Ground proposal `source_refs` against the pinned workspace tree when one is available.
///
/// A workspace-revision target carries a pinned tree, so a reference whose path or line range
/// does not exist is refused. A job target has no pinned revision: the check abstains honestly
/// rather than inventing a tree.
async fn ground_annotation_content(
    pool: &PgPool,
    tenant: &str,
    content: &ValidatedAnnotationContent,
    target_kind: AnnotationTargetKind,
    workspace_id: Option<&str>,
    revision: Option<i64>,
) -> Result<(), AppError> {
    if content.kind != AnnotationKind::Proposal || !archimate::has_source_refs(&content.content) {
        return Ok(());
    }
    let tree = match (target_kind, workspace_id, revision) {
        (AnnotationTargetKind::WorkspaceRevision, Some(workspace_id), Some(revision)) => {
            let (_meta, _resolved, tree) =
                crate::routes::annotations::engine::bundle::load_revision_tree(
                    pool,
                    tenant,
                    workspace_id,
                    Some(revision),
                )
                .await?;
            Some(tree)
        }
        _ => None,
    };
    validate_proposal_grounding(&content.content, tree.as_ref()).map_err(AppError::BadRequest)?;
    Ok(())
}

/// Create an append-only annotation attached to a workspace revision or a job.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid request, revision or `ArchiMate` proposal,
/// `workspace_not_found`/`revision_not_found`/`AppError::NotFound` for a foreign or missing
/// target, `annotation_limit_exceeded` (409) when the target already holds the maximum, and
/// `AppError::Database` when Postgres fails.
#[allow(clippy::too_many_lines)] // reason: one linear validation, grounding and transaction.
pub async fn create(
    pool: &PgPool,
    tenant: &str,
    req: &CreateAnnotationRequest,
) -> Result<Annotation, AppError> {
    let validated = validate_create_request(req).map_err(AppError::BadRequest)?;
    let resolved = resolve_target(
        pool,
        tenant,
        validated.workspace_id.as_deref(),
        validated.revision,
        validated.job_id.as_deref(),
        validated.target_kind,
    )
    .await?;
    let mut tx = pool.begin().await?;
    match resolved.target_kind {
        AnnotationTargetKind::WorkspaceRevision => {
            let Some(workspace_id) = resolved.workspace_id.as_deref() else {
                return Err(AppError::BadRequest("workspace_id is required".to_owned()));
            };
            let Some(revision) = resolved.revision else {
                return Err(AppError::BadRequest("revision is required".to_owned()));
            };
            check_revision_exists(&mut tx, tenant, workspace_id, revision).await?;
            ground_annotation_content(
                pool,
                tenant,
                &validated.content,
                AnnotationTargetKind::WorkspaceRevision,
                Some(workspace_id),
                Some(revision),
            )
            .await?;
            let key = format!("annotation:{tenant}:ws:{workspace_id}:rev:{revision}");
            lock_target(&mut tx, &key).await?;
            let count = count_target_rows(
                &mut tx,
                tenant,
                AnnotationTargetKind::WorkspaceRevision,
                Some(workspace_id),
                Some(revision),
                None,
            )
            .await?;
            if count >= MAX_ANNOTATIONS_PER_TARGET {
                return Err(limit_exceeded(&format!(
                    "workspace_revision {workspace_id}@{revision}"
                )));
            }
        }
        AnnotationTargetKind::Job => {
            let Some(job_id) = resolved.job_id.as_deref() else {
                return Err(AppError::BadRequest("job_id is required".to_owned()));
            };
            ground_annotation_content(
                pool,
                tenant,
                &validated.content,
                AnnotationTargetKind::Job,
                resolved.workspace_id.as_deref(),
                None,
            )
            .await?;
            let key = format!("annotation:{tenant}:job:{job_id}");
            lock_target(&mut tx, &key).await?;
            let count = count_target_rows(
                &mut tx,
                tenant,
                AnnotationTargetKind::Job,
                None,
                None,
                Some(job_id),
            )
            .await?;
            if count >= MAX_ANNOTATIONS_PER_TARGET {
                return Err(limit_exceeded(&format!("job {job_id}")));
            }
        }
    }
    let row: Annotation = sqlx::query_as(concat!(
        "INSERT INTO annotations \
             (tenant_id, target_kind, workspace_id, revision, job_id, kind, title, body, content, \
              author, source) \
         VALUES ($1, $2, $3::uuid, $4, $5::uuid, $6, $7, $8, $9, $10, $11) \
         RETURNING ",
        annotation_columns!()
    ))
    .bind(tenant)
    .bind(resolved.target_kind.as_str())
    .bind(resolved.workspace_id.as_deref())
    .bind(resolved.revision)
    .bind(resolved.job_id.as_deref())
    .bind(validated.content.kind.as_str())
    .bind(&validated.content.title)
    .bind(&validated.content.body)
    .bind(&validated.content.content)
    .bind(&validated.content.author)
    .bind(&validated.content.source)
    .fetch_one(&mut *tx)
    .await
    .map_err(|error| map_uuid(error, "annotation"))?;
    tx.commit().await?;
    Ok(row)
}

/// Explicitly supersede an active annotation with a new annotation row.
///
/// The old row moves `active -> superseded` and points at the new row; the new row carries
/// `supersedes = old.id` and inherits the old row's target. Nothing is overwritten in place.
///
/// # Errors
///
/// `AppError::BadRequest` for invalid fields, `annotation_not_found` (404),
/// `annotation_already_superseded`/`annotation_limit_exceeded` (409), and `AppError::Database`.
#[allow(clippy::too_many_lines)] // reason: one explicit transaction with guarded transition.
pub async fn supersede(
    pool: &PgPool,
    tenant: &str,
    req: &SupersedeAnnotationRequest,
) -> Result<Annotation, AppError> {
    let (old_id, content) = validate_supersede_request(req).map_err(AppError::BadRequest)?;
    let mut tx = pool.begin().await?;
    let old: Option<Annotation> = sqlx::query_as(concat!(
        "SELECT ",
        annotation_columns!(),
        " FROM annotations WHERE id = $2::uuid AND tenant_id = $1 FOR UPDATE"
    ))
    .bind(tenant)
    .bind(&old_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|error| map_uuid(error, "annotation"))?;
    let Some(old) = old else {
        return Err(annotation_not_found(&old_id));
    };
    match old.status.as_str() {
        "active" => {}
        "superseded" => {
            return Err(AppError::coded(
                StatusCode::CONFLICT,
                "annotation_already_superseded",
                format!("annotation {old_id} has already been superseded"),
            ));
        }
        _ => return Err(annotation_not_found(&old_id)),
    }
    let target_kind = AnnotationTargetKind::parse(&old.target_kind).ok_or_else(|| {
        AppError::Unavailable(format!(
            "annotation {old_id} carries an unknown target_kind"
        ))
    })?;
    ground_annotation_content(
        pool,
        tenant,
        &content,
        target_kind,
        old.workspace_id.as_deref(),
        old.revision,
    )
    .await?;
    let key = match target_kind {
        AnnotationTargetKind::WorkspaceRevision => format!(
            "annotation:{tenant}:ws:{}:rev:{}",
            old.workspace_id.as_deref().unwrap_or_default(),
            old.revision.unwrap_or_default()
        ),
        AnnotationTargetKind::Job => format!(
            "annotation:{tenant}:job:{}",
            old.job_id.as_deref().unwrap_or_default()
        ),
    };
    lock_target(&mut tx, &key).await?;
    let count = count_target_rows(
        &mut tx,
        tenant,
        target_kind,
        old.workspace_id.as_deref(),
        old.revision,
        old.job_id.as_deref(),
    )
    .await?;
    if count >= MAX_ANNOTATIONS_PER_TARGET {
        return Err(limit_exceeded(&format!("annotation target for {old_id}")));
    }
    let new_row: Annotation = sqlx::query_as(concat!(
        "INSERT INTO annotations \
             (tenant_id, target_kind, workspace_id, revision, job_id, kind, title, body, content, \
              author, source, supersedes) \
         VALUES ($1, $2, $3::uuid, $4, $5::uuid, $6, $7, $8, $9, $10, $11, $12::uuid) \
         RETURNING ",
        annotation_columns!()
    ))
    .bind(tenant)
    .bind(old.target_kind.as_str())
    .bind(old.workspace_id.as_deref())
    .bind(old.revision)
    .bind(old.job_id.as_deref())
    .bind(content.kind.as_str())
    .bind(&content.title)
    .bind(&content.body)
    .bind(&content.content)
    .bind(&content.author)
    .bind(&content.source)
    .bind(&old.id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|error| map_uuid(error, "annotation"))?;
    let updated: Option<(String,)> = sqlx::query_as(
        "UPDATE annotations \
         SET status = 'superseded', superseded_by = $3::uuid, updated_at = now() \
         WHERE id = $2::uuid AND tenant_id = $1 AND status = 'active' \
         RETURNING id::text",
    )
    .bind(tenant)
    .bind(&old.id)
    .bind(&new_row.id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|error| map_uuid(error, "annotation"))?;
    if updated.is_none() {
        return Err(AppError::coded(
            StatusCode::CONFLICT,
            "annotation_already_superseded",
            format!("annotation {old_id} is no longer active"),
        ));
    }
    tx.commit().await?;
    Ok(new_row)
}

/// List annotations for a tenant, filtered by workspace/revision/job and kind, newest first.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid filter or limit, `workspace_not_found`/`AppError::NotFound`
/// for a missing or foreign target filter, and `AppError::Database`.
pub async fn list(
    pool: &PgPool,
    tenant: &str,
    req: &ListAnnotationsRequest,
) -> Result<ListAnnotationsResponse, AppError> {
    let validated = validate_list_request(req).map_err(AppError::BadRequest)?;
    if let Some(workspace_id) = validated.workspace_id.as_deref() {
        let _ = validate_workspace_id(workspace_id).map_err(AppError::BadRequest)?;
        if !workspace_store::exists(pool, tenant, workspace_id).await? {
            return Err(workspace_not_found(workspace_id));
        }
    }
    if let Some(job_id) = validated.job_id.as_deref() {
        let _ = store::get_job(pool, tenant, job_id).await?;
    }
    let kind = validated.kind.map(|kind| kind.as_str().to_owned());
    let rows: Vec<Annotation> = sqlx::query_as(concat!(
        "SELECT ",
        annotation_columns!(),
        " FROM annotations \
         WHERE tenant_id = $1 \
           AND ($2::uuid IS NULL OR workspace_id = $2::uuid) \
           AND ($3::bigint IS NULL OR revision = $3) \
           AND ($4::uuid IS NULL OR job_id = $4::uuid) \
           AND ($5::text IS NULL OR kind = $5) \
           AND ($6::bool OR status <> 'superseded') \
           AND ($7::bool OR status <> 'deleted') \
         ORDER BY created_at DESC, id DESC \
         LIMIT $8"
    ))
    .bind(tenant)
    .bind(validated.workspace_id.as_deref())
    .bind(validated.revision)
    .bind(validated.job_id.as_deref())
    .bind(kind.as_deref())
    .bind(validated.include_superseded)
    .bind(validated.include_deleted)
    .bind(i64::from(validated.limit))
    .fetch_all(pool)
    .await
    .map_err(|error| map_uuid(error, "annotation"))?;
    Ok(ListAnnotationsResponse {
        annotations: rows,
        limit: validated.limit,
    })
}

/// Read one non-deleted annotation by id.
///
/// # Errors
///
/// `AppError::BadRequest` for a malformed id, `annotation_not_found` (404) for a missing,
/// foreign or deleted row, and `AppError::Database`.
pub async fn get(pool: &PgPool, tenant: &str, id: &str) -> Result<Annotation, AppError> {
    let id = validate_annotation_id(id).map_err(AppError::BadRequest)?;
    let row: Option<Annotation> = sqlx::query_as(concat!(
        "SELECT ",
        annotation_columns!(),
        " FROM annotations \
         WHERE id = $2::uuid AND tenant_id = $1 AND status <> 'deleted'"
    ))
    .bind(tenant)
    .bind(&id)
    .fetch_optional(pool)
    .await
    .map_err(|error| map_uuid(error, "annotation"))?;
    row.ok_or_else(|| annotation_not_found(&id))
}

/// Soft-delete an active annotation (`active -> deleted`). Superseded rows answer `409`.
///
/// # Errors
///
/// `AppError::BadRequest` for a malformed id, `annotation_not_found` (404),
/// `annotation_superseded` (409) for a superseded row, and `AppError::Database`.
pub async fn delete(
    pool: &PgPool,
    tenant: &str,
    id: &str,
) -> Result<DeleteAnnotationResponse, AppError> {
    let id = validate_annotation_id(id).map_err(AppError::BadRequest)?;
    let updated: Option<(String,)> = sqlx::query_as(
        "UPDATE annotations \
         SET status = 'deleted', deleted_at = now(), updated_at = now() \
         WHERE id = $2::uuid AND tenant_id = $1 AND status = 'active' \
         RETURNING id::text",
    )
    .bind(tenant)
    .bind(&id)
    .fetch_optional(pool)
    .await
    .map_err(|error| map_uuid(error, "annotation"))?;
    if let Some((deleted_id,)) = updated {
        return Ok(DeleteAnnotationResponse {
            id: deleted_id,
            deleted: true,
        });
    }
    let status: Option<(String,)> =
        sqlx::query_as("SELECT status FROM annotations WHERE id = $2::uuid AND tenant_id = $1")
            .bind(tenant)
            .bind(&id)
            .fetch_optional(pool)
            .await
            .map_err(|error| map_uuid(error, "annotation"))?;
    match status {
        Some((ref current,)) if current == "superseded" => Err(AppError::coded(
            StatusCode::CONFLICT,
            "annotation_superseded",
            format!("annotation {id} has been superseded and cannot be deleted"),
        )),
        _ => Err(annotation_not_found(&id)),
    }
}

/// List active `proposal` annotations attached to one workspace revision, newest first.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid workspace id or revision, and `AppError::Database`.
pub async fn active_proposals_for_revision(
    pool: &PgPool,
    tenant: &str,
    workspace_id: &str,
    revision: i64,
    limit: u32,
) -> Result<Vec<Annotation>, AppError> {
    let workspace_id = validate_workspace_id(workspace_id).map_err(AppError::BadRequest)?;
    let rows: Vec<Annotation> = sqlx::query_as(concat!(
        "SELECT ",
        annotation_columns!(),
        " FROM annotations \
         WHERE tenant_id = $1 AND target_kind = 'workspace_revision' \
           AND workspace_id = $2::uuid AND revision = $3 \
           AND kind = 'proposal' AND status = 'active' \
         ORDER BY created_at DESC, id DESC \
         LIMIT $4"
    ))
    .bind(tenant)
    .bind(&workspace_id)
    .bind(revision)
    .bind(i64::from(limit))
    .fetch_all(pool)
    .await
    .map_err(|error| map_uuid(error, "workspace"))?;
    Ok(rows)
}

/// Validate a content-only helper used by internal callers (exposed for tests).
///
/// # Errors
///
/// A message from annotation content validation.
pub fn validate_content(
    kind: &str,
    title: &str,
    body: Option<&str>,
    content: Option<&serde_json::Value>,
    author: &str,
    source: Option<&str>,
) -> Result<(), String> {
    validate_annotation_content(kind, title, body, content, author, source).map(|_| ())
}
