//! Postgres access for projects: tenant-scoped groups of workspaces (repositories).

use axum::http::StatusCode;
use serde::Serialize;
use sqlx::PgPool;
use utoipa::ToSchema;

use crate::error::AppError;
use crate::projects::MAX_PROJECT_REPOS;
use crate::workspace_store;

/// One repository attached to a project.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ProjectRepo {
    pub workspace_id: String,
    pub name: String,
    pub position: i32,
    pub revision: i64,
    pub files: i64,
    pub bytes: i64,
    pub base_kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_repo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_ref: Option<String>,
}

/// A project with its repositories.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ProjectMeta {
    pub id: String,
    pub name: String,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default)]
    pub repos: Vec<ProjectRepo>,
}

#[derive(sqlx::FromRow)]
struct ProjectRow {
    id: String,
    name: String,
    created_at: String,
    updated_at: String,
}

#[derive(sqlx::FromRow)]
struct RepoRow {
    id: String,
    name: String,
    position: i32,
    revision: i64,
    files: i64,
    bytes: i64,
    base_kind: String,
    base_repo: Option<String>,
    base_ref: Option<String>,
}

fn not_found(id: &str) -> AppError {
    AppError::coded(
        StatusCode::NOT_FOUND,
        "project_not_found",
        format!("project {id} was not found"),
    )
}

fn validate_name(name: &str) -> Result<String, AppError> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 200 {
        return Err(AppError::BadRequest(
            "name must be 1..=200 characters after trimming".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

const REPO_SQL: &str = r"
    SELECT w.id::text AS id,
           pr.name,
           pr.position,
           w.revision,
           COALESCE((SELECT count(*) FROM workspace_files f WHERE f.workspace_id = w.id), 0)::bigint AS files,
           COALESCE((SELECT sum(f.size) FROM workspace_files f WHERE f.workspace_id = w.id), 0)::bigint AS bytes,
           w.base_kind,
           w.base_repo,
           w.base_ref
    FROM project_repos pr
    JOIN workspaces w ON w.id = pr.workspace_id AND w.tenant_id = pr.tenant_id
    WHERE pr.project_id = $2::uuid
      AND pr.tenant_id = $1
    ORDER BY pr.position ASC, pr.name ASC
";

async fn repos(
    pool: &PgPool,
    tenant: &str,
    project_id: &str,
) -> Result<Vec<ProjectRepo>, AppError> {
    let rows: Vec<RepoRow> = sqlx::query_as(REPO_SQL)
        .bind(tenant)
        .bind(project_id)
        .fetch_all(pool)
        .await?;
    Ok(rows
        .into_iter()
        .map(|row| ProjectRepo {
            workspace_id: row.id,
            name: row.name,
            position: row.position,
            revision: row.revision,
            files: row.files,
            bytes: row.bytes,
            base_kind: row.base_kind,
            base_repo: row.base_repo,
            base_ref: row.base_ref,
        })
        .collect())
}

/// Create a project.
///
/// # Errors
///
/// `AppError::BadRequest` for an empty or oversized name, `AppError::Database` on query failure.
pub async fn create(pool: &PgPool, tenant: &str, name: &str) -> Result<ProjectMeta, AppError> {
    let name = validate_name(name)?;
    let row: ProjectRow = sqlx::query_as(
        r#"
        INSERT INTO projects AS p (tenant_id, name) VALUES ($1, $2)
        RETURNING p.id::text AS id, p.name,
                  to_char(p.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
                  to_char(p.updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at
        "#,
    )
    .bind(tenant)
    .bind(&name)
    .fetch_one(pool)
    .await?;
    Ok(ProjectMeta {
        id: row.id,
        name: row.name,
        created_at: row.created_at,
        updated_at: row.updated_at,
        repos: Vec::new(),
    })
}

/// Read one project and its repositories.
///
/// # Errors
///
/// `project_not_found` (404) and `AppError::Database`.
pub async fn get(pool: &PgPool, tenant: &str, id: &str) -> Result<ProjectMeta, AppError> {
    let row: Option<ProjectRow> = sqlx::query_as(
        r#"
        SELECT p.id::text AS id, p.name,
               to_char(p.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
               to_char(p.updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at
        FROM projects p
        WHERE p.tenant_id = $1 AND p.id::text = $2
        "#,
    )
    .bind(tenant)
    .bind(id)
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else {
        return Err(not_found(id));
    };
    let repos = repos(pool, tenant, &row.id).await?;
    Ok(ProjectMeta {
        id: row.id,
        name: row.name,
        created_at: row.created_at,
        updated_at: row.updated_at,
        repos,
    })
}

/// List a tenant's projects, newest first.
///
/// # Errors
///
/// `AppError::Database` only.
pub async fn list(pool: &PgPool, tenant: &str, limit: i64) -> Result<Vec<ProjectMeta>, AppError> {
    let rows: Vec<ProjectRow> = sqlx::query_as(
        r#"
        SELECT p.id::text AS id, p.name,
               to_char(p.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at,
               to_char(p.updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at
        FROM projects p
        WHERE p.tenant_id = $1
        ORDER BY p.created_at DESC, p.id DESC LIMIT $2
        "#,
    )
    .bind(tenant)
    .bind(limit.clamp(1, 200))
    .fetch_all(pool)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let repos = repos(pool, tenant, &row.id).await?;
        out.push(ProjectMeta {
            id: row.id,
            name: row.name,
            created_at: row.created_at,
            updated_at: row.updated_at,
            repos,
        });
    }
    Ok(out)
}

/// Delete a project. Workspaces stay; only the grouping is removed.
///
/// # Errors
///
/// `project_not_found` (404) and `AppError::Database`.
pub async fn delete(pool: &PgPool, tenant: &str, id: &str) -> Result<(), AppError> {
    let result = sqlx::query("DELETE FROM projects p WHERE p.tenant_id = $1 AND p.id::text = $2")
        .bind(tenant)
        .bind(id)
        .execute(pool)
        .await?;
    if result.rows_affected() == 0 {
        return Err(not_found(id));
    }
    Ok(())
}

/// Attach an existing tenant workspace to a project as a named repository.
///
/// # Errors
///
/// `project_not_found`, `workspace_not_found`, `AppError::Conflict` for a duplicate workspace or
/// name, `AppError::BadRequest` for an invalid name or the repository cap.
pub async fn add_repo(
    pool: &PgPool,
    tenant: &str,
    project_id: &str,
    workspace_id: &str,
    repo_name: Option<&str>,
) -> Result<ProjectMeta, AppError> {
    let project = get(pool, tenant, project_id).await?;
    let workspace = workspace_store::get(pool, tenant, workspace_id).await?;
    if project.repos.len() >= MAX_PROJECT_REPOS {
        return Err(AppError::BadRequest(format!(
            "a project may hold at most {MAX_PROJECT_REPOS} repositories"
        )));
    }
    let fallback = workspace
        .base_repo
        .clone()
        .or_else(|| workspace.name.clone())
        .unwrap_or_else(|| format!("repo-{}", &workspace.id[..8.min(workspace.id.len())]));
    let name = validate_name(repo_name.unwrap_or(&fallback))?;
    if project
        .repos
        .iter()
        .any(|repo| repo.workspace_id == workspace.id)
    {
        return Err(AppError::Conflict(format!(
            "workspace {} is already a repository of project {}",
            workspace.id, project.id
        )));
    }
    if project.repos.iter().any(|repo| repo.name == name) {
        return Err(AppError::Conflict(format!(
            "project {} already has a repository named {name:?}",
            project.id
        )));
    }
    let position: i32 = sqlx::query_scalar(
        "SELECT COALESCE(max(position), -1) + 1 FROM project_repos WHERE project_id = $1::uuid",
    )
    .bind(&project.id)
    .fetch_one(pool)
    .await?;
    let result = sqlx::query(
        "INSERT INTO project_repos (project_id, workspace_id, tenant_id, name, position)
         VALUES ($1::uuid, $2::uuid, $3, $4, $5)",
    )
    .bind(&project.id)
    .bind(&workspace.id)
    .bind(tenant)
    .bind(&name)
    .bind(position)
    .execute(pool)
    .await;
    if let Err(error) = result {
        if let sqlx::Error::Database(db) = &error
            && db.code().as_deref() == Some("23505")
        {
            return Err(AppError::Conflict(
                "repository is already attached to the project".to_owned(),
            ));
        }
        return Err(AppError::Database(error));
    }
    get(pool, tenant, &project.id).await
}

/// Detach a repository from a project. The workspace is untouched.
///
/// # Errors
///
/// `project_not_found`, `repo_not_found` (404) and `AppError::Database`.
pub async fn remove_repo(
    pool: &PgPool,
    tenant: &str,
    project_id: &str,
    workspace_id: &str,
) -> Result<ProjectMeta, AppError> {
    let project = get(pool, tenant, project_id).await?;
    let result = sqlx::query(
        "DELETE FROM project_repos WHERE project_id = $1::uuid AND workspace_id::text = $2 AND tenant_id = $3",
    )
    .bind(&project.id)
    .bind(workspace_id)
    .bind(tenant)
    .execute(pool)
    .await?;
    if result.rows_affected() == 0 {
        return Err(AppError::coded(
            StatusCode::NOT_FOUND,
            "project_repo_not_found",
            format!("workspace {workspace_id} is not a repository of project {project_id}"),
        ));
    }
    get(pool, tenant, &project.id).await
}
