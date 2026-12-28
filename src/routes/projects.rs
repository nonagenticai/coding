//! Project routes: a group of workspaces (repositories) with a combined code graph, statistics
//! and architecture collection. Every route is a static-path `POST` carrying the project id in
//! the body, tenant-scoped like the workspace routes.

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::AppState;
use crate::error::AppError;
use crate::intelligence::Scope;
use crate::intelligence::analyses::AnalysisKind;
use crate::intelligence::architecture::ArchitectureBundle;
use crate::project_store::{self, ProjectMeta};
use crate::projects::{
    self, PROJECT_ARCHITECTURE_SCHEMA, PROJECT_STATS_SCHEMA, ProjectRepoError, RepoGraphInput,
    RepoStats,
};
use crate::tenant::{TenantHeader, TenantId};
use crate::workspace_store::FileMeta;
use crate::workspace_view;

fn parse_body<T>(payload: Result<Json<T>, JsonRejection>) -> Result<T, AppError> {
    match payload {
        Ok(Json(value)) => Ok(value),
        Err(rejection) => Err(AppError::BadRequest(rejection.body_text())),
    }
}

fn scope_from(
    path_prefix: Option<&str>,
    include: &[String],
    exclude: &[String],
    languages: &[String],
) -> Scope {
    Scope {
        path_prefix: path_prefix.map(str::to_owned),
        include: include.to_vec(),
        exclude: exclude.to_vec(),
        languages: languages.to_vec(),
    }
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateProjectRequest {
    pub name: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ProjectIdRequest {
    pub id: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ProjectListRequest {
    #[serde(default)]
    pub limit: Option<i64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ProjectListResponse {
    pub projects: Vec<ProjectMeta>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AddRepoRequest {
    pub id: String,
    pub workspace_id: String,
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoveRepoRequest {
    pub id: String,
    pub workspace_id: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ProjectGraphRequest {
    pub id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub languages: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub analyses: Vec<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ProjectScopeRequest {
    pub id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub languages: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct ProjectGraphResponse {
    pub schema: String,
    pub graph: crate::intelligence::Graph,
    pub repos: Vec<projects::ProjectRepoStatus>,
    pub errors: Vec<ProjectRepoError>,
    pub truncated: bool,
}

#[derive(Debug, Serialize)]
pub struct ProjectStatsResponse {
    pub schema: String,
    pub repos: Vec<RepoStats>,
    pub combined: projects::GraphStats,
    pub errors: Vec<ProjectRepoError>,
    pub truncated: bool,
}

#[derive(Debug, Serialize)]
pub struct ProjectArchitectureResponse {
    pub schema: String,
    pub repos: Vec<RepoArchitecture>,
    pub errors: Vec<ProjectRepoError>,
}

#[derive(Debug, Serialize)]
pub struct RepoArchitecture {
    pub repo: String,
    pub architecture: ArchitectureBundle,
}

/// Create a project.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid name, `AppError::Database` on failure.
#[utoipa::path(post, path = "/api/projects", tag = "projects", params(TenantHeader),
    request_body = CreateProjectRequest,
    responses((status = 201, description = "Project created", body = ProjectMeta), (status = 400, description = "Invalid request")))]
pub async fn create_project(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<CreateProjectRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<ProjectMeta>), AppError> {
    let req = parse_body(payload)?;
    let project = project_store::create(&state.pool, tenant.as_str(), &req.name).await?;
    Ok((StatusCode::CREATED, Json(project)))
}

/// List the tenant's projects.
///
/// # Errors
///
/// `AppError::Database` only.
#[utoipa::path(post, path = "/api/projects/list", tag = "projects", params(TenantHeader),
    request_body = ProjectListRequest,
    responses((status = 200, description = "Projects", body = ProjectListResponse)))]
pub async fn list_projects(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ProjectListRequest>, JsonRejection>,
) -> Result<Json<ProjectListResponse>, AppError> {
    let req = payload.map_or(ProjectListRequest { limit: None }, |Json(req)| req);
    let projects =
        project_store::list(&state.pool, tenant.as_str(), req.limit.unwrap_or(50)).await?;
    Ok(Json(ProjectListResponse { projects }))
}

/// Read a project and its repositories.
///
/// # Errors
///
/// `project_not_found` (404).
#[utoipa::path(post, path = "/api/projects/get", tag = "projects", params(TenantHeader),
    request_body = ProjectIdRequest,
    responses((status = 200, description = "Project", body = ProjectMeta), (status = 404, description = "Not found")))]
pub async fn get_project(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ProjectIdRequest>, JsonRejection>,
) -> Result<Json<ProjectMeta>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(
        project_store::get(&state.pool, tenant.as_str(), &req.id).await?,
    ))
}

/// Delete a project grouping. Its workspaces stay.
///
/// # Errors
///
/// `project_not_found` (404).
#[utoipa::path(post, path = "/api/projects/delete", tag = "projects", params(TenantHeader),
    request_body = ProjectIdRequest,
    responses((status = 200, description = "Deleted"), (status = 404, description = "Not found")))]
pub async fn delete_project(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ProjectIdRequest>, JsonRejection>,
) -> Result<Json<serde_json::Value>, AppError> {
    let req = parse_body(payload)?;
    project_store::delete(&state.pool, tenant.as_str(), &req.id).await?;
    Ok(Json(serde_json::json!({"deleted": true})))
}

/// Attach an existing workspace to a project as a named repository.
///
/// # Errors
///
/// `project_not_found`, `workspace_not_found`, `AppError::Conflict` for duplicates.
#[utoipa::path(post, path = "/api/projects/add_repo", tag = "projects", params(TenantHeader),
    request_body = AddRepoRequest,
    responses((status = 200, description = "Updated project", body = ProjectMeta),
        (status = 404, description = "Not found"), (status = 409, description = "Duplicate")))]
pub async fn add_repo(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<AddRepoRequest>, JsonRejection>,
) -> Result<Json<ProjectMeta>, AppError> {
    let req = parse_body(payload)?;
    let project = project_store::add_repo(
        &state.pool,
        tenant.as_str(),
        &req.id,
        &req.workspace_id,
        req.name.as_deref(),
    )
    .await?;
    Ok(Json(project))
}

/// Detach a repository from a project.
///
/// # Errors
///
/// `project_not_found`, `project_repo_not_found`.
#[utoipa::path(post, path = "/api/projects/remove_repo", tag = "projects", params(TenantHeader),
    request_body = RemoveRepoRequest,
    responses((status = 200, description = "Updated project", body = ProjectMeta), (status = 404, description = "Not found")))]
pub async fn remove_repo(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<RemoveRepoRequest>, JsonRejection>,
) -> Result<Json<ProjectMeta>, AppError> {
    let req = parse_body(payload)?;
    let project =
        project_store::remove_repo(&state.pool, tenant.as_str(), &req.id, &req.workspace_id)
            .await?;
    Ok(Json(project))
}

struct LoadedRepo {
    name: String,
    files: Vec<FileMeta>,
    tree: crate::workspace::Tree,
}

/// Load each repository's selected sources plus the manifests that name its packages.
async fn load_repos(
    state: &AppState,
    tenant: &TenantId,
    project: &ProjectMeta,
    scope: &Scope,
) -> (Vec<LoadedRepo>, Vec<ProjectRepoError>) {
    let mut loaded = Vec::new();
    let mut errors = Vec::new();
    for repo in &project.repos {
        let view = workspace_view::load_scoped(
            &state.pool,
            tenant.as_str(),
            &repo.workspace_id,
            scope,
            projects::declares_package_name,
        )
        .await;
        match view {
            Ok(view) => loaded.push(LoadedRepo {
                name: repo.name.clone(),
                files: view.files,
                tree: view.tree,
            }),
            Err(error) => errors.push(ProjectRepoError {
                repo: repo.name.clone(),
                error: error.to_string(),
            }),
        }
    }
    (loaded, errors)
}

fn parse_analyses(names: &[String]) -> Result<Vec<AnalysisKind>, AppError> {
    let mut kinds = Vec::new();
    for name in names {
        let Some(kind) = AnalysisKind::parse(name) else {
            return Err(AppError::BadRequest(format!(
                "unknown analysis {name:?}; expected cycles, coupling, routes, dead_code or boundaries"
            )));
        };
        kinds.push(kind);
    }
    Ok(kinds)
}

/// Build the combined, repo-namespaced code graph for a project.
///
/// # Errors
///
/// `project_not_found`, `AppError::BadRequest` for an invalid scope or analysis name.
#[utoipa::path(post, path = "/api/projects/graph", tag = "projects", params(TenantHeader),
    request_body = ProjectGraphRequest,
    responses((status = 200, description = "Combined graph"), (status = 400, description = "Invalid scope or analysis"),
        (status = 404, description = "Not found")))]
pub async fn project_graph(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ProjectGraphRequest>, JsonRejection>,
) -> Result<Json<ProjectGraphResponse>, AppError> {
    let req = parse_body(payload)?;
    let project = project_store::get(&state.pool, tenant.as_str(), &req.id).await?;
    let analyses = parse_analyses(&req.analyses)?;
    let scope = scope_from(None, &req.include, &req.exclude, &req.languages);
    let (loaded, mut errors) = load_repos(&state, &tenant, &project, &scope).await;
    let mut inputs = Vec::new();
    let mut packages = BTreeMap::new();
    for repo in loaded {
        match crate::intelligence::graph_document(&repo.tree, &scope, &analyses) {
            Ok(document) => {
                packages.insert(repo.name.clone(), projects::package_names(&repo.tree));
                inputs.push(RepoGraphInput {
                    repo: repo.name,
                    graph: document.graph,
                });
            }
            Err(error) => errors.push(ProjectRepoError {
                repo: repo.name,
                error,
            }),
        }
    }
    let mut merged = projects::merge_graphs(&inputs, &packages);
    merged.errors = errors;
    Ok(Json(ProjectGraphResponse {
        schema: merged.schema,
        graph: merged.graph,
        repos: merged.repos,
        errors: merged.errors,
        truncated: merged.truncated,
    }))
}

/// Combined file, language and graph statistics for a project and each repository.
///
/// # Errors
///
/// `project_not_found` and `AppError::BadRequest` for an invalid scope.
#[utoipa::path(post, path = "/api/projects/stats", tag = "projects", params(TenantHeader),
    request_body = ProjectScopeRequest,
    responses((status = 200, description = "Project statistics"), (status = 404, description = "Not found")))]
pub async fn project_stats(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ProjectScopeRequest>, JsonRejection>,
) -> Result<Json<ProjectStatsResponse>, AppError> {
    let req = parse_body(payload)?;
    let project = project_store::get(&state.pool, tenant.as_str(), &req.id).await?;
    let scope = scope_from(None, &req.include, &req.exclude, &req.languages);
    let (loaded, mut errors) = load_repos(&state, &tenant, &project, &scope).await;
    let mut inputs = Vec::new();
    let mut packages = BTreeMap::new();
    let mut repo_stats = Vec::new();
    for repo in loaded {
        match crate::intelligence::build_graph(&repo.tree, &scope) {
            Ok(graph) => {
                repo_stats.push(projects::stats_for(&repo.name, &repo.files, &graph));
                packages.insert(repo.name.clone(), projects::package_names(&repo.tree));
                inputs.push(RepoGraphInput {
                    repo: repo.name,
                    graph,
                });
            }
            Err(error) => errors.push(ProjectRepoError {
                repo: repo.name,
                error,
            }),
        }
    }
    let merged = projects::merge_graphs(&inputs, &packages);
    let combined = projects::combine_stats(&repo_stats, &merged.graph);
    Ok(Json(ProjectStatsResponse {
        schema: PROJECT_STATS_SCHEMA.to_owned(),
        repos: repo_stats,
        combined,
        errors,
        truncated: merged.truncated,
    }))
}

/// Per-repository architecture bundles for a project.
///
/// # Errors
///
/// `project_not_found` and `AppError::BadRequest` for an invalid scope.
#[utoipa::path(post, path = "/api/projects/architecture", tag = "projects", params(TenantHeader),
    request_body = ProjectScopeRequest,
    responses((status = 200, description = "Architecture bundles"), (status = 404, description = "Not found")))]
pub async fn project_architecture(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ProjectScopeRequest>, JsonRejection>,
) -> Result<Json<ProjectArchitectureResponse>, AppError> {
    let req = parse_body(payload)?;
    let project = project_store::get(&state.pool, tenant.as_str(), &req.id).await?;
    let scope = scope_from(None, &req.include, &req.exclude, &req.languages);
    let (loaded, mut errors) = load_repos(&state, &tenant, &project, &scope).await;
    let mut repos = Vec::new();
    for repo in loaded {
        match crate::intelligence::architecture_document(&repo.tree, &scope) {
            Ok(architecture) => repos.push(RepoArchitecture {
                repo: repo.name,
                architecture,
            }),
            Err(error) => errors.push(ProjectRepoError {
                repo: repo.name,
                error,
            }),
        }
    }
    Ok(Json(ProjectArchitectureResponse {
        schema: PROJECT_ARCHITECTURE_SCHEMA.to_owned(),
        repos,
        errors,
    }))
}
