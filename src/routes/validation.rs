//! Validation, architecture-rule and extended analysis routes.
//!
//! Every route is a static-path `POST` with the workspace id in the body and the trusted-header
//! tenant (`X-Tenant-Id`), matching the workspace routes. Snippet validation needs no workspace
//! and reads no database. Parse failures and unsupported languages are returned as typed
//! non-valid reports, never as passes.

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::AppError;
use crate::intelligence::analysis_ext::{self, DocsFormat};
use crate::intelligence::rules::{self, RuleSpec};
use crate::intelligence::stats;
use crate::intelligence::validation::{self, SnippetItem};
use crate::intelligence::{Scope, build_graph};
use crate::tenant::{TenantHeader, TenantId};
use crate::workspace::validate_path;
use crate::workspace_store;

/// Parse a JSON body, turning rejection details into the service's error envelope.
fn parse_body<T: serde::de::DeserializeOwned>(
    payload: Result<Json<T>, JsonRejection>,
) -> Result<T, AppError> {
    match payload {
        Ok(Json(body)) => Ok(body),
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

fn ws_error(error: &crate::workspace::WorkspaceError) -> AppError {
    AppError::coded(error.status(), error.code(), error.to_string())
}

async fn load_tree(
    state: &AppState,
    tenant: &TenantId,
    id: &str,
) -> Result<crate::workspace::Tree, AppError> {
    let (_meta, tree) = workspace_store::load_snapshot(&state.pool, tenant.as_str(), id).await?;
    Ok(tree)
}

fn require_file(tree: &crate::workspace::Tree, id: &str, path: &str) -> Result<(), AppError> {
    validate_path(path).map_err(|error| ws_error(&error))?;
    if !tree.contains_key(path) {
        return Err(AppError::coded(
            StatusCode::NOT_FOUND,
            "file_not_found",
            format!("{path} is not in workspace {id}"),
        ));
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Request types
// ─────────────────────────────────────────────────────────────────────────────

/// Validate one workspace file or symbol/class slice for syntax errors.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SyntaxRequest {
    /// Workspace id.
    pub id: String,
    /// Workspace-relative file path.
    pub path: String,
    /// Optional symbol name to slice and parse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    /// Optional symbol kind family: `function`, `class`, or a literal outline kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_kind: Option<String>,
}

/// Validate one code snippet.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SnippetRequest {
    /// Language name (`rust`, `python`, `javascript`, `typescript`, `tsx`, `go`, `c`, `cpp`,
    /// `java`, `csharp` or an alias).
    pub language: String,
    /// Code text to parse; at most 256 KiB.
    pub code: String,
}

/// One snippet in a batch validation request.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SnippetItemRequest {
    /// Optional label echoed in the result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Language name.
    pub language: String,
    /// Code text to parse.
    pub code: String,
}

/// Validate a bounded batch of snippets.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SnippetsRequest {
    /// Up to 32 snippets, 512 KiB combined.
    pub snippets: Vec<SnippetItemRequest>,
}

/// Reference-check request.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReferencesRequest {
    /// Workspace id.
    pub id: String,
    /// One file to check; omitted checks the whole scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub languages: Vec<String>,
}

/// Consistency/code-check request over a workspace scope.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ScopeRequest {
    /// Workspace id.
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub languages: Vec<String>,
}

/// Architecture-rule evaluation request.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureRulesRequest {
    /// Workspace id.
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub languages: Vec<String>,
    /// Rules to evaluate; empty loads `.coding/architecture.json` rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<RuleSpec>,
}

/// Documentation generation request.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DocsRequest {
    /// Workspace id.
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub languages: Vec<String>,
    /// Output format: `markdown` (default) or `json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    /// Optional document title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
}

// ─────────────────────────────────────────────────────────────────────────────
// Validation handlers
// ─────────────────────────────────────────────────────────────────────────────

/// Validate the syntax of a workspace file, function or class with tree-sitter.
///
/// # Errors
///
/// `workspace_not_found` (404), `file_not_found` (404), `path_invalid` (400) or a malformed body.
#[utoipa::path(
    post,
    path = "/api/validation/syntax",
    tag = "validation",
    params(TenantHeader),
    request_body = SyntaxRequest,
    responses(
        (status = 200, description = "Syntax validation report (coding.syntax_validation/1)"),
        (status = 400, description = "Invalid request or path"),
        (status = 404, description = "Workspace or file not found"),
    )
)]
pub async fn validation_syntax(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<SyntaxRequest>, JsonRejection>,
) -> Result<Json<validation::SyntaxReport>, AppError> {
    let req = parse_body(payload)?;
    let tree = load_tree(&state, &tenant, &req.id).await?;
    require_file(&tree, &req.id, &req.path)?;
    Ok(Json(validation::validate_workspace_path(
        &tree,
        &req.path,
        req.symbol.as_deref(),
        req.symbol_kind.as_deref(),
    )))
}

/// Validate one code snippet under an explicit language with tree-sitter.
///
/// # Errors
///
/// A malformed body only; an unsupported language or parse failure is a typed non-valid report.
#[utoipa::path(
    post,
    path = "/api/validation/snippet",
    tag = "validation",
    params(TenantHeader),
    request_body = SnippetRequest,
    responses(
        (status = 200, description = "Snippet syntax report (coding.snippet_validation/1)"),
        (status = 400, description = "Malformed request body"),
    )
)]
pub async fn validation_snippet(
    _tenant: TenantId,
    payload: Result<Json<SnippetRequest>, JsonRejection>,
) -> Result<Json<validation::SyntaxReport>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(validation::validate_snippet(&req.language, &req.code)))
}

/// Validate a bounded batch of snippets.
///
/// # Errors
///
/// `400` for a malformed body or a batch over the item/byte caps.
#[utoipa::path(
    post,
    path = "/api/validation/snippets",
    tag = "validation",
    params(TenantHeader),
    request_body = SnippetsRequest,
    responses(
        (status = 200, description = "Batch snippet report (coding.snippet_validation_batch/1)"),
        (status = 400, description = "Malformed request body or batch over caps"),
    )
)]
pub async fn validation_snippets(
    _tenant: TenantId,
    payload: Result<Json<SnippetsRequest>, JsonRejection>,
) -> Result<Json<validation::SnippetsReport>, AppError> {
    let req = parse_body(payload)?;
    let items: Vec<SnippetItem> = req
        .snippets
        .into_iter()
        .map(|item| SnippetItem {
            name: item.name,
            language: item.language,
            code: item.code,
        })
        .collect();
    let report = validation::validate_snippets(&items).map_err(AppError::BadRequest)?;
    Ok(Json(report))
}

/// Check imports and call references over a workspace file or scope.
///
/// # Errors
///
/// `workspace_not_found`/`file_not_found` (404), `invalid_request` (400) for a bad path or scope.
#[utoipa::path(
    post,
    path = "/api/validation/references",
    tag = "validation",
    params(TenantHeader),
    request_body = ReferencesRequest,
    responses(
        (status = 200, description = "Reference report (coding.references/1)"),
        (status = 400, description = "Invalid path or scope"),
        (status = 404, description = "Workspace or file not found"),
    )
)]
pub async fn validation_references(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ReferencesRequest>, JsonRejection>,
) -> Result<Json<validation::ReferenceReport>, AppError> {
    let req = parse_body(payload)?;
    let tree = load_tree(&state, &tenant, &req.id).await?;
    if let Some(path) = &req.path {
        require_file(&tree, &req.id, path)?;
    }
    let scope = scope_from(
        req.path_prefix.as_deref(),
        &req.include,
        &req.exclude,
        &req.languages,
    );
    let report = validation::check_references(&tree, req.path.as_deref(), &scope)
        .map_err(AppError::BadRequest)?;
    Ok(Json(report))
}

/// Run consistency and code checks over a workspace scope.
///
/// # Errors
///
/// `workspace_not_found` (404) or `invalid_request` (400) for an invalid scope.
#[utoipa::path(
    post,
    path = "/api/validation/consistency",
    tag = "validation",
    params(TenantHeader),
    request_body = ScopeRequest,
    responses(
        (status = 200, description = "Consistency report (coding.consistency/1)"),
        (status = 400, description = "Invalid scope"),
        (status = 404, description = "Workspace not found"),
    )
)]
pub async fn validation_consistency(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ScopeRequest>, JsonRejection>,
) -> Result<Json<validation::ConsistencyReport>, AppError> {
    let req = parse_body(payload)?;
    let tree = load_tree(&state, &tenant, &req.id).await?;
    let scope = scope_from(
        req.path_prefix.as_deref(),
        &req.include,
        &req.exclude,
        &req.languages,
    );
    let report = validation::consistency(&tree, &scope).map_err(AppError::BadRequest)?;
    Ok(Json(report))
}

/// Evaluate `no_import`, `layers`, `no_cycles` and `max_fan_out` rules over the code graph.
///
/// # Errors
///
/// `workspace_not_found` (404) or `invalid_request` (400) for an invalid scope or config.
#[utoipa::path(
    post,
    path = "/api/validation/architecture-rules",
    tag = "validation",
    params(TenantHeader),
    request_body = ArchitectureRulesRequest,
    responses(
        (status = 200, description = "Architecture rules report (coding.architecture_rules/1)"),
        (status = 400, description = "Invalid scope or rule config"),
        (status = 404, description = "Workspace not found"),
    )
)]
pub async fn validation_architecture_rules(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ArchitectureRulesRequest>, JsonRejection>,
) -> Result<Json<rules::RulesReport>, AppError> {
    let req = parse_body(payload)?;
    let tree = load_tree(&state, &tenant, &req.id).await?;
    let scope = scope_from(
        req.path_prefix.as_deref(),
        &req.include,
        &req.exclude,
        &req.languages,
    );
    let report = rules::architecture_rules_document(&tree, &scope, &req.rules)
        .map_err(AppError::BadRequest)?;
    Ok(Json(report))
}

/// Compute bounded graph statistics, degree rankings and approximate `PageRank`.
///
/// # Errors
///
/// `workspace_not_found` (404) or `invalid_request` (400) for an invalid scope.
#[utoipa::path(
    post,
    path = "/api/validation/stats",
    tag = "validation",
    params(TenantHeader),
    request_body = ScopeRequest,
    responses(
        (status = 200, description = "Graph statistics report (coding.graph_stats/1)"),
        (status = 400, description = "Invalid scope"),
        (status = 404, description = "Workspace not found"),
    )
)]
pub async fn validation_stats(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ScopeRequest>, JsonRejection>,
) -> Result<Json<stats::GraphStatsReport>, AppError> {
    let req = parse_body(payload)?;
    let tree = load_tree(&state, &tenant, &req.id).await?;
    let scope = scope_from(
        req.path_prefix.as_deref(),
        &req.include,
        &req.exclude,
        &req.languages,
    );
    let graph = build_graph(&tree, &scope).map_err(AppError::BadRequest)?;
    Ok(Json(stats::compute(&graph)))
}

// ─────────────────────────────────────────────────────────────────────────────
// Analyze-family extension handlers
// ─────────────────────────────────────────────────────────────────────────────

/// Extract the API surface (routes and resolved handlers) from a workspace.
///
/// # Errors
///
/// `workspace_not_found` (404) or `invalid_request` (400) for an invalid scope.
#[utoipa::path(
    post,
    path = "/api/analysis/api-surface",
    tag = "validation",
    params(TenantHeader),
    request_body = ScopeRequest,
    responses(
        (status = 200, description = "API surface report (coding.api_surface/1)"),
        (status = 400, description = "Invalid scope"),
        (status = 404, description = "Workspace not found"),
    )
)]
pub async fn analysis_api_surface(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ScopeRequest>, JsonRejection>,
) -> Result<Json<analysis_ext::ApiSurfaceReport>, AppError> {
    let req = parse_body(payload)?;
    let tree = load_tree(&state, &tenant, &req.id).await?;
    let scope = scope_from(
        req.path_prefix.as_deref(),
        &req.include,
        &req.exclude,
        &req.languages,
    );
    let report = analysis_ext::api_surface_document(&tree, &scope).map_err(AppError::BadRequest)?;
    Ok(Json(report))
}

/// Extract SQL data tables and model symbols with inferred name matches.
///
/// # Errors
///
/// `workspace_not_found` (404) or `invalid_request` (400) for an invalid scope.
#[utoipa::path(
    post,
    path = "/api/analysis/data-models",
    tag = "validation",
    params(TenantHeader),
    request_body = ScopeRequest,
    responses(
        (status = 200, description = "Data models report (coding.data_models/1)"),
        (status = 400, description = "Invalid scope"),
        (status = 404, description = "Workspace not found"),
    )
)]
pub async fn analysis_data_models(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ScopeRequest>, JsonRejection>,
) -> Result<Json<analysis_ext::DataModelsReport>, AppError> {
    let req = parse_body(payload)?;
    let tree = load_tree(&state, &tenant, &req.id).await?;
    let scope = scope_from(
        req.path_prefix.as_deref(),
        &req.include,
        &req.exclude,
        &req.languages,
    );
    let report = analysis_ext::data_models_document(&tree, &scope).map_err(AppError::BadRequest)?;
    Ok(Json(report))
}

/// List runtime entrypoints (HTTP routes and `main` symbols).
///
/// # Errors
///
/// `workspace_not_found` (404) or `invalid_request` (400) for an invalid scope.
#[utoipa::path(
    post,
    path = "/api/analysis/entrypoints",
    tag = "validation",
    params(TenantHeader),
    request_body = ScopeRequest,
    responses(
        (status = 200, description = "Entrypoints report (coding.entrypoints/1)"),
        (status = 400, description = "Invalid scope"),
        (status = 404, description = "Workspace not found"),
    )
)]
pub async fn analysis_entrypoints(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ScopeRequest>, JsonRejection>,
) -> Result<Json<analysis_ext::EntrypointsReport>, AppError> {
    let req = parse_body(payload)?;
    let tree = load_tree(&state, &tenant, &req.id).await?;
    let scope = scope_from(
        req.path_prefix.as_deref(),
        &req.include,
        &req.exclude,
        &req.languages,
    );
    let report = analysis_ext::entrypoints_document(&tree, &scope).map_err(AppError::BadRequest)?;
    Ok(Json(report))
}

/// Build the component-level service graph (imports and calls between components).
///
/// # Errors
///
/// `workspace_not_found` (404) or `invalid_request` (400) for an invalid scope.
#[utoipa::path(
    post,
    path = "/api/analysis/service-graph",
    tag = "validation",
    params(TenantHeader),
    request_body = ScopeRequest,
    responses(
        (status = 200, description = "Service graph report (coding.service_graph/1)"),
        (status = 400, description = "Invalid scope"),
        (status = 404, description = "Workspace not found"),
    )
)]
pub async fn analysis_service_graph(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ScopeRequest>, JsonRejection>,
) -> Result<Json<analysis_ext::ServiceGraphReport>, AppError> {
    let req = parse_body(payload)?;
    let tree = load_tree(&state, &tenant, &req.id).await?;
    let scope = scope_from(
        req.path_prefix.as_deref(),
        &req.include,
        &req.exclude,
        &req.languages,
    );
    let report =
        analysis_ext::service_graph_document(&tree, &scope).map_err(AppError::BadRequest)?;
    Ok(Json(report))
}

/// Build the symbol call graph from the code graph's call edges.
///
/// # Errors
///
/// `workspace_not_found` (404) or `invalid_request` (400) for an invalid scope.
#[utoipa::path(
    post,
    path = "/api/analysis/call-graph",
    tag = "validation",
    params(TenantHeader),
    request_body = ScopeRequest,
    responses(
        (status = 200, description = "Call graph report (coding.call_graph/1)"),
        (status = 400, description = "Invalid scope"),
        (status = 404, description = "Workspace not found"),
    )
)]
pub async fn analysis_call_graph(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ScopeRequest>, JsonRejection>,
) -> Result<Json<analysis_ext::CallGraphReport>, AppError> {
    let req = parse_body(payload)?;
    let tree = load_tree(&state, &tenant, &req.id).await?;
    let scope = scope_from(
        req.path_prefix.as_deref(),
        &req.include,
        &req.exclude,
        &req.languages,
    );
    let report = analysis_ext::call_graph_document(&tree, &scope).map_err(AppError::BadRequest)?;
    Ok(Json(report))
}

/// Generate deterministic markdown or JSON documentation from the graph and symbols.
///
/// # Errors
///
/// `workspace_not_found` (404); `invalid_request` (400) for an invalid scope or format.
#[utoipa::path(
    post,
    path = "/api/analysis/docs",
    tag = "validation",
    params(TenantHeader),
    request_body = DocsRequest,
    responses(
        (status = 200, description = "Documentation report (coding.documentation/1)"),
        (status = 400, description = "Invalid scope or format"),
        (status = 404, description = "Workspace not found"),
    )
)]
pub async fn analysis_docs(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<DocsRequest>, JsonRejection>,
) -> Result<Json<analysis_ext::DocumentationReport>, AppError> {
    let req = parse_body(payload)?;
    let tree = load_tree(&state, &tenant, &req.id).await?;
    let scope = scope_from(
        req.path_prefix.as_deref(),
        &req.include,
        &req.exclude,
        &req.languages,
    );
    let format_name = req.format.as_deref().unwrap_or("markdown");
    let Some(format) = DocsFormat::parse(format_name) else {
        return Err(AppError::BadRequest(format!(
            "unknown docs format {format_name:?}; expected markdown or json"
        )));
    };
    let report = analysis_ext::docs_document(&tree, &scope, format, req.title.as_deref())
        .map_err(AppError::BadRequest)?;
    Ok(Json(report))
}

/// Validation, architecture-rule and extended analysis routes.
#[must_use]
pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(validation_syntax))
        .routes(routes!(validation_snippet))
        .routes(routes!(validation_snippets))
        .routes(routes!(validation_references))
        .routes(routes!(validation_consistency))
        .routes(routes!(validation_architecture_rules))
        .routes(routes!(validation_stats))
        .routes(routes!(analysis_api_surface))
        .routes(routes!(analysis_data_models))
        .routes(routes!(analysis_entrypoints))
        .routes(routes!(analysis_service_graph))
        .routes(routes!(analysis_call_graph))
        .routes(routes!(analysis_docs))
}
