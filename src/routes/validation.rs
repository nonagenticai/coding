//! Validation, architecture-rule and extended analysis routes.
//!
//! Every route is a static-path `POST` with the workspace id in the body and the trusted-header
//! tenant (`X-Tenant-Id`), matching the workspace routes. Snippet validation needs no workspace
//! and reads no database. Parse failures and unsupported languages are returned as typed
//! non-valid reports, never as passes.

use std::collections::BTreeSet;
use std::time::Duration;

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
use crate::intelligence::claim_references;
use crate::intelligence::rules::{self, RuleSpec};
use crate::intelligence::snippet_binding;
use crate::intelligence::stats;
use crate::intelligence::validation::{self, SnippetItem, SnippetMode};
use crate::intelligence::{Scope, build_graph};
use crate::runner::test_quality::{self, bdd};
use crate::tenant::{TenantHeader, TenantId};
use crate::workspace::{Tree, validate_path};
use crate::workspace_search;
use crate::workspace_store::FileMeta;
use crate::workspace_view::{self, NotText};

/// Most files that may define steps read beside a feature file (`validation_type: "tests"`).
const MAX_STEP_FILES: usize = 200;
/// Most bytes of those files.
const MAX_STEP_BYTES: u64 = 4 * 1024 * 1024;
/// How long the workspace is searched for the files that define steps, for each language.
const STEP_SEARCH_TIME: Duration = Duration::from_secs(4);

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

/// The workspace tree with only the contents `plan` names; every other path is listed but
/// unread. Each handler plans exactly what its check opens.
async fn load_planned<P>(
    state: &AppState,
    tenant: &TenantId,
    id: &str,
    plan: P,
) -> Result<Tree, AppError>
where
    P: Fn(&[FileMeta], &NotText) -> BTreeSet<String> + Send + Sync,
{
    let view = workspace_view::load_view(&state.pool, tenant.as_str(), id, plan).await?;
    Ok(view.tree)
}

/// The files that may define BDD steps, looked for in the whole workspace; `None` when the search
/// did not finish in time. The second value is the revision that was searched.
async fn step_files(
    state: &AppState,
    tenant: &TenantId,
    id: &str,
) -> Result<(Option<BTreeSet<String>>, i64), AppError> {
    let manifest = workspace_view::load_manifest(&state.pool, tenant.as_str(), id).await?;
    let mut found = BTreeSet::new();
    for (extensions, marks) in bdd::STEP_MARKS {
        let files: Vec<&FileMeta> = manifest
            .files
            .iter()
            .filter(|file| {
                !file.binary
                    && !file.is_symlink()
                    && bdd::may_define_steps(&file.path)
                    && file.path.rsplit_once('.').is_some_and(|(_, extension)| {
                        extensions.contains(&extension.to_ascii_lowercase().as_str())
                    })
            })
            .collect();
        let holding = workspace_search::files_holding(
            &state.pool,
            tenant.as_str(),
            &files,
            marks,
            STEP_SEARCH_TIME,
        )
        .await?;
        let Some(holding) = holding else {
            return Ok((None, manifest.revision));
        };
        found.extend(holding);
    }
    Ok((Some(found), manifest.revision))
}

/// The workspace tree to judge one feature file: the file itself, the files that define steps and
/// their helpers. The second value names the files that may define steps, when that is known.
async fn load_for_feature(
    state: &AppState,
    tenant: &TenantId,
    id: &str,
    feature: &str,
) -> Result<(Tree, Option<BTreeSet<String>>), AppError> {
    let (defining, revision) = step_files(state, tenant, id).await?;
    let plan = |files: &[FileMeta], known: &bdd::StepFiles| {
        let sizes = files
            .iter()
            .map(|file| (file.path.as_str(), workspace_view::file_size(file)));
        let mut planned =
            bdd::definition_paths(feature, sizes, known, MAX_STEP_FILES, MAX_STEP_BYTES);
        planned.insert(feature.to_owned());
        planned
    };
    let known = bdd::StepFiles::new(defining.clone());
    let first = load_planned(state, tenant, id, |files, _| plan(files, &known)).await?;
    // What the files that define steps import is only known once they are read.
    let known = tokio::task::spawn_blocking(move || {
        let mut known = known;
        for (path, file) in &first {
            if known.defines(path)
                && let Ok(text) = std::str::from_utf8(&file.data)
            {
                known.add_imports(path, text);
            }
        }
        known
    })
    .await
    .map_err(|error| {
        AppError::Unavailable(format!("the validation stopped unexpectedly: {error}"))
    })?;
    let view = workspace_view::load_view(&state.pool, tenant.as_str(), id, |files, _| {
        plan(files, &known)
    })
    .await?;
    // A file that was written after the search may define steps too.
    let defining = defining.filter(|_| view.revision == revision);
    Ok((view.tree, defining))
}

/// The workspace tree with the contents `scope` selects.
async fn load_scope(
    state: &AppState,
    tenant: &TenantId,
    id: &str,
    scope: &Scope,
) -> Result<Tree, AppError> {
    let view =
        workspace_view::load_scoped(&state.pool, tenant.as_str(), id, scope, |_| false).await?;
    Ok(view.tree)
}

/// The workspace tree for snippet checks. Only Python binding and the `file` mode comparison
/// open workspace files: the default scope (reference index, call sites), Python modules and
/// dependency declarations, and the target files. Any other snippet needs the path list alone.
/// The Python files are not capped by themselves; the byte cap of a view refuses the request
/// (413) when they are too much, rather than binding imports against half of them.
async fn load_for_snippets(
    state: &AppState,
    tenant: &TenantId,
    id: &str,
    items: &[SnippetItem],
) -> Result<Tree, AppError> {
    let opens_files = items.iter().any(|item| {
        item.mode == Some(SnippetMode::File)
            || item
                .language
                .as_deref()
                .is_none_or(validation::is_python_snippet)
    });
    if !opens_files {
        return load_planned(state, tenant, id, |_, _| BTreeSet::new()).await;
    }
    let targets: BTreeSet<&str> = items
        .iter()
        .filter_map(|item| item.path.as_deref())
        .collect();
    let view = workspace_view::load_scoped(
        &state.pool,
        tenant.as_str(),
        id,
        &Scope::default(),
        |path| targets.contains(path) || snippet_binding::may_read_for_python_imports(path),
    )
    .await?;
    Ok(view.tree)
}

fn require_file(tree: &Tree, id: &str, path: &str) -> Result<(), AppError> {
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

fn check_snippet_context(
    id: Option<&str>,
    path: Option<&str>,
    mode: SnippetMode,
) -> Result<(), AppError> {
    if mode == SnippetMode::File {
        if path.is_none() {
            return Err(AppError::coded(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "mode \"file\" requires path",
            ));
        }
        if id.is_none() {
            return Err(AppError::coded(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "mode \"file\" requires id (a workspace)",
            ));
        }
    }
    if let Some(path) = path {
        validate_path(path).map_err(|error| ws_error(&error))?;
    }
    Ok(())
}

fn check_snippet_cap(len: usize) -> Result<(), AppError> {
    if len > validation::MAX_SNIPPET_BYTES {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "snippet_cap_exceeded",
            format!(
                "snippet is {len} bytes; the cap is {} bytes (256 KiB)",
                validation::MAX_SNIPPET_BYTES
            ),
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
    /// `java`, `csharp` or an alias); optional when `path` is set and inferred from its
    /// extension.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    /// Code text to parse; at most 256 KiB.
    pub code: String,
    /// Optional workspace id: when supplied, Python imports are classified and bound against
    /// the workspace tree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Optional workspace-relative path of the file the snippet is for; gives relative Python
    /// imports their package context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// `snippet` (default) or `file` (proposed replacement for `path`; requires `path` and `id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<SnippetMode>,
}

/// One snippet in a batch validation request.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SnippetItemRequest {
    /// Optional label echoed in the result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Language name; optional when `path` is set and inferred from its extension.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    /// Code text to parse.
    pub code: String,
    /// Optional workspace-relative path of the file the snippet is for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// `snippet` (default) or `file` (requires `path` and the batch `id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<SnippetMode>,
}

/// Validate a bounded batch of snippets.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SnippetsRequest {
    /// Up to 32 snippets, 512 KiB combined.
    pub snippets: Vec<SnippetItemRequest>,
    /// Optional workspace id applied to every snippet in the batch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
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

/// File-reference claim request.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct FileReferenceRequest {
    /// Workspace id.
    pub id: String,
    /// Claimed workspace-relative path.
    pub file_path: String,
    /// Optional 1-based line that is part of the claim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    /// Whether a directory satisfies the reference (default false).
    #[serde(default)]
    pub allow_dir: bool,
}

/// Function-reference claim request.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct FunctionReferenceRequest {
    /// Workspace id.
    pub id: String,
    /// Claimed function or method name (bare, dotted `Owner.member` or module-qualified).
    pub function_name: String,
    /// Optional workspace-relative file the definition is claimed to live in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
}

/// Class-reference claim request.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ClassReferenceRequest {
    /// Workspace id.
    pub id: String,
    /// Claimed class/type name (bare or dotted `module.Class`).
    pub class_name: String,
    /// Optional workspace-relative file the definition is claimed to live in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
}

/// Function description consistency request.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct FunctionConsistencyRequest {
    /// Function source text.
    pub function_code: String,
    /// Description to check against the code.
    pub description: String,
    /// Optional caller context (accepted for compatibility; not used by static checks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
}

/// Class description consistency request.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ClassConsistencyRequest {
    /// Class source text.
    pub class_code: String,
    /// Description to check against the class.
    pub description: String,
    /// Optional caller context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
}

/// Module consistency request.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ModuleConsistencyRequest {
    /// Module source texts.
    pub modules: Vec<String>,
    /// Module paths (same length as `modules`).
    pub module_paths: Vec<String>,
}

/// Composite code validation request.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CodeValidationRequest {
    /// Workspace id.
    pub id: String,
    /// Workspace-relative file path.
    pub file_path: String,
    /// `syntax`, `imports`, `lint`, `tests` or a comma-separated list of them.
    pub validation_type: String,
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
    let tree = load_planned(&state, &tenant, &req.id, |_, _| {
        BTreeSet::from([req.path.clone()])
    })
    .await?;
    require_file(&tree, &req.id, &req.path)?;
    Ok(Json(validation::validate_workspace_path(
        &tree,
        &req.path,
        req.symbol.as_deref(),
        req.symbol_kind.as_deref(),
    )))
}

/// Validate one code snippet, optionally in the context of a workspace file path.
///
/// With `mode: "file"` the snippet is compared read-only against the workspace file at `path`
/// (symbol diff and breaking call sites); nothing is applied and tests of the proposed edit are
/// run through a `JobKind::Evaluate` job (`evaluate.changes`, `evaluate.kind: "test"`).
///
/// # Errors
///
/// `400` for a malformed body, an invalid or missing `path`, `mode: "file"` without `path` or
/// `id`, an unavailable language, or a snippet over the 256 KiB cap; `404 file_not_found` when
/// `mode: "file"` names a `path` absent from the workspace revision; an unsupported language or
/// parse failure is a typed non-valid report.
#[utoipa::path(
    post,
    path = "/api/validation/snippet",
    tag = "validation",
    params(TenantHeader),
    request_body = SnippetRequest,
    responses(
        (status = 200, description = "Snippet check report (coding.snippet_check/1)"),
        (status = 400, description = "Malformed request body, invalid path or over a cap"),
        (status = 404, description = "Workspace or target file not found"),
    )
)]
pub async fn validation_snippet(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<SnippetRequest>, JsonRejection>,
) -> Result<Json<validation::SyntaxReport>, AppError> {
    let req = parse_body(payload)?;
    let mode = req.mode.unwrap_or_default();
    check_snippet_context(req.id.as_deref(), req.path.as_deref(), mode)?;
    let language =
        validation::resolve_snippet_language(req.language.as_deref(), req.path.as_deref())
            .map_err(|message| {
                AppError::coded(StatusCode::BAD_REQUEST, "invalid_request", message)
            })?;
    check_snippet_cap(req.code.len())?;
    let item = SnippetItem {
        name: None,
        language: Some(language),
        code: req.code,
        path: req.path,
        mode: Some(mode),
    };
    let tree = match &req.id {
        Some(id) => {
            Some(load_for_snippets(&state, &tenant, id, std::slice::from_ref(&item)).await?)
        }
        None => None,
    };
    if mode == SnippetMode::File
        && let (Some(id), Some(path), Some(tree)) =
            (req.id.as_deref(), item.path.as_deref(), tree.as_ref())
    {
        require_file(tree, id, path)?;
    }
    Ok(Json(validation::validate_snippet_with_mode(
        item.language.as_deref().unwrap_or_default(),
        &item.code,
        tree.as_ref(),
        item.path.as_deref(),
        mode,
    )))
}

/// Validate a bounded batch of snippets; each item carries its own `path` and `mode`.
///
/// # Errors
///
/// `400` for a malformed body, an invalid or missing item `path`, `mode: "file"` without a
/// path or the batch `id`, an unavailable language, or a batch over the item/byte caps.
#[utoipa::path(
    post,
    path = "/api/validation/snippets",
    tag = "validation",
    params(TenantHeader),
    request_body = SnippetsRequest,
    responses(
        (status = 200, description = "Batch snippet report (coding.snippet_check_batch/1)"),
        (status = 400, description = "Malformed request body or batch over caps"),
    )
)]
pub async fn validation_snippets(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<SnippetsRequest>, JsonRejection>,
) -> Result<Json<validation::SnippetsReport>, AppError> {
    let req = parse_body(payload)?;
    let SnippetsRequest { snippets, id } = req;
    if snippets.is_empty() {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "snippets must name at least one snippet",
        ));
    }
    if snippets.len() > validation::MAX_SNIPPETS {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "snippet_cap_exceeded",
            format!(
                "snippets carries {} items; the cap is {} items",
                snippets.len(),
                validation::MAX_SNIPPETS
            ),
        ));
    }
    let total: usize = snippets.iter().map(|item| item.code.len()).sum();
    if total > validation::MAX_SNIPPET_BATCH_BYTES {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "snippet_cap_exceeded",
            format!(
                "snippets carry {total} bytes; the cap is {} bytes (512 KiB)",
                validation::MAX_SNIPPET_BATCH_BYTES
            ),
        ));
    }
    let mut items = Vec::new();
    for item in snippets {
        let mode = item.mode.unwrap_or_default();
        check_snippet_context(id.as_deref(), item.path.as_deref(), mode)?;
        let language =
            validation::resolve_snippet_language(item.language.as_deref(), item.path.as_deref())
                .map_err(|message| {
                    AppError::coded(StatusCode::BAD_REQUEST, "invalid_request", message)
                })?;
        check_snippet_cap(item.code.len())?;
        items.push(SnippetItem {
            name: item.name,
            language: Some(language),
            code: item.code,
            path: item.path,
            mode: Some(mode),
        });
    }
    let tree = match &id {
        Some(id) => Some(load_for_snippets(&state, &tenant, id, &items).await?),
        None => None,
    };
    let report = validation::validate_snippets_with_tree(&items, tree.as_ref())
        .map_err(AppError::BadRequest)?;
    Ok(Json(report))
}

/// Validate a file-reference claim (path and optional line) against a workspace tree.
///
/// # Errors
///
/// `workspace_not_found` (404) or `path_invalid` (400).
#[utoipa::path(
    post,
    path = "/api/validation/file-reference",
    tag = "validation",
    params(TenantHeader),
    request_body = FileReferenceRequest,
    responses(
        (status = 200, description = "File reference report (coding.file_reference/1)"),
        (status = 400, description = "Invalid path"),
        (status = 404, description = "Workspace not found"),
    )
)]
pub async fn validation_file_reference(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<FileReferenceRequest>, JsonRejection>,
) -> Result<Json<validation::FileReferenceReport>, AppError> {
    let req = parse_body(payload)?;
    let tree = load_planned(&state, &tenant, &req.id, |_, _| {
        claim_references::file_reference_read(&req.file_path, req.line)
            .into_iter()
            .collect()
    })
    .await?;
    let report =
        validation::validate_file_reference(&tree, &req.file_path, req.line, req.allow_dir)
            .map_err(|message| AppError::coded(StatusCode::BAD_REQUEST, "path_invalid", message))?;
    Ok(Json(report))
}

/// Validate a function or method claim over workspace symbols.
///
/// # Errors
///
/// `workspace_not_found` (404) or `invalid_request` (400) for a bad name or path.
#[utoipa::path(
    post,
    path = "/api/validation/function-reference",
    tag = "validation",
    params(TenantHeader),
    request_body = FunctionReferenceRequest,
    responses(
        (status = 200, description = "Function reference report (coding.function_reference/1)"),
        (status = 400, description = "Invalid name or path"),
        (status = 404, description = "Workspace not found"),
    )
)]
pub async fn validation_function_reference(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<FunctionReferenceRequest>, JsonRejection>,
) -> Result<Json<validation::FunctionReferenceReport>, AppError> {
    let req = parse_body(payload)?;
    let tree = load_planned(&state, &tenant, &req.id, |files, _| {
        claim_references::reference_reads(files)
    })
    .await?;
    let report = validation::validate_function_reference(
        &tree,
        &req.function_name,
        req.file_path.as_deref(),
    )
    .map_err(AppError::BadRequest)?;
    Ok(Json(report))
}

/// Validate a class or type claim over workspace symbols; dotted names resolve the module first.
///
/// # Errors
///
/// `workspace_not_found` (404) or `invalid_request` (400) for a bad name or path.
#[utoipa::path(
    post,
    path = "/api/validation/class-reference",
    tag = "validation",
    params(TenantHeader),
    request_body = ClassReferenceRequest,
    responses(
        (status = 200, description = "Class reference report (coding.class_reference/1)"),
        (status = 400, description = "Invalid name or path"),
        (status = 404, description = "Workspace not found"),
    )
)]
pub async fn validation_class_reference(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ClassReferenceRequest>, JsonRejection>,
) -> Result<Json<validation::ClassReferenceReport>, AppError> {
    let req = parse_body(payload)?;
    let tree = load_planned(&state, &tenant, &req.id, |files, _| {
        claim_references::reference_reads(files)
    })
    .await?;
    let report =
        validation::validate_class_reference(&tree, &req.class_name, req.file_path.as_deref())
            .map_err(AppError::BadRequest)?;
    Ok(Json(report))
}

/// Check a function description: structural parameters and documentation completeness; the
/// semantic verdict is always `not_computed`.
///
/// # Errors
///
/// A malformed body only.
#[utoipa::path(
    post,
    path = "/api/validation/function-consistency",
    tag = "validation",
    params(TenantHeader),
    request_body = FunctionConsistencyRequest,
    responses(
        (status = 200, description = "Consistency report (coding.claim_consistency/1)"),
        (status = 400, description = "Malformed request body"),
    )
)]
pub async fn validation_function_consistency(
    _tenant: TenantId,
    payload: Result<Json<FunctionConsistencyRequest>, JsonRejection>,
) -> Result<Json<validation::ConsistencyResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(validation::check_function_consistency(
        &req.function_code,
        &req.description,
    )))
}

/// Check a class description: structural parameters and documentation completeness; the
/// semantic verdict is always `not_computed`.
///
/// # Errors
///
/// A malformed body only.
#[utoipa::path(
    post,
    path = "/api/validation/class-consistency",
    tag = "validation",
    params(TenantHeader),
    request_body = ClassConsistencyRequest,
    responses(
        (status = 200, description = "Consistency report (coding.claim_consistency/1)"),
        (status = 400, description = "Malformed request body"),
    )
)]
pub async fn validation_class_consistency(
    _tenant: TenantId,
    payload: Result<Json<ClassConsistencyRequest>, JsonRejection>,
) -> Result<Json<validation::ConsistencyResponse>, AppError> {
    let req = parse_body(payload)?;
    Ok(Json(validation::check_class_consistency(
        &req.class_code,
        &req.description,
    )))
}

/// Check consistency across multiple Python modules (parsing, naming and import patterns).
///
/// # Errors
///
/// `422` when `modules` and `module_paths` have different lengths.
#[utoipa::path(
    post,
    path = "/api/validation/module-consistency",
    tag = "validation",
    params(TenantHeader),
    request_body = ModuleConsistencyRequest,
    responses(
        (status = 200, description = "Consistency report (coding.claim_consistency/1)"),
        (status = 422, description = "Length mismatch between modules and module_paths"),
    )
)]
pub async fn validation_module_consistency(
    _tenant: TenantId,
    payload: Result<Json<ModuleConsistencyRequest>, JsonRejection>,
) -> Result<Json<validation::ConsistencyResponse>, AppError> {
    let req = parse_body(payload)?;
    if req.modules.len() != req.module_paths.len() {
        return Err(AppError::coded(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_request",
            "modules and module_paths must have the same length",
        ));
    }
    let report = validation::check_module_consistency(&req.modules, &req.module_paths)
        .map_err(AppError::BadRequest)?;
    Ok(Json(report))
}

/// Composite code validation: `syntax`, `imports`, `lint` and `tests`, each tri-state. A
/// read-incomplete file makes every requested type `not_computed`.
///
/// # Errors
///
/// `workspace_not_found`/`file_not_found` (404), `invalid_request` (400) or `501` for an
/// unsupported validation type.
#[utoipa::path(
    post,
    path = "/api/validation/code",
    tag = "validation",
    params(TenantHeader),
    request_body = CodeValidationRequest,
    responses(
        (status = 200, description = "Code validation report (coding.code_validation/1)"),
        (status = 400, description = "Invalid path or body"),
        (status = 404, description = "Workspace or file not found"),
        (status = 501, description = "Validation type not computed by this service"),
    )
)]
pub async fn validation_code(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<CodeValidationRequest>, JsonRejection>,
) -> Result<Json<validation::CodeValidationReport>, AppError> {
    let req = parse_body(payload)?;
    validate_path(&req.file_path).map_err(|error| ws_error(&error))?;
    let python = req
        .file_path
        .rsplit_once('.')
        .is_some_and(|(_, extension)| snippet_binding::is_python_language(extension));
    let judges_tests = req
        .validation_type
        .split(',')
        .any(|name| name.trim() == "tests");
    let (tree, step_files) = if judges_tests && bdd::is_feature(&req.file_path) {
        load_for_feature(&state, &tenant, &req.id, &req.file_path).await?
    } else {
        // What the file imports decides which other files are read to judge its tests.
        let own_text = if judges_tests {
            let own = load_planned(&state, &tenant, &req.id, |_, _| {
                BTreeSet::from([req.file_path.clone()])
            })
            .await?;
            own.get(&req.file_path)
                .and_then(|file| std::str::from_utf8(&file.data).ok())
                .unwrap_or_default()
                .to_owned()
        } else {
            String::new()
        };
        let tree = load_planned(&state, &tenant, &req.id, |files, _| {
            let mut planned = workspace_view::paths_where(files, |path| {
                path == req.file_path
                    || (python && snippet_binding::may_read_for_python_imports(path))
            });
            if judges_tests {
                let sizes = files
                    .iter()
                    .map(|file| (file.path.as_str(), workspace_view::file_size(file)));
                planned.extend(test_quality::plan_helpers(&req.file_path, &own_text, sizes).paths);
            }
            planned
        })
        .await?;
        (tree, None)
    };
    if !tree.contains_key(&req.file_path) {
        return Err(AppError::coded(
            StatusCode::NOT_FOUND,
            "file_not_found",
            format!("{} is not in workspace {}", req.file_path, req.id),
        ));
    }
    // Parsing the support files can take a while on a large tree.
    let checked = tokio::task::spawn_blocking(move || {
        validation::validate_code_with(
            &tree,
            &req.id,
            &req.file_path,
            &req.validation_type,
            step_files.as_ref(),
        )
    })
    .await
    .map_err(|error| {
        AppError::Unavailable(format!("the validation stopped unexpectedly: {error}"))
    })?;
    match checked {
        Ok(report) => Ok(Json(report)),
        Err(validation::CodeValidationError::UnsupportedTypes(message)) => Err(AppError::coded(
            StatusCode::NOT_IMPLEMENTED,
            "validation_type_not_computed",
            message,
        )),
        Err(validation::CodeValidationError::BadRequest(message)) => {
            Err(AppError::BadRequest(message))
        }
        Err(validation::CodeValidationError::FileNotFound(message)) => Err(AppError::coded(
            StatusCode::NOT_FOUND,
            "file_not_found",
            message,
        )),
    }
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
    let scope = scope_from(
        req.path_prefix.as_deref(),
        &req.include,
        &req.exclude,
        &req.languages,
    );
    let tree = match &req.path {
        Some(path) => {
            let tree = load_planned(&state, &tenant, &req.id, |_, _| {
                BTreeSet::from([path.clone()])
            })
            .await?;
            require_file(&tree, &req.id, path)?;
            tree
        }
        None => load_scope(&state, &tenant, &req.id, &scope).await?,
    };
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
    let scope = scope_from(
        req.path_prefix.as_deref(),
        &req.include,
        &req.exclude,
        &req.languages,
    );
    let tree = load_scope(&state, &tenant, &req.id, &scope).await?;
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
    let scope = scope_from(
        req.path_prefix.as_deref(),
        &req.include,
        &req.exclude,
        &req.languages,
    );
    let tree = load_scope(&state, &tenant, &req.id, &scope).await?;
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
    let scope = scope_from(
        req.path_prefix.as_deref(),
        &req.include,
        &req.exclude,
        &req.languages,
    );
    let tree = load_scope(&state, &tenant, &req.id, &scope).await?;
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
    let scope = scope_from(
        req.path_prefix.as_deref(),
        &req.include,
        &req.exclude,
        &req.languages,
    );
    let tree = load_scope(&state, &tenant, &req.id, &scope).await?;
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
    let scope = scope_from(
        req.path_prefix.as_deref(),
        &req.include,
        &req.exclude,
        &req.languages,
    );
    let tree = load_scope(&state, &tenant, &req.id, &scope).await?;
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
    let scope = scope_from(
        req.path_prefix.as_deref(),
        &req.include,
        &req.exclude,
        &req.languages,
    );
    let tree = load_scope(&state, &tenant, &req.id, &scope).await?;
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
    let scope = scope_from(
        req.path_prefix.as_deref(),
        &req.include,
        &req.exclude,
        &req.languages,
    );
    let tree = load_scope(&state, &tenant, &req.id, &scope).await?;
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
    let scope = scope_from(
        req.path_prefix.as_deref(),
        &req.include,
        &req.exclude,
        &req.languages,
    );
    let tree = load_scope(&state, &tenant, &req.id, &scope).await?;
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
    let scope = scope_from(
        req.path_prefix.as_deref(),
        &req.include,
        &req.exclude,
        &req.languages,
    );
    let tree = load_scope(&state, &tenant, &req.id, &scope).await?;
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
        .routes(routes!(validation_file_reference))
        .routes(routes!(validation_function_reference))
        .routes(routes!(validation_class_reference))
        .routes(routes!(validation_function_consistency))
        .routes(routes!(validation_class_consistency))
        .routes(routes!(validation_module_consistency))
        .routes(routes!(validation_code))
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
