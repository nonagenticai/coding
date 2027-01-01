#![forbid(unsafe_code)]
//! Service library: router, `OpenAPI` document, configuration, database and the reusable
//! trusted-header tenant extractor. `main.rs` is a thin wrapper so integration tests can
//! build the exact router the binary serves.

pub mod action_catalog;
pub mod allowlist;
pub mod blob_cache;
pub mod cache_proxy;
pub mod cache_sts;
pub mod change_set;
pub mod ci_bridge;
pub mod ci_wait;
pub mod client;
pub mod closure_audit;
pub mod closure_snapshot;
pub mod config;
pub mod contracts;
pub mod db;
pub mod deliver;
pub mod dependency_cache;
pub mod dev_container;
pub mod dev_env;
pub mod dev_env_build;
pub mod domain;
pub mod error;
pub mod github;
pub mod github_app;
pub mod github_gateway;
mod github_refusal;
pub mod hunt;
pub mod intelligence;
pub mod intelligence_jobs;
pub mod job_tier;
pub mod limits;
pub mod log_text;
pub mod mcp;
pub mod node_memory;
pub mod parity;
pub mod parity_behaviour;
pub mod parity_schema;
pub mod project_store;
pub mod projects;
pub mod read;
mod ref_name;
pub mod repo_create;
pub mod routes;
pub mod runner;
pub mod sandbox;
pub mod sandbox_listener;
pub mod source_archive;
pub mod source_relay;
pub mod store;
pub mod submission;
pub mod symbols;
pub mod telemetry;
pub mod tenant;
pub mod tenant_github;
pub mod worker;
pub mod workspace;
pub mod workspace_archive;
pub mod workspace_git;
pub mod workspace_search;
pub mod workspace_store;
pub mod workspace_transfer;
pub mod workspace_view;

use axum::Router;
use axum::extract::FromRef;
use axum::routing::get;
use sqlx::PgPool;
use tower_http::trace::TraceLayer;
use utoipa::OpenApi;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

/// The package version (`Cargo.toml`).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The build stamp from `build.rs`: the 12-character commit sha the binary was built from, with
/// a `-dirty` suffix for an unclean checkout, or `unknown` when the build carried neither git
/// metadata nor an explicit stamp.
pub const BUILD_STAMP: &str = env!("CODING_BUILD_STAMP");

/// The one build identity the binary reports everywhere — `coding --version`, the `/health`
/// body and the MCP surface: `<version> build <stamp>`.
///
/// The version string carries the commit it was built from (`build.rs`). A developer machine
/// runs a COPY of one build, and nothing ties that copy to `origin/main`: a client from before
/// #17 failed a push open on a 500 the current client rides out, and both printed `0.1.0`.
/// Reporting the build makes a stale client identifiable from a log instead of from a mystery.
pub const BUILD_VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " build ",
    env!("CODING_BUILD_STAMP")
);

/// Shared state handed to every handler.
#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    /// `CODING_DEFAULT_TENANT`: used when a request carries no `X-Tenant-Id`. Set only for
    /// in-cluster callers that have no trusted edge in front of them (conveyor). Unset is
    /// fail-closed: a missing header is 401.
    pub default_tenant: Option<String>,
    /// `CODING_ADMITTED_TENANTS`: which resolved tenant ids the API admits. `Unrestricted` when
    /// the variable is unset; `DenyAll` when it is present but empty, unreadable or malformed.
    pub admitted_tenants: crate::tenant::AdmittedTenants,
    /// `CODING_SOURCE_REPOS`, resolved once at startup: the repositories a read job may read and
    /// a workspace may be imported from (`owner/name` or `owner/*`). The worker re-reads the same
    /// variable at claim time, so a read is refused at the earliest point that can answer without
    /// a Pod.
    pub source_repos: Vec<String>,
    /// `CODING_OUTPUT_REPOS`: the repositories a `github_op` delivery may write to.
    pub output_repos: Vec<String>,
    /// The GitHub App, when configured. Used by workspace git import (and later reads); `None`
    /// leaves upload/inline paths working and git import answered `workspace_git_not_configured`.
    pub github_app: Option<std::sync::Arc<crate::github_app::GitHubApp>>,
    /// `CODING_CREATE_ORGS`: organisations a `repo_create` job may create repositories in. Never
    /// implied by `CODING_OUTPUT_REPOS`.
    pub create_orgs: Vec<String>,
    /// `CODING_GITHUB_ADMIN_REPOS`: repositories merge and workflow control may touch. When empty,
    /// those elevated writes fall back to `output_repos`.
    pub github_admin_repos: Vec<String>,
    /// HTTP MCP transport configuration. `None` when `CODING_MCP_HTTP` is off: `/mcp` answers
    /// 404 for every method.
    pub mcp_http: Option<std::sync::Arc<crate::mcp::http::McpHttpConfig>>,
    /// `CODING_GITHUB_TENANT_KEY_ROOT`: root directory holding per-tenant GitHub App key
    /// files as `<root>/<tenant>/<relative path>`. A tenant `private_key_ref` may only name a
    /// file inside its own directory; `None` refuses every file-path tenant key reference.
    pub github_key_root: Option<std::path::PathBuf>,
}

/// A handler that needs only the database takes `State<PgPool>`. The routes for job Pods do, so the
/// listener in [`sandbox_listener`] can serve them without an [`AppState`].
impl FromRef<AppState> for PgPool {
    fn from_ref(state: &AppState) -> Self {
        state.pool.clone()
    }
}

/// Document-level `OpenAPI` metadata. `info` (title, version, description) comes from
/// Cargo.toml, so renaming the crate renames the spec.
#[derive(OpenApi)]
#[openapi(
    tags(
        (name = "health", description = "Liveness and readiness"),
        (name = "actions", description = "Machine-readable action catalog and typed request builder"),
        (name = "jobs", description = "Asynchronous work: create, poll, cancel, follow"),
        (name = "sources", description = "Upload a working tree a job can run against"),
        (name = "workspaces", description = "Editable working trees: read, search, apply, diff"),
        (name = "projects", description = "Groups of repositories with combined graph, statistics and architecture"),
        (name = "github", description = "Typed server-side GitHub gateway for issues, branches, commits, PRs, Actions and workflows"),
        (name = "dev-envs", description = "Dev-environment spec resolution and provenance")
    ),
    components(schemas(crate::contracts::report::Report))
)]
struct ApiDoc;

/// Every route is registered here, through `routes!`, so the served router and the
/// `OpenAPI` document cannot drift: a handler without `#[utoipa::path]` does not compile here.
fn api_router() -> OpenApiRouter<AppState> {
    OpenApiRouter::with_openapi(ApiDoc::openapi())
        .routes(routes!(routes::health::health))
        .routes(routes!(routes::health::api_health))
        .routes(routes!(routes::health::ready))
        .routes(routes!(routes::capabilities::capabilities))
        .routes(routes!(routes::sources::create_source))
        .routes(routes!(routes::sources::source_blob))
        .routes(routes!(routes::github::execute))
        .merge(jobs_router())
        .merge(job_files_router())
        .merge(job_artifacts_router())
        .merge(workspace_router())
        .merge(project_router())
        .merge(actions_router())
        .merge(routes::contracts::router())
        .merge(routes::git::router())
        .merge(routes::validation::router())
        .merge(routes::security::router())
        .merge(routes::testing::router())
        .merge(routes::sessions::router())
        .merge(routes::annotations::router())
        .merge(routes::webhooks::router())
        .merge(routes::dev_envs::router())
        .merge(routes::dev_containers::router())
        .merge(routes::packages::router())
        .merge(routes::github_config::router())
}

/// The action catalog and its typed request builder.
fn actions_router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(routes::actions::actions))
        .routes(routes!(routes::actions::build_action))
}

/// The job routes, wrapped with a larger body limit so a closure snapshot (up to
/// [`crate::closure_audit::MAX_SNAPSHOT_BYTES`]) can be submitted as job input.
fn jobs_router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(routes::jobs::create_job))
        .routes(routes!(routes::jobs::job_status))
        .routes(routes!(routes::jobs::get_job))
        .routes(routes!(routes::jobs::cancel_job))
        .routes(routes!(routes::jobs::job_events))
        .routes(routes!(routes::jobs::cancel_job_by_id))
        .routes(routes!(routes::jobs::job_events_by_id))
        .routes(routes!(routes::jobs::list_jobs))
        .layer(axum::extract::DefaultBodyLimit::max(
            crate::closure_audit::MAX_SNAPSHOT_BYTES + 2 * 1024 * 1024,
        ))
}

/// The complete report artifact routes, wrapped with a larger body limit for a runner's upload
/// (base64-inflated compressed cap plus envelope).
fn job_artifacts_router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(routes::artifacts::job_artifact_upload))
        .routes(routes!(routes::artifacts::job_artifact))
        .layer(axum::extract::DefaultBodyLimit::max(
            crate::domain::MAX_JOB_ARTIFACT_REQUEST_BYTES,
        ))
}

/// The largest changed-files request: the artifact cap plus its JSON envelope.
const MAX_JOB_FILES_REQUEST_BYTES: usize = domain::MAX_ARTIFACT_BYTES + 2 * 1024 * 1024;

/// The changed-file artifact routes, wrapped with a larger body limit for a runner's upload.
fn job_files_router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(routes::jobs::job_files))
        .routes(routes!(routes::jobs::job_files_upload))
        .layer(axum::extract::DefaultBodyLimit::max(
            MAX_JOB_FILES_REQUEST_BYTES,
        ))
}

/// The workspace routes, wrapped with a larger body limit: an `apply` batch of edits can carry
/// one 32 MiB file (base64-inflated) plus its envelope, so the shared workspace request cap is
/// used here (the other routes keep axum's 2 MiB default).
fn workspace_router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(routes::workspaces::create_workspace))
        .routes(routes!(routes::workspaces::workspace_status))
        .routes(routes!(routes::workspaces::workspace_tree))
        .routes(routes!(routes::workspaces::workspace_read))
        .routes(routes!(routes::workspaces::workspace_blob))
        .routes(routes!(routes::workspaces::workspace_archive))
        .routes(routes!(routes::workspaces::workspace_search))
        .routes(routes!(routes::workspaces::workspace_apply))
        .routes(routes!(routes::workspaces::workspace_import))
        .routes(routes!(routes::workspaces::workspace_diff))
        .routes(routes!(routes::workspaces::workspace_symbols))
        .routes(routes!(routes::workspaces::workspace_list))
        .routes(routes!(routes::workspaces::workspace_delete))
        .routes(routes!(routes::workspaces::workspace_restore))
        .routes(routes!(routes::workspaces::workspace_revisions))
        .routes(routes!(routes::workspaces::workspace_checkpoint))
        .routes(routes!(routes::workspaces::workspace_graph))
        .routes(routes!(routes::workspaces::workspace_architecture))
        .routes(routes!(routes::workspaces::workspace_diagrams))
        .routes(routes!(routes::workspaces::workspace_traceability))
        .routes(routes!(routes::workspaces::workspace_impact))
        .routes(routes!(routes::workspaces::workspace_redundancy))
        .layer(axum::extract::DefaultBodyLimit::max(
            limits::MAX_WORKSPACE_REQUEST_BYTES,
        ))
}

/// The project routes: static-path POSTs with the project id in the body.
fn project_router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(routes::projects::create_project))
        .routes(routes!(routes::projects::list_projects))
        .routes(routes!(routes::projects::get_project))
        .routes(routes!(routes::projects::delete_project))
        .routes(routes!(routes::projects::add_repo))
        .routes(routes!(routes::projects::remove_repo))
        .routes(routes!(routes::projects::project_graph))
        .routes(routes!(routes::projects::project_stats))
        .routes(routes!(routes::projects::project_architecture))
}

/// The `OpenAPI` document of this service (what `--print-openapi` writes). Needs no env and no DB.
#[must_use]
pub fn openapi() -> utoipa::openapi::OpenApi {
    let (_, spec) = api_router().split_for_parts();
    spec
}

/// The HTTP application the binary serves.
pub fn app(state: AppState) -> Router {
    let (router, _) = api_router().split_for_parts();
    router
        .route("/api/openapi.json", get(routes::openapi_json))
        .route("/docs/openapi.json", get(routes::openapi_json))
        .route(
            "/mcp",
            axum::routing::any(routes::mcp::mcp_endpoint).layer(
                axum::extract::DefaultBodyLimit::max(routes::mcp::MAX_BODY_BYTES),
            ),
        )
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}
