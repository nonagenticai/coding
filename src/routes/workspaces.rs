//! Workspace routes: a durable, editable working tree an agent can read, search, mutate and
//! diff without bash and without uploading a tarball per step.
//!
//! Every route is a static-path `POST` with the workspace id in the JSON body. Conveyor's
//! external action engine cannot template a path and sends no body on a GET, so this is the one
//! shape every caller can reach (the `/api/jobs/status` precedent). Each route is tenant-scoped:
//! another tenant's workspace answers `404 workspace_not_found`.

use std::collections::{BTreeMap, BTreeSet};

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use utoipa::ToSchema;

use crate::AppState;
use crate::error::AppError;
use crate::source_archive::{self, SkippedEntry};
use crate::store;
use crate::symbols::{self, Outline};
use crate::tenant::{TenantHeader, TenantId};
use crate::workspace::{
    self, DiffSummary, EditOp, OpOutcome, PathFilter, SearchQuery, Tree, TreeFile, WorkspaceError,
    is_binary, validate_path,
};
use crate::workspace_git;
use crate::workspace_git::import_check::{self, ImportCheck};
use crate::workspace_git::remote_heads;
use crate::workspace_search::{self, SearchBudget, SearchResponse};
use crate::workspace_store::{self, FileMeta, WorkspaceMeta, WorkspaceRevision};
use crate::workspace_view;

/// Default number of tree entries returned.
const DEFAULT_TREE_LIMIT: u32 = 1_000;
/// Largest tree page a request may ask for.
const MAX_TREE_LIMIT: u32 = 20_000;
/// Files per blob-fetch batch in diff and symbols.
const BATCH_FILES: usize = 64;

fn ws_error(error: &WorkspaceError) -> AppError {
    AppError::coded(error.status(), error.code(), error.to_string())
}

fn parse_body<T: serde::de::DeserializeOwned>(
    payload: Result<Json<T>, JsonRejection>,
) -> Result<T, AppError> {
    match payload {
        Ok(Json(body)) => Ok(body),
        Err(rejection) => Err(AppError::BadRequest(rejection.body_text())),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Idempotency
// ─────────────────────────────────────────────────────────────────────────────

/// The longest `Idempotency-Key` a mutating workspace route accepts.
const MAX_IDEMPOTENCY_KEY_BYTES: usize = 200;
/// How long a client should wait before it repeats a request that is still running.
const IN_FLIGHT_RETRY_SECONDS: u64 = 10;

fn idempotency_key(headers: &HeaderMap) -> Result<Option<String>, AppError> {
    let Some(raw) = headers.get("idempotency-key") else {
        return Ok(None);
    };
    let Ok(value) = raw.to_str() else {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "idempotency_key_invalid",
            "Idempotency-Key must be printable ASCII",
        ));
    };
    let value = value.trim();
    if value.is_empty()
        || value.len() > MAX_IDEMPOTENCY_KEY_BYTES
        || !value.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
    {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "idempotency_key_invalid",
            format!(
                "Idempotency-Key must be 1..={MAX_IDEMPOTENCY_KEY_BYTES} printable ASCII bytes \
                 without spaces"
            ),
        ));
    }
    Ok(Some(value.to_owned()))
}

fn request_hash(action: &str, value: &serde_json::Value) -> String {
    workspace::sha256_hex(format!("{action}\n{value}").as_bytes())
}

/// Aborts the claim's heartbeat when the task that owns it ends — including on unwind — so a
/// finished, failed or panicking run never leaves the heartbeat touching the claim forever.
struct BeatGuard(tokio::task::JoinHandle<()>);

impl Drop for BeatGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Run a mutating handler under its `Idempotency-Key`, when one is supplied: the first call runs
/// it and stores the response; a replay with the same key and request returns the stored
/// response and does not run again; the same key with a different request is 409.
///
/// The claim, the work and the settlement of the claim run in a detached task. Dropping the handler future (the
/// client disconnected) therefore neither cancels a transaction mid-commit nor releases a claim
/// whose work was committed: the task finishes the work, stores the answer under the key (or
/// releases the claim when the work failed), and the retry replays the stored answer instead of
/// running the work a second time.
async fn idempotent(
    state: &AppState,
    tenant: &TenantId,
    headers: &HeaderMap,
    action: &str,
    request: &serde_json::Value,
    ok_status: StatusCode,
    run: impl std::future::Future<Output = Result<serde_json::Value, AppError>> + Send + 'static,
) -> Result<Response, AppError> {
    let Some(key) = idempotency_key(headers)? else {
        let body = run.await?;
        return Ok((ok_status, Json(body)).into_response());
    };
    let pool = state.pool.clone();
    let tenant = tenant.as_str().to_owned();
    let action = action.to_owned();
    let hash = request_hash(&action, request);
    // The claim is taken inside the task as well: were it taken here, a client disconnecting
    // between its commit and the spawn would lose the work and leave the key in flight.
    let worker = tokio::spawn(async move {
        run_claimed(&pool, &tenant, &key, &action, &hash, ok_status, run).await
    });
    match worker.await {
        Ok(result) => result,
        Err(join_error) => Err(AppError::Unavailable(format!(
            "the keyed request task failed: {join_error}"
        ))),
    }
}

/// Claim the key, then run the work and settle the claim, or replay the stored answer.
async fn run_claimed(
    pool: &PgPool,
    tenant: &str,
    key: &str,
    action: &str,
    hash: &str,
    ok_status: StatusCode,
    run: impl std::future::Future<Output = Result<serde_json::Value, AppError>> + Send,
) -> Result<Response, AppError> {
    match workspace_store::idempotency_begin(pool, tenant, key, action, hash).await? {
        workspace_store::IdempotencyState::Replay { status, body } => {
            let status = u16::try_from(status)
                .ok()
                .and_then(|code| StatusCode::from_u16(code).ok())
                .unwrap_or(StatusCode::OK);
            Ok((status, Json(body)).into_response())
        }
        workspace_store::IdempotencyState::Conflict => Err(AppError::coded(
            StatusCode::CONFLICT,
            "idempotency_conflict",
            "this Idempotency-Key already names a different request".to_owned(),
        )),
        // The one conflict that passes by itself: the repeat gets the answer of the first request.
        workspace_store::IdempotencyState::InFlight => Err(AppError::coded_retryable(
            StatusCode::CONFLICT,
            "idempotency_in_flight",
            "the first request with this Idempotency-Key is still running: wait, then send the \
             same request with the same key again to get its answer",
        )
        .with_retry_after(IN_FLIGHT_RETRY_SECONDS)),
        workspace_store::IdempotencyState::Fresh => {
            // Keep the claim fresh while a long mutation is still running, so a live request is
            // never reclaimed as stale (only a crashed one stops touching and is reclaimed).
            let beat_pool = pool.clone();
            let beat_tenant = tenant.to_owned();
            let beat_key = key.to_owned();
            let beat_hash = hash.to_owned();
            let _beat = BeatGuard(tokio::spawn(async move {
                let mut ticker = tokio::time::interval(std::time::Duration::from_secs(30));
                ticker.tick().await;
                loop {
                    ticker.tick().await;
                    let _ = workspace_store::idempotency_touch(
                        &beat_pool,
                        &beat_tenant,
                        &beat_key,
                        &beat_hash,
                    )
                    .await;
                }
            }));
            match run.await {
                Ok(body) => {
                    let status = i32::from(ok_status.as_u16());
                    workspace_store::idempotency_finish(pool, tenant, key, hash, status, &body)
                        .await?;
                    Ok((ok_status, Json(body)).into_response())
                }
                Err(error) => {
                    let _ = workspace_store::idempotency_release(pool, tenant, key, hash).await;
                    Err(error)
                }
            }
        }
    }
}

/// Read an uploaded archive into a workspace tree, with the per-entry skipped report.
async fn upload_tree(
    state: &AppState,
    tenant: &TenantId,
    id: &str,
) -> Result<(Tree, Vec<SkippedEntry>), AppError> {
    let blob = store::source_archive_for_tenant(&state.pool, tenant.as_str(), id)
        .await?
        .ok_or_else(|| {
            AppError::coded(
                StatusCode::NOT_FOUND,
                "source_not_found",
                format!("source {id}"),
            )
        })?;
    let archive = source_archive::read_tree(&blob)
        .map_err(|error| AppError::BadRequest(format!("source archive is invalid: {error}")))?;
    let mut tree = Tree::new();
    for entry in archive.files {
        validate_path(&entry.path).map_err(|error| ws_error(&error))?;
        tree.insert(
            entry.path,
            TreeFile {
                data: entry.data,
                executable: entry.executable,
                symlink: entry.symlink,
            },
        );
    }
    Ok((tree, archive.skipped))
}

// ─────────────────────────────────────────────────────────────────────────────
// Create
// ─────────────────────────────────────────────────────────────────────────────

/// Where a new workspace's initial tree comes from.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum WorkspaceFrom {
    /// An empty tree.
    Empty,
    /// A tree uploaded earlier with `POST /api/sources`.
    Upload { id: String },
    /// A GitHub repository at a ref, imported through the App installation.
    Git {
        repo: String,
        #[serde(rename = "ref", default = "default_git_ref")]
        git_ref: String,
    },
}

fn default_git_ref() -> String {
    "main".to_owned()
}

#[derive(Debug, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateWorkspaceRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(rename = "from")]
    pub from: WorkspaceFrom,
    /// Mark the workspace's whole-tree root `""` read-only: every later mutation under it is
    /// refused with `path_protected`.
    #[serde(default)]
    pub read_only: bool,
}

/// Create a workspace from an empty tree, an uploaded archive, or an allowlisted GitHub repo.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid body, `source_repo_not_allowed` for a repo off
/// `CODING_SOURCE_REPOS`, `workspace_git_not_configured` when the App is absent, and
/// `workspace_too_large` for a tree over the caps. An `Idempotency-Key` header makes a retry
/// replay the stored response.
#[utoipa::path(
    post,
    path = "/api/workspaces",
    tag = "workspaces",
    params(TenantHeader),
    request_body = CreateWorkspaceRequest,
    responses(
        (status = 201, description = "Workspace created", body = WorkspaceCreated),
        (status = 400, description = "Invalid request"),
        (status = 404, description = "Upload source not found"),
        (status = 413, description = "Tree over the workspace caps"),
        (status = 503, description = "GitHub App not configured"),
    )
)]
pub async fn create_workspace(
    State(state): State<AppState>,
    tenant: TenantId,
    headers: HeaderMap,
    payload: Result<Json<CreateWorkspaceRequest>, JsonRejection>,
) -> Response {
    let result = async {
        let req = parse_body(payload)?;
        let request_value = request_value(&req)?;
        let run_state = state.clone();
        let run_tenant = tenant.clone();
        let run_key = idempotency_key(&headers)?;
        idempotent(
            &state,
            &tenant,
            &headers,
            "workspace.create",
            &request_value,
            StatusCode::CREATED,
            async move {
                let created =
                    create_workspace_inner(&run_state, &run_tenant, req, run_key.as_deref())
                        .await?;
                serde_json::to_value(created).map_err(|_| {
                    AppError::Unavailable("workspace metadata could not be serialised".to_owned())
                })
            },
        )
        .await
    }
    .await;
    match result {
        Ok(response) => response,
        Err(error) => error.into_response(),
    }
}

fn request_value<T: serde::Serialize>(req: &T) -> Result<serde_json::Value, AppError> {
    serde_json::to_value(req)
        .map_err(|error| AppError::BadRequest(format!("invalid request body: {error}")))
}

/// The channel depth between an import's path-mapping task and the workspace store: at most
/// two files are ever in flight between the tarball parser, the mapper and the store.
const IMPORT_STREAM_DEPTH: usize = 2;

/// The store-side stream of one workspace import and the task forwarding into it.
type StoreStream = (
    tokio::sync::mpsc::Receiver<Result<workspace_store::StreamItem, AppError>>,
    tokio::task::JoinHandle<()>,
);

/// Open an allowlisted GitHub read session for `tenant`, using the tenant's App installation and
/// allowlists when the deployment is tenant-scoped (and the legacy environment otherwise). A
/// refusal is audited; tenant-scoped refusals are typed 403s before any GitHub call.
async fn open_upstream_for_tenant(
    state: &AppState,
    tenant: &str,
    op: &str,
    repo: &str,
    git_ref: &str,
) -> Result<workspace_git::UpstreamRepo, AppError> {
    let legacy = crate::tenant_github::legacy_defaults_for_state(state);
    let resolved = crate::tenant_github::resolve(&state.pool, tenant, &legacy).await?;
    if let Err(error) = resolved.require_source_repo(repo) {
        let (outcome, code) = crate::tenant_github::classify_error(&error);
        crate::tenant_github::record_audit(&state.pool, tenant, op, repo, outcome, code).await;
        return Err(error);
    }
    match workspace_git::UpstreamRepo::open(
        resolved.app(),
        &resolved.allowlists.source_repos,
        repo,
        git_ref,
    )
    .await
    {
        Ok(upstream) => Ok(upstream),
        Err(error) => {
            let (outcome, code) = crate::tenant_github::classify_error(&error);
            crate::tenant_github::record_audit(&state.pool, tenant, op, repo, outcome, code).await;
            Err(error)
        }
    }
}

/// Record the access outcome of one GitHub operation for the tenant audit log.
async fn audit_git_outcome<T>(
    state: &AppState,
    tenant: &str,
    op: &str,
    repo: &str,
    result: Result<T, AppError>,
) -> Result<T, AppError> {
    match result {
        Ok(value) => {
            crate::tenant_github::record_audit(
                &state.pool,
                tenant,
                op,
                repo,
                crate::tenant_github::AuditOutcome::Allowed,
                None,
            )
            .await;
            Ok(value)
        }
        Err(error) => {
            let (outcome, code) = crate::tenant_github::classify_error(&error);
            crate::tenant_github::record_audit(&state.pool, tenant, op, repo, outcome, code).await;
            Err(error)
        }
    }
}

/// Resolve an allowlisted GitHub ref to its immutable commit sha.
async fn resolve_git_commit_for_tenant(
    state: &AppState,
    tenant: &str,
    op: &str,
    repo: &str,
    git_ref: &str,
) -> Result<workspace_git::UpstreamCommit, AppError> {
    let upstream = open_upstream_for_tenant(state, tenant, op, repo, git_ref).await?;
    let resolved = upstream.resolve(git_ref).await;
    audit_git_outcome(state, tenant, op, repo, resolved).await
}

/// Transform an uploaded archive tree into the store's stream items: apply the import's path
/// filter and destination prefix, validate each final path, and report the skipped entries in
/// their prefixed form. Path errors surface before the import transaction starts.
fn upload_stream(
    tree: Tree,
    source_skipped: Vec<SkippedEntry>,
    filter: &PathFilter,
    prefix: Option<&str>,
) -> Result<StoreStream, AppError> {
    let mut items: Vec<workspace_store::StreamItem> = Vec::new();
    let mut base_entries: Vec<String> = Vec::new();
    for (path, file) in tree {
        if !filter.matches(&path) {
            continue;
        }
        let target = match prefix {
            Some(prefix) => format!("{prefix}/{path}"),
            None => path.clone(),
        };
        validate_path(&target).map_err(|error| ws_error(&error))?;
        base_entries.push(path);
        items.push(workspace_store::StreamItem::File {
            path: target,
            data: file.data,
            executable: file.executable,
            symlink: file.symlink,
        });
    }
    let mut skipped_entries = Vec::new();
    for entry in source_skipped {
        if !filter.matches(&entry.path) {
            continue;
        }
        let path = entry.path.as_str();
        let target = match prefix {
            Some(prefix) => format!("{prefix}/{path}"),
            None => path.to_owned(),
        };
        validate_path(&target).map_err(|error| ws_error(&error))?;
        skipped_entries.push(SkippedEntry {
            path: target,
            reason: entry.reason,
            size: entry.size,
        });
    }
    skipped_entries.sort_by(|left, right| left.path.cmp(&right.path));
    items.push(workspace_store::StreamItem::Finished {
        skipped: skipped_entries,
        entries: base_entries,
    });
    let (sender, store_stream) = tokio::sync::mpsc::channel(IMPORT_STREAM_DEPTH);
    let task = tokio::spawn(async move {
        for item in items {
            if sender.send(Ok(item)).await.is_err() {
                break;
            }
        }
    });
    Ok((store_stream, task))
}

/// A new workspace, and what its source held that the workspace does not.
#[derive(Debug, Serialize, ToSchema)]
pub struct WorkspaceCreated {
    #[serde(flatten)]
    pub meta: WorkspaceMeta,
    /// Source entries that could not be imported, each with its path, reason and declared size.
    pub skipped: Vec<SkippedEntry>,
    /// Why a push or delivery from this workspace would be refused; absent when nothing blocks it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub import_check: Option<ImportCheck>,
}

/// Metadata of one workspace, and whether it can be published.
#[derive(Debug, Serialize, ToSchema)]
pub struct WorkspaceStatus {
    #[serde(flatten)]
    pub meta: WorkspaceMeta,
    /// Why a push or delivery from this workspace would be refused; absent when nothing blocks it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub import_check: Option<ImportCheck>,
}

async fn create_workspace_inner(
    state: &AppState,
    tenant: &TenantId,
    req: CreateWorkspaceRequest,
    idempotency_key: Option<&str>,
) -> Result<WorkspaceCreated, AppError> {
    if let Some(name) = &req.name
        && (name.trim().is_empty() || name.len() > 200)
    {
        return Err(AppError::BadRequest(
            "name must be 1..=200 characters after trimming".to_owned(),
        ));
    }
    match req.from {
        WorkspaceFrom::Empty => {
            let tree = Tree::new();
            let meta = workspace_store::create_with_read_only(
                &state.pool,
                tenant.as_str(),
                req.name.as_deref(),
                workspace_store::NewWorkspaceBase {
                    kind: "empty",
                    repo: None,
                    git_ref: None,
                    commit: None,
                },
                &tree,
                req.read_only,
            )
            .await?;
            Ok(WorkspaceCreated {
                meta,
                skipped: Vec::new(),
                import_check: None,
            })
        }
        WorkspaceFrom::Upload { id } => {
            let (tree, skipped) = upload_tree(state, tenant, &id).await?;
            let meta = workspace_store::create_with_read_only(
                &state.pool,
                tenant.as_str(),
                req.name.as_deref(),
                workspace_store::NewWorkspaceBase {
                    kind: "upload",
                    repo: None,
                    git_ref: None,
                    commit: None,
                },
                &tree,
                req.read_only,
            )
            .await?;
            Ok(WorkspaceCreated {
                meta,
                skipped,
                import_check: None,
            })
        }
        WorkspaceFrom::Git { repo, git_ref } => {
            let commit = resolve_git_commit_for_tenant(
                state,
                tenant.as_str(),
                "workspace_create",
                &repo,
                &git_ref,
            )
            .await?;
            let source = workspace_store::IngestSource {
                repo,
                git_ref,
                commit: commit.sha,
                read_only: req.read_only,
                prefix: String::new(),
                include: Vec::new(),
                exclude: Vec::new(),
                replace: false,
                expected_revision: None,
            };
            let accepted = workspace_store::accept_git_create(
                &state.pool,
                tenant.as_str(),
                req.name.as_deref(),
                &source,
                idempotency_key,
            )
            .await?;
            let meta =
                workspace_store::get(&state.pool, tenant.as_str(), &accepted.workspace_id).await?;
            if accepted.created {
                spawn_ingest(
                    state.clone(),
                    tenant.as_str().to_owned(),
                    accepted.ingest_id,
                );
            }
            Ok(WorkspaceCreated {
                meta,
                skipped: Vec::new(),
                import_check: None,
            })
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Async ingest worker
// ─────────────────────────────────────────────────────────────────────────────

/// Spawn one background ingest task and log any error it returns.
fn spawn_ingest(state: AppState, tenant: String, ingest_id: String) {
    tokio::spawn(async move {
        if let Err(error) = run_ingest(&state, &tenant, &ingest_id).await {
            tracing::warn!(error = %error, ingest = %ingest_id, "workspace ingest ended with an error");
        }
    });
}

/// Claim and run one ingest: stream the pinned commit into staging, finalize, and record a
/// failure on any error.
///
/// # Errors
///
/// `AppError::Database` when a query fails before the ingest can record its own failure.
pub async fn run_ingest(state: &AppState, tenant: &str, ingest_id: &str) -> Result<(), AppError> {
    let Some(ingest) = workspace_store::claim_ingest(&state.pool, tenant, ingest_id).await? else {
        return Ok(());
    };
    if ingest.attempts > workspace_store::MAX_INGEST_ATTEMPTS {
        let error = AppError::coded(
            StatusCode::BAD_GATEWAY,
            "workspace_ingest_failed",
            "the workspace ingest failed too many times and was abandoned",
        );
        workspace_store::fail_ingest(
            &state.pool,
            tenant,
            ingest_id,
            ingest.attempts,
            &ingest.kind,
            &ingest.workspace_id,
            &error,
        )
        .await?;
        return Ok(());
    }
    if let Err(error) = run_ingest_inner(state, tenant, &ingest).await {
        if error.code() == "workspace_ingest_stale" {
            tracing::warn!(error = %error, ingest = %ingest_id, "workspace ingest was superseded");
            return Ok(());
        }
        tracing::warn!(
            error = %error,
            ingest = %ingest_id,
            workspace = %ingest.workspace_id,
            "workspace ingest failed"
        );
        if let Err(fail_error) = workspace_store::fail_ingest(
            &state.pool,
            tenant,
            ingest_id,
            ingest.attempts,
            &ingest.kind,
            &ingest.workspace_id,
            &error,
        )
        .await
        {
            tracing::warn!(error = %fail_error, ingest = %ingest_id, "could not record the ingest failure");
        }
    }
    Ok(())
}

/// Stream one claimed ingest from its pinned commit into staging and finalize it.
#[allow(clippy::too_many_lines)] // reason: one streaming loop with bounded batches and finalize.
async fn run_ingest_inner(
    state: &AppState,
    tenant: &str,
    ingest: &workspace_store::IngestRow,
) -> Result<(), AppError> {
    let source: workspace_store::IngestSource =
        serde_json::from_str(&ingest.source).map_err(|error| {
            AppError::coded(
                StatusCode::BAD_REQUEST,
                "workspace_invalid",
                format!("the ingest source is invalid: {error}"),
            )
        })?;
    let op = if ingest.kind == "create" {
        "workspace_create"
    } else {
        "workspace_import"
    };
    if !workspace_store::renew_ingest_lease(&state.pool, tenant, &ingest.id, ingest.attempts)
        .await?
    {
        return Ok(());
    }
    let upstream =
        open_upstream_for_tenant(state, tenant, op, &source.repo, &source.git_ref).await?;
    let streamed = upstream.tree_stream(&source.commit).await;
    let tarball = audit_git_outcome(state, tenant, op, &source.repo, streamed).await?;
    let workspace_git::TarballStream {
        mut receiver,
        task: tarball_task,
        ..
    } = tarball;
    let filter = if ingest.kind == "import" {
        Some(
            PathFilter::for_explicit(&source.include, &source.exclude)
                .map_err(|error| ws_error(&error))?,
        )
    } else {
        None
    };
    let prefix = if ingest.kind == "import" && !source.prefix.is_empty() {
        Some(source.prefix.as_str())
    } else {
        None
    };
    let mut batch: Vec<workspace_store::IngestFile> = Vec::new();
    let mut batch_bytes: usize = 0;
    let mut total_files: usize = 0;
    let mut total_bytes: u64 = 0;
    let mut skipped: Vec<SkippedEntry> = Vec::new();
    let mut finished = false;
    let mut aborted = false;
    loop {
        let Some(item) = receiver.recv().await else {
            break;
        };
        match item? {
            workspace_git::TarballItem::File {
                path,
                data,
                executable,
                symlink,
            } => {
                if let Some(filter) = &filter
                    && !filter.matches(&path)
                {
                    continue;
                }
                let target = match prefix {
                    Some(prefix) => format!("{prefix}/{path}"),
                    None => path,
                };
                validate_path(&target).map_err(|error| ws_error(&error))?;
                let size = u64::try_from(data.len()).unwrap_or(u64::MAX);
                if size > crate::workspace::MAX_WORKSPACE_FILE_BYTES as u64 {
                    let error = WorkspaceError::TooLarge(format!(
                        "{target}: {size} bytes is over the {}-byte file cap",
                        crate::workspace::MAX_WORKSPACE_FILE_BYTES
                    ));
                    return Err(ws_error(&error));
                }
                total_files = total_files.saturating_add(1);
                total_bytes = total_bytes.saturating_add(size);
                if ingest.kind == "create" && total_files > crate::workspace::MAX_WORKSPACE_FILES {
                    let error = WorkspaceError::TooLarge(format!(
                        "the source carries {total_files} files, over the {}-file cap",
                        crate::workspace::MAX_WORKSPACE_FILES
                    ));
                    return Err(ws_error(&error));
                }
                if ingest.kind == "create" && total_bytes > crate::workspace::MAX_WORKSPACE_BYTES {
                    let error = WorkspaceError::TooLarge(format!(
                        "the source carries {total_bytes} bytes, over the {}-byte cap",
                        crate::workspace::MAX_WORKSPACE_BYTES
                    ));
                    return Err(ws_error(&error));
                }
                batch_bytes = batch_bytes.saturating_add(data.len());
                batch.push(workspace_store::IngestFile {
                    path: target,
                    data,
                    executable,
                    symlink,
                });
                if batch_bytes >= workspace_store::INGEST_BATCH_BYTES
                    || batch.len() >= workspace_store::INGEST_BATCH_FILES
                {
                    let active = workspace_store::stage_files(
                        &state.pool,
                        tenant,
                        &ingest.id,
                        ingest.attempts,
                        std::mem::take(&mut batch),
                    )
                    .await?;
                    batch_bytes = 0;
                    if !active {
                        aborted = true;
                        break;
                    }
                }
            }
            workspace_git::TarballItem::Finished { skipped: streamed } => {
                if let Some(filter) = &filter {
                    let mut mapped = Vec::with_capacity(streamed.len());
                    for entry in streamed {
                        if !filter.matches(&entry.path) {
                            continue;
                        }
                        let target = match prefix {
                            Some(prefix) => format!("{prefix}/{}", entry.path),
                            None => entry.path.clone(),
                        };
                        validate_path(&target).map_err(|error| ws_error(&error))?;
                        mapped.push(SkippedEntry {
                            path: target,
                            reason: entry.reason,
                            size: entry.size,
                        });
                    }
                    mapped.sort_by(|left, right| left.path.cmp(&right.path));
                    skipped = mapped;
                } else {
                    skipped = streamed;
                }
                finished = true;
                break;
            }
        }
    }
    drop(receiver);
    let _ = tarball_task.await;
    if aborted {
        return Ok(());
    }
    if !finished {
        return Err(AppError::coded(
            StatusCode::BAD_GATEWAY,
            "workspace_git_unavailable",
            "the source stream ended before the archive was complete",
        ));
    }
    if !batch.is_empty() {
        let active =
            workspace_store::stage_files(&state.pool, tenant, &ingest.id, ingest.attempts, batch)
                .await?;
        if !active {
            return Ok(());
        }
    }
    workspace_store::record_ingest_skipped(
        &state.pool,
        tenant,
        &ingest.id,
        ingest.attempts,
        &skipped,
    )
    .await?;
    if ingest.kind == "create" {
        workspace_store::finalize_create(
            &state.pool,
            tenant,
            &ingest.id,
            &ingest.workspace_id,
            ingest.attempts,
            &source,
        )
        .await?;
        // Best effort: record the remote heads seen and the import check. A ready workspace is
        // never failed because GitHub did not answer these follow-ups.
        match remote_heads::branches_of(&upstream, &source.git_ref, &source.commit).await {
            Ok(heads) => {
                for branch in &heads {
                    if let Err(error) = remote_heads::saw(
                        &state.pool,
                        tenant,
                        &ingest.workspace_id,
                        upstream.name(),
                        branch,
                        &source.commit,
                        &[],
                    )
                    .await
                    {
                        tracing::warn!(error = %error, workspace = %ingest.workspace_id, "recording the remote head failed");
                    }
                }
            }
            Err(error) => {
                tracing::warn!(error = %error, workspace = %ingest.workspace_id, "reading the remote heads failed");
            }
        }
        if let Err(error) =
            import_check::after_import(&state.pool, tenant, &ingest.workspace_id, &upstream).await
        {
            tracing::warn!(error = %error, workspace = %ingest.workspace_id, "the import check failed");
        }
    } else {
        // Record the remote head before finalize, as the synchronous import did; a GitHub
        // failure here fails the ingest and leaves the old tree ready.
        match remote_heads::branches_of(&upstream, &source.git_ref, &source.commit).await {
            Ok(heads) => {
                remote_heads::saw_import(
                    &state.pool,
                    tenant,
                    &ingest.workspace_id,
                    &upstream,
                    &heads,
                    &source.commit,
                )
                .await?;
            }
            Err(error) => {
                tracing::warn!(error = %error, workspace = %ingest.workspace_id, "reading the remote heads failed");
            }
        }
        workspace_store::finalize_import(
            &state.pool,
            tenant,
            &ingest.id,
            &ingest.workspace_id,
            ingest.attempts,
            &source,
        )
        .await?;
        if let Err(error) =
            import_check::after_import(&state.pool, tenant, &ingest.workspace_id, &upstream).await
        {
            tracing::warn!(error = %error, workspace = %ingest.workspace_id, "the import check failed");
        }
    }
    Ok(())
}

/// Run one recovery pass: re-drive due ingests and fail creating workspaces whose ingest row is
/// gone.
async fn recovery_pass(state: &AppState) {
    match workspace_store::fail_orphaned_creating_workspaces(&state.pool).await {
        Ok(0) => {}
        Ok(count) => tracing::warn!(count, "failed orphaned creating workspaces"),
        Err(error) => tracing::warn!(error = %error, "the ingest recovery sweep failed"),
    }
    match workspace_store::due_ingests(&state.pool).await {
        Ok(due) => {
            for ingest in due {
                spawn_ingest(state.clone(), ingest.tenant_id, ingest.id);
            }
        }
        Err(error) => tracing::warn!(error = %error, "the ingest recovery sweep failed"),
    }
}

/// Spawn the ingest recovery loop; the server's serve path calls this once at startup.
pub fn spawn_ingest_worker(state: AppState) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(30));
        loop {
            ticker.tick().await;
            recovery_pass(&state).await;
        }
    });
}

// ─────────────────────────────────────────────────────────────────────────────
// Status
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceIdRequest {
    pub id: String,
}

/// Read a workspace's metadata and revision.
///
/// # Errors
///
/// `workspace_not_found` for an unknown or foreign id.
#[utoipa::path(
    post,
    path = "/api/workspaces/status",
    tag = "workspaces",
    params(TenantHeader),
    request_body = WorkspaceIdRequest,
    responses(
        (status = 200, description = "Workspace metadata", body = WorkspaceStatus),
        (status = 404, description = "Workspace not found"),
    )
)]
pub async fn workspace_status(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<WorkspaceIdRequest>, JsonRejection>,
) -> Result<Json<WorkspaceStatus>, AppError> {
    let req = parse_body(payload)?;
    let meta = workspace_store::get(&state.pool, tenant.as_str(), &req.id).await?;
    let import_check = import_check::status(&state.pool, tenant.as_str(), &meta.id).await?;
    Ok(Json(WorkspaceStatus { meta, import_check }))
}

// ─────────────────────────────────────────────────────────────────────────────
// Tree
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TreeRequest {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    /// Return entries with a path strictly greater than this cursor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// Maximum entries to return; default 1000, at most 20000.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TreeEntry {
    pub path: String,
    pub bytes: i64,
    pub sha256: String,
    pub binary: bool,
    pub executable: bool,
    pub symlink: bool,
    /// Git-style mode string: `100644`, `100755` or `120000` for a symlink.
    pub mode: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TreeResponse {
    pub entries: Vec<TreeEntry>,
    /// True when more entries exist; pass the last returned path as `after` for the next page.
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

/// List a workspace's files, optionally filtered by path prefix and globs.
///
/// # Errors
///
/// `workspace_not_found`, `workspace_invalid` for a bad filter, or a database failure.
#[utoipa::path(
    post,
    path = "/api/workspaces/tree",
    tag = "workspaces",
    params(TenantHeader),
    request_body = TreeRequest,
    responses(
        (status = 200, description = "Tree entries", body = TreeResponse),
        (status = 404, description = "Workspace not found"),
    )
)]
pub async fn workspace_tree(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<TreeRequest>, JsonRejection>,
) -> Result<Json<TreeResponse>, AppError> {
    let req = parse_body(payload)?;
    let limit = req.limit.unwrap_or(DEFAULT_TREE_LIMIT);
    if limit == 0 || limit > MAX_TREE_LIMIT {
        return Err(AppError::BadRequest(format!(
            "limit must be 1..={MAX_TREE_LIMIT}"
        )));
    }
    workspace_store::ensure_ready(&state.pool, tenant.as_str(), &req.id).await?;
    let _ = workspace_store::get(&state.pool, tenant.as_str(), &req.id).await?;
    let filter = PathFilter::new(req.prefix.as_deref(), &req.include, &req.exclude)
        .map_err(|error| ws_error(&error))?;
    let mut metas = workspace_store::list_files(&state.pool, tenant.as_str(), &req.id).await?;
    // `after` compares bytes, so page in byte order: the database orders by its own collation,
    // and paging one order with the other's cursor drops entries.
    metas.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    let mut entries = Vec::new();
    let mut truncated = false;
    let mut last_path: Option<String> = None;
    for meta in metas {
        if let Some(after) = &req.after
            && meta.path <= *after
        {
            continue;
        }
        if !filter.matches(&meta.path) {
            continue;
        }
        if entries.len() >= usize::try_from(limit).unwrap_or(usize::MAX) {
            truncated = true;
            break;
        }
        last_path = Some(meta.path.clone());
        let executable = meta.executable();
        let symlink = meta.is_symlink();
        let mode = if symlink {
            "120000"
        } else if executable {
            "100755"
        } else {
            "100644"
        };
        entries.push(TreeEntry {
            path: meta.path,
            bytes: meta.size,
            sha256: meta.sha256,
            binary: meta.binary,
            executable,
            symlink,
            mode: mode.to_owned(),
        });
    }
    let next = if truncated { last_path } else { None };
    Ok(Json(TreeResponse {
        entries,
        truncated,
        next,
    }))
}

// ─────────────────────────────────────────────────────────────────────────────
// Read
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadRequest {
    pub id: String,
    /// One file to read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Several files to read in one response (at most 16); mutually exclusive with `path`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// First line to return, 1-based (single-file form only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_line: Option<u64>,
    /// Last line to return, 1-based inclusive (single-file form only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_line: Option<u64>,
    /// Read the file(s) as recorded at this revision; omitted reads the current tree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
}

#[allow(clippy::struct_excessive_bools)] // reason: the read payload carries independent file flags.
#[derive(Debug, Serialize, ToSchema)]
pub struct ReadFile {
    pub path: String,
    pub sha256: String,
    pub size: i64,
    pub binary: bool,
    pub executable: bool,
    /// True for a symlink entry; `text` then carries the link target text.
    pub symlink: bool,
    /// `utf-8` for text (including a symlink target) or `base64` for a binary file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encoding: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_line: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_line: Option<u64>,
    pub truncated: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ReadResponse {
    pub files: Vec<ReadFile>,
}

/// Read one or more files as UTF-8 text, optionally a line range or a recorded revision.
///
/// # Errors
///
/// `workspace_not_found`, `revision_not_found` or `file_not_found` (404), `workspace_invalid`
/// (400) for a negative revision, `invalid_request` for a bad range or an oversized batch
/// response.
#[utoipa::path(
    post,
    path = "/api/workspaces/read",
    tag = "workspaces",
    params(TenantHeader),
    request_body = ReadRequest,
    responses(
        (status = 200, description = "File contents", body = ReadResponse),
        (status = 400, description = "Invalid revision or line range"),
        (status = 404, description = "Workspace, revision or file not found"),
        (status = 413, description = "Batch response over the read cap"),
    )
)]
#[allow(clippy::too_many_lines)] // reason: one linear handler validates, loads, slices and caps a batch.
pub async fn workspace_read(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ReadRequest>, JsonRejection>,
) -> Result<Json<ReadResponse>, AppError> {
    let req = parse_body(payload)?;
    let has_path = req.path.is_some();
    let has_paths = !req.paths.is_empty();
    if has_path == has_paths {
        return Err(AppError::BadRequest(
            "send exactly one of path or paths".to_owned(),
        ));
    }
    if has_paths && (req.start_line.is_some() || req.end_line.is_some()) {
        return Err(AppError::BadRequest(
            "start_line/end_line apply to a single path, not to paths".to_owned(),
        ));
    }
    let wanted: Vec<String> = if let Some(path) = &req.path {
        vec![path.clone()]
    } else {
        if req.paths.len() > workspace::MAX_READ_BATCH_FILES {
            return Err(AppError::BadRequest(format!(
                "paths carries {} files, over the {}-file batch cap",
                req.paths.len(),
                workspace::MAX_READ_BATCH_FILES
            )));
        }
        req.paths.clone()
    };
    for path in &wanted {
        validate_path(path).map_err(|error| ws_error(&error))?;
    }
    validate_requested_revision(req.revision)?;
    workspace_store::ensure_ready(&state.pool, tenant.as_str(), &req.id).await?;
    let _ = workspace_store::get(&state.pool, tenant.as_str(), &req.id).await?;
    let all_meta =
        workspace_view::files_at(&state.pool, tenant.as_str(), &req.id, req.revision, &wanted)
            .await?;
    let by_path: BTreeMap<&str, &FileMeta> = all_meta
        .iter()
        .map(|meta| (meta.path.as_str(), meta))
        .collect();
    for path in &wanted {
        if !by_path.contains_key(path.as_str()) {
            return Err(AppError::coded(
                StatusCode::NOT_FOUND,
                "file_not_found",
                format!("{path} is not in workspace {}", req.id),
            ));
        }
    }
    let blobs = workspace_view::load_contents(&state.pool, tenant.as_str(), &all_meta).await?;
    // No pre-allocation from the request's count: the batch cap already bounds `wanted`, and a
    // capacity argument read straight from a request field is an allocation-size finding.
    let mut files = Vec::new();
    let mut total_bytes = 0usize;
    for path in &wanted {
        let meta = by_path[path.as_str()];
        let data = blobs
            .get(&meta.sha256)
            .ok_or_else(|| workspace_store::blob_missing(&req.id, Some(&meta.sha256), path))?;
        let symlink = meta.is_symlink();
        let binary = !symlink && (meta.binary || is_binary(data));
        let executable = meta.executable();
        let mut file = ReadFile {
            path: path.clone(),
            sha256: meta.sha256.clone(),
            size: meta.size,
            binary,
            executable,
            symlink,
            encoding: None,
            text: None,
            data: None,
            line_count: None,
            start_line: None,
            end_line: None,
            truncated: false,
        };
        if !binary && let Ok(text) = std::str::from_utf8(data) {
            file.encoding = Some("utf-8".to_owned());
            if req.path.is_some() {
                let (slice, start, end, truncated, line_count) = slice_lines(
                    text,
                    req.start_line.unwrap_or(1),
                    req.end_line,
                    workspace::MAX_READ_FILE_BYTES,
                )?;
                total_bytes += slice.len();
                file.text = Some(slice);
                file.line_count = Some(line_count);
                file.start_line = Some(start);
                file.end_line = Some(end);
                file.truncated = truncated;
            } else {
                // Batch form: the whole file, capped; the batch total is checked below.
                let (slice, start, end, truncated, line_count) =
                    slice_lines(text, 1, None, workspace::MAX_READ_FILE_BYTES)?;
                total_bytes += slice.len();
                file.text = Some(slice);
                file.line_count = Some(line_count);
                file.start_line = Some(start);
                file.end_line = Some(end);
                file.truncated = truncated;
            }
        } else if binary {
            let inline = data.len().min(workspace::MAX_READ_FILE_BYTES);
            let encoded = workspace::base64_encode(&data[..inline]);
            total_bytes += encoded.len();
            file.encoding = Some("base64".to_owned());
            file.data = Some(encoded);
            file.truncated = data.len() > inline;
        }
        files.push(file);
    }
    if total_bytes > workspace::MAX_READ_BATCH_BYTES {
        return Err(AppError::coded(
            StatusCode::PAYLOAD_TOO_LARGE,
            "read_batch_too_large",
            format!(
                "the batch would return {total_bytes} bytes of text, over the \
                 {}-byte cap; request fewer files or line ranges",
                workspace::MAX_READ_BATCH_BYTES
            ),
        ));
    }
    Ok(Json(ReadResponse { files }))
}

// ─────────────────────────────────────────────────────────────────────────────
// Blob chunks
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BlobRequest {
    pub id: String,
    pub path: String,
    /// Byte offset to start from; default 0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    /// Bytes to return; default 64 KiB, at most the 32 MiB file cap. `truncated` and
    /// `next_offset` say whether and where more follows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length: Option<u64>,
    /// Read the file as recorded at this revision; omitted reads the current tree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
}

/// Reject a negative requested revision with the same `workspace_invalid` code the restore and
/// checkpoint routes use.
fn validate_requested_revision(revision: Option<i64>) -> Result<(), AppError> {
    if matches!(revision, Some(value) if value < 0) {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "workspace_invalid",
            "revision must be >= 0".to_owned(),
        ));
    }
    Ok(())
}

#[derive(Debug, Serialize, ToSchema)]
pub struct BlobResponse {
    pub path: String,
    pub sha256: String,
    pub size: i64,
    pub offset: u64,
    /// Number of bytes carried in `data`.
    pub length: u64,
    pub encoding: String,
    pub data: String,
    /// True when more bytes follow; pass `next_offset` as the next `offset`.
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<u64>,
}

/// Read a byte range of one workspace file as base64, for binaries larger than the inline read
/// cap, optionally as recorded at a historical revision. Static-path `POST` with the id in the
/// body, like every workspace route.
///
/// # Errors
///
/// `workspace_not_found`, `revision_not_found` or `file_not_found` (404), `path_invalid` or
/// `workspace_invalid` (400) for an invalid path, revision, offset or length.
#[utoipa::path(
    post,
    path = "/api/workspaces/blob",
    tag = "workspaces",
    params(TenantHeader),
    request_body = BlobRequest,
    responses(
        (status = 200, description = "Base64 byte chunk", body = BlobResponse),
        (status = 400, description = "Invalid path, revision, offset or length"),
        (status = 404, description = "Workspace, revision or file not found"),
    )
)]
pub async fn workspace_blob(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<BlobRequest>, JsonRejection>,
) -> Result<Json<BlobResponse>, AppError> {
    let req = parse_body(payload)?;
    validate_path(&req.path).map_err(|error| ws_error(&error))?;
    let path = req.path.as_str();
    let offset = req.offset.unwrap_or(0);
    let length = req
        .length
        .unwrap_or(u64::try_from(workspace::DEFAULT_BLOB_BYTES).unwrap_or(u64::MAX));
    let max_length = u64::try_from(workspace::MAX_WORKSPACE_FILE_BYTES).unwrap_or(u64::MAX);
    if length == 0 || length > max_length {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "workspace_invalid",
            format!("length must be 1..={max_length}"),
        ));
    }
    validate_requested_revision(req.revision)?;
    workspace_store::ensure_ready(&state.pool, tenant.as_str(), &req.id).await?;
    let _ = workspace_store::get(&state.pool, tenant.as_str(), &req.id).await?;
    let metas = workspace_view::files_at(
        &state.pool,
        tenant.as_str(),
        &req.id,
        req.revision,
        std::slice::from_ref(&req.path),
    )
    .await?;
    let meta = metas.into_iter().next().ok_or_else(|| {
        AppError::coded(
            StatusCode::NOT_FOUND,
            "file_not_found",
            format!("{path} is not in workspace {}", req.id),
        )
    })?;
    let blobs = workspace_view::load_contents(&state.pool, tenant.as_str(), [&meta]).await?;
    let data = blobs
        .get(&meta.sha256)
        .ok_or_else(|| workspace_store::blob_missing(&req.id, Some(&meta.sha256), path))?;
    let size = u64::try_from(data.len()).unwrap_or(u64::MAX);
    if offset > size {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "workspace_invalid",
            format!("offset {offset} is past the {size}-byte size of {path}"),
        ));
    }
    let start = usize::try_from(offset).unwrap_or(usize::MAX);
    let want = usize::try_from(length).unwrap_or(usize::MAX);
    let end = start.saturating_add(want).min(data.len());
    let slice = &data[start..end];
    let returned = u64::try_from(slice.len()).unwrap_or(u64::MAX);
    let truncated = end < data.len();
    let next_offset = truncated.then_some(u64::try_from(end).unwrap_or(u64::MAX));
    Ok(Json(BlobResponse {
        path: req.path,
        sha256: meta.sha256,
        size: i64::try_from(data.len()).unwrap_or(i64::MAX),
        offset,
        length: returned,
        encoding: "base64".to_owned(),
        data: workspace::base64_encode(slice),
        truncated,
        next_offset,
    }))
}

// ─────────────────────────────────────────────────────────────────────────────
// Archive
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ArchiveRequest {
    pub id: String,
    /// Archive the files as recorded at this revision; omitted archives the current revision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
}

/// Download a workspace's working tree, or one recorded revision, as a streaming reproducible
/// gzip tar. Static-path `POST` with the id in the body, like every workspace route; the
/// response is `application/gzip` with `x-workspace-revision` and `x-workspace-files` headers.
///
/// # Errors
///
/// `workspace_not_found` (404) for a missing or foreign workspace, `revision_not_found` (404)
/// for an unknown revision, `workspace_not_ready` (409) while the workspace is creating or
/// failed, `workspace_blob_missing` (409) when a referenced blob is absent,
/// `workspace_too_large` (413) over the shared archive caps, `workspace_invalid` (400) for a
/// negative revision, and `AppError::BadRequest` for a malformed body.
#[utoipa::path(
    post,
    path = "/api/workspaces/archive",
    tag = "workspaces",
    params(TenantHeader),
    request_body = ArchiveRequest,
    responses(
        (status = 200, description = "Streaming gzip tar of the workspace tree", content_type = "application/gzip"),
        (status = 400, description = "Invalid body or revision"),
        (status = 404, description = "Workspace or revision not found"),
        (status = 409, description = "Workspace not ready or a blob is missing"),
        (status = 413, description = "Tree over the workspace archive caps"),
    )
)]
pub async fn workspace_archive(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ArchiveRequest>, JsonRejection>,
) -> Result<Response, AppError> {
    let req = parse_body(payload)?;
    validate_requested_revision(req.revision)?;
    let pinned = crate::workspace_transfer::Transfer::default()
        .open(&state.pool, tenant.as_str(), &req.id, req.revision)
        .await?;
    crate::workspace_archive::check_limits(&pinned.files)?;
    let shas: BTreeSet<String> = pinned
        .files
        .iter()
        .map(|file| file.sha256.clone())
        .collect();
    if let Some(sha) = workspace_store::missing_blob(&state.pool, tenant.as_str(), &shas).await? {
        let path = pinned
            .files
            .iter()
            .find(|file| file.sha256 == sha)
            .map_or("", |file| file.path.as_str());
        return Err(workspace_store::blob_missing(&req.id, Some(&sha), path));
    }
    let revision = pinned.revision;
    let files = pinned.files.len();
    let rx = crate::workspace_archive::start(req.id.clone(), pinned);
    let mut response = Response::new(crate::workspace_archive::archive_body(rx));
    *response.status_mut() = StatusCode::OK;
    let headers = response.headers_mut();
    headers.insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/gzip"),
    );
    let filename = format!("attachment; filename=\"workspace-{}.tar.gz\"", req.id);
    headers.insert(
        axum::http::header::CONTENT_DISPOSITION,
        axum::http::HeaderValue::from_str(&filename).map_err(|_| {
            AppError::Unavailable("could not build the archive response".to_owned())
        })?,
    );
    headers.insert(
        axum::http::HeaderName::from_static("x-workspace-revision"),
        axum::http::HeaderValue::from_str(&revision.to_string()).map_err(|_| {
            AppError::Unavailable("could not build the archive response".to_owned())
        })?,
    );
    headers.insert(
        axum::http::HeaderName::from_static("x-workspace-files"),
        axum::http::HeaderValue::from_str(&files.to_string()).map_err(|_| {
            AppError::Unavailable("could not build the archive response".to_owned())
        })?,
    );
    Ok(response)
}

/// Slice `text` to 1-based inclusive lines, bounded to `max_bytes`.
///
/// Returns `(text, actual_start_line, actual_end_line, truncated, total_line_count)`.
fn slice_lines(
    text: &str,
    start_line: u64,
    end_line: Option<u64>,
    max_bytes: usize,
) -> Result<(String, u64, u64, bool, u64), AppError> {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let line_count = u64::try_from(lines.len()).unwrap_or(u64::MAX);
    if lines.is_empty() {
        if start_line > 1 || end_line.is_some() {
            return Err(AppError::BadRequest(
                "the file is empty; start_line must be 1 and end_line omitted".to_owned(),
            ));
        }
        return Ok((String::new(), 0, 0, false, 0));
    }
    let start = start_line.max(1);
    let end = end_line.unwrap_or(line_count);
    if start > line_count || end < start || end > line_count {
        return Err(AppError::BadRequest(format!(
            "line range {start}..={end} is outside the file's {line_count} lines"
        )));
    }
    let mut out = String::new();
    let mut last = start;
    let mut truncated = false;
    for number in start..=end {
        let line = lines[usize::try_from(number - 1).unwrap_or(0)];
        if out.len() + line.len() > max_bytes {
            if out.is_empty() {
                let mut cut = max_bytes.min(line.len());
                while cut > 0 && !line.is_char_boundary(cut) {
                    cut -= 1;
                }
                out.push_str(&line[..cut]);
                last = number;
            } else {
                last = number - 1;
            }
            truncated = true;
            break;
        }
        out.push_str(line);
        last = number;
    }
    Ok((out, start, last, truncated, line_count))
}

// ─────────────────────────────────────────────────────────────────────────────
// Search
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchRequest {
    pub id: String,
    /// Literal text to find, or a regular expression when `regex` is true.
    pub pattern: String,
    #[serde(default)]
    pub regex: bool,
    /// Default true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_sensitive: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    /// Lines before and after each hit (0..=20). Above 5, `max_results` must be low enough that
    /// hits and context stay within 5500 lines.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_lines: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_results: Option<usize>,
    /// `next_cursor` of an incomplete response: continue that search, with the same query, on
    /// the revision it started on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

impl SearchRequest {
    fn query(&self) -> SearchQuery {
        SearchQuery {
            pattern: self.pattern.clone(),
            regex: self.regex,
            case_sensitive: self.case_sensitive,
            path_prefix: self.path_prefix.clone(),
            include: self.include.clone(),
            exclude: self.exclude.clone(),
            context_lines: self.context_lines,
            max_results: self.max_results,
        }
    }
}

/// Search all of a workspace's text files for a literal or regular expression.
///
/// A response covers every file unless `complete` is false. Then `incomplete_reason` says which
/// limit stopped it, `files_remaining` how many files were not finished, and `next_cursor`
/// continues from exactly there; a narrower `path_prefix` or `include` also helps.
///
/// # Errors
///
/// `workspace_not_found`, `workspace_invalid` for an invalid pattern, glob or cursor,
/// `revision_not_found` when the cursor's revision is gone, or a database failure.
#[utoipa::path(
    post,
    path = "/api/workspaces/search",
    tag = "workspaces",
    params(TenantHeader),
    request_body = SearchRequest,
    responses(
        (status = 200, description = "Search hits", body = SearchResponse),
        (status = 400, description = "Invalid pattern, glob or cursor"),
        (status = 404, description = "Workspace not found"),
    )
)]
pub async fn workspace_search(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<SearchRequest>, JsonRejection>,
) -> Result<Json<SearchResponse>, AppError> {
    let req = parse_body(payload)?;
    workspace_store::ensure_ready(&state.pool, tenant.as_str(), &req.id).await?;
    let page = workspace_search::search(
        &state.pool,
        tenant.as_str(),
        &req.id,
        &req.query(),
        req.cursor.as_deref(),
        SearchBudget::default(),
    )
    .await?;
    Ok(Json(page))
}

// ─────────────────────────────────────────────────────────────────────────────
// Apply
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ApplyRequest {
    pub id: String,
    /// When supplied, the apply only succeeds if the workspace is still at this revision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<i64>,
    /// The edit operations. Leave it out when `job` is set.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ops: Vec<EditOp>,
    /// Apply the stored changed files and deletions of this succeeded job instead of `ops`, all or
    /// none. Needs `expected_revision`, which must be the revision the job ran on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ApplyResponse {
    pub id: String,
    pub revision: i64,
    pub results: Vec<OpOutcome>,
}

/// Apply a batch of edit operations atomically and advance the revision.
///
/// # Errors
///
/// `workspace_not_found`, `revision_conflict` (409), `edit_conflict` (409), `patch_invalid`
/// (409), `path_invalid` / `workspace_invalid` (400), `workspace_too_large` (413).
#[utoipa::path(
    post,
    path = "/api/workspaces/apply",
    tag = "workspaces",
    params(TenantHeader),
    request_body = ApplyRequest,
    responses(
        (status = 200, description = "Operations applied", body = ApplyResponse),
        (status = 404, description = "Workspace not found"),
        (status = 409, description = "Revision conflict, edit conflict or patch mismatch"),
        (status = 413, description = "Workspace would exceed its caps"),
    )
)]
pub async fn workspace_apply(
    State(state): State<AppState>,
    tenant: TenantId,
    headers: HeaderMap,
    payload: Result<Json<ApplyRequest>, JsonRejection>,
) -> Result<Response, AppError> {
    let req = parse_body(payload)?;
    workspace_store::ensure_ready(&state.pool, tenant.as_str(), &req.id).await?;
    let value = request_value(&req)?;
    let run_state = state.clone();
    let run_tenant = tenant.clone();
    idempotent(
        &state,
        &tenant,
        &headers,
        "workspace.apply",
        &value,
        StatusCode::OK,
        async move {
            let (revision, results) = match (&req.job, req.expected_revision) {
                (None, expected) => {
                    workspace_store::apply(
                        &run_state.pool,
                        run_tenant.as_str(),
                        &req.id,
                        expected,
                        &req.ops,
                    )
                    .await?
                }
                (Some(job), Some(expected)) if req.ops.is_empty() => {
                    workspace_store::apply_job_files(
                        &run_state.pool,
                        run_tenant.as_str(),
                        &req.id,
                        expected,
                        job,
                    )
                    .await?
                }
                (Some(_), _) => {
                    return Err(AppError::BadRequest(
                        "job needs expected_revision and excludes ops".to_owned(),
                    ));
                }
            };
            serde_json::to_value(ApplyResponse {
                id: req.id,
                revision,
                results,
            })
            .map_err(|_| AppError::Unavailable("apply response could not be serialised".to_owned()))
        },
    )
    .await
}

// ─────────────────────────────────────────────────────────────────────────────
// Import
// ─────────────────────────────────────────────────────────────────────────────

/// Where an imported tree comes from.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ImportSource {
    /// A tree uploaded earlier with `POST /api/sources`.
    Upload { id: String },
    /// A GitHub repository at a ref, imported through the App installation.
    Git {
        repo: String,
        #[serde(rename = "ref", default = "default_git_ref")]
        git_ref: String,
    },
}

#[derive(Debug, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ImportWorkspaceRequest {
    pub id: String,
    #[serde(rename = "from")]
    pub from: ImportSource,
    /// Destination directory for the imported files (e.g. `sources/billing`); omitted = root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    /// Import only source paths matching these globs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    /// Skip source paths matching these globs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    /// Overwrite existing files at colliding paths instead of skipping them.
    #[serde(default)]
    pub replace: bool,
    /// When supplied, the import only succeeds if the workspace is still at this revision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<i64>,
    /// Mark the imported root read-only: every later mutation or import under it is refused with
    /// `path_protected`.
    #[serde(default)]
    pub read_only: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ImportResponse {
    pub id: String,
    pub revision: i64,
    pub imported: usize,
    pub replaced: usize,
    /// Existing workspace paths left untouched because `replace` was unset.
    pub existing_skipped: usize,
    /// Source entries that could not be imported (over the per-file cap, unsupported type, or
    /// an escaping symlink), each with its path, reason and declared size.
    pub skipped: Vec<SkippedEntry>,
    /// Why a push or delivery from this workspace would be refused; absent when nothing blocks it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub import_check: Option<ImportCheck>,
    pub files: i64,
    pub bytes: i64,
    /// `creating` for an accepted async git import; absent for a synchronous import.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
}

/// Import a source tree (upload or allowlisted GitHub repo) into an existing workspace, under an
/// optional destination prefix. Existing paths are skipped unless `replace` is set. An
/// `Idempotency-Key` header makes a retry replay the stored response.
///
/// # Errors
///
/// `workspace_not_found` (404), `revision_conflict` (409), `source_not_found` (404),
/// `source_repo_not_allowed` (400), `workspace_git_not_configured` (503), `path_invalid` (400),
/// `workspace_too_large` (413).
#[utoipa::path(
    post,
    path = "/api/workspaces/import",
    tag = "workspaces",
    params(TenantHeader),
    request_body = ImportWorkspaceRequest,
    responses(
        (status = 200, description = "Tree imported", body = ImportResponse),
        (status = 400, description = "Invalid request or malformed filter"),
        (status = 404, description = "Workspace or upload source not found"),
        (status = 409, description = "Revision conflict or idempotency conflict"),
        (status = 413, description = "Workspace would exceed its caps"),
        (status = 503, description = "GitHub App not configured"),
    )
)]
// reason: one idempotent import body covers upload/git, protection, filters and skipped entries.
#[allow(clippy::too_many_lines)]
pub async fn workspace_import(
    State(state): State<AppState>,
    tenant: TenantId,
    headers: HeaderMap,
    payload: Result<Json<ImportWorkspaceRequest>, JsonRejection>,
) -> Result<Response, AppError> {
    let req = parse_body(payload)?;
    let value = request_value(&req)?;
    let run_state = state.clone();
    let run_tenant = tenant.clone();
    let run_key = idempotency_key(&headers)?;
    idempotent(
        &state,
        &tenant,
        &headers,
        "workspace.import",
        &value,
        StatusCode::OK,
        async move {
            let filter = PathFilter::for_explicit(&req.include, &req.exclude)
                .map_err(|error| ws_error(&error))?;
            let prefix = match req.prefix.as_deref() {
                Some(prefix) if !prefix.trim_matches('/').is_empty() => {
                    let trimmed = prefix.trim_end_matches('/');
                    validate_path(trimmed).map_err(|error| ws_error(&error))?;
                    Some(trimmed.to_owned())
                }
                _ => None,
            };
            let base_root = prefix.clone().unwrap_or_default();
            let tenant_id = run_tenant.as_str();
            match &req.from {
                ImportSource::Upload { id } => {
                    let (tree, skipped) = upload_tree(&run_state, &run_tenant, id).await?;
                    workspace_store::ensure_ready(&run_state.pool, tenant_id, &req.id).await?;
                    let (stream, forward) =
                        upload_stream(tree, skipped, &filter, prefix.as_deref())?;
                    let root_meta = workspace_store::ImportRoot {
                        root: &base_root,
                        origin_kind: "upload",
                        repo: None,
                        git_ref: None,
                        commit: None,
                        read_only: req.read_only,
                    };
                    let result = workspace_store::import_from_stream(
                        &run_state.pool,
                        tenant_id,
                        &req.id,
                        req.expected_revision,
                        req.replace,
                        None,
                        Some(&root_meta),
                        stream,
                    )
                    .await;
                    let _ = forward.await;
                    let (outcome, skipped_entries) = result?;
                    serde_json::to_value(ImportResponse {
                        id: req.id.clone(),
                        revision: outcome.revision,
                        imported: outcome.imported,
                        replaced: outcome.replaced,
                        existing_skipped: outcome.existing_skipped,
                        skipped: skipped_entries,
                        import_check: None,
                        files: outcome.files,
                        bytes: outcome.bytes,
                        state: None,
                    })
                    .map_err(|_| {
                        AppError::Unavailable("import response could not be serialised".to_owned())
                    })
                }
                ImportSource::Git { repo, git_ref } => {
                    let commit = resolve_git_commit_for_tenant(
                        &run_state,
                        tenant_id,
                        "workspace_import",
                        repo,
                        git_ref,
                    )
                    .await?;
                    let source = workspace_store::IngestSource {
                        repo: repo.clone(),
                        git_ref: git_ref.clone(),
                        commit: commit.sha,
                        read_only: req.read_only,
                        prefix: base_root,
                        include: req.include.clone(),
                        exclude: req.exclude.clone(),
                        replace: req.replace,
                        expected_revision: req.expected_revision,
                    };
                    let accepted = workspace_store::accept_git_import(
                        &run_state.pool,
                        tenant_id,
                        &req.id,
                        &source,
                        run_key.as_deref(),
                    )
                    .await?;
                    let response = serde_json::to_value(ImportResponse {
                        id: req.id.clone(),
                        revision: accepted.revision,
                        imported: 0,
                        replaced: 0,
                        existing_skipped: 0,
                        skipped: Vec::new(),
                        import_check: None,
                        files: accepted.files,
                        bytes: accepted.bytes,
                        state: Some(accepted.state.clone()),
                    })
                    .map_err(|_| {
                        AppError::Unavailable("import response could not be serialised".to_owned())
                    })?;
                    if accepted.created {
                        spawn_ingest(run_state.clone(), tenant_id.to_owned(), accepted.ingest_id);
                    }
                    Ok(response)
                }
            }
        },
    )
    .await
}

// ─────────────────────────────────────────────────────────────────────────────
// List / delete / restore
// ─────────────────────────────────────────────────────────────────────────────

/// Default number of workspaces one list page returns.
const DEFAULT_LIST_LIMIT: u32 = 50;
/// Largest workspaces list page.
const MAX_LIST_LIMIT: u32 = 200;

#[derive(Debug, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ListWorkspacesRequest {
    /// Maximum workspaces to return; default 50, at most 200.
    #[serde(default)]
    pub limit: Option<u32>,
    /// Return workspaces with an id greater than this cursor (the previous page's `next`).
    #[serde(default)]
    pub after: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct WorkspaceListPage {
    pub workspaces: Vec<WorkspaceMeta>,
    /// Pass as `after` for the next page; absent when this is the last page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

/// List the tenant's workspaces in id order.
///
/// # Errors
///
/// `workspace_invalid` for a bad limit or cursor.
#[utoipa::path(
    post,
    path = "/api/workspaces/list",
    tag = "workspaces",
    params(TenantHeader),
    request_body = ListWorkspacesRequest,
    responses((status = 200, description = "Workspace page", body = WorkspaceListPage))
)]
pub async fn workspace_list(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ListWorkspacesRequest>, JsonRejection>,
) -> Result<Json<WorkspaceListPage>, AppError> {
    let req = parse_body(payload)?;
    let limit = req.limit.unwrap_or(DEFAULT_LIST_LIMIT);
    if limit == 0 || limit > MAX_LIST_LIMIT {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "workspace_invalid",
            format!("limit must be 1..={MAX_LIST_LIMIT}"),
        ));
    }
    let (workspaces, has_more) =
        workspace_store::list(&state.pool, tenant.as_str(), limit, req.after.as_deref()).await?;
    let next = if has_more {
        workspaces.last().map(|meta| meta.id.clone())
    } else {
        None
    };
    Ok(Json(WorkspaceListPage { workspaces, next }))
}

#[derive(Debug, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DeleteWorkspaceRequest {
    pub id: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DeleteWorkspaceResponse {
    pub id: String,
    pub deleted: bool,
}

/// Delete a workspace and blobs no other workspace references.
///
/// # Errors
///
/// `workspace_not_found` for an unknown or foreign id; `workspace_invalid` for a malformed id.
#[utoipa::path(
    post,
    path = "/api/workspaces/delete",
    tag = "workspaces",
    params(TenantHeader),
    request_body = DeleteWorkspaceRequest,
    responses(
        (status = 200, description = "Workspace deleted", body = DeleteWorkspaceResponse),
        (status = 404, description = "Workspace not found"),
    )
)]
pub async fn workspace_delete(
    State(state): State<AppState>,
    tenant: TenantId,
    headers: HeaderMap,
    payload: Result<Json<DeleteWorkspaceRequest>, JsonRejection>,
) -> Response {
    let result = async {
        let req = parse_body(payload)?;
        let value = request_value(&req)?;
        let run_state = state.clone();
        let run_tenant = tenant.clone();
        idempotent(
            &state,
            &tenant,
            &headers,
            "workspace.delete",
            &value,
            StatusCode::OK,
            async move {
                crate::dev_container::runtime::teardown_for_workspace(
                    &run_state,
                    run_tenant.as_str(),
                    &req.id,
                    "workspace_deleted",
                )
                .await;
                if workspace_store::delete(&run_state.pool, run_tenant.as_str(), &req.id).await? {
                    serde_json::to_value(DeleteWorkspaceResponse {
                        id: req.id,
                        deleted: true,
                    })
                    .map_err(|_| AppError::Unavailable("response could not be serialised".into()))
                } else {
                    Err(AppError::coded(
                        StatusCode::NOT_FOUND,
                        "workspace_not_found",
                        format!("workspace {}", req.id),
                    ))
                }
            },
        )
        .await
    }
    .await;
    match result {
        Ok(response) => response,
        Err(error) => error.into_response(),
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RestoreWorkspaceResponse {
    pub id: String,
    pub revision: i64,
    pub restored: usize,
    pub deleted: usize,
    /// False when the tree already matched the target (no-op: the revision did not move).
    pub changed: bool,
}

#[derive(Debug, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RestoreWorkspaceRequest {
    pub id: String,
    /// Exact paths to restore from the target snapshot; omitted or empty restores the whole tree.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// Refuse a stale base with `revision_conflict`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<i64>,
    /// Revision to restore to; omitted restores the immutable creation/base snapshot (revision 0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
}

/// Restore a workspace (all paths or the listed ones) to a recorded revision, or to its creation
/// snapshot when `revision` is omitted.
///
/// # Errors
///
/// `workspace_not_found` (404), `revision_not_found` (404), `revision_conflict` (409),
/// `path_invalid` (400).
#[utoipa::path(
    post,
    path = "/api/workspaces/restore",
    tag = "workspaces",
    params(TenantHeader),
    request_body = RestoreWorkspaceRequest,
    responses(
        (status = 200, description = "Workspace restored", body = RestoreWorkspaceResponse),
        (status = 400, description = "Invalid request or path"),
        (status = 404, description = "Workspace or revision not found"),
        (status = 409, description = "Revision conflict"),
    )
)]
pub async fn workspace_restore(
    State(state): State<AppState>,
    tenant: TenantId,
    headers: HeaderMap,
    payload: Result<Json<RestoreWorkspaceRequest>, JsonRejection>,
) -> Response {
    let result = async {
        let req = parse_body(payload)?;
        let value = request_value(&req)?;
        let run_state = state.clone();
        let run_tenant = tenant.clone();
        idempotent(
            &state,
            &tenant,
            &headers,
            "workspace.restore",
            &value,
            StatusCode::OK,
            async move {
                workspace_store::ensure_ready(&run_state.pool, run_tenant.as_str(), &req.id)
                    .await?;
                let paths = if req.paths.is_empty() {
                    None
                } else {
                    Some(req.paths.as_slice())
                };
                let outcome = workspace_store::restore(
                    &run_state.pool,
                    run_tenant.as_str(),
                    &req.id,
                    req.expected_revision,
                    req.revision,
                    paths,
                )
                .await?;
                // A restore rebinds the workspace tree to an older revision; any active dev
                // container holds a checkout of the discarded tree, so tear it down and verify
                // the Pod is gone.
                crate::dev_container::runtime::teardown_for_workspace(
                    &run_state,
                    run_tenant.as_str(),
                    &req.id,
                    "workspace_restored",
                )
                .await;
                serde_json::to_value(RestoreWorkspaceResponse {
                    id: req.id.clone(),
                    revision: outcome.revision,
                    restored: outcome.restored,
                    deleted: outcome.deleted,
                    changed: outcome.changed,
                })
                .map_err(|_| {
                    AppError::Unavailable("restore response could not be serialised".to_owned())
                })
            },
        )
        .await
    }
    .await;
    match result {
        Ok(response) => response,
        Err(error) => error.into_response(),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Revision history / checkpoint
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RevisionsRequest {
    pub id: String,
    /// Maximum revisions to return; default 50, at most 200.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// Return revisions strictly greater than this revision cursor (the previous page's `next`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<i64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct WorkspaceRevisionsPage {
    pub revisions: Vec<WorkspaceRevision>,
    /// Pass as `after` for the next page; absent when this is the last page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<i64>,
}

/// List a workspace's immutable revision history in ascending revision order.
///
/// # Errors
///
/// `workspace_not_found` (404) for an unknown or foreign workspace, `workspace_invalid` for a bad
/// limit or cursor.
#[utoipa::path(
    post,
    path = "/api/workspaces/revisions",
    tag = "workspaces",
    params(TenantHeader),
    request_body = RevisionsRequest,
    responses(
        (status = 200, description = "Revision page", body = WorkspaceRevisionsPage),
        (status = 400, description = "Invalid limit or cursor"),
        (status = 404, description = "Workspace not found"),
    )
)]
pub async fn workspace_revisions(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<RevisionsRequest>, JsonRejection>,
) -> Result<Json<WorkspaceRevisionsPage>, AppError> {
    let req = parse_body(payload)?;
    let limit = req.limit.unwrap_or(DEFAULT_LIST_LIMIT);
    if limit == 0 || limit > MAX_LIST_LIMIT {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "workspace_invalid",
            format!("limit must be 1..={MAX_LIST_LIMIT}"),
        ));
    }
    if let Some(after) = req.after
        && after < 0
    {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "workspace_invalid",
            "after must be >= 0".to_owned(),
        ));
    }
    workspace_store::ensure_ready(&state.pool, tenant.as_str(), &req.id).await?;
    let mut revisions = workspace_store::list_revisions(
        &state.pool,
        tenant.as_str(),
        &req.id,
        limit.saturating_add(1),
        req.after,
    )
    .await?;
    let next = if revisions.len() > limit as usize {
        revisions.truncate(limit as usize);
        revisions.last().map(|entry| entry.revision)
    } else {
        None
    };
    Ok(Json(WorkspaceRevisionsPage { revisions, next }))
}

#[derive(Debug, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CheckpointWorkspaceRequest {
    pub id: String,
    /// Revision to label; omitted labels the workspace's current revision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
    /// Label to attach to the revision; `name` is accepted as an alias.
    #[serde(default, alias = "name", skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct CheckpointWorkspaceResponse {
    pub id: String,
    pub revision: i64,
    pub label: String,
    pub cause: String,
    pub created_at: String,
}

/// Label a recorded revision (default: the current revision) without moving it.
///
/// # Errors
///
/// `workspace_not_found` (404), `revision_not_found` (404), `workspace_invalid` (400) for a missing
/// or invalid label.
#[utoipa::path(
    post,
    path = "/api/workspaces/checkpoint",
    tag = "workspaces",
    params(TenantHeader),
    request_body = CheckpointWorkspaceRequest,
    responses(
        (status = 200, description = "Revision labelled", body = CheckpointWorkspaceResponse),
        (status = 400, description = "Invalid label or revision"),
        (status = 404, description = "Workspace or revision not found"),
    )
)]
pub async fn workspace_checkpoint(
    State(state): State<AppState>,
    tenant: TenantId,
    headers: HeaderMap,
    payload: Result<Json<CheckpointWorkspaceRequest>, JsonRejection>,
) -> Response {
    let result = async {
        let req = parse_body(payload)?;
        let value = request_value(&req)?;
        let run_state = state.clone();
        let run_tenant = tenant.clone();
        idempotent(
            &state,
            &tenant,
            &headers,
            "workspace.checkpoint",
            &value,
            StatusCode::OK,
            async move {
                let label = req.label.as_deref().ok_or_else(|| {
                    AppError::coded(
                        StatusCode::BAD_REQUEST,
                        "workspace_invalid",
                        "checkpoint requires a label (or name)".to_owned(),
                    )
                })?;
                workspace_store::ensure_ready(&run_state.pool, run_tenant.as_str(), &req.id)
                    .await?;
                let entry = workspace_store::checkpoint(
                    &run_state.pool,
                    run_tenant.as_str(),
                    &req.id,
                    req.revision,
                    label,
                )
                .await?;
                serde_json::to_value(CheckpointWorkspaceResponse {
                    id: req.id.clone(),
                    revision: entry.revision,
                    label: entry.label.unwrap_or_default(),
                    cause: entry.cause,
                    created_at: entry.created_at,
                })
                .map_err(|_| {
                    AppError::Unavailable("checkpoint response could not be serialised".to_owned())
                })
            },
        )
        .await
    }
    .await;
    match result {
        Ok(response) => response,
        Err(error) => error.into_response(),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Diff
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DiffRequest {
    pub id: String,
    /// Restrict the diff to these exact paths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
}

/// Diff the workspace's current tree against its base snapshot.
///
/// # Errors
///
/// `workspace_not_found`, `path_invalid` for a malformed filter path, or a database failure.
#[utoipa::path(
    post,
    path = "/api/workspaces/diff",
    tag = "workspaces",
    params(TenantHeader),
    request_body = DiffRequest,
    responses(
        (status = 200, description = "Unified diff and stats", body = DiffSummary),
        (status = 404, description = "Workspace not found"),
    )
)]
pub async fn workspace_diff(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<DiffRequest>, JsonRejection>,
) -> Result<Json<DiffSummary>, AppError> {
    let req = parse_body(payload)?;
    for path in &req.paths {
        validate_path(path).map_err(|error| ws_error(&error))?;
    }
    let filter: Option<BTreeSet<String>> = if req.paths.is_empty() {
        None
    } else {
        Some(req.paths.iter().cloned().collect())
    };
    workspace_store::ensure_ready(&state.pool, tenant.as_str(), &req.id).await?;
    let _ = workspace_store::get(&state.pool, tenant.as_str(), &req.id).await?;
    let current = workspace_store::list_files(&state.pool, tenant.as_str(), &req.id).await?;
    let base = workspace_store::list_base_files(&state.pool, tenant.as_str(), &req.id).await?;
    let base_map: BTreeMap<&str, &str> = base
        .iter()
        .map(|meta| (meta.path.as_str(), meta.sha256.as_str()))
        .collect();
    let current_map: BTreeMap<&str, &str> = current
        .iter()
        .map(|meta| (meta.path.as_str(), meta.sha256.as_str()))
        .collect();
    let mut changed: BTreeSet<String> = BTreeSet::new();
    for path in base_map.keys().chain(current_map.keys()) {
        if let Some(filter) = &filter
            && !filter.contains(*path)
        {
            continue;
        }
        if base_map.get(path) != current_map.get(path) {
            changed.insert((*path).to_owned());
        }
    }
    let changed: Vec<String> = changed.into_iter().collect();
    let mut summary = DiffSummary {
        files_changed: 0,
        insertions: 0,
        deletions: 0,
        added: Vec::new(),
        modified: Vec::new(),
        removed: Vec::new(),
        diff: String::new(),
        truncated: false,
    };
    for chunk in changed.chunks(BATCH_FILES) {
        let mut shas: BTreeSet<String> = BTreeSet::new();
        for path in chunk {
            if let Some(sha) = base_map.get(path.as_str()) {
                shas.insert((*sha).to_owned());
            }
            if let Some(sha) = current_map.get(path.as_str()) {
                shas.insert((*sha).to_owned());
            }
        }
        let blobs = workspace_store::load_blobs(&state.pool, tenant.as_str(), &shas).await?;
        let mut base_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut current_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for path in chunk {
            if let Some(sha) = base_map.get(path.as_str()) {
                let data = blobs
                    .get(*sha)
                    .cloned()
                    .ok_or_else(|| workspace_store::blob_missing(&req.id, Some(sha), path))?;
                base_files.insert(path.clone(), data);
            }
            if let Some(sha) = current_map.get(path.as_str()) {
                let data = blobs
                    .get(*sha)
                    .cloned()
                    .ok_or_else(|| workspace_store::blob_missing(&req.id, Some(sha), path))?;
                current_files.insert(path.clone(), data);
            }
        }
        let piece = workspace::diff_trees(&base_files, &current_files, None);
        workspace::merge_diff(&mut summary, piece);
    }
    summary.added.sort();
    summary.modified.sort();
    summary.removed.sort();
    Ok(Json(summary))
}

// ─────────────────────────────────────────────────────────────────────────────
// Symbols / outline
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SymbolsRequest {
    pub id: String,
    /// One file to outline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Several files to outline; mutually exclusive with `path`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
}

/// Parse Rust, Python, JavaScript/TypeScript, Go and C/C++ files in a workspace into definitions
/// (kind, name, lines, signature) and imports, using tree-sitter. Files in a language without a
/// parser are named in `unsupported`; this is navigation, not a security verdict.
///
/// # Errors
///
/// `workspace_not_found`, `file_not_found` (404), `path_invalid`/`workspace_invalid` (400).
#[utoipa::path(
    post,
    path = "/api/workspaces/symbols",
    tag = "workspaces",
    params(TenantHeader),
    request_body = SymbolsRequest,
    responses(
        (status = 200, description = "Outline of symbols and imports", body = Outline),
        (status = 404, description = "Workspace or file not found"),
    )
)]
pub async fn workspace_symbols(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<SymbolsRequest>, JsonRejection>,
) -> Result<Json<Outline>, AppError> {
    let req = parse_body(payload)?;
    let has_path = req.path.is_some();
    let has_paths = !req.paths.is_empty();
    if has_path && has_paths {
        return Err(AppError::BadRequest(
            "send path or paths, not both".to_owned(),
        ));
    }
    if let Some(path) = &req.path {
        validate_path(path).map_err(|error| ws_error(&error))?;
    }
    for path in &req.paths {
        validate_path(path).map_err(|error| ws_error(&error))?;
    }
    workspace_store::ensure_ready(&state.pool, tenant.as_str(), &req.id).await?;
    let _ = workspace_store::get(&state.pool, tenant.as_str(), &req.id).await?;
    let metas = workspace_store::list_files(&state.pool, tenant.as_str(), &req.id).await?;
    let by_path: BTreeMap<&str, &FileMeta> = metas
        .iter()
        .map(|meta| (meta.path.as_str(), meta))
        .collect();
    let selected: Vec<String> = if let Some(path) = &req.path {
        if !by_path.contains_key(path.as_str()) {
            return Err(AppError::coded(
                StatusCode::NOT_FOUND,
                "file_not_found",
                format!("{path} is not in workspace {}", req.id),
            ));
        }
        vec![path.clone()]
    } else if has_paths {
        for path in &req.paths {
            if !by_path.contains_key(path.as_str()) {
                return Err(AppError::coded(
                    StatusCode::NOT_FOUND,
                    "file_not_found",
                    format!("{path} is not in workspace {}", req.id),
                ));
            }
        }
        req.paths.clone()
    } else {
        let filter = PathFilter::new(req.path_prefix.as_deref(), &req.include, &req.exclude)
            .map_err(|error| ws_error(&error))?;
        metas
            .iter()
            .filter(|meta| !meta.binary && !meta.is_symlink() && filter.matches(&meta.path))
            .map(|meta| meta.path.clone())
            .collect()
    };
    let mut outline = Outline::default();
    let mut truncated_files = false;
    let mut files = selected;
    if files.len() > symbols::MAX_FILES {
        files.truncate(symbols::MAX_FILES);
        truncated_files = true;
    }
    for chunk in files.chunks(BATCH_FILES) {
        let readable = chunk
            .iter()
            .filter_map(|path| by_path.get(path.as_str()).copied())
            .filter(|meta| !meta.binary);
        let blobs = workspace_view::load_contents(&state.pool, tenant.as_str(), readable).await?;
        for path in chunk {
            let Some(meta) = by_path.get(path.as_str()) else {
                continue;
            };
            if meta.binary {
                outline.files_skipped += 1;
                continue;
            }
            let Some(data) = blobs.get(&meta.sha256) else {
                return Err(workspace_store::blob_missing(
                    &req.id,
                    Some(&meta.sha256),
                    path,
                ));
            };
            let Ok(text) = std::str::from_utf8(data) else {
                outline.files_skipped += 1;
                continue;
            };
            symbols::parse_file(path, text, &mut outline);
        }
    }
    if truncated_files {
        outline.truncated = true;
    }
    Ok(Json(outline))
}

// ─────────────────────────────────────────────────────────────────────────────
// Code intelligence: graph, analyses, architecture, diagrams, traceability, impact, redundancy
// ─────────────────────────────────────────────────────────────────────────────

pub use crate::intelligence::GraphResponse;
use crate::intelligence::Scope;
use crate::intelligence::analyses::AnalysisKind;
use crate::intelligence::architecture::ArchitectureBundle;
use crate::intelligence::diagrams::{self, DiagramDocument, DiagramFormat, DiagramKind};
use crate::intelligence::impact::ImpactReport;
use crate::intelligence::redundancy::RedundancyReport;
use crate::intelligence::traceability::{AnchorInput, TraceabilityReport};

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GraphRequest {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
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
pub struct ArchitectureRequest {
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

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DiagramRequestItem {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub formats: Vec<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DiagramsRequest {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub languages: Vec<String>,
    pub diagrams: Vec<DiagramRequestItem>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TraceabilityRequest {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub languages: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub anchors: Vec<AnchorInput>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ImpactRequest {
    pub id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(default = "default_true")]
    pub include_workspace_diff: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub languages: Vec<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RedundancyRequest {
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

fn default_true() -> bool {
    true
}

fn intelligence_scope(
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

/// Load the workspace with the contents `scope` selects. The documents below are built from
/// that selection alone (at most 2,000 files and 32 MiB), so nothing else is fetched.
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

/// Build the code graph and optional analyses for a pinned workspace snapshot.
///
/// # Errors
///
/// `workspace_not_found` (404); `invalid_request` (400) for an invalid scope or analysis name.
#[utoipa::path(
    post,
    path = "/api/workspaces/graph",
    tag = "workspaces",
    params(TenantHeader),
    request_body = GraphRequest,
    responses(
        (status = 200, description = "Deterministic code graph and requested analyses"),
        (status = 400, description = "Invalid scope or analysis name"),
        (status = 404, description = "Workspace not found"),
    )
)]
pub async fn workspace_graph(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<GraphRequest>, JsonRejection>,
) -> Result<Json<GraphResponse>, AppError> {
    let req = parse_body(payload)?;
    let scope = intelligence_scope(
        req.path_prefix.as_deref(),
        &req.include,
        &req.exclude,
        &req.languages,
    );
    let mut kinds = Vec::new();
    for name in &req.analyses {
        let Some(kind) = AnalysisKind::parse(name) else {
            return Err(AppError::BadRequest(format!(
                "unknown analysis {name:?}; expected cycles, coupling, routes, dead_code or boundaries"
            )));
        };
        kinds.push(kind);
    }
    workspace_store::ensure_ready(&state.pool, tenant.as_str(), &req.id).await?;
    let tree = load_scope(&state, &tenant, &req.id, &scope).await?;
    let document =
        crate::intelligence::graph_document(&tree, &scope, &kinds).map_err(AppError::BadRequest)?;
    Ok(Json(document))
}

/// Build the low-level architecture artifact bundle for a pinned workspace snapshot.
///
/// # Errors
///
/// `workspace_not_found` (404); `invalid_request` (400) for an invalid scope.
#[utoipa::path(
    post,
    path = "/api/workspaces/architecture",
    tag = "workspaces",
    params(TenantHeader),
    request_body = ArchitectureRequest,
    responses(
        (status = 200, description = "Architecture bundle (coding.architecture/1)"),
        (status = 400, description = "Invalid scope"),
        (status = 404, description = "Workspace not found"),
    )
)]
pub async fn workspace_architecture(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ArchitectureRequest>, JsonRejection>,
) -> Result<Json<ArchitectureBundle>, AppError> {
    let req = parse_body(payload)?;
    let scope = intelligence_scope(
        req.path_prefix.as_deref(),
        &req.include,
        &req.exclude,
        &req.languages,
    );
    workspace_store::ensure_ready(&state.pool, tenant.as_str(), &req.id).await?;
    let tree = load_scope(&state, &tenant, &req.id, &scope).await?;
    let bundle =
        crate::intelligence::architecture_document(&tree, &scope).map_err(AppError::BadRequest)?;
    Ok(Json(bundle))
}

/// Generate UML / architecture diagrams from the workspace code graph.
///
/// # Errors
///
/// `workspace_not_found` (404); `invalid_request` (400) for an unknown diagram kind/format or scope.
#[utoipa::path(
    post,
    path = "/api/workspaces/diagrams",
    tag = "workspaces",
    params(TenantHeader),
    request_body = DiagramsRequest,
    responses(
        (status = 200, description = "Generated diagrams (coding.diagram/1)"),
        (status = 400, description = "Unknown diagram kind/format or invalid scope"),
        (status = 404, description = "Workspace not found"),
    )
)]
pub async fn workspace_diagrams(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<DiagramsRequest>, JsonRejection>,
) -> Result<Json<DiagramDocument>, AppError> {
    let req = parse_body(payload)?;
    if req.diagrams.is_empty() {
        return Err(AppError::BadRequest(
            "diagrams must name at least one diagram".to_owned(),
        ));
    }
    let mut requests: Vec<(DiagramKind, Vec<DiagramFormat>)> = Vec::new();
    for item in &req.diagrams {
        let Some(kind) = diagrams::parse_kind(&item.kind) else {
            return Err(AppError::BadRequest(format!(
                "unknown diagram kind {:?}; expected class, package, component, sequence, er or use_case",
                item.kind
            )));
        };
        let formats: Vec<DiagramFormat> = if item.formats.is_empty() {
            vec![DiagramFormat::ConveyorUml, DiagramFormat::Mermaid]
        } else {
            let mut parses = Vec::new();
            for name in &item.formats {
                let Some(format) = diagrams::parse_format(name) else {
                    return Err(AppError::BadRequest(format!(
                        "unknown diagram format {name:?}; expected conveyor_uml, mermaid, plantuml or dot"
                    )));
                };
                parses.push(format);
            }
            parses
        };
        requests.push((kind, formats));
    }
    let scope = intelligence_scope(
        req.path_prefix.as_deref(),
        &req.include,
        &req.exclude,
        &req.languages,
    );
    workspace_store::ensure_ready(&state.pool, tenant.as_str(), &req.id).await?;
    let tree = load_scope(&state, &tenant, &req.id, &scope).await?;
    let document = crate::intelligence::diagram_document(&tree, &scope, &requests)
        .map_err(AppError::BadRequest)?;
    Ok(Json(document))
}

/// Resolve BDD scenarios and caller-supplied artifact anchors to code anchors.
///
/// # Errors
///
/// `workspace_not_found` (404); `invalid_request` (400) for an invalid scope.
#[utoipa::path(
    post,
    path = "/api/workspaces/traceability",
    tag = "workspaces",
    params(TenantHeader),
    request_body = TraceabilityRequest,
    responses(
        (status = 200, description = "Traceability report (coding.traceability/1)"),
        (status = 400, description = "Invalid scope"),
        (status = 404, description = "Workspace not found"),
    )
)]
pub async fn workspace_traceability(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<TraceabilityRequest>, JsonRejection>,
) -> Result<Json<TraceabilityReport>, AppError> {
    let req = parse_body(payload)?;
    let scope = intelligence_scope(
        req.path_prefix.as_deref(),
        &req.include,
        &req.exclude,
        &req.languages,
    );
    workspace_store::ensure_ready(&state.pool, tenant.as_str(), &req.id).await?;
    let tree = load_scope(&state, &tenant, &req.id, &scope).await?;
    let report = crate::intelligence::traceability_document(&tree, &scope, &req.anchors)
        .map_err(AppError::BadRequest)?;
    Ok(Json(report))
}

/// Report affected code elements for changed workspace paths (and optionally the workspace diff).
///
/// # Errors
///
/// `workspace_not_found` (404); `invalid_request` (400) for an invalid path or scope.
#[utoipa::path(
    post,
    path = "/api/workspaces/impact",
    tag = "workspaces",
    params(TenantHeader),
    request_body = ImpactRequest,
    responses(
        (status = 200, description = "Change impact report (coding.impact/1)"),
        (status = 400, description = "Invalid path or scope"),
        (status = 404, description = "Workspace not found"),
    )
)]
pub async fn workspace_impact(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ImpactRequest>, JsonRejection>,
) -> Result<Json<ImpactReport>, AppError> {
    let req = parse_body(payload)?;
    for path in &req.paths {
        validate_path(path).map_err(|error| ws_error(&error))?;
    }
    let scope = intelligence_scope(
        req.path_prefix.as_deref(),
        &req.include,
        &req.exclude,
        &req.languages,
    );
    workspace_store::ensure_ready(&state.pool, tenant.as_str(), &req.id).await?;
    let tree = load_scope(&state, &tenant, &req.id, &scope).await?;
    let mut changed: BTreeSet<String> = req.paths.iter().cloned().collect();
    if req.include_workspace_diff {
        let current = workspace_store::list_files(&state.pool, tenant.as_str(), &req.id).await?;
        let base = workspace_store::list_base_files(&state.pool, tenant.as_str(), &req.id).await?;
        let current_map: BTreeMap<&str, &str> = current
            .iter()
            .map(|meta| (meta.path.as_str(), meta.sha256.as_str()))
            .collect();
        let base_map: BTreeMap<&str, &str> = base
            .iter()
            .map(|meta| (meta.path.as_str(), meta.sha256.as_str()))
            .collect();
        for path in base_map.keys().chain(current_map.keys()) {
            if base_map.get(path) != current_map.get(path) {
                changed.insert((*path).to_owned());
            }
        }
    }
    let changed: Vec<String> = changed.into_iter().collect();
    let report = crate::intelligence::impact_document(&tree, &scope, &changed)
        .map_err(AppError::BadRequest)?;
    Ok(Json(report))
}

/// Compute deterministic structural-redundancy candidates for a pinned workspace snapshot.
///
/// Candidates are structural evidence only (similar symbol signatures, component
/// dependency/route sets and Gherkin step shingles), not proof of semantic equivalence;
/// a human or agent adjudicates each pair.
///
/// # Errors
///
/// `workspace_not_found` (404); `invalid_request` (400) for an invalid scope.
#[utoipa::path(
    post,
    path = "/api/workspaces/redundancy",
    tag = "workspaces",
    params(TenantHeader),
    request_body = RedundancyRequest,
    responses(
        (status = 200, description = "Redundancy candidate document (coding.redundancy/1)"),
        (status = 400, description = "Invalid scope"),
        (status = 404, description = "Workspace not found"),
    )
)]
pub async fn workspace_redundancy(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<RedundancyRequest>, JsonRejection>,
) -> Result<Json<RedundancyReport>, AppError> {
    let req = parse_body(payload)?;
    let scope = intelligence_scope(
        req.path_prefix.as_deref(),
        &req.include,
        &req.exclude,
        &req.languages,
    );
    workspace_store::ensure_ready(&state.pool, tenant.as_str(), &req.id).await?;
    let tree = load_scope(&state, &tenant, &req.id, &scope).await?;
    let report =
        crate::intelligence::redundancy_document(&tree, &scope).map_err(AppError::BadRequest)?;
    Ok(Json(report))
}
