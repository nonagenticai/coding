//! Worker-side code-intelligence batch jobs: `graph`, `diagram`, `architecture`, `traceability`,
//! `impact` and `redundancy`.
//!
//! They run in the WORKER over the job's pinned source tree with no Pod and no process execution.
//! The document is produced by the same [`crate::intelligence`] pipeline functions the workspace
//! routes call, so the job result carries the workspace route's JSON shape, schema id and
//! deterministic digest. The result adds `status: "succeeded"` (the job lifecycle contract every
//! worker-side kind uses) and, for a workspace source, `workspaces: [{id, revision}]`.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use sqlx::PgPool;

use crate::domain::{IntelligenceSpec, JobError, JobInput, JobKind, Source};
use crate::github_app::GitHubApp;
use crate::intelligence::Scope;
use crate::intelligence::analyses::AnalysisKind;
use crate::intelligence::diagrams::{self, DiagramFormat};
use crate::source_archive;
use crate::store::{self, JobClaim};
use crate::worker::{app_to_job, check_revision_pin, invalid_spec};
use crate::workspace::{Tree, TreeFile, validate_path};
use crate::workspace_store;

/// A tree materialised from the job source, plus the workspace usage to report on the result.
struct Materialized {
    tree: Tree,
    workspaces: Vec<Value>,
    workspace_id: Option<String>,
}

/// Execute one `graph`, `diagram`, `architecture`, `traceability`, `impact` or `redundancy` job
/// in the worker.
///
/// # Errors
///
/// `JobError` with `invalid_job_spec` for a malformed input or scope, `revision_conflict` for a
/// stale workspace revision pin, `source_repo_not_allowed`/`workspace_git_*` for a refused or
/// failed git source, and `source_unavailable` for a missing upload.
pub async fn execute(
    pool: &PgPool,
    github_app: Option<&GitHubApp>,
    claim: JobClaim,
) -> Result<Value, JobError> {
    if !matches!(
        claim.kind,
        JobKind::Graph
            | JobKind::Diagram
            | JobKind::Architecture
            | JobKind::Traceability
            | JobKind::Impact
            | JobKind::Redundancy
    ) {
        let kind_name = claim.kind.as_str();
        return Err(invalid_spec(format!(
            "{kind_name} is not a code-intelligence job kind"
        )));
    }
    let input: JobInput = serde_json::from_value(claim.input.clone())
        .map_err(|error| invalid_spec(format!("the job input is not a valid JobInput: {error}")))?;
    let spec = input.intelligence.clone().unwrap_or_default();
    let source = materialize(pool, github_app, &claim, &input, claim.kind).await?;
    let scope = Scope {
        path_prefix: spec.path_prefix.clone(),
        include: spec.include.clone(),
        exclude: spec.exclude.clone(),
        languages: spec.languages.clone(),
    };
    let document = match claim.kind {
        JobKind::Graph => graph_document(&source.tree, &scope, &spec)?,
        JobKind::Diagram => diagram_document(&source.tree, &scope, &spec)?,
        JobKind::Architecture => serde_json::to_value(
            crate::intelligence::architecture_document(&source.tree, &scope)
                .map_err(invalid_spec)?,
        )
        .map_err(|error| serialize_error(&error))?,
        JobKind::Traceability => serde_json::to_value(
            crate::intelligence::traceability_document(&source.tree, &scope, &spec.anchors)
                .map_err(invalid_spec)?,
        )
        .map_err(|error| serialize_error(&error))?,
        JobKind::Impact => impact_document(pool, &claim, &source, &scope, &spec).await?,
        JobKind::Redundancy => serde_json::to_value(
            crate::intelligence::redundancy_document(&source.tree, &scope).map_err(invalid_spec)?,
        )
        .map_err(|error| serialize_error(&error))?,
        other => {
            let kind_name = other.as_str();
            return Err(invalid_spec(format!(
                "{kind_name} is not a code-intelligence job kind"
            )));
        }
    };
    let Value::Object(mut object) = document else {
        return Err(invalid_spec(
            "the intelligence document is not a JSON object".to_owned(),
        ));
    };
    object.insert("status".to_owned(), Value::String("succeeded".to_owned()));
    if !source.workspaces.is_empty() {
        object.insert("workspaces".to_owned(), Value::Array(source.workspaces));
    }
    Ok(Value::Object(object))
}

fn serialize_error(error: &serde_json::Error) -> JobError {
    invalid_spec(format!(
        "the intelligence document could not be serialised: {error}"
    ))
}

fn graph_document(tree: &Tree, scope: &Scope, spec: &IntelligenceSpec) -> Result<Value, JobError> {
    let mut kinds = Vec::with_capacity(spec.analyses.len());
    for name in &spec.analyses {
        let Some(kind) = AnalysisKind::parse(name) else {
            return Err(invalid_spec(format!(
                "unknown analysis {name:?}; expected cycles, coupling, routes, dead_code or \
                 boundaries"
            )));
        };
        kinds.push(kind);
    }
    let document =
        crate::intelligence::graph_document(tree, scope, &kinds).map_err(invalid_spec)?;
    serde_json::to_value(document).map_err(|error| serialize_error(&error))
}

fn diagram_document(
    tree: &Tree,
    scope: &Scope,
    spec: &IntelligenceSpec,
) -> Result<Value, JobError> {
    if spec.diagrams.is_empty() {
        return Err(invalid_spec(
            "kind diagram requires input.intelligence.diagrams naming at least one diagram"
                .to_owned(),
        ));
    }
    let mut requests = Vec::with_capacity(spec.diagrams.len());
    for item in &spec.diagrams {
        let kind_name = item.kind.as_str();
        let Some(kind) = diagrams::parse_kind(kind_name) else {
            return Err(invalid_spec(format!(
                "unknown diagram kind {kind_name:?}; expected class, package, component, \
                 sequence, er or use_case"
            )));
        };
        let formats: Vec<DiagramFormat> = if item.formats.is_empty() {
            vec![DiagramFormat::ConveyorUml, DiagramFormat::Mermaid]
        } else {
            let mut parsed = Vec::with_capacity(item.formats.len());
            for name in &item.formats {
                let Some(format_value) = diagrams::parse_format(name) else {
                    return Err(invalid_spec(format!(
                        "unknown diagram format {name:?}; expected conveyor_uml, mermaid, \
                         plantuml or dot"
                    )));
                };
                parsed.push(format_value);
            }
            parsed
        };
        requests.push((kind, formats));
    }
    let document =
        crate::intelligence::diagram_document(tree, scope, &requests).map_err(invalid_spec)?;
    serde_json::to_value(document).map_err(|error| serialize_error(&error))
}

async fn impact_document(
    pool: &PgPool,
    claim: &JobClaim,
    source: &Materialized,
    scope: &Scope,
    spec: &IntelligenceSpec,
) -> Result<Value, JobError> {
    let mut changed: BTreeSet<String> = spec.paths.iter().cloned().collect();
    if spec.include_workspace_diff.unwrap_or(true)
        && let Some(id) = source.workspace_id.as_deref()
    {
        let current = workspace_store::list_files(pool, &claim.tenant_id, id)
            .await
            .map_err(app_to_job)?;
        let base = workspace_store::list_base_files(pool, &claim.tenant_id, id)
            .await
            .map_err(app_to_job)?;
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
    let document = crate::intelligence::impact_document(&source.tree, scope, &changed)
        .map_err(invalid_spec)?;
    serde_json::to_value(document).map_err(|error| serialize_error(&error))
}

async fn materialize(
    pool: &PgPool,
    github_app: Option<&GitHubApp>,
    claim: &JobClaim,
    input: &JobInput,
    kind: JobKind,
) -> Result<Materialized, JobError> {
    let Some(source) = input.source.as_ref() else {
        let kind_name = kind.as_str();
        return Err(invalid_spec(format!(
            "kind {kind_name} requires input.source"
        )));
    };
    match source {
        Source::Inline { files } => {
            let mut tree = Tree::new();
            for file in files {
                let path = file.path.as_str();
                validate_path(path).map_err(|error| {
                    invalid_spec(format!("inline source path {path:?}: {error}"))
                })?;
                tree.insert(
                    file.path.clone(),
                    TreeFile::regular(file.text.as_bytes().to_vec(), false),
                );
            }
            Ok(Materialized {
                tree,
                workspaces: Vec::new(),
                workspace_id: None,
            })
        }
        Source::Upload { id, .. } => {
            let blob = store::source_archive_for_tenant(pool, &claim.tenant_id, id)
                .await
                .map_err(app_to_job)?
                .ok_or_else(|| JobError {
                    code: "source_unavailable".to_owned(),
                    message: format!(
                        "source {id} does not exist for this tenant (it may have been reaped)"
                    ),
                    details: None,
                    retryable: false,
                })?;
            let archive = source_archive::read_tree(&blob)
                .map_err(|error| invalid_spec(format!("source archive is invalid: {error}")))?;
            let mut tree = Tree::new();
            for entry in archive.files {
                let path = entry.path.as_str();
                validate_path(path)
                    .map_err(|error| invalid_spec(format!("source path {path:?}: {error}")))?;
                tree.insert(
                    entry.path,
                    TreeFile {
                        data: entry.data,
                        executable: entry.executable,
                        symlink: entry.symlink,
                    },
                );
            }
            Ok(Materialized {
                tree,
                workspaces: Vec::new(),
                workspace_id: None,
            })
        }
        Source::Workspace { id, revision } => {
            let (meta, tree) = workspace_store::load_snapshot(pool, &claim.tenant_id, id)
                .await
                .map_err(app_to_job)?;
            check_revision_pin(id, meta.revision, *revision)?;
            Ok(Materialized {
                tree,
                workspaces: vec![serde_json::json!({"id": id, "revision": meta.revision})],
                workspace_id: Some(id.clone()),
            })
        }
        Source::Git { url, git_ref, .. } => {
            let Some(repo) = crate::github_app::github_repo_from_url(url) else {
                return Err(invalid_spec(format!(
                    "kind {} runs worker-side with no Pod: a git source must be a github.com \
                     repository URL, not {url:?}",
                    kind.as_str()
                )));
            };
            let allowlist = crate::tenant_github::source_allowlist(pool, &claim.tenant_id)
                .await
                .map_err(app_to_job)?;
            let fetched = crate::workspace_git::fetch_tree(github_app, &allowlist, &repo, git_ref)
                .await
                .map_err(app_to_job)?;
            Ok(Materialized {
                tree: fetched.tree,
                workspaces: Vec::new(),
                workspace_id: None,
            })
        }
    }
}
