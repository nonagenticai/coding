//! Catalog entries for the static-analysis families (`analyze` job kind), the `hunt` bug-hunter
//! job kind and the deterministic validation/analysis workspace routes.

use serde_json::{Map, Value, json};

use crate::action_catalog::build::{self, ActionError, ActionRequest};
use crate::action_catalog::{
    ActionBinding, ActionBuilder, ActionEntry, ActionGroup, Endpoint, ExecutionTarget,
    FieldDescriptor, FieldLimits,
};
use crate::closure_audit::{ClosureAuditSpec, ClosureSnapshot};
use crate::domain::MAX_ANALYZE_SCOPE_GLOBS;
use crate::domain::{AnalyzeFamily, AnalyzeScope, AnalyzeSpec, JobKind};
use crate::hunt::HuntSpec;
use crate::hunt::detectors;

const JOB_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/jobs",
};

fn fields() -> Vec<FieldDescriptor> {
    vec![
        FieldDescriptor::source(
            "source",
            "Source",
            "Where the code comes from: a workspace, an uploaded archive, a git clone or inline files.",
        )
        .required(),
        FieldDescriptor::integer(
            "timeout_seconds",
            "Timeout (seconds)",
            "Job timeout in seconds, 1..=86400.",
            1,
            86_400,
        )
        .default_value(json!(900)),
        FieldDescriptor::string(
            "idempotency_key",
            "Idempotency key",
            "Replay with the same key returns the original job for this tenant.",
        ),
        FieldDescriptor::path(
            "path_prefix",
            "Path prefix",
            "Restrict analysis to files under this relative directory.",
        ),
        FieldDescriptor::list(
            "include",
            "Include globs",
            "Keep only paths matching these globs (at most 64).",
        )
        .limits(FieldLimits {
            max_items: Some(MAX_ANALYZE_SCOPE_GLOBS),
            ..FieldLimits::default()
        }),
        FieldDescriptor::list(
            "exclude",
            "Exclude globs",
            "Skip paths matching these globs (at most 64).",
        )
        .limits(FieldLimits {
            max_items: Some(MAX_ANALYZE_SCOPE_GLOBS),
            ..FieldLimits::default()
        }),
        FieldDescriptor::list(
            "languages",
            "Languages",
            "Restrict analysis to these language names.",
        ),
    ]
}

fn build_family(
    family: AnalyzeFamily,
    values: &Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    build::job_request(JobKind::Analyze, values, |input| {
        input.analyze = Some(AnalyzeSpec {
            families: vec![family],
            scope: AnalyzeScope {
                path_prefix: build::string(values, "path_prefix"),
                include: build::string_list(values, "include"),
                exclude: build::string_list(values, "exclude"),
                languages: build::string_list(values, "languages"),
            },
            duplication: crate::domain::DuplicationOptions::default(),
        });
        Ok(())
    })
}

fn build_structure(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_family(AnalyzeFamily::Structure, values)
}

fn build_complexity(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_family(AnalyzeFamily::Complexity, values)
}

fn build_duplication(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_family(AnalyzeFamily::Duplication, values)
}

fn build_dependency(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_family(AnalyzeFamily::Dependency, values)
}

fn build_quality(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_family(AnalyzeFamily::Quality, values)
}

fn build_hunts(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_family(AnalyzeFamily::Hunts, values)
}

fn entry(
    family: AnalyzeFamily,
    title: &str,
    description: &str,
    builder: ActionBuilder,
) -> ActionEntry {
    ActionEntry::new(
        format!("analyze.{}", family.as_str()),
        ActionGroup::Analysis,
        title,
        description,
        ExecutionTarget::Job,
        ActionBinding::Analyze(family),
        JOB_ENDPOINT,
        builder,
    )
    .fields(fields())
    .requires_source()
}

// ─────────────────────────────────────────────────────────────────────────────
// Hunt job entries
// ─────────────────────────────────────────────────────────────────────────────

fn hunt_profiles() -> Vec<FieldDescriptor> {
    vec![
        FieldDescriptor::choice(
            "profile",
            "Profile",
            "Hunt profile to apply (rust, python, js, go, c, java, csharp); omitted scans detected languages.",
            detectors::PROFILES,
        ),
        FieldDescriptor::list(
            "include",
            "Include globs",
            "Keep only paths matching these relative globs.",
        ),
        FieldDescriptor::list(
            "exclude",
            "Exclude globs",
            "Skip paths matching these relative globs.",
        ),
    ]
}

fn hunt_common_fields() -> Vec<FieldDescriptor> {
    vec![
        FieldDescriptor::source(
            "source",
            "Source",
            "Where the code comes from: a workspace, an uploaded archive, a git clone or inline files.",
        )
        .required(),
        FieldDescriptor::integer(
            "timeout_seconds",
            "Timeout (seconds)",
            "Job timeout in seconds, 1..=86400.",
            1,
            86_400,
        )
        .default_value(json!(900)),
        FieldDescriptor::string(
            "idempotency_key",
            "Idempotency key",
            "Replay with the same key returns the original job for this tenant.",
        ),
    ]
}

fn hunt_fields() -> Vec<FieldDescriptor> {
    let mut fields = hunt_common_fields();
    fields.push(
        FieldDescriptor::choice(
            "mode",
            "Mode",
            "hunt runs the detectors; recheck compares against baseline_job_id (use the recheck entry).",
            &["hunt", "recheck"],
        )
        .default_value(json!("hunt")),
    );
    fields.extend(hunt_profiles());
    fields
}

fn hunt_recheck_fields() -> Vec<FieldDescriptor> {
    let mut fields = hunt_common_fields();
    fields.push(
        FieldDescriptor::string(
            "baseline_job_id",
            "Baseline job",
            "Completed hunt job id whose findings are compared by fingerprint.",
        )
        .required(),
    );
    fields.push(
        FieldDescriptor::choice(
            "mode",
            "Mode",
            "Recheck compares fingerprints against the baseline hunt job.",
            &["recheck"],
        )
        .default_value(json!("recheck")),
    );
    fields.extend(hunt_profiles());
    fields
}

fn build_hunt(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build::job_request(JobKind::Hunt, values, |input| {
        let mode = build::string(values, "mode").or(Some("hunt".to_owned()));
        let profile = hunt_profile(values)?;
        let baseline = build::string(values, "baseline_job_id");
        if mode.as_deref() == Some("recheck") && baseline.is_none() {
            return Err(ActionError::field(
                "baseline_job_id",
                "is required for mode recheck",
            ));
        }
        input.hunt = Some(HuntSpec {
            mode,
            profile,
            include: build::string_list(values, "include"),
            exclude: build::string_list(values, "exclude"),
            baseline_job_id: baseline,
        });
        Ok(())
    })
}

fn build_hunt_recheck(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build::job_request(JobKind::Hunt, values, |input| {
        let baseline = build::required_string(values, "baseline_job_id")?;
        let profile = hunt_profile(values)?;
        input.hunt = Some(HuntSpec {
            mode: Some("recheck".to_owned()),
            profile,
            include: build::string_list(values, "include"),
            exclude: build::string_list(values, "exclude"),
            baseline_job_id: Some(baseline),
        });
        Ok(())
    })
}

fn closure_audit_fields() -> Vec<FieldDescriptor> {
    let mut fields = hunt_common_fields();
    fields.push(
        FieldDescriptor::choice(
            "mode",
            "Mode",
            "audit runs the closure rules; recheck compares fingerprints against baseline_job_id.",
            &["audit", "recheck"],
        )
        .default_value(json!("audit")),
    );
    fields.push(FieldDescriptor::text(
        "snapshot_json",
        "Closure snapshot JSON",
        "Optional coding.closures/1 JSON object. Omit for an empty snapshot.",
    ));
    fields.push(FieldDescriptor::string(
        "baseline_job_id",
        "Baseline job",
        "Completed closure_audit job id; required for mode recheck.",
    ));
    fields
}

fn build_closure_audit(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build::job_request(JobKind::ClosureAudit, values, |input| {
        let mode = build::string(values, "mode").or(Some("audit".to_owned()));
        let baseline = build::string(values, "baseline_job_id");
        if mode.as_deref() == Some("recheck") && baseline.is_none() {
            return Err(ActionError::field(
                "baseline_job_id",
                "is required for mode recheck",
            ));
        }
        let snapshot = match build::string(values, "snapshot_json") {
            Some(text) => Some(
                serde_json::from_str::<ClosureSnapshot>(&text)
                    .map_err(|error| ActionError::field("snapshot_json", error.to_string()))?,
            ),
            None => None,
        };
        input.closure_audit = Some(ClosureAuditSpec {
            mode,
            snapshot,
            baseline_job_id: baseline,
            repo: None,
            max_issues: None,
            max_pulls: None,
            as_of: None,
        });
        Ok(())
    })
}

fn closure_snapshot_fields() -> Vec<FieldDescriptor> {
    vec![
        FieldDescriptor::repo(
            "repo",
            "Repository",
            "Allowlisted owner/name repository to snapshot.",
        )
        .required(),
        FieldDescriptor::choice(
            "mode",
            "Mode",
            "snapshot reads closed issues and pull requests from GitHub.",
            &["snapshot"],
        )
        .default_value(json!("snapshot")),
        FieldDescriptor::integer(
            "max_issues",
            "Max issues",
            "Most closed issues to capture, 1..=5000.",
            1,
            5000,
        ),
        FieldDescriptor::integer(
            "max_pulls",
            "Max pull requests",
            "Most closed pull requests to capture, 1..=2000.",
            1,
            2000,
        ),
        FieldDescriptor::string(
            "as_of",
            "Snapshot time",
            "Optional caller-supplied snapshot time label.",
        ),
        FieldDescriptor::integer(
            "timeout_seconds",
            "Timeout (seconds)",
            "Job timeout in seconds, 1..=86400.",
            1,
            86_400,
        )
        .default_value(json!(900)),
        FieldDescriptor::string(
            "idempotency_key",
            "Idempotency key",
            "Replay with the same key returns the original job for this tenant.",
        ),
    ]
}

fn build_closure_snapshot(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build::job_request(JobKind::ClosureAudit, values, |input| {
        input.closure_audit = Some(ClosureAuditSpec {
            mode: Some("snapshot".to_owned()),
            snapshot: None,
            baseline_job_id: None,
            repo: Some(build::required_string(values, "repo")?),
            max_issues: build::u32_field(values, "max_issues")?,
            max_pulls: build::u32_field(values, "max_pulls")?,
            as_of: build::string(values, "as_of"),
        });
        Ok(())
    })
}

fn hunt_profile(values: &Map<String, Value>) -> Result<Option<String>, ActionError> {
    let Some(profile) = build::string(values, "profile") else {
        return Ok(None);
    };
    detectors::parse_profile(&profile).map_err(|message| ActionError::field("profile", message))?;
    Ok(Some(profile))
}

// ─────────────────────────────────────────────────────────────────────────────
// Validation and analyze-extension route entries
// ─────────────────────────────────────────────────────────────────────────────

fn route_entry(
    id: &str,
    title: &str,
    description: &str,
    path: &'static str,
    fields: Vec<FieldDescriptor>,
    builder: ActionBuilder,
) -> ActionEntry {
    ActionEntry::new(
        id,
        ActionGroup::Analysis,
        title,
        description,
        ExecutionTarget::Workspace,
        ActionBinding::Route {
            method: "POST",
            path,
        },
        Endpoint {
            method: "POST",
            path,
        },
        builder,
    )
    .fields(fields)
}

fn id_field() -> FieldDescriptor {
    FieldDescriptor::string("id", "Workspace", "Workspace id to analyze.").required()
}

fn scope_fields() -> Vec<FieldDescriptor> {
    vec![
        id_field(),
        FieldDescriptor::path(
            "path_prefix",
            "Path prefix",
            "Restrict analysis to files under this relative directory.",
        ),
        FieldDescriptor::list(
            "include",
            "Include globs",
            "Keep only paths matching these globs.",
        ),
        FieldDescriptor::list(
            "exclude",
            "Exclude globs",
            "Skip paths matching these globs.",
        ),
        FieldDescriptor::list(
            "languages",
            "Languages",
            "Restrict analysis to these language names.",
        ),
    ]
}

fn insert_scope(
    map: &mut Map<String, Value>,
    values: &Map<String, Value>,
) -> Result<(), ActionError> {
    map.insert(
        "id".to_owned(),
        json!(build::required_string(values, "id")?),
    );
    if let Some(path_prefix) = build::string(values, "path_prefix") {
        map.insert("path_prefix".to_owned(), json!(path_prefix));
    }
    let include = build::string_list(values, "include");
    if !include.is_empty() {
        map.insert("include".to_owned(), json!(include));
    }
    let exclude = build::string_list(values, "exclude");
    if !exclude.is_empty() {
        map.insert("exclude".to_owned(), json!(exclude));
    }
    let languages = build::string_list(values, "languages");
    if !languages.is_empty() {
        map.insert("languages".to_owned(), json!(languages));
    }
    Ok(())
}

fn build_scope_route(
    path: &'static str,
    values: &Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    let mut map = Map::new();
    insert_scope(&mut map, values)?;
    Ok(ActionRequest {
        method: "POST",
        path,
        body: Value::Object(map),
    })
}

fn build_validation_syntax(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut map = Map::new();
    map.insert(
        "id".to_owned(),
        json!(build::required_string(values, "id")?),
    );
    map.insert(
        "path".to_owned(),
        json!(build::required_string(values, "path")?),
    );
    if let Some(symbol) = build::string(values, "symbol") {
        map.insert("symbol".to_owned(), json!(symbol));
    }
    if let Some(symbol_kind) = build::string(values, "symbol_kind") {
        map.insert("symbol_kind".to_owned(), json!(symbol_kind));
    }
    Ok(ActionRequest {
        method: "POST",
        path: "/api/validation/syntax",
        body: Value::Object(map),
    })
}

fn build_validation_snippet(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    Ok(ActionRequest {
        method: "POST",
        path: "/api/validation/snippet",
        body: json!({
            "language": build::required_string(values, "language")?,
            "code": build::required_string(values, "code")?,
        }),
    })
}

fn build_validation_snippets(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let raw = build::required_string(values, "snippets")?;
    let snippets: Vec<crate::routes::validation::SnippetItemRequest> =
        serde_json::from_str(&raw)
            .map_err(|error| ActionError::field("snippets", format!("invalid JSON: {error}")))?;
    if snippets.is_empty() {
        return Err(ActionError::field(
            "snippets",
            "must name at least one snippet",
        ));
    }
    Ok(ActionRequest {
        method: "POST",
        path: "/api/validation/snippets",
        body: json!({ "snippets": snippets }),
    })
}

fn build_validation_references(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut map = Map::new();
    insert_scope(&mut map, values)?;
    if let Some(path) = build::string(values, "path") {
        map.insert("path".to_owned(), json!(path));
    }
    Ok(ActionRequest {
        method: "POST",
        path: "/api/validation/references",
        body: Value::Object(map),
    })
}

fn build_scope_consistency(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_scope_route("/api/validation/consistency", values)
}

fn build_scope_stats(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_scope_route("/api/validation/stats", values)
}

fn build_validation_architecture_rules(
    values: &Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    let mut map = Map::new();
    insert_scope(&mut map, values)?;
    if let Some(raw) = build::string(values, "rules") {
        let rules: Vec<crate::intelligence::rules::RuleSpec> = serde_json::from_str(&raw)
            .map_err(|error| ActionError::field("rules", format!("invalid JSON: {error}")))?;
        map.insert("rules".to_owned(), json!(rules));
    }
    Ok(ActionRequest {
        method: "POST",
        path: "/api/validation/architecture-rules",
        body: Value::Object(map),
    })
}

fn build_scope_api_surface(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_scope_route("/api/analysis/api-surface", values)
}

fn build_scope_data_models(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_scope_route("/api/analysis/data-models", values)
}

fn build_scope_entrypoints(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_scope_route("/api/analysis/entrypoints", values)
}

fn build_scope_service_graph(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_scope_route("/api/analysis/service-graph", values)
}

fn build_scope_call_graph(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_scope_route("/api/analysis/call-graph", values)
}

fn build_analysis_docs(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut map = Map::new();
    insert_scope(&mut map, values)?;
    if let Some(format) = build::string(values, "format") {
        map.insert("format".to_owned(), json!(format));
    }
    if let Some(title) = build::string(values, "title") {
        map.insert("title".to_owned(), json!(title));
    }
    Ok(ActionRequest {
        method: "POST",
        path: "/api/analysis/docs",
        body: Value::Object(map),
    })
}

/// One entry per analysis family, plus the hunt job and validation/analysis route entries.
#[must_use]
#[allow(clippy::too_many_lines)] // reason: one static list of catalog entries for this group.
pub fn entries() -> Vec<ActionEntry> {
    vec![
        entry(
            AnalyzeFamily::Structure,
            "Structure analysis",
            "Files, symbols and lines of code from the tree-sitter outline.",
            build_structure,
        ),
        entry(
            AnalyzeFamily::Complexity,
            "Complexity analysis",
            "Bounded per-function complexity metrics (top-N).",
            build_complexity,
        ),
        entry(
            AnalyzeFamily::Duplication,
            "Duplication analysis",
            "Deterministic exact, normalized and near code-duplication clusters.",
            build_duplication,
        ),
        entry(
            AnalyzeFamily::Dependency,
            "Dependency inventory",
            "Lockfile/manifest dependency inventory.",
            build_dependency,
        ),
        entry(
            AnalyzeFamily::Quality,
            "Quality linters",
            "Existing linter diagnostics (clippy, ruff, eslint, go vet).",
            build_quality,
        ),
        entry(
            AnalyzeFamily::Hunts,
            "Security hunts",
            "Security rules from clippy, ruff S rules and semgrep community rules.",
            build_hunts,
        ),
        ActionEntry::new(
            "job.hunt",
            ActionGroup::Analysis,
            "Bug hunt",
            "Run deterministic bug-hunter detectors over a source tree in the worker process; \
             returns normalized findings with stable fingerprints, no LLM and no Pod.",
            ExecutionTarget::Job,
            ActionBinding::Job(JobKind::Hunt),
            JOB_ENDPOINT,
            build_hunt,
        )
        .fields(hunt_fields())
        .requires_source(),
        ActionEntry::new(
            "job.hunt_recheck",
            ActionGroup::Analysis,
            "Bug hunt recheck",
            "Run the bug-hunter detectors and compare finding fingerprints against a completed \
             baseline hunt job, reporting new, fixed and unchanged findings.",
            ExecutionTarget::Job,
            ActionBinding::Job(JobKind::Hunt),
            JOB_ENDPOINT,
            build_hunt_recheck,
        )
        .fields(hunt_recheck_fields())
        .requires_source(),
        ActionEntry::new(
            "job.closure_audit",
            ActionGroup::Analysis,
            "Closure audit",
            "Audit closed GitHub work against a source tree with fixed deterministic rules; \
             returns evidence-backed findings with stable fingerprints, no LLM and no Pod.",
            ExecutionTarget::Job,
            ActionBinding::Job(JobKind::ClosureAudit),
            JOB_ENDPOINT,
            build_closure_audit,
        )
        .fields(closure_audit_fields())
        .requires_source(),
        ActionEntry::new(
            "job.closure_snapshot",
            ActionGroup::Analysis,
            "Closure snapshot",
            "Capture closed issues, closed pull requests and marker-bearing patch lines from an \
             allowlisted GitHub repository as a deterministic coding.closures/1 snapshot.",
            ExecutionTarget::Job,
            ActionBinding::Job(JobKind::ClosureAudit),
            JOB_ENDPOINT,
            build_closure_snapshot,
        )
        .fields(closure_snapshot_fields()),
        route_entry(
            "validation.syntax",
            "Syntax validation",
            "Validate a workspace file, function or class with tree-sitter; parse failure is not a pass.",
            "/api/validation/syntax",
            vec![
                id_field(),
                FieldDescriptor::new(
                    "path",
                    "File",
                    "Workspace-relative file path to validate.",
                    crate::action_catalog::FieldKind::File,
                )
                .required(),
                FieldDescriptor::new(
                    "symbol",
                    "Symbol",
                    "Optional symbol name to slice and parse.",
                    crate::action_catalog::FieldKind::Symbol,
                ),
                FieldDescriptor::choice(
                    "symbol_kind",
                    "Symbol kind",
                    "Symbol kind family to select.",
                    &["function", "class", "any"],
                ),
            ],
            build_validation_syntax,
        ),
        route_entry(
            "validation.snippet",
            "Snippet validation",
            "Validate one code snippet (including multi-line code) with tree-sitter under an explicit language.",
            "/api/validation/snippet",
            vec![
                FieldDescriptor::choice(
                    "language",
                    "Language",
                    "Snippet language.",
                    crate::intelligence::validation::SUPPORTED_LANGUAGES,
                )
                .required(),
                FieldDescriptor::new(
                    "code",
                    "Code",
                    "Code snippet to parse (at most 256 KiB).",
                    crate::action_catalog::FieldKind::Snippet,
                )
                .required(),
            ],
            build_validation_snippet,
        ),
        route_entry(
            "validation.snippets",
            "Batch snippet validation",
            "Validate up to 32 snippets in one request (512 KiB combined), returning per-snippet parse status.",
            "/api/validation/snippets",
            vec![
                FieldDescriptor::text(
                    "snippets",
                    "Snippets JSON",
                    "JSON array of {name?, language, code} objects (at least one).",
                )
                .required()
                .limits(FieldLimits {
                    min_items: Some(1),
                    ..FieldLimits::default()
                }),
            ],
            build_validation_snippets,
        ),
        route_entry(
            "validation.references",
            "Reference checks",
            "Check workspace imports and call references, reporting unresolved relative imports and calls.",
            "/api/validation/references",
            {
                let mut fields = scope_fields();
                fields.insert(
                    1,
                    FieldDescriptor::new(
                        "path",
                        "File",
                        "Optional single file to check.",
                        crate::action_catalog::FieldKind::File,
                    ),
                );
                fields
            },
            build_validation_references,
        ),
        route_entry(
            "validation.consistency",
            "Consistency checks",
            "Run duplicate-symbol, unresolved-import, route-handler, duplicate-table and syntax checks.",
            "/api/validation/consistency",
            scope_fields(),
            build_scope_consistency,
        ),
        route_entry(
            "validation.architecture_rules",
            "Architecture rules",
            "Evaluate no_import, layers, no_cycles and max_fan_out rules over the code graph with offending edges.",
            "/api/validation/architecture-rules",
            {
                let mut fields = scope_fields();
                fields.push(FieldDescriptor::text(
                    "rules",
                    "Rules JSON",
                    "JSON array of rule objects ({kind, name?, from?, forbid?, layers?, max?, unit?}); empty loads .coding/architecture.json.",
                ));
                fields
            },
            build_validation_architecture_rules,
        ),
        route_entry(
            "validation.stats",
            "Graph statistics and centrality",
            "Bounded fan-in/fan-out rankings and approximate PageRank over the code graph.",
            "/api/validation/stats",
            scope_fields(),
            build_scope_stats,
        ),
        route_entry(
            "analysis.api_surface",
            "API surface",
            "HTTP routes and resolved handler symbols extracted from source.",
            "/api/analysis/api-surface",
            scope_fields(),
            build_scope_api_surface,
        ),
        route_entry(
            "analysis.data_models",
            "Data tables and models",
            "SQL migration tables and model-like symbols with inferred name matches.",
            "/api/analysis/data-models",
            scope_fields(),
            build_scope_data_models,
        ),
        route_entry(
            "analysis.entrypoints",
            "Entrypoints",
            "Runtime entrypoints: HTTP routes and main symbols.",
            "/api/analysis/entrypoints",
            scope_fields(),
            build_scope_entrypoints,
        ),
        route_entry(
            "analysis.service_graph",
            "Service graph",
            "Component-level graph with aggregated import and call edges.",
            "/api/analysis/service-graph",
            scope_fields(),
            build_scope_service_graph,
        ),
        route_entry(
            "analysis.call_graph",
            "Call graph",
            "Symbol call graph with confidence-labelled edges.",
            "/api/analysis/call-graph",
            scope_fields(),
            build_scope_call_graph,
        ),
        route_entry(
            "analysis.docs",
            "Generate documentation",
            "Deterministic markdown or JSON documentation from the code graph and symbols.",
            "/api/analysis/docs",
            {
                let mut fields = scope_fields();
                fields.push(FieldDescriptor::choice(
                    "format",
                    "Format",
                    "Output format.",
                    &["markdown", "json"],
                ));
                fields.push(FieldDescriptor::string(
                    "title",
                    "Title",
                    "Optional document title.",
                ));
                fields
            },
            build_analysis_docs,
        ),
    ]
}
