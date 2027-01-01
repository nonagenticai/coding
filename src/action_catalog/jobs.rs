//! Catalog entries for every accepted job kind (`POST /api/jobs`).

use serde_json::{Map, Value, json};

use crate::action_catalog::build::{self, ActionError, ActionRequest};
use crate::action_catalog::{
    ActionBinding, ActionBuilder, ActionEntry, ActionGroup, Endpoint, ExecutionTarget,
    FieldDescriptor, FieldKind, FieldLimits,
};
use crate::domain::MAX_ANALYZE_SCOPE_GLOBS;
use crate::domain::{
    AnalyzeFamily, AnalyzeScope, AnalyzeSpec, CommandServices, CommandSpec, EvaluateSpec,
    GithubOperation, GithubSpec, IntelligenceDiagram, IntelligenceSpec, JobKind, NamedSource,
    OutputSpec, ParityAuthMode, ParityBehaviourSpec, ParitySchemaSpec, ParitySpec, Profile,
    ReadSpec, RepoCreateSpec, UpgradeEcosystem, UpgradeMode, UpgradeSpec,
};

const JOB_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/jobs",
};
const PROFILES: &[&str] = &["rust", "python", "js", "go", "c", "java", "csharp"];
const EVALUATE_KINDS: &[&str] = &["check", "test", "lint", "build"];
const UPGRADE_MODES: &[&str] = &["in_range", "latest", "all", "major"];
const UPGRADE_ECOSYSTEMS: &[&str] = &["rust", "python", "javascript", "go"];
const ANALYZE_FAMILIES: &[&str] = &[
    "structure",
    "complexity",
    "duplication",
    "dependency",
    "quality",
    "hunts",
    "documentation",
    "design",
    "tests",
    "data_architecture",
];
const GITHUB_OPERATIONS: &[&str] = &[
    "pr_state",
    "pr_checks",
    "pr_files",
    "pr_comments",
    "issue",
    "issue_comments",
    "branch",
    "compare",
    "pr_comment",
    "issue_comment",
];

fn source() -> FieldDescriptor {
    FieldDescriptor::source(
        "source",
        "Source",
        "Where the code comes from: a workspace {kind:\"workspace\", id}, an uploaded archive \
         {kind:\"upload\", id}, a git clone {kind:\"git\", url, ref} or inline files.",
    )
    .required()
}

fn optional_source() -> FieldDescriptor {
    FieldDescriptor::source(
        "source",
        "Source",
        "Where the code comes from: a workspace, an uploaded archive, a git clone or inline files.",
    )
}

fn profile() -> FieldDescriptor {
    FieldDescriptor::choice(
        "profile",
        "Profile",
        "Toolchain family; omitted detects from the source tree.",
        PROFILES,
    )
    .default_value(json!("rust"))
}

fn timeout_seconds() -> FieldDescriptor {
    FieldDescriptor::integer(
        "timeout_seconds",
        "Timeout (seconds)",
        "Job timeout in seconds, 1..=86400.",
        1,
        86_400,
    )
    .default_value(json!(900))
}

fn idempotency_key() -> FieldDescriptor {
    FieldDescriptor::string(
        "idempotency_key",
        "Idempotency key",
        "Replay with the same key returns the original job for this tenant.",
    )
}

fn option_fields(include_test_options: bool) -> Vec<FieldDescriptor> {
    let mut fields = vec![
        FieldDescriptor::boolean(
            "skip_doc_tests",
            "Skip doc tests",
            "Rust check/test only: omit the doctest step.",
        ),
        FieldDescriptor::string(
            "test_filter",
            "Test filter",
            "Restrict test/check to matching tests (nextest -E, pytest -k, bun -t, npm -- filter).",
        )
        .limits(build::string_limits(512)),
        FieldDescriptor::boolean(
            "integration",
            "Integration tests",
            "test/check on java, go or csharp: run the integration-test plan.",
        ),
        FieldDescriptor::list(
            "build_args",
            "Build args",
            "Extra allowlisted build-tool arguments for test/check/build/lint on java, csharp, go.",
        ),
    ];
    if include_test_options {
        fields.push(FieldDescriptor::boolean(
            "coverage",
            "Coverage",
            "test only: compute a coverage report into result.coverage.",
        ));
        fields.push(FieldDescriptor::boolean(
            "list_tests",
            "List tests",
            "test only: list test names into result.list_tests instead of running them.",
        ));
        fields.push(FieldDescriptor::boolean(
            "race",
            "Race detector",
            "Go test only: run go test with -race.",
        ));
    }
    fields
}

/// The fields of a kind that runs the test suite; only `test` can be partitioned or limited to test
/// targets.
fn suite_fields(test_only: bool) -> Vec<FieldDescriptor> {
    let mut fields = gate_fields(true);
    fields.extend(build::test_run_fields(test_only));
    fields.extend(build::build_selection_fields(test_only));
    fields
}

/// The fields of a kind that compiles without running tests.
fn compile_fields() -> Vec<FieldDescriptor> {
    let mut fields = gate_fields(false);
    fields.extend(build::build_selection_fields(false));
    fields
}

fn gate_fields(include_test_options: bool) -> Vec<FieldDescriptor> {
    let mut fields = vec![source(), profile(), timeout_seconds(), idempotency_key()];
    fields.extend(option_fields(include_test_options));
    fields
}

fn entry(
    kind: JobKind,
    title: &str,
    description: &str,
    fields: Vec<FieldDescriptor>,
    builder: ActionBuilder,
) -> ActionEntry {
    ActionEntry::new(
        format!("job.{}", kind.as_str()),
        ActionGroup::Execution,
        title,
        description,
        ExecutionTarget::Job,
        ActionBinding::Job(kind),
        JOB_ENDPOINT,
        builder,
    )
    .fields(fields)
}

fn gate(kind: JobKind, values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build::job_request(kind, values, |_| Ok(()))
}

fn build_test(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    gate(JobKind::Test, values)
}

fn build_lint(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    gate(JobKind::Lint, values)
}

fn build_build(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    gate(JobKind::Build, values)
}

fn build_check(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    gate(JobKind::Check, values)
}

fn build_format(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    gate(JobKind::Format, values)
}

fn build_lock(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    gate(JobKind::Lock, values)
}

fn build_scan(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    gate(JobKind::Scan, values)
}

fn build_sbom(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    gate(JobKind::Sbom, values)
}

fn build_sbom_vulns(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    gate(JobKind::SbomVulns, values)
}

fn build_crate_map(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    gate(JobKind::CrateMap, values)
}

fn build_command(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build::job_request(JobKind::Command, values, |input| {
        let postgres = build::boolean(values, "services_postgres").unwrap_or(false);
        let redis = build::boolean(values, "services_redis").unwrap_or(false);
        input.command = Some(CommandSpec {
            argv: build::string_list(values, "argv"),
            cwd: build::string(values, "cwd"),
            mutates: build::boolean(values, "mutates").unwrap_or(false),
            services: (postgres || redis).then_some(CommandServices { postgres, redis }),
            timeout: build::u64_field(values, "timeout")?,
        });
        Ok(())
    })
}

fn build_evaluate(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build::job_request(JobKind::Evaluate, values, |input| {
        let evaluate_profile = match build::string(values, "profile") {
            Some(value) if value != "rust" => Some(
                serde_json::from_value::<Profile>(Value::String(value))
                    .map_err(|error| ActionError::field("profile", error.to_string()))?,
            ),
            _ => None,
        };
        let kind = build::string(values, "evaluate_kind")
            .map(|value| {
                JobKind::parse(&value)
                    .ok_or_else(|| ActionError::field("evaluate_kind", "unknown kind"))
            })
            .transpose()?;
        input.evaluate = Some(EvaluateSpec {
            changes: build::typed_list(values, "changes")?,
            expected_revision: build::i64_field(values, "expected_revision")?,
            profile: evaluate_profile,
            kind,
            target: build::string(values, "target"),
        });
        Ok(())
    })
}

fn build_analyze(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build::job_request(JobKind::Analyze, values, |input| {
        let families: Vec<AnalyzeFamily> = build::typed_list(values, "families")?;
        input.analyze = Some(AnalyzeSpec {
            families,
            scope: AnalyzeScope {
                path_prefix: build::string(values, "path_prefix"),
                include: build::string_list(values, "include"),
                exclude: build::string_list(values, "exclude"),
                languages: build::string_list(values, "languages"),
            },
            duplication: crate::domain::DuplicationOptions::default(),
            ..AnalyzeSpec::default()
        });
        Ok(())
    })
}

fn build_image_scan(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    if build::string(values, "image").is_none() && !values.contains_key("source") {
        return Err(ActionError::new(
            "image_scan requires image (a container reference) or source (a Dockerfile tree)",
        ));
    }
    build::job_request(JobKind::ImageScan, values, |input| {
        input.image = build::string(values, "image");
        Ok(())
    })
}

fn build_github_job(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build::job_request(JobKind::Github, values, |input| {
        let operation: GithubOperation = parse_enum(values, "operation", "github operation")?;
        let repo = build::required_string(values, "repo")?;
        input.github = Some(GithubSpec {
            operation,
            repo,
            number: build::u64_field(values, "number")?,
            git_ref: build::string(values, "ref"),
            base: build::string(values, "base"),
            body: build::string(values, "body"),
            page: build::u32_field(values, "page")?,
            per_page: build::u32_field(values, "per_page")?,
        });
        Ok(())
    })
}

fn build_github_op(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build::job_request(JobKind::GithubOp, values, |input| {
        let output = OutputSpec {
            repo: build::required_string(values, "repo")?,
            base: build::string(values, "base").unwrap_or_else(|| "main".to_owned()),
            branch_prefix: build::string(values, "branch_prefix")
                .unwrap_or_else(|| "coding/deliver".to_owned()),
            title: build::required_string(values, "title")?,
            body: build::string(values, "body").unwrap_or_default(),
            branch: build::string(values, "branch"),
            commit_message: build::string(values, "commit_message"),
            draft: build::boolean(values, "draft").unwrap_or(false),
            include: build::string_list(values, "include"),
            exclude: build::string_list(values, "exclude"),
            root: build::string(values, "root"),
            prune: build::boolean(values, "prune").unwrap_or(false),
            mark_ready: build::boolean(values, "mark_ready").unwrap_or(false),
            allow_moved_base: build::boolean(values, "allow_moved_base").unwrap_or(false),
            expected_head: build::string(values, "expected_head"),
        };
        input.output = Some(output);
        Ok(())
    })
}

fn build_upgrade(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build::job_request(JobKind::DependencyUpgrade, values, |input| {
        let mode = match build::string(values, "mode").as_deref() {
            None | Some("in_range") => UpgradeMode::InRange,
            Some("latest" | "all" | "major") => UpgradeMode::Latest,
            Some(other) => {
                return Err(ActionError::field(
                    "mode",
                    format!("unknown upgrade mode {other:?}; use in_range or latest"),
                ));
            }
        };
        let ecosystem = build::string(values, "ecosystem")
            .map(|raw| {
                serde_json::from_value::<UpgradeEcosystem>(Value::String(raw)).map_err(|error| {
                    ActionError::field("ecosystem", format!("invalid value: {error}"))
                })
            })
            .transpose()?;
        input.upgrade = Some(UpgradeSpec {
            apply: build::boolean(values, "apply").unwrap_or(false),
            packages: build::string_list(values, "packages"),
            mode,
            ecosystem,
        });
        Ok(())
    })
}

fn build_repo_create(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build::job_request(JobKind::RepoCreate, values, |input| {
        input.repo_create = Some(RepoCreateSpec {
            repo: build::required_string(values, "repo")?,
            private: build::boolean(values, "private").unwrap_or(true),
            description: build::string(values, "description"),
        });
        Ok(())
    })
}

fn build_read(kind: JobKind, values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build::job_request(kind, values, |input| {
        input.read = Some(ReadSpec {
            repo: build::required_string(values, "repo")?,
            git_ref: build::string(values, "ref").unwrap_or_else(|| "main".to_owned()),
            path: build::string(values, "path"),
            prefix: build::string(values, "prefix"),
            limit: build::u32_field(values, "limit")?,
        });
        Ok(())
    })
}

fn build_repo_tree(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_read(JobKind::RepoTree, values)
}

fn build_repo_file(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_read(JobKind::RepoFile, values)
}

#[allow(clippy::too_many_lines)] // reason: one typed intelligence spec built from flat fields.
fn build_intelligence(
    kind: JobKind,
    values: &Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    build::job_request(kind, values, |input| {
        let diagrams: Vec<IntelligenceDiagram> = match build::string(values, "diagrams") {
            Some(raw) => serde_json::from_str(&raw)
                .map_err(|error| ActionError::field("diagrams", error.to_string()))?,
            None => Vec::new(),
        };
        if kind == JobKind::Diagram && diagrams.is_empty() {
            return Err(ActionError::field(
                "diagrams",
                "must name at least one diagram",
            ));
        }
        let anchors: Vec<crate::intelligence::traceability::AnchorInput> =
            match build::string(values, "anchors") {
                Some(raw) => serde_json::from_str(&raw)
                    .map_err(|error| ActionError::field("anchors", error.to_string()))?,
                None => Vec::new(),
            };
        input.intelligence = Some(IntelligenceSpec {
            path_prefix: build::string(values, "path_prefix"),
            include: build::string_list(values, "include"),
            exclude: build::string_list(values, "exclude"),
            languages: build::string_list(values, "languages"),
            analyses: build::string_list(values, "analyses"),
            diagrams,
            anchors,
            paths: build::string_list(values, "paths"),
            include_workspace_diff: build::boolean(values, "include_workspace_diff"),
        });
        Ok(())
    })
}

fn build_graph(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_intelligence(JobKind::Graph, values)
}

fn build_diagram(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_intelligence(JobKind::Diagram, values)
}

fn build_architecture(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_intelligence(JobKind::Architecture, values)
}

fn build_traceability(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_intelligence(JobKind::Traceability, values)
}

fn build_impact(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_intelligence(JobKind::Impact, values)
}

fn build_redundancy(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_intelligence(JobKind::Redundancy, values)
}

/// A parity job compares a target source against at least one origin source.
const MIN_PARITY_SOURCES: usize = 2;

fn build_parity(kind: JobKind, values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build::job_request(kind, values, |input| {
        let sources: Vec<NamedSource> = build::typed_list(values, "sources")?;
        if sources.len() < MIN_PARITY_SOURCES {
            return Err(ActionError::field(
                "sources",
                format!("must carry at least {MIN_PARITY_SOURCES} named sources"),
            ));
        }
        input.sources = sources;
        if let Some(profile) = build::string(values, "profile")
            && profile != "rust"
        {
            return Err(ActionError::field(
                "profile",
                "must be omitted when sources are named; each named source carries its profile",
            ));
        }
        if kind != JobKind::ParitySchema && values.contains_key("schema") {
            return Err(ActionError::field(
                "schema",
                format!(
                    "unknown field for {}: only parity_schema reads schema",
                    kind.as_str()
                ),
            ));
        }
        if kind != JobKind::ParityBehaviour && values.contains_key("behaviour") {
            return Err(ActionError::field(
                "behaviour",
                format!(
                    "unknown field for {}: only parity_behaviour reads behaviour",
                    kind.as_str()
                ),
            ));
        }
        let schema: Option<ParitySchemaSpec> = match build::string(values, "schema") {
            Some(raw) => Some(
                serde_json::from_str(&raw)
                    .map_err(|error| ActionError::field("schema", error.to_string()))?,
            ),
            None => None,
        };
        let behaviour: Option<ParityBehaviourSpec> = match build::string(values, "behaviour") {
            Some(raw) => Some(
                serde_json::from_str(&raw)
                    .map_err(|error| ActionError::field("behaviour", error.to_string()))?,
            ),
            None => None,
        };
        if kind == JobKind::ParityBehaviour && behaviour.is_none() {
            return Err(ActionError::field(
                "behaviour",
                "is required for parity_behaviour",
            ));
        }
        input.parity = Some(ParitySpec {
            target: build::string(values, "target").unwrap_or_else(|| "target".to_owned()),
            routes: Vec::new(),
            schema,
            behaviour,
            path_prefix_map: std::collections::BTreeMap::new(),
            ignore_routes: Vec::new(),
            auth: ParityAuthMode::default(),
            document_paths: std::collections::BTreeMap::new(),
        });
        Ok(())
    })
}

fn build_parity_openapi(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_parity(JobKind::ParityOpenapi, values)
}

fn build_parity_schema(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_parity(JobKind::ParitySchema, values)
}

fn build_parity_behaviour(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_parity(JobKind::ParityBehaviour, values)
}

fn parse_enum<T: serde::de::DeserializeOwned>(
    values: &Map<String, Value>,
    key: &str,
    label: &str,
) -> Result<T, ActionError> {
    let raw = build::required_string(values, key)?;
    serde_json::from_value(Value::String(raw))
        .map_err(|error| ActionError::field(key, format!("invalid {label}: {error}")))
}

fn parity_fields(kind: JobKind) -> Vec<FieldDescriptor> {
    let mut fields = vec![
        FieldDescriptor::new(
            "sources",
            "Named sources",
            "At least two named sources, each with name, profile and source; the target carries \
             the rewrite contract and the others are pinned origins.",
            FieldKind::NamedSources,
        )
        .required(),
        FieldDescriptor::string(
            "target",
            "Target source",
            "Name of the source whose contract is compared (default target).",
        )
        .default_value(json!("target")),
    ];
    // The domain validator closes each kind's contract fields: parity_openapi rejects both,
    // parity_schema rejects behaviour, and parity_behaviour rejects schema.
    if kind == JobKind::ParitySchema {
        fields.push(FieldDescriptor::text(
            "schema",
            "Schema contract",
            "JSON object matching the typed parity schema contract (parity_schema).",
        ));
    }
    if kind == JobKind::ParityBehaviour {
        fields.push(
            FieldDescriptor::text(
                "behaviour",
                "Behaviour contract",
                "JSON object matching the typed parity behaviour contract (parity_behaviour).",
            )
            .required(),
        );
    }
    fields
}

/// Every job-kind entry.
#[allow(clippy::too_many_lines)] // reason: declarative catalog table of action entries; splitting it would scatter the registry
#[must_use]
pub fn entries() -> Vec<ActionEntry> {
    vec![
        entry(
            JobKind::Test,
            "Run tests",
            "Run the repository's test suite and return normalized results.",
            suite_fields(true),
            build_test,
        ),
        entry(
            JobKind::Lint,
            "Run linters",
            "Run the repository's linters/formatters and return their parsed output.",
            compile_fields(),
            build_lint,
        ),
        entry(
            JobKind::Build,
            "Build",
            "Compile or build the repository.",
            compile_fields(),
            build_build,
        ),
        entry(
            JobKind::Check,
            "Pre-commit check",
            "Format, lint and test the repository in one Pod and one clone.",
            suite_fields(false),
            build_check,
        ),
        entry(
            JobKind::Format,
            "Format",
            "Rewrite the tree with its formatter and return the changed files; the workspace is \
             not touched by the job itself.",
            vec![
                source(),
                profile(),
                timeout_seconds(),
                idempotency_key(),
            ],
            build_format,
        ),
        entry(
            JobKind::Lock,
            "Refresh lockfile",
            "Re-resolve the lockfile and return the changed lockfile(s).",
            vec![
                source(),
                profile(),
                timeout_seconds(),
                idempotency_key(),
            ],
            build_lock,
        ),
        entry(
            JobKind::Command,
            "Run command",
            "Execute one bounded, allowlisted argv directly in the Pod (no shell).",
            vec![
                source(),
                profile(),
                timeout_seconds(),
                idempotency_key(),
                FieldDescriptor::list(
                    "argv",
                    "argv",
                    "Program and arguments; argv[0] and its subcommand are allowlisted. A repository script runs as [\"bash\", \"<relative path>\", args...]; bash -c is refused.",
                )
                .required(),
                FieldDescriptor::path("cwd", "Working directory", "Relative directory inside the source tree."),
                FieldDescriptor::boolean(
                    "mutates",
                    "Mutates files",
                    "Return changed files (gzip+base64) instead of only command output.",
                ),
                FieldDescriptor::integer("timeout", "Command timeout (seconds)", "Per-command timeout; omitted uses the job deadline.", 1, 86_400),
                FieldDescriptor::boolean("services_postgres", "Postgres service", "Start a throwaway PostgreSQL and export its URL."),
                FieldDescriptor::boolean("services_redis", "Redis service", "Start a throwaway Redis and export its URL."),
            ],
            build_command,
        ),
        entry(
            JobKind::Evaluate,
            "Evaluate edits",
            "Apply proposed edits to an ephemeral copy, run the profile's check plan and return \
             the diff and checks without touching the workspace.",
            vec![
                source(),
                profile(),
                timeout_seconds(),
                idempotency_key(),
                FieldDescriptor::new("changes", "Changes", "Workspace edit operations to trial (write, edit, patch, mkdir, delete, move, copy).", FieldKind::Edits),
                FieldDescriptor::integer("expected_revision", "Expected revision", "Refuse a stale workspace with revision_conflict.", 0, i64::MAX),
                FieldDescriptor::choice("evaluate_kind", "Plan", "Which runnable plan to evaluate with; omitted means check.", EVALUATE_KINDS),
                FieldDescriptor::string("target", "Target slice", "Named slice whose workspace receives the changes."),
            ],
            build_evaluate,
        ),
        entry(
            JobKind::Analyze,
            "Analyze",
            "Run static-analysis families over a source tree: structure, complexity, duplication, \
             dependency inventory, quality linters and security hunts.",
            vec![
                source(),
                timeout_seconds(),
                idempotency_key(),
                FieldDescriptor::new("families", "Families", "Families to run; empty means every applicable family.", FieldKind::List)
                    .item_kind(FieldKind::Enum)
                    .enum_values(ANALYZE_FAMILIES),
                FieldDescriptor::path("path_prefix", "Path prefix", "Restrict analysis to files under this relative directory."),
                FieldDescriptor::list("include", "Include globs", "Keep only paths matching these globs (at most 64).")
                    .limits(FieldLimits {
                        max_items: Some(MAX_ANALYZE_SCOPE_GLOBS),
                        ..FieldLimits::default()
                    }),
                FieldDescriptor::list("exclude", "Exclude globs", "Skip paths matching these globs (at most 64).")
                    .limits(FieldLimits {
                        max_items: Some(MAX_ANALYZE_SCOPE_GLOBS),
                        ..FieldLimits::default()
                    }),
                FieldDescriptor::list("languages", "Languages", "Restrict analysis to these language names."),
            ],
            build_analyze,
        ),
        entry(
            JobKind::Scan,
            "Security scan",
            "Scan a source tree for committed secrets, vulnerable dependencies and \
             infrastructure-as-code misconfiguration; degraded checks are reported, never clean.",
            vec![source(), timeout_seconds(), idempotency_key()],
            build_scan,
        ),
        entry(
            JobKind::Sbom,
            "SBOM",
            "Build a software bill of materials over a source tree.",
            vec![source(), timeout_seconds(), idempotency_key()],
            build_sbom,
        ),
        entry(
            JobKind::SbomVulns,
            "SBOM vulnerabilities",
            "Catalog the source tree with syft and scan the SBOM for known vulnerabilities with grype.",
            vec![source(), timeout_seconds(), idempotency_key()],
            build_sbom_vulns,
        ),
        entry(
            JobKind::ImageScan,
            "Image scan",
            "Vulnerability scan of a container image reference or a source tree's Dockerfile.",
            vec![
                optional_source(),
                FieldDescriptor::string("image", "Image", "Container image reference, e.g. ghcr.io/org/name:tag. Omit source when set."),
                timeout_seconds(),
                idempotency_key(),
            ],
            build_image_scan,
        ),
        entry(
            JobKind::Github,
            "GitHub PR/issue read",
            "Read PR state/checks/files/comments or an issue, or post a comment, worker-side.",
            vec![
                FieldDescriptor::choice("operation", "Operation", "GitHub read or comment operation.", GITHUB_OPERATIONS).required(),
                FieldDescriptor::repo("repo", "Repository", "owner/name on github.com.").required(),
                FieldDescriptor::integer("number", "PR/issue number", "PR or issue number for numbered operations.", 1, i64::MAX),
                FieldDescriptor::new("ref", "Ref", "Branch/ref for branch and compare.", FieldKind::Ref),
                FieldDescriptor::new("base", "Base ref", "Base ref for compare.", FieldKind::Ref),
                FieldDescriptor::text("body", "Comment body", "Comment body for pr_comment or issue_comment."),
                FieldDescriptor::integer("page", "Page", "1-based page for paged reads.", 1, 1_000),
                FieldDescriptor::integer("per_page", "Per page", "Items per page (1..=100).", 1, 100),
                timeout_seconds(),
                idempotency_key(),
            ],
            build_github_job,
        )
        .requires_repo(),
        entry(
            JobKind::GithubOp,
            "Deliver branch and PR",
            "Deliver a bounded tree as a branch and a pull request (worker-side; no Pod). An existing branch keeps its commits: the delivery adds one on top of its head and never forces the ref.",
            vec![
                source(),
                FieldDescriptor::repo("repo", "Target repository", "owner/name on github.com.").required(),
                FieldDescriptor::new("base", "Base branch", "Branch the PR is based on.", FieldKind::Ref).default_value(json!("main")),
                FieldDescriptor::string("branch_prefix", "Branch prefix", "Created branch is <prefix>/<job id>.").default_value(json!("coding/deliver")),
                FieldDescriptor::string("title", "PR title", "Required PR title.").required(),
                FieldDescriptor::text("body", "PR body", "Pull request body."),
                FieldDescriptor::new("branch", "Branch", "Explicit branch name, new or existing; must start with <branch_prefix>/.", FieldKind::Ref),
                FieldDescriptor::text("commit_message", "Commit message", "Defaults to title and body."),
                FieldDescriptor::boolean("draft", "Draft", "Open the PR as a draft."),
                FieldDescriptor::list("include", "Include globs", "Deliver only paths matching these globs."),
                FieldDescriptor::list("exclude", "Exclude globs", "Skip paths matching these globs."),
                FieldDescriptor::path("root", "Root", "Workspace subtree whose contents become the repository root."),
                FieldDescriptor::boolean("prune", "Prune", "Delete imported paths absent from the delivered subtree."),
                FieldDescriptor::boolean("mark_ready", "Mark ready", "Mark a draft PR ready for review after creating it."),
                FieldDescriptor::boolean("allow_moved_base", "Allow moved base", "Deliver although the base branch moved past the workspace base, as long as no path changed on both sides. Default false: refuse with workspace_base_stale."),
                FieldDescriptor::string("expected_head", "Expected branch head", "Full SHA the delivery branch must be at; another head is refused with output_branch_moved. With it, a path both sides changed takes the workspace version. Omitted: the commit goes on top of the current head."),
                timeout_seconds(),
                idempotency_key(),
            ],
            build_github_op,
        )
        .requires_repo()
        .requires_source()
        .destructive(),
        entry(
            JobKind::DependencyUpgrade,
            "Upgrade dependencies",
            "Outdated lookup, a lockfile rewrite within manifest constraints (in_range), or an upgrade of every outdated direct dependency to its newest stable release (latest) when apply is set; supported for Rust, Python (uv), JavaScript/TypeScript (npm/pnpm/bun) and Go, with C/C++, Java and C# answering unsupported. Changed files are returned with the outdated list as findings.",
            vec![
                source(),
                profile(),
                timeout_seconds(),
                idempotency_key(),
                FieldDescriptor::boolean("apply", "Apply", "Rewrite manifests/lockfile as needed and return changed files."),
                FieldDescriptor::list("packages", "Packages", "Restrict to these direct dependency names; empty means all outdated."),
                FieldDescriptor::choice(
                    "mode",
                    "Mode",
                    "in_range (default) refreshes the lockfile within manifest constraints; latest bumps every outdated direct dependency to its newest stable release, rewriting the manifest constraints and the lockfile (Rust, Python uv, JavaScript npm/pnpm/bun and Go).",
                    UPGRADE_MODES,
                )
                .default_value(json!("in_range")),
                FieldDescriptor::choice(
                    "ecosystem",
                    "Ecosystem",
                    "Look up or upgrade only this ecosystem; unsupported when its files are not at the project root. Omitted: one ecosystem is detected from the root.",
                    UPGRADE_ECOSYSTEMS,
                ),
            ],
            build_upgrade,
        )
        .destructive(),
        entry(
            JobKind::CrateMap,
            "PyPI to crate map",
            "Return the compiled-in PyPI package to Rust crate mapping.",
            vec![source(), timeout_seconds(), idempotency_key()],
            build_crate_map,
        ),
        entry(
            JobKind::RepoCreate,
            "Create repository",
            "Create a new repository in an allowlisted GitHub organisation (worker-side).",
            vec![
                FieldDescriptor::repo("repo", "Repository", "org/name; the organisation must be allowlisted.").required(),
                FieldDescriptor::boolean("private", "Private", "Whether the new repository is private.").default_value(json!(true)),
                FieldDescriptor::string("description", "Description", "Optional GitHub description (at most 350 characters).").limits(build::string_limits(350)),
                timeout_seconds(),
                idempotency_key(),
            ],
            build_repo_create,
        )
        .destructive(),
        entry(
            JobKind::ParityOpenapi,
            "Parity: OpenAPI diff",
            "Compare the OpenAPI contracts of named sources.",
            parity_fields(JobKind::ParityOpenapi),
            build_parity_openapi,
        ),
        entry(
            JobKind::ParitySchema,
            "Parity: schema diff",
            "Compare database schemas of named sources.",
            parity_fields(JobKind::ParitySchema),
            build_parity_schema,
        ),
        entry(
            JobKind::ParityBehaviour,
            "Parity: behaviour diff",
            "Replay recorded requests against named sources and compare responses.",
            parity_fields(JobKind::ParityBehaviour),
            build_parity_behaviour,
        ),
        entry(
            JobKind::RepoTree,
            "Read repository tree",
            "Return a branch's pinned tree: sorted {path, blob_sha} entries, capped.",
            vec![
                FieldDescriptor::repo("repo", "Repository", "owner/name on github.com.").required(),
                FieldDescriptor::new("ref", "Ref", "Branch, tag or commit.", FieldKind::Ref).default_value(json!("main")),
                FieldDescriptor::path("prefix", "Prefix", "Restrict to entries under this relative path."),
                FieldDescriptor::integer("limit", "Limit", "Most entries to return.", 1, 20_000),
                timeout_seconds(),
                idempotency_key(),
            ],
            build_repo_tree,
        )
        .requires_repo(),
        entry(
            JobKind::RepoFile,
            "Read repository file",
            "Return one file's exact UTF-8 text at a ref with its blob sha and sha256.",
            vec![
                FieldDescriptor::repo("repo", "Repository", "owner/name on github.com.").required(),
                FieldDescriptor::new("ref", "Ref", "Branch, tag or commit.", FieldKind::Ref).default_value(json!("main")),
                FieldDescriptor::path("path", "Path", "File path relative to the repository root.").required(),
                timeout_seconds(),
                idempotency_key(),
            ],
            build_repo_file,
        )
        .requires_repo(),
        entry(
            JobKind::Graph,
            "Code graph",
            "Deterministic multi-language code graph (coding.graph/1) over a source tree.",
            intelligence_fields(false, false),
            build_graph,
        )
        .requires_source(),
        entry(
            JobKind::Diagram,
            "Diagrams",
            "Programmatic UML/architecture diagrams (coding.diagram/1) over a source tree.",
            intelligence_fields(true, false),
            build_diagram,
        )
        .requires_source(),
        entry(
            JobKind::Architecture,
            "Architecture",
            "Architecture artifact bundle (coding.architecture/1) over a source tree.",
            intelligence_fields(false, false),
            build_architecture,
        )
        .requires_source(),
        entry(
            JobKind::Traceability,
            "Traceability",
            "BDD and artifact-anchor traceability (coding.traceability/1) over a source tree.",
            intelligence_fields(false, true),
            build_traceability,
        )
        .requires_source(),
        entry(
            JobKind::Impact,
            "Impact analysis",
            "Change impact (coding.impact/1) for changed paths over a source tree.",
            intelligence_fields(false, false),
            build_impact,
        )
        .requires_source(),
        entry(
            JobKind::Redundancy,
            "Redundancy candidates",
            "Structural redundancy candidates (coding.redundancy/1) over a source tree; candidates for adjudication, not semantic equivalence.",
            intelligence_fields(false, false),
            build_redundancy,
        )
        .requires_source(),
    ]
}

fn intelligence_fields(include_diagrams: bool, include_anchors: bool) -> Vec<FieldDescriptor> {
    let mut fields = vec![
        source(),
        timeout_seconds(),
        idempotency_key(),
        FieldDescriptor::path(
            "path_prefix",
            "Path prefix",
            "Restrict analysis to files under this relative directory.",
        ),
        FieldDescriptor::list(
            "include",
            "Include globs",
            "Keep only paths matching these globs.",
        )
        .limits(FieldLimits {
            max_items: Some(MAX_ANALYZE_SCOPE_GLOBS),
            ..FieldLimits::default()
        }),
        FieldDescriptor::list(
            "exclude",
            "Exclude globs",
            "Skip paths matching these globs.",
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
        FieldDescriptor::list(
            "analyses",
            "Graph analyses",
            "Graph only: cycles, coupling, routes, dead_code, boundaries.",
        ),
        FieldDescriptor::list(
            "paths",
            "Changed paths",
            "Impact only: changed paths relative to the tree root.",
        ),
        FieldDescriptor::boolean(
            "include_workspace_diff",
            "Include workspace diff",
            "Impact only: include the workspace diff when the source is a workspace.",
        ),
    ];
    if include_diagrams {
        fields.push(
            FieldDescriptor::text(
                "diagrams",
                "Diagrams",
                "JSON list of {kind, formats?} entries (at least one); kind is class, package, \
                 component, sequence, er or use_case.",
            )
            .required()
            .limits(FieldLimits {
                min_items: Some(1),
                ..FieldLimits::default()
            }),
        );
    }
    if include_anchors {
        fields.push(FieldDescriptor::string(
            "anchors",
            "Anchors",
            "JSON list of artifact anchors to trace against the tree.",
        ));
    }
    fields
}
