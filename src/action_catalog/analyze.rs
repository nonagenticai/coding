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
use crate::domain::{
    AnalyzeFamily, AnalyzeScope, AnalyzeSpec, AppliedMigration, ChangedLineRange, ChangedSpec,
    CoverageFormat, CoverageInput, CoverageLineCounts, DataArchitectureOptions, DesignOptions,
    DesignRule, DocumentationOptions, DuplicationBudget, DuplicationConfigMode,
    DuplicationGranularity, DuplicationKind, DuplicationMode, DuplicationOptions,
    DuplicationReportMode, JobKind, MAX_DESIGN_ENABLED_RULES, MAX_DESIGN_MAX_FAN_OUT,
    MAX_DESIGN_MAX_FUNCTION_LENGTH, MAX_DESIGN_MAX_NESTING_DEPTH, MAX_DESIGN_MAX_PARAMETERS,
    MAX_DOCUMENTATION_MAX_FILES, MAX_TESTS_FLAKY_TESTS, TestsOptions, TestsThresholds,
};
use crate::hunt::HuntSpec;
use crate::hunt::detectors;
use crate::intelligence::validation::SnippetMode;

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

fn duplication_fields() -> Vec<FieldDescriptor> {
    vec![
        FieldDescriptor::choice(
            "mode",
            "Discovery mode",
            "bounded (default; the /5 caps and quotas) or exhaustive (complete discovery, coding.duplication/6).",
            &["bounded", "exhaustive"],
        ),
        FieldDescriptor::integer(
            "budget_max_pairs_verified",
            "Verification pair budget",
            "Exhaustive only: maximum verification pairs before a resumable partial result (discovery.cursor).",
            1,
            100_000_000,
        ),
        FieldDescriptor::string(
            "cursor",
            "Resume cursor",
            "Exhaustive only: opaque discovery.cursor from a budget-exhausted partial result.",
        ),
        FieldDescriptor::choice(
            "granularity",
            "Granularity",
            "symbol (default), block (AST statement windows) or both. Block requires runner_capabilities.analyze_blocks.",
            &["symbol", "block", "both"],
        ),
        FieldDescriptor::integer(
            "block_min_tokens",
            "Block minimum tokens",
            "Minimum normalised tokens for a block unit (default 30).",
            1,
            10_000,
        ),
        FieldDescriptor::integer(
            "block_min_lines",
            "Block minimum lines",
            "Minimum line span for a block unit (default 3).",
            1,
            1_000,
        ),
        FieldDescriptor::choice(
            "report",
            "Report mode",
            "inline (top-30 clusters, default) or artifact (complete report fetched with POST /api/jobs/artifacts).",
            &["inline", "artifact"],
        ),
        FieldDescriptor::choice(
            "config",
            "Config source",
            "off (default; ignore .jscpd.json) or repo (read its bounded declarative subset).",
            &["off", "repo"],
        ),
        FieldDescriptor::integer(
            "min_tokens",
            "Minimum tokens",
            "Minimum normalised tokens for a unit (1..=100000).",
            1,
            100_000,
        ),
        FieldDescriptor::integer(
            "min_lines",
            "Minimum lines",
            "Minimum line count for a unit (1..=10000).",
            1,
            10_000,
        ),
        FieldDescriptor::integer(
            "min_similarity_bp",
            "Near similarity (bp)",
            "Minimum near-similarity in basis points (default 6500; lowering is recorded).",
            0,
            10_000,
        ),
        FieldDescriptor::list(
            "kinds",
            "Clone kinds",
            "Subset of exact, normalized and near; empty means all three.",
        )
        .item_kind(crate::action_catalog::FieldKind::Enum)
        .enum_values(&["exact", "normalized", "near"]),
        FieldDescriptor::integer(
            "threshold_bp",
            "Gate threshold (bp)",
            "Optional duplication-ratio threshold in basis points; reports a gate verdict, never fails the job.",
            0,
            10_000,
        ),
        FieldDescriptor::boolean(
            "use_default_excludes",
            "Use default excludes",
            "Apply the built-in generated/snapshot/locale/minified exclusions.",
        ),
    ]
}

fn duplication_options(values: &Map<String, Value>) -> Result<DuplicationOptions, ActionError> {
    let config = match build::string(values, "config").as_deref() {
        None | Some("off") => DuplicationConfigMode::Off,
        Some("repo") => DuplicationConfigMode::Repo,
        Some(other) => {
            return Err(ActionError::field(
                "config",
                format!("unsupported value {other:?}; use off or repo"),
            ));
        }
    };
    let mode = match build::string(values, "mode").as_deref() {
        None | Some("bounded") => DuplicationMode::Bounded,
        Some("exhaustive") => DuplicationMode::Exhaustive,
        Some(other) => {
            return Err(ActionError::field(
                "mode",
                format!("unsupported value {other:?}; use bounded or exhaustive"),
            ));
        }
    };
    let report = match build::string(values, "report").as_deref() {
        None | Some("inline") => DuplicationReportMode::Inline,
        Some("artifact") => DuplicationReportMode::Artifact,
        Some(other) => {
            return Err(ActionError::field(
                "report",
                format!("unsupported value {other:?}; use inline or artifact"),
            ));
        }
    };
    let granularity = match build::string(values, "granularity").as_deref() {
        None | Some("symbol") => DuplicationGranularity::Symbol,
        Some("block") => DuplicationGranularity::Block,
        Some("both") => DuplicationGranularity::Both,
        Some(other) => {
            return Err(ActionError::field(
                "granularity",
                format!("unsupported value {other:?}; use symbol, block or both"),
            ));
        }
    };
    let kinds = build::string_list(values, "kinds")
        .into_iter()
        .map(|raw| match raw.as_str() {
            "exact" => Ok(DuplicationKind::Exact),
            "normalized" => Ok(DuplicationKind::Normalized),
            "near" => Ok(DuplicationKind::Near),
            other => Err(ActionError::field(
                "kinds",
                format!("unsupported kind {other:?}; use exact, normalized or near"),
            )),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let min_similarity_bp = build::u32_field(values, "min_similarity_bp")?
        .map(|value| {
            u16::try_from(value)
                .map_err(|_| ActionError::field("min_similarity_bp", "must be between 0 and 10000"))
        })
        .transpose()?;
    let budget = build::u64_field(values, "budget_max_pairs_verified")?
        .map(|max_pairs_verified| DuplicationBudget { max_pairs_verified });
    Ok(DuplicationOptions {
        config,
        mode,
        budget,
        cursor: build::string(values, "cursor"),
        min_tokens: build::u32_field(values, "min_tokens")?,
        min_lines: build::u32_field(values, "min_lines")?,
        min_similarity_bp,
        kinds,
        threshold_bp: build::u32_field(values, "threshold_bp")?,
        report,
        granularity,
        block_min_tokens: build::u32_field(values, "block_min_tokens")?,
        block_min_lines: build::u32_field(values, "block_min_lines")?,
        use_default_excludes: build::boolean(values, "use_default_excludes"),
    })
}

fn build_family(
    family: AnalyzeFamily,
    values: &Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    build_family_with(family, values, &DuplicationOptions::default())
}

fn build_family_with(
    family: AnalyzeFamily,
    values: &Map<String, Value>,
    duplication: &DuplicationOptions,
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
            duplication: duplication.clone(),
            ..AnalyzeSpec::default()
        });
        Ok(())
    })
}

fn documentation_fields() -> Vec<FieldDescriptor> {
    vec![
        FieldDescriptor::integer(
            "max_files",
            "Maximum files",
            "Maximum eligible files read before the scan is marked incomplete (1..=5000).",
            1,
            i64::from(MAX_DOCUMENTATION_MAX_FILES),
        ),
        FieldDescriptor::string(
            "changed_base_revision",
            "Changed base revision",
            "Workspace revision or git ref the change is relative to (docs-sync needs changed_lines in the runner).",
        ),
        FieldDescriptor::text(
            "changed_lines",
            "Changed lines JSON",
            "JSON array of {path, start_line, end_line} changed line ranges for docs-sync (at most 500 files).",
        ),
    ]
}

fn changed_from_values(values: &Map<String, Value>) -> Result<Option<ChangedSpec>, ActionError> {
    let changed_lines: Vec<ChangedLineRange> = match build::string(values, "changed_lines") {
        Some(raw) => serde_json::from_str(&raw).map_err(|error| {
            ActionError::field("changed_lines", format!("invalid JSON: {error}"))
        })?,
        None => Vec::new(),
    };
    let base_revision = build::string(values, "changed_base_revision");
    Ok(if base_revision.is_some() || !changed_lines.is_empty() {
        Some(ChangedSpec {
            base_revision,
            changed_lines,
        })
    } else {
        None
    })
}

fn analyze_scope(values: &Map<String, Value>) -> AnalyzeScope {
    AnalyzeScope {
        path_prefix: build::string(values, "path_prefix"),
        include: build::string_list(values, "include"),
        exclude: build::string_list(values, "exclude"),
        languages: build::string_list(values, "languages"),
    }
}

fn documentation_options(values: &Map<String, Value>) -> Result<DocumentationOptions, ActionError> {
    Ok(DocumentationOptions {
        max_files: build::u32_field(values, "max_files")?,
    })
}

fn build_documentation(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let documentation = documentation_options(values)?;
    let changed = changed_from_values(values)?;
    let scope = analyze_scope(values);
    build::job_request(JobKind::Analyze, values, |input| {
        input.analyze = Some(AnalyzeSpec {
            families: vec![AnalyzeFamily::Documentation],
            scope: scope.clone(),
            changed,
            documentation,
            ..AnalyzeSpec::default()
        });
        Ok(())
    })
}

fn design_fields() -> Vec<FieldDescriptor> {
    vec![
        FieldDescriptor::integer(
            "max_function_length",
            "Maximum function length",
            "Maximum function length in lines before long_function fires (1..=10000; default 50).",
            1,
            i64::from(MAX_DESIGN_MAX_FUNCTION_LENGTH),
        ),
        FieldDescriptor::integer(
            "max_parameters",
            "Maximum parameters",
            "Maximum parameter count before parameter_count fires (1..=255; default 5).",
            1,
            i64::from(MAX_DESIGN_MAX_PARAMETERS),
        ),
        FieldDescriptor::integer(
            "max_nesting_depth",
            "Maximum nesting depth",
            "Maximum nesting depth before nesting_depth fires (1..=64; default 4).",
            1,
            i64::from(MAX_DESIGN_MAX_NESTING_DEPTH),
        ),
        FieldDescriptor::integer(
            "max_fan_out",
            "Maximum fan-out",
            "Maximum outbound imports per module before high_fan_out fires (1..=1000; default 10).",
            1,
            i64::from(MAX_DESIGN_MAX_FAN_OUT),
        ),
        FieldDescriptor::list(
            "enabled_rules",
            "Enabled rules",
            "Rule ids to run: long_function, parameter_count, nesting_depth, \
             boolean_flag_parameter, wildcard_import, circular_import, typing_hygiene, \
             suppressions, dead_code, architecture_rules, fan_out; empty means every rule.",
        )
        .limits(FieldLimits {
            max_items: Some(MAX_DESIGN_ENABLED_RULES),
            ..FieldLimits::default()
        }),
        FieldDescriptor::string(
            "changed_base_revision",
            "Changed base revision",
            "Workspace revision or git ref the change is relative to.",
        ),
        FieldDescriptor::text(
            "changed_lines",
            "Changed lines JSON",
            "JSON array of {path, start_line, end_line} changed line ranges for new-suppression checks (at most 500 files).",
        ),
    ]
}

fn design_options(values: &Map<String, Value>) -> Result<DesignOptions, ActionError> {
    let mut enabled_rules = Vec::new();
    for raw in build::string_list(values, "enabled_rules") {
        let rule = DesignRule::parse(raw.trim()).ok_or_else(|| {
            ActionError::field("enabled_rules", format!("unknown design rule {raw:?}"))
        })?;
        enabled_rules.push(rule);
    }
    Ok(DesignOptions {
        max_function_length: build::u32_field(values, "max_function_length")?,
        max_parameters: build::u32_field(values, "max_parameters")?,
        max_nesting_depth: build::u32_field(values, "max_nesting_depth")?,
        max_fan_out: build::u32_field(values, "max_fan_out")?,
        enabled_rules,
    })
}

fn build_design(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let design = design_options(values)?;
    let changed = changed_from_values(values)?;
    let scope = analyze_scope(values);
    build::job_request(JobKind::Analyze, values, |input| {
        input.analyze = Some(AnalyzeSpec {
            families: vec![AnalyzeFamily::Design],
            scope: scope.clone(),
            changed,
            design,
            ..AnalyzeSpec::default()
        });
        Ok(())
    })
}

fn coverage_format_field(
    value: Option<String>,
    key: &str,
) -> Result<Option<CoverageFormat>, ActionError> {
    let Some(raw) = value else {
        return Ok(None);
    };
    let format = match raw.trim() {
        "lcov" => CoverageFormat::Lcov,
        "pytest_json" => CoverageFormat::PytestJson,
        "llvm_cov_json" => CoverageFormat::LlvmCovJson,
        "go_coverprofile" => CoverageFormat::GoCoverprofile,
        "istanbul_json" => CoverageFormat::IstanbulJson,
        "jacoco" => CoverageFormat::Jacoco,
        "cobertura" => CoverageFormat::Cobertura,
        "gcovr" => CoverageFormat::Gcovr,
        other => {
            return Err(ActionError::field(
                key,
                format!("unknown coverage format {other:?}"),
            ));
        }
    };
    Ok(Some(format))
}

fn coverage_lines_field(
    raw: Option<String>,
    key: &str,
) -> Result<Option<CoverageLineCounts>, ActionError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let counts: CoverageLineCounts = serde_json::from_str(&raw)
        .map_err(|error| ActionError::field(key, format!("invalid JSON: {error}")))?;
    Ok(Some(counts))
}

#[allow(clippy::too_many_lines)] // reason: one closed field list mirrors TestsOptions.
fn tests_fields() -> Vec<FieldDescriptor> {
    vec![
        FieldDescriptor::choice(
            "coverage_format",
            "Coverage format",
            "Format of coverage_report: lcov, pytest_json, llvm_cov_json, go_coverprofile,              istanbul_json, jacoco, cobertura or gcovr.",
            &[
                "lcov",
                "pytest_json",
                "llvm_cov_json",
                "go_coverprofile",
                "istanbul_json",
                "jacoco",
                "cobertura",
                "gcovr",
            ],
        ),
        FieldDescriptor::text(
            "coverage_report",
            "Coverage report",
            "Coverage report text in the chosen format (at most 32 MiB).",
        ),
        FieldDescriptor::text(
            "coverage_lines",
            "Coverage lines JSON",
            "Pre-summarised line counts as JSON {covered, total}.",
        ),
        FieldDescriptor::integer(
            "coverage_pct",
            "Coverage percent",
            "Pre-summarised line coverage percentage (0..=100).",
            0,
            100,
        ),
        FieldDescriptor::integer(
            "coverage_functions_bp",
            "Function coverage bp",
            "Pre-summarised function coverage in basis points (0..=10000).",
            0,
            10_000,
        ),
        FieldDescriptor::integer(
            "coverage_branches_bp",
            "Branch coverage bp",
            "Pre-summarised branch coverage in basis points (0..=10000).",
            0,
            10_000,
        ),
        FieldDescriptor::integer(
            "threshold_lines_bp",
            "Line threshold bp",
            "Minimum line coverage in basis points (0..=10000).",
            0,
            10_000,
        ),
        FieldDescriptor::integer(
            "threshold_functions_bp",
            "Function threshold bp",
            "Minimum function coverage in basis points (0..=10000).",
            0,
            10_000,
        ),
        FieldDescriptor::integer(
            "threshold_branches_bp",
            "Branch threshold bp",
            "Minimum branch coverage in basis points (0..=10000).",
            0,
            10_000,
        ),
        FieldDescriptor::boolean(
            "enforced",
            "Enforced",
            "Whether a failing coverage gate fails the family check (default false, advisory).",
        ),
        FieldDescriptor::list(
            "flaky_tests",
            "Flaky tests",
            "Caller-supplied flaky test names (at most 1000).",
        )
        .limits(FieldLimits {
            max_items: Some(MAX_TESTS_FLAKY_TESTS),
            ..FieldLimits::default()
        }),
        FieldDescriptor::choice(
            "base_coverage_format",
            "Base coverage format",
            "Format of base_coverage_report (same choices as coverage_format).",
            &[
                "lcov",
                "pytest_json",
                "llvm_cov_json",
                "go_coverprofile",
                "istanbul_json",
                "jacoco",
                "cobertura",
                "gcovr",
            ],
        ),
        FieldDescriptor::text(
            "base_coverage_report",
            "Base coverage report",
            "Optional base coverage report text for a read-time delta (at most 32 MiB).",
        ),
        FieldDescriptor::integer(
            "base_coverage_pct",
            "Base coverage percent",
            "Optional pre-summarised base line coverage percentage (0..=100).",
            0,
            100,
        ),
        FieldDescriptor::string(
            "changed_base_revision",
            "Changed base revision",
            "Workspace revision or git ref the change is relative to.",
        ),
        FieldDescriptor::text(
            "changed_lines",
            "Changed lines JSON",
            "JSON array of {path, start_line, end_line} changed line ranges for patch coverage and              untested-change checks (at most 500 files).",
        ),
    ]
}

fn tests_options(values: &Map<String, Value>) -> Result<TestsOptions, ActionError> {
    let has_coverage = [
        "coverage_format",
        "coverage_report",
        "coverage_lines",
        "coverage_pct",
        "coverage_functions_bp",
        "coverage_branches_bp",
    ]
    .iter()
    .any(|key| values.contains_key(*key));
    let coverage = if has_coverage {
        Some(CoverageInput {
            format: coverage_format_field(
                build::string(values, "coverage_format"),
                "coverage_format",
            )?,
            report: build::string(values, "coverage_report"),
            coverage_lines: coverage_lines_field(
                build::string(values, "coverage_lines"),
                "coverage_lines",
            )?,
            coverage_pct: build::u32_field(values, "coverage_pct")?,
            functions_bp: build::u32_field(values, "coverage_functions_bp")?,
            branches_bp: build::u32_field(values, "coverage_branches_bp")?,
        })
    } else {
        None
    };
    let has_base = [
        "base_coverage_format",
        "base_coverage_report",
        "base_coverage_pct",
    ]
    .iter()
    .any(|key| values.contains_key(*key));
    let base_coverage = if has_base {
        Some(CoverageInput {
            format: coverage_format_field(
                build::string(values, "base_coverage_format"),
                "base_coverage_format",
            )?,
            report: build::string(values, "base_coverage_report"),
            coverage_lines: None,
            coverage_pct: build::u32_field(values, "base_coverage_pct")?,
            functions_bp: None,
            branches_bp: None,
        })
    } else {
        None
    };
    Ok(TestsOptions {
        coverage,
        thresholds: TestsThresholds {
            lines_bp: build::u32_field(values, "threshold_lines_bp")?,
            functions_bp: build::u32_field(values, "threshold_functions_bp")?,
            branches_bp: build::u32_field(values, "threshold_branches_bp")?,
        },
        enforced: build::boolean(values, "enforced").unwrap_or(false),
        flaky_tests: build::string_list(values, "flaky_tests"),
        base_coverage,
    })
}

fn build_tests(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let tests = tests_options(values)?;
    let changed = changed_from_values(values)?;
    let scope = analyze_scope(values);
    build::job_request(JobKind::Analyze, values, |input| {
        input.analyze = Some(AnalyzeSpec {
            families: vec![AnalyzeFamily::Tests],
            scope: scope.clone(),
            changed,
            tests,
            ..AnalyzeSpec::default()
        });
        Ok(())
    })
}

fn data_architecture_fields() -> Vec<FieldDescriptor> {
    vec![
        FieldDescriptor::text(
            "applied",
            "Applied manifest JSON",
            "JSON array of {path, checksum} applied-migration manifest entries (at most 10000).",
        ),
        FieldDescriptor::string(
            "changed_base_revision",
            "Changed base revision",
            "Workspace revision or git ref the change is relative to (immutability needs a git tree).",
        ),
        FieldDescriptor::text(
            "changed_lines",
            "Changed lines JSON",
            "JSON array of {path, start_line, end_line} changed line ranges (at most 500 files).",
        ),
    ]
}

fn data_architecture_options(
    values: &Map<String, Value>,
) -> Result<DataArchitectureOptions, ActionError> {
    let applied: Vec<AppliedMigration> = match build::string(values, "applied") {
        Some(raw) => serde_json::from_str(&raw)
            .map_err(|error| ActionError::field("applied", format!("invalid JSON: {error}")))?,
        None => Vec::new(),
    };
    Ok(DataArchitectureOptions { applied })
}

fn build_data_architecture(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let data_architecture = data_architecture_options(values)?;
    let changed = changed_from_values(values)?;
    let scope = analyze_scope(values);
    build::job_request(JobKind::Analyze, values, |input| {
        input.analyze = Some(AnalyzeSpec {
            families: vec![AnalyzeFamily::DataArchitecture],
            scope: scope.clone(),
            changed,
            data_architecture,
            ..AnalyzeSpec::default()
        });
        Ok(())
    })
}

fn clean_code_fields() -> Vec<FieldDescriptor> {
    let mut merged: Vec<FieldDescriptor> = Vec::new();
    for field in duplication_fields()
        .into_iter()
        .chain(documentation_fields())
        .chain(design_fields())
        .chain(tests_fields())
        .chain(data_architecture_fields())
    {
        if !merged.iter().any(|existing| existing.name == field.name) {
            merged.push(field);
        }
    }
    merged
}

fn build_clean_code(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let duplication = duplication_options(values)?;
    let documentation = documentation_options(values)?;
    let design = design_options(values)?;
    let tests = tests_options(values)?;
    let data_architecture = data_architecture_options(values)?;
    let changed = changed_from_values(values)?;
    let scope = analyze_scope(values);
    build::job_request(JobKind::Analyze, values, |input| {
        input.analyze = Some(AnalyzeSpec {
            families: vec![
                AnalyzeFamily::Duplication,
                AnalyzeFamily::Design,
                AnalyzeFamily::Documentation,
                AnalyzeFamily::DataArchitecture,
                AnalyzeFamily::Tests,
            ],
            scope: scope.clone(),
            duplication,
            changed,
            base_snapshot: None,
            documentation,
            design,
            data_architecture,
            tests,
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
    build_family_with(
        AnalyzeFamily::Duplication,
        values,
        &duplication_options(values)?,
    )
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
    let mut fields = fields();
    if family == AnalyzeFamily::Duplication {
        fields.extend(duplication_fields());
    }
    if family == AnalyzeFamily::Documentation {
        fields.extend(documentation_fields());
    }
    if family == AnalyzeFamily::Design {
        fields.extend(design_fields());
    }
    if family == AnalyzeFamily::Tests {
        fields.extend(tests_fields());
    }
    if family == AnalyzeFamily::DataArchitecture {
        fields.extend(data_architecture_fields());
    }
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
    .fields(fields)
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
        "Optional coding.closures/1 JSON object. Mutually exclusive with snapshot_job_id.",
    ));
    fields.push(FieldDescriptor::string(
        "snapshot_job_id",
        "Snapshot job",
        "Completed closure_audit snapshot job id to read the snapshot from; mutually exclusive with snapshot_json.",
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
        let snapshot_job_id = build::string(values, "snapshot_job_id");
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
        if snapshot.is_some() && snapshot_job_id.is_some() {
            return Err(ActionError::field(
                "snapshot_job_id",
                "is mutually exclusive with snapshot_json",
            ));
        }
        input.closure_audit = Some(ClosureAuditSpec {
            mode,
            snapshot,
            baseline_job_id: baseline,
            snapshot_job_id,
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
            snapshot_job_id: None,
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
    let mut map = Map::new();
    if let Some(language) = build::string(values, "language") {
        map.insert("language".to_owned(), json!(language));
    }
    map.insert(
        "code".to_owned(),
        json!(build::required_string(values, "code")?),
    );
    if let Some(id) = build::string(values, "id") {
        map.insert("id".to_owned(), json!(id));
    }
    if let Some(path) = build::string(values, "path") {
        map.insert("path".to_owned(), json!(path));
    }
    let has_language = map.contains_key("language");
    let has_path = map.contains_key("path");
    if !has_language && !has_path {
        return Err(ActionError::field(
            "language",
            "is required when path is not set",
        ));
    }
    if let Some(mode) = build::string(values, "mode") {
        if mode == "file" {
            if !has_path {
                return Err(ActionError::field("path", "is required for mode file"));
            }
            if !map.contains_key("id") {
                return Err(ActionError::field("id", "is required for mode file"));
            }
        }
        map.insert("mode".to_owned(), json!(mode));
    }
    Ok(ActionRequest {
        method: "POST",
        path: "/api/validation/snippet",
        body: Value::Object(map),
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
    let id = build::string(values, "id");
    for (index, item) in snippets.iter().enumerate() {
        if item.language.is_none() && item.path.is_none() {
            return Err(ActionError::field(
                "snippets",
                format!("item {index}: language is required when path is not set"),
            ));
        }
        if item.mode == Some(SnippetMode::File) {
            if item.path.is_none() {
                return Err(ActionError::field(
                    "snippets",
                    format!("item {index}: mode file requires path"),
                ));
            }
            if id.is_none() {
                return Err(ActionError::field(
                    "id",
                    "is required when an item sets mode file",
                ));
            }
        }
    }
    let mut map = Map::new();
    map.insert("snippets".to_owned(), json!(snippets));
    if let Some(id) = id {
        map.insert("id".to_owned(), json!(id));
    }
    Ok(ActionRequest {
        method: "POST",
        path: "/api/validation/snippets",
        body: Value::Object(map),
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

fn build_scope_redundancy(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_scope_route("/api/workspaces/redundancy", values)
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

fn build_validation_file_reference(
    values: &Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    let mut map = Map::new();
    map.insert(
        "id".to_owned(),
        json!(build::required_string(values, "id")?),
    );
    map.insert(
        "file_path".to_owned(),
        json!(build::required_string(values, "file_path")?),
    );
    if let Some(line) = build::u32_field(values, "line")? {
        map.insert("line".to_owned(), json!(line));
    }
    if let Some(allow_dir) = build::boolean(values, "allow_dir") {
        map.insert("allow_dir".to_owned(), json!(allow_dir));
    }
    Ok(ActionRequest {
        method: "POST",
        path: "/api/validation/file-reference",
        body: Value::Object(map),
    })
}

fn build_validation_function_reference(
    values: &Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    let mut map = Map::new();
    map.insert(
        "id".to_owned(),
        json!(build::required_string(values, "id")?),
    );
    map.insert(
        "function_name".to_owned(),
        json!(build::required_string(values, "function_name")?),
    );
    if let Some(file_path) = build::string(values, "file_path") {
        map.insert("file_path".to_owned(), json!(file_path));
    }
    Ok(ActionRequest {
        method: "POST",
        path: "/api/validation/function-reference",
        body: Value::Object(map),
    })
}

fn build_validation_class_reference(
    values: &Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    let mut map = Map::new();
    map.insert(
        "id".to_owned(),
        json!(build::required_string(values, "id")?),
    );
    map.insert(
        "class_name".to_owned(),
        json!(build::required_string(values, "class_name")?),
    );
    if let Some(file_path) = build::string(values, "file_path") {
        map.insert("file_path".to_owned(), json!(file_path));
    }
    Ok(ActionRequest {
        method: "POST",
        path: "/api/validation/class-reference",
        body: Value::Object(map),
    })
}

fn build_validation_function_consistency(
    values: &Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    let mut map = Map::new();
    map.insert(
        "function_code".to_owned(),
        json!(build::required_string(values, "function_code")?),
    );
    map.insert(
        "description".to_owned(),
        json!(build::required_string(values, "description")?),
    );
    if let Some(context) = build::string(values, "context") {
        map.insert("context".to_owned(), json!(context));
    }
    Ok(ActionRequest {
        method: "POST",
        path: "/api/validation/function-consistency",
        body: Value::Object(map),
    })
}

fn build_validation_class_consistency(
    values: &Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    let mut map = Map::new();
    map.insert(
        "class_code".to_owned(),
        json!(build::required_string(values, "class_code")?),
    );
    map.insert(
        "description".to_owned(),
        json!(build::required_string(values, "description")?),
    );
    if let Some(context) = build::string(values, "context") {
        map.insert("context".to_owned(), json!(context));
    }
    Ok(ActionRequest {
        method: "POST",
        path: "/api/validation/class-consistency",
        body: Value::Object(map),
    })
}

fn build_validation_module_consistency(
    values: &Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    let modules = build::string_list(values, "modules");
    let module_paths = build::string_list(values, "module_paths");
    if modules.len() != module_paths.len() {
        return Err(ActionError::field(
            "module_paths",
            "must have the same length as modules",
        ));
    }
    let body = json!({
        "modules": modules,
        "module_paths": module_paths,
    });
    Ok(ActionRequest {
        method: "POST",
        path: "/api/validation/module-consistency",
        body,
    })
}

fn build_validation_code(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let mut map = Map::new();
    map.insert(
        "id".to_owned(),
        json!(build::required_string(values, "id")?),
    );
    map.insert(
        "file_path".to_owned(),
        json!(build::required_string(values, "file_path")?),
    );
    map.insert(
        "validation_type".to_owned(),
        json!(build::required_string(values, "validation_type")?),
    );
    Ok(ActionRequest {
        method: "POST",
        path: "/api/validation/code",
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
        entry(
            AnalyzeFamily::Documentation,
            "Documentation analysis",
            "Public-symbol doc coverage, missing docs, TODO/commented-code inventories, \
             heuristic stale references, broken relative links and docs-sync with changed lines.",
            build_documentation,
        ),
        entry(
            AnalyzeFamily::Design,
            "Design analysis",
            "Function length, parameter count, nesting depth, boolean-flag parameters, \
             wildcard imports, typing hygiene, suppression inventory and recomputed graph facts \
             (cycles, dead code, architecture rules, fan-out).",
            build_design,
        ),
        entry(
            AnalyzeFamily::Tests,
            "Tests and coverage analysis",
            "Tri-state coverage threshold gate, patch coverage on changed lines, coverage delta \
             against a base report and test-quality rules (untested change, flaky, skipped, and \
             tests that cannot fail: no assertion, empty, always true, searching their own \
             source, not awaited, returning early; BDD scenarios whose steps check nothing, \
             only check absence or have no step definition).",
            build_tests,
        ),
        entry(
            AnalyzeFamily::DataArchitecture,
            "Data architecture analysis",
            "Schema and migration rules (missing primary key, unindexed foreign key, naming, \
             nullability, orphan tables, numbering gaps), destructive-migration detection, \
             migration immutability and replayed schema drift.",
            build_data_architecture,
        ),
        ActionEntry::new(
            "analyze.clean_code",
            ActionGroup::Analysis,
            "Clean-code analysis",
            "Run all five clean-code aspects (duplication, design, documentation, \
             data_architecture, tests) in one analyze job; the job result carries the \
             canonical coding.clean_code/1 summary (bounded inline findings with true \
             severity totals, complete lists by artifact) in result.clean_code.",
            ExecutionTarget::Job,
            ActionBinding::Job(JobKind::Analyze),
            JOB_ENDPOINT,
            build_clean_code,
        )
        .fields({
            let mut combined = fields();
            combined.extend(clean_code_fields());
            combined
        })
        .requires_source(),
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
            "Validate one code snippet in the context of an optional workspace file path; language is inferred from path when omitted.",
            "/api/validation/snippet",
            vec![
                FieldDescriptor::choice(
                    "language",
                    "Language",
                    "Snippet language; optional when path is set and inferred from its extension.",
                    crate::intelligence::validation::SUPPORTED_LANGUAGES,
                ),
                FieldDescriptor::new(
                    "code",
                    "Code",
                    "Code snippet to parse (at most 256 KiB).",
                    crate::action_catalog::FieldKind::Snippet,
                )
                .required(),
                FieldDescriptor::string(
                    "id",
                    "Workspace",
                    "Optional workspace id used to classify and bind Python imports against its tree.",
                ),
                FieldDescriptor::path(
                    "path",
                    "File",
                    "Optional workspace-relative path of the file the snippet is for.",
                ),
                FieldDescriptor::choice(
                    "mode",
                    "Mode",
                    "snippet (default) or file (proposed replacement for path; requires path and id).",
                    &["snippet", "file"],
                ),
            ],
            build_validation_snippet,
        ),
        route_entry(
            "validation.snippets",
            "Batch snippet validation",
            "Validate up to 32 snippets in one request (512 KiB combined), each item carrying its own path and mode.",
            "/api/validation/snippets",
            vec![
                FieldDescriptor::text(
                    "snippets",
                    "Snippets JSON",
                    "JSON array of {name?, language?, code, path?, mode?} objects (at least one).",
                )
                .required()
                .limits(FieldLimits {
                    min_items: Some(1),
                    ..FieldLimits::default()
                }),
                FieldDescriptor::string(
                    "id",
                    "Workspace",
                    "Optional workspace id used to classify and bind Python imports against its tree.",
                ),
            ],
            build_validation_snippets,
        ),
        route_entry(
            "validation.file_reference",
            "File reference claim",
            "Validate a file path and optional line against the workspace tree; tri-state verdict with suggestions, directory handling and line count.",
            "/api/validation/file-reference",
            vec![
                id_field(),
                FieldDescriptor::new(
                    "file_path",
                    "File path",
                    "Claimed workspace-relative path.",
                    crate::action_catalog::FieldKind::File,
                )
                .required(),
                FieldDescriptor::integer(
                    "line",
                    "Line",
                    "Optional 1-based line that is part of the claim.",
                    1,
                    1_000_000,
                ),
                FieldDescriptor::boolean(
                    "allow_dir",
                    "Allow directory",
                    "Whether a directory at the path satisfies the reference (default false).",
                )
                .default_value(json!(false)),
            ],
            build_validation_file_reference,
        ),
        route_entry(
            "validation.function_reference",
            "Function reference claim",
            "Validate a function or method name (bare, dotted Owner.member or module-qualified) over workspace symbols; unresolved inheritance and macro mentions abstain.",
            "/api/validation/function-reference",
            vec![
                id_field(),
                FieldDescriptor::new(
                    "function_name",
                    "Function",
                    "Claimed function or method name.",
                    crate::action_catalog::FieldKind::Symbol,
                )
                .required(),
                FieldDescriptor::new(
                    "file_path",
                    "File",
                    "Optional workspace-relative file the definition is claimed to live in.",
                    crate::action_catalog::FieldKind::File,
                ),
            ],
            build_validation_function_reference,
        ),
        route_entry(
            "validation.class_reference",
            "Class reference claim",
            "Validate a class or type claim over workspace symbols; dotted module.Class names resolve the module first and never search the last segment repo-wide.",
            "/api/validation/class-reference",
            vec![
                id_field(),
                FieldDescriptor::new(
                    "class_name",
                    "Class",
                    "Claimed class or type name (bare or dotted module.Class).",
                    crate::action_catalog::FieldKind::Symbol,
                )
                .required(),
                FieldDescriptor::new(
                    "file_path",
                    "File",
                    "Optional workspace-relative file the definition is claimed to live in.",
                    crate::action_catalog::FieldKind::File,
                ),
            ],
            build_validation_class_reference,
        ),
        route_entry(
            "validation.function_consistency",
            "Function description consistency",
            "Check that described parameters exist in the function signature and report documentation completeness; semantic equivalence is always not_computed.",
            "/api/validation/function-consistency",
            vec![
                FieldDescriptor::new(
                    "function_code",
                    "Function code",
                    "Function source text.",
                    crate::action_catalog::FieldKind::Snippet,
                )
                .required(),
                FieldDescriptor::text(
                    "description",
                    "Description",
                    "Description to check against the function.",
                )
                .required(),
                FieldDescriptor::string(
                    "context",
                    "Context",
                    "Optional caller context (accepted for compatibility; not used by static checks).",
                ),
            ],
            build_validation_function_consistency,
        ),
        route_entry(
            "validation.class_consistency",
            "Class description consistency",
            "Check that described parameters/attributes exist on the class and report documentation completeness; semantic equivalence is always not_computed.",
            "/api/validation/class-consistency",
            vec![
                FieldDescriptor::new(
                    "class_code",
                    "Class code",
                    "Class source text.",
                    crate::action_catalog::FieldKind::Snippet,
                )
                .required(),
                FieldDescriptor::text(
                    "description",
                    "Description",
                    "Description to check against the class.",
                )
                .required(),
                FieldDescriptor::string("context", "Context", "Optional caller context."),
            ],
            build_validation_class_consistency,
        ),
        route_entry(
            "validation.module_consistency",
            "Module consistency",
            "Check parsing, naming conventions and import patterns across multiple Python modules; structural/semantic verdicts abstain.",
            "/api/validation/module-consistency",
            vec![
                FieldDescriptor::list(
                    "modules",
                    "Modules",
                    "Module source texts (same length as module_paths).",
                )
                .required(),
                FieldDescriptor::list(
                    "module_paths",
                    "Module paths",
                    "Module paths (same length as modules).",
                )
                .required(),
            ],
            build_validation_module_consistency,
        ),
        route_entry(
            "validation.code",
            "Composite code validation",
            "Validate a workspace file's syntax, imports, lint and tests (tests and .feature scenarios that cannot fail), each tri-state; read-incomplete files are not_computed.",
            "/api/validation/code",
            vec![
                id_field(),
                FieldDescriptor::new(
                    "file_path",
                    "File",
                    "Workspace-relative file path to validate.",
                    crate::action_catalog::FieldKind::File,
                )
                .required(),
                FieldDescriptor::string(
                    "validation_type",
                    "Validation types",
                    "comma-separated: syntax, imports, lint, tests (or any subset).",
                )
                .required(),
            ],
            build_validation_code,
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
            "analysis.redundancy",
            "Semantic redundancy candidates",
            "Deterministic structural redundancy candidates (symbol signatures, component \
             dependency/route sets, Gherkin step shingles); candidates for human or agent \
             adjudication, not proof of semantic equivalence.",
            "/api/workspaces/redundancy",
            scope_fields(),
            build_scope_redundancy,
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn map(value: &Value) -> Map<String, Value> {
        value.as_object().cloned().expect("object")
    }

    #[test]
    fn duplication_action_exposes_the_deep_scan_options_and_other_families_do_not() {
        let actions = entries();
        let duplication = actions
            .iter()
            .find(|entry| entry.id == "analyze.duplication")
            .expect("duplication action");
        let names: Vec<&str> = duplication.fields.iter().map(|field| field.name).collect();
        for expected in [
            "mode",
            "granularity",
            "report",
            "config",
            "kinds",
            "cursor",
            "budget_max_pairs_verified",
            "block_min_tokens",
            "block_min_lines",
            "min_tokens",
            "min_lines",
            "min_similarity_bp",
            "threshold_bp",
            "use_default_excludes",
        ] {
            assert!(names.contains(&expected), "missing {expected}: {names:?}");
        }
        let structure = actions
            .iter()
            .find(|entry| entry.id == "analyze.structure")
            .expect("structure action");
        assert!(!structure.fields.iter().any(|field| field.name == "mode"));
    }

    #[test]
    fn duplication_options_parse_the_exhaustive_profile() {
        let values = map(&json!({
            "mode": "exhaustive",
            "granularity": "both",
            "report": "artifact",
            "config": "repo",
            "kinds": ["exact", "normalized", "near"],
            "budget_max_pairs_verified": 5000,
            "cursor": "pairs:5000",
            "min_tokens": 50,
            "min_lines": 6,
            "min_similarity_bp": 6500,
            "threshold_bp": 100,
            "block_min_tokens": 30,
            "block_min_lines": 3,
            "use_default_excludes": true
        }));
        let options = duplication_options(&values).expect("valid options");
        assert_eq!(options.mode, DuplicationMode::Exhaustive);
        assert_eq!(options.granularity, DuplicationGranularity::Both);
        assert_eq!(options.report, DuplicationReportMode::Artifact);
        assert_eq!(options.config, DuplicationConfigMode::Repo);
        assert_eq!(
            options.kinds,
            vec![
                DuplicationKind::Exact,
                DuplicationKind::Normalized,
                DuplicationKind::Near
            ]
        );
        assert_eq!(
            options.budget,
            Some(DuplicationBudget {
                max_pairs_verified: 5000
            })
        );
        assert_eq!(options.cursor.as_deref(), Some("pairs:5000"));
        assert_eq!(options.min_tokens, Some(50));
        assert_eq!(options.min_lines, Some(6));
        assert_eq!(options.min_similarity_bp, Some(6500));
        assert_eq!(options.threshold_bp, Some(100));
        assert_eq!(options.block_min_tokens, Some(30));
        assert_eq!(options.block_min_lines, Some(3));
        assert_eq!(options.use_default_excludes, Some(true));
    }

    #[test]
    fn duplication_options_default_and_refuse_unknown_values() {
        let defaults = duplication_options(&map(&json!({}))).expect("defaults");
        assert_eq!(defaults, DuplicationOptions::default());
        let error = duplication_options(&map(&json!({"mode": "fast"}))).expect_err("refused");
        assert!(error.message.contains("mode"), "{}", error.message);
        let error =
            duplication_options(&map(&json!({"kinds": ["exact", "fuzzy"]}))).expect_err("refused");
        assert!(error.message.contains("kinds"), "{}", error.message);
    }
}
