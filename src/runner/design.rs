//! Deterministic `design` analysis family (`coding.design/1`).
//!
//! Reports repo-wide design and typing rules over the tree-sitter outline (long functions,
//! parameter counts, nesting depth, boolean-flag parameters, wildcard imports, typing hygiene and
//! a suppression inventory) and folds graph facts recomputed inside the Pod from
//! `crate::intelligence::{graph, rules, analyses}` into the same finding shape (cycles, dead code,
//! `.coding/architecture.json` rule violations and fan-out bounds). Every eligible in-scope file
//! is accounted for in the coverage partition; a truncated graph or an incomplete scan is
//! degraded and never reported clean.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

use tree_sitter::{Language, Node, Parser};

use crate::domain::{AnalyzeScope, ChangedSpec, DesignOptions, DesignRule};
use crate::intelligence::analyses::{self, AnalysisKind};
use crate::intelligence::{EdgeKind, graph, rules};
use crate::runner::analysis::{
    MAX_ANALYSIS_WALK_FILES, MAX_ANALYZE_FILE_BYTES, ScopeFilter, collect_source_files,
};
use crate::runner::clean_code::{canonical_family_findings, findings_artifact, severity_histogram};
use crate::runner::result::{
    DESIGN_CONTRACT, DESIGN_ENGINE_NAME, DESIGN_ENGINE_VERSION, DesignEngine, DesignMetrics,
    DesignReport, DesignSuppressionCount, FamilyCheck, FamilyCheckStatus, FamilyCoverage,
    FamilyCoveragePartition, FamilyFinding, ReportArtifact,
};
use crate::symbols::{self, Symbol};
use crate::workspace::Tree;

/// Default maximum number of eligible files the design family reads from one tree.
pub const MAX_DESIGN_FILES: usize = 5_000;
/// Maximum findings returned in one design report.
pub const MAX_DESIGN_FINDINGS: usize = 100;
/// Maximum per-file/rule suppression rows returned in one design report.
pub const MAX_DESIGN_SUPPRESSION_ROWS: usize = 200;
/// Maximum source bytes the family reads from one tree.
const MAX_DESIGN_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum files the full-tree graph pass reads (independent of the scoped analysis scan).
const MAX_DESIGN_GRAPH_FILES: usize = 10_000;
/// Maximum source bytes the full-tree graph pass reads (independent of the scoped scan).
const MAX_DESIGN_GRAPH_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum symbols inspected before the scan is marked incomplete.
const MAX_DESIGN_SYMBOLS: u64 = 20_000;
/// Maximum bytes of `.coding/architecture.json` read for rule evaluation.
const MAX_ARCHITECTURE_CONFIG_BYTES: u64 = 1024 * 1024;
/// Maximum lines inspected in one function header.
const MAX_HEADER_LINES: usize = 40;
/// Maximum evidence characters kept on one finding.
const MAX_EVIDENCE_CHARS: usize = 160;
/// Default maximum function length in lines.
pub const DEFAULT_DESIGN_MAX_FUNCTION_LENGTH: u32 = 50;
/// Default maximum parameter count.
pub const DEFAULT_DESIGN_MAX_PARAMETERS: u32 = 5;
/// Default maximum nesting depth.
pub const DEFAULT_DESIGN_MAX_NESTING_DEPTH: u32 = 4;
/// Default maximum outbound imports per module.
pub const DEFAULT_DESIGN_MAX_FAN_OUT: u32 = 10;

static PY_WILDCARD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*from\s+[A-Za-z_][A-Za-z0-9_.]*\s+import\s+\*").expect("py"));
static RUST_WILDCARD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+[^;]*::\*\s*;").expect("rust")
});
static JAVA_WILDCARD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*import\s+(?:static\s+)?[A-Za-z_][A-Za-z0-9_.]*\.\*\s*;").expect("java")
});
static JS_WEAK_TYPE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r":\s*any\b|\bas\s+any\b|<any>|:\s*unknown\b|<unknown>").expect("js weak")
});

/// Source languages the design family parses for symbols and syntax rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DesignLang {
    Rust,
    Python,
    JavaScript,
    TypeScript,
    Tsx,
    Go,
    C,
    Cpp,
    Java,
    CSharp,
}

impl DesignLang {
    fn is_python(self) -> bool {
        matches!(self, Self::Python)
    }
}

fn path_extension(path: &str) -> String {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let Some((_, extension)) = name.rsplit_once('.') else {
        return String::new();
    };
    extension.to_ascii_lowercase()
}

fn source_lang(path: &str) -> Option<DesignLang> {
    Some(match path_extension(path).as_str() {
        "rs" => DesignLang::Rust,
        "py" => DesignLang::Python,
        "js" | "jsx" | "mjs" | "cjs" => DesignLang::JavaScript,
        "ts" | "mts" | "cts" => DesignLang::TypeScript,
        "tsx" => DesignLang::Tsx,
        "go" => DesignLang::Go,
        "c" | "h" => DesignLang::C,
        "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" => DesignLang::Cpp,
        "java" => DesignLang::Java,
        "cs" => DesignLang::CSharp,
        _ => return None,
    })
}

fn clamp_evidence(text: &str) -> String {
    text.chars().take(MAX_EVIDENCE_CHARS).collect()
}

/// Whether a file outside the source-language set still contributes graph facts (manifests,
/// SQL schemas, Gherkin features).
fn is_graph_file(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    let ext = name
        .rsplit_once('.')
        .map(|(_, ext)| ext.to_ascii_lowercase());
    matches!(
        name,
        "Cargo.toml"
            | "pyproject.toml"
            | "package.json"
            | "go.mod"
            | "pom.xml"
            | "build.gradle"
            | "build.gradle.kts"
            | "CMakeLists.txt"
    ) || matches!(ext.as_deref(), Some("sql" | "feature"))
        || name.ends_with(".csproj")
}

#[allow(clippy::too_many_arguments)] // reason: one constructor for the shared finding record.
fn finding(
    rule: &str,
    severity: &str,
    message: String,
    path: &str,
    start_line: u32,
    end_line: u32,
    evidence: Option<String>,
    hint: String,
) -> FamilyFinding {
    FamilyFinding {
        rule: rule.to_owned(),
        severity: severity.to_owned(),
        message,
        path: path.to_owned(),
        start_line,
        end_line,
        evidence: evidence.map(|text| clamp_evidence(&text)),
        heuristic: false,
        hint,
        verify_ids: Vec::new(),
    }
}

/// Run the `design` family over one materialised tree.
///
/// # Errors
///
/// A message when the request's analyze scope globs fail to compile.
#[allow(clippy::too_many_lines, clippy::similar_names)] // reason: one linear read, rule pass, graph pass and report assembly.
pub(crate) fn analyze(
    dir: &Path,
    scope: &AnalyzeScope,
    options: &DesignOptions,
    changed: Option<&ChangedSpec>,
) -> Result<(DesignReport, Option<ReportArtifact>), String> {
    let filter = ScopeFilter::from_scope(scope)?;
    let (paths, walk_truncated) = collect_source_files(dir, MAX_ANALYSIS_WALK_FILES);
    let mut partition = FamilyCoveragePartition::default();
    let mut files: BTreeMap<String, String> = BTreeMap::new();
    // Full-tree map recomputed for the graph facts: graph analyses cover the whole tree
    // regardless of the caller's scan scope.
    let mut tree_files: BTreeMap<String, String> = BTreeMap::new();
    let mut tree_bytes: u64 = 0;
    let mut tree_truncated = false;
    let mut bytes_read: u64 = 0;
    let file_byte_cap = u64::try_from(MAX_ANALYZE_FILE_BYTES).unwrap_or(u64::MAX);
    for relative in &paths {
        partition.files_walked = partition.files_walked.saturating_add(1);
        let in_scope = filter.in_scope(relative);
        if !in_scope {
            partition.files_outside_scope = partition.files_outside_scope.saturating_add(1);
        }
        let path = dir.join(relative);
        let graph_relevant = source_lang(relative).is_some() || is_graph_file(relative);
        let size = std::fs::metadata(&path).ok().map(|meta| meta.len());
        let fits = size.is_some_and(|size| size <= file_byte_cap);
        let within_tree_caps = tree_files.len() < MAX_DESIGN_GRAPH_FILES
            && tree_bytes.saturating_add(size.unwrap_or(0)) <= MAX_DESIGN_GRAPH_BYTES;
        let read = if graph_relevant && fits && within_tree_caps {
            std::fs::read_to_string(&path).ok()
        } else {
            None
        };
        let mut text: Option<String> = None;
        if let Some(read) = read {
            tree_bytes = tree_bytes.saturating_add(size.unwrap_or(0));
            tree_files.insert(relative.clone(), read.clone());
            text = Some(read);
        } else if graph_relevant {
            tree_truncated = true;
        }
        if !in_scope {
            continue;
        }
        partition.files_eligible = partition.files_eligible.saturating_add(1);
        if source_lang(relative).is_none() {
            partition.files_skipped.unsupported_language = partition
                .files_skipped
                .unsupported_language
                .saturating_add(1);
            continue;
        }
        if usize::try_from(partition.files_analyzed).unwrap_or(usize::MAX) >= MAX_DESIGN_FILES {
            partition.files_skipped.cap = partition.files_skipped.cap.saturating_add(1);
            continue;
        }
        let Some(size) = size else {
            partition.files_skipped.unreadable =
                partition.files_skipped.unreadable.saturating_add(1);
            continue;
        };
        if size > file_byte_cap {
            partition.files_skipped.too_large = partition.files_skipped.too_large.saturating_add(1);
            continue;
        }
        if bytes_read.saturating_add(size) > MAX_DESIGN_BYTES {
            partition.files_skipped.cap = partition.files_skipped.cap.saturating_add(1);
            continue;
        }
        let text = if let Some(text) = text {
            text
        } else if let Ok(read) = std::fs::read_to_string(&path) {
            read
        } else {
            partition.files_skipped.unreadable =
                partition.files_skipped.unreadable.saturating_add(1);
            continue;
        };
        bytes_read = bytes_read.saturating_add(size);
        partition.files_analyzed = partition.files_analyzed.saturating_add(1);
        files.insert(relative.clone(), text);
    }
    debug_assert!(
        partition.partition_valid(),
        "design coverage partition invariant violated: {partition:?}"
    );
    if let Some(config) = read_architecture_config(dir) {
        tree_files.insert(".coding/architecture.json".to_owned(), config.clone());
        files.insert(".coding/architecture.json".to_owned(), config);
    }

    let graph_files: BTreeMap<&str, &str> = tree_files
        .iter()
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();

    let max_length = options
        .max_function_length
        .unwrap_or(DEFAULT_DESIGN_MAX_FUNCTION_LENGTH);
    let max_parameters = options
        .max_parameters
        .unwrap_or(DEFAULT_DESIGN_MAX_PARAMETERS);
    let max_nesting = options
        .max_nesting_depth
        .unwrap_or(DEFAULT_DESIGN_MAX_NESTING_DEPTH);
    let max_fan_out = options.max_fan_out.unwrap_or(DEFAULT_DESIGN_MAX_FAN_OUT);
    let changed_lines = changed_lines_by_path(changed);

    let mut findings: Vec<FamilyFinding> = Vec::new();
    let mut metrics = DesignMetrics {
        files_analyzed: partition.files_analyzed,
        ..DesignMetrics::default()
    };
    let mut suppression_counts: BTreeMap<(String, String), u64> = BTreeMap::new();
    let mut suppressions_by_rule: BTreeMap<String, u64> = BTreeMap::new();
    let mut symbols_total: u64 = 0;
    let mut symbols_truncated = false;

    let structure_enabled = options.rule_enabled(DesignRule::LongFunction)
        || options.rule_enabled(DesignRule::ParameterCount)
        || options.rule_enabled(DesignRule::NestingDepth)
        || options.rule_enabled(DesignRule::BooleanFlagParameter)
        || options.rule_enabled(DesignRule::WildcardImport)
        || options.rule_enabled(DesignRule::TypingHygiene);
    let suppressions_enabled = options.rule_enabled(DesignRule::Suppressions);

    for (path, text) in &files {
        if path == ".coding/architecture.json" {
            continue;
        }
        let Some(lang) = source_lang(path) else {
            continue;
        };
        let lines: Vec<&str> = text.lines().collect();
        // Lexical view: comments and string/char literal contents blanked (newlines kept), so
        // typing-hygiene and suppression rules read parsed code, not raw text.
        let cleaned = clean_source(lang, text);
        let code_lines: Vec<&str> = cleaned.code.lines().collect();
        // Per-file syntax rules.
        if options.rule_enabled(DesignRule::WildcardImport) {
            for (index, code_line) in code_lines.iter().copied().enumerate() {
                if is_wildcard_import(lang, code_line) {
                    let line_no = u32::try_from(index.saturating_add(1)).unwrap_or(u32::MAX);
                    metrics.wildcard_imports = metrics.wildcard_imports.saturating_add(1);
                    let evidence = lines.get(index).map_or_else(
                        || code_line.trim().to_owned(),
                        |line| line.trim().to_owned(),
                    );
                    findings.push(finding(
                        "wildcard_import",
                        "warning",
                        format!("Wildcard import on line {line_no} hides the imported names"),
                        path,
                        line_no,
                        line_no,
                        Some(evidence),
                        "Import the names you use explicitly instead of a wildcard.".to_owned(),
                    ));
                }
            }
        }
        if options.rule_enabled(DesignRule::TypingHygiene) {
            scan_typing_hygiene(path, lang, &code_lines, &lines, &mut findings, &mut metrics);
        }
        if suppressions_enabled {
            scan_suppressions(
                path,
                &lines,
                &code_lines,
                &cleaned.comment_lines,
                lang,
                &changed_lines,
                &mut findings,
                &mut suppression_counts,
                &mut suppressions_by_rule,
            );
        }
        // Per-symbol structural rules.
        let mut outline = symbols::Outline::default();
        symbols::parse_file_complete(path, text, &mut outline);
        for symbol in &outline.symbols {
            if !matches!(symbol.kind.as_str(), "function" | "method") {
                continue;
            }
            symbols_total = symbols_total.saturating_add(1);
            if symbols_total > MAX_DESIGN_SYMBOLS {
                symbols_truncated = true;
                break;
            }
            metrics.functions_analyzed = metrics.functions_analyzed.saturating_add(1);
            let raw_header = function_header(&lines, symbol);
            let header = clean_source(lang, &raw_header).code;
            let params = parse_parameters(&header);
            if options.rule_enabled(DesignRule::LongFunction) {
                let span = symbol
                    .end_line
                    .saturating_sub(symbol.start_line)
                    .saturating_add(1);
                if span > max_length {
                    metrics.functions_over_length = metrics.functions_over_length.saturating_add(1);
                    findings.push(finding(
                        "long_function",
                        "warning",
                        format!(
                            "Function `{}` is {span} lines long (maximum {max_length})",
                            symbol.name
                        ),
                        path,
                        symbol.start_line,
                        symbol.end_line,
                        Some(format!(
                            "{} {}..{}",
                            symbol.name, symbol.start_line, symbol.end_line
                        )),
                        format!(
                            "Split `{}` into smaller functions with one responsibility.",
                            symbol.name
                        ),
                    ));
                }
            }
            if options.rule_enabled(DesignRule::ParameterCount)
                && params.len() > usize::try_from(max_parameters).unwrap_or(usize::MAX)
            {
                metrics.functions_over_parameters =
                    metrics.functions_over_parameters.saturating_add(1);
                findings.push(finding(
                    "parameter_count",
                    "warning",
                    format!(
                        "Function `{}` has {} parameters (maximum {max_parameters})",
                        symbol.name,
                        params.len()
                    ),
                    path,
                    symbol.start_line,
                    symbol.start_line,
                    Some(symbol.signature.clone()),
                    format!(
                        "Group related parameters of `{}` into a struct or object.",
                        symbol.name
                    ),
                ));
            }
            if options.rule_enabled(DesignRule::BooleanFlagParameter)
                && let Some(flag) = params.iter().find(|param| param.boolean_like)
            {
                metrics.boolean_flag_parameters = metrics.boolean_flag_parameters.saturating_add(1);
                findings.push(finding(
                    "boolean_flag_parameter",
                    "warning",
                    format!(
                        "Function `{}` takes boolean flag parameter `{}`",
                        symbol.name, flag.name
                    ),
                    path,
                    symbol.start_line,
                    symbol.start_line,
                    Some(format!("{}: {}", symbol.name, flag.raw)),
                    format!(
                        "Split `{}` so each boolean flag becomes a separate named operation.",
                        symbol.name
                    ),
                ));
            }
            if options.rule_enabled(DesignRule::NestingDepth) {
                let depth = nesting_depth(&cleaned.code, text, symbol, lang);
                if depth > max_nesting {
                    metrics.functions_over_nesting =
                        metrics.functions_over_nesting.saturating_add(1);
                    findings.push(finding(
                        "nesting_depth",
                        "warning",
                        format!(
                            "Function `{}` nests {depth} levels deep (maximum {max_nesting})",
                            symbol.name
                        ),
                        path,
                        symbol.start_line,
                        symbol.end_line,
                        Some(format!("{}: depth {depth}", symbol.name)),
                        format!(
                            "Extract nested blocks of `{}` into early returns or helper functions.",
                            symbol.name
                        ),
                    ));
                }
            }
            if options.rule_enabled(DesignRule::TypingHygiene) && lang.is_python() {
                let missing_params: Vec<&str> = params
                    .iter()
                    .filter(|param| !param.annotated)
                    .map(|param| param.name.as_str())
                    .collect();
                if !missing_params.is_empty() {
                    metrics.missing_annotations = metrics.missing_annotations.saturating_add(1);
                    findings.push(finding(
                        "missing_annotation",
                        "low",
                        format!(
                            "Function `{}` has unannotated parameters: {}",
                            symbol.name,
                            missing_params.join(", ")
                        ),
                        path,
                        symbol.start_line,
                        symbol.start_line,
                        Some(symbol.signature.clone()),
                        format!("Add type annotations to parameters of `{}`.", symbol.name),
                    ));
                }
                if !has_return_annotation(&header, &symbol.name) {
                    metrics.missing_annotations = metrics.missing_annotations.saturating_add(1);
                    findings.push(finding(
                        "missing_annotation",
                        "low",
                        format!("Function `{}` has no return annotation", symbol.name),
                        path,
                        symbol.start_line,
                        symbol.start_line,
                        Some(symbol.signature.clone()),
                        format!("Add a `-> <type>` return annotation to `{}`.", symbol.name),
                    ));
                }
            }
        }
        if symbols_truncated {
            break;
        }
    }

    // Graph facts recomputed in the Pod.
    let tree = Tree::new();
    let graph = graph::build(&tree, &graph_files);
    metrics.graph_nodes = u64::try_from(graph.nodes.len()).unwrap_or(u64::MAX);
    metrics.graph_edges = u64::try_from(graph.edges.len()).unwrap_or(u64::MAX);
    let graph_truncated = graph.truncated || tree_truncated;
    metrics.graph_truncated = graph_truncated;
    let analyses_report = analyses::analyse(
        &graph,
        &[
            AnalysisKind::Cycles,
            AnalysisKind::DeadCode,
            AnalysisKind::Coupling,
        ],
        &graph_files,
    );
    let module_files = module_file_map(&graph);
    let file_modules = file_module_map(&graph);

    if options.rule_enabled(DesignRule::CircularImport)
        && let Some(cycles) = &analyses_report.cycles
    {
        for cycle in &cycles.cycles {
            metrics.cycles = metrics.cycles.saturating_add(1);
            let labels: Vec<&str> = cycle
                .iter()
                .map(|module| module.strip_prefix("module:").unwrap_or(module))
                .collect();
            let joined = labels.join(" -> ");
            let targets: BTreeSet<String> = cycle.iter().cloned().collect();
            let (path, line) = cycle_anchor(&graph, &file_modules, &module_files, &targets);
            findings.push(finding(
                "circular_import",
                "warning",
                format!("Circular import cycle: {joined}"),
                &path,
                line,
                line,
                Some(joined.clone()),
                "Break the cycle by extracting shared types into a lower module or inverting one \
                 dependency."
                    .to_owned(),
            ));
        }
    }
    if options.rule_enabled(DesignRule::DeadCode)
        && let Some(dead) = &analyses_report.dead_code
    {
        metrics.dead_code_candidates = u64::try_from(dead.total).unwrap_or(u64::MAX);
        for candidate in &dead.candidates {
            findings.push(finding(
                "dead_code",
                "low",
                format!(
                    "Symbol `{}` has no inbound call or route reference",
                    candidate.name
                ),
                &candidate.path,
                candidate.line.unwrap_or(1),
                candidate.line.unwrap_or(1),
                Some(format!("{}: {}", candidate.kind, candidate.reason)),
                format!(
                    "Remove `{}` if unused, or wire it to a caller or route.",
                    candidate.name
                ),
            ));
        }
    }
    if options.rule_enabled(DesignRule::FanOut)
        && let Some(coupling) = &analyses_report.coupling
    {
        for module in coupling {
            let efferent = u64::try_from(module.efferent).unwrap_or(u64::MAX);
            if efferent > u64::from(max_fan_out) {
                metrics.high_fan_out_modules = metrics.high_fan_out_modules.saturating_add(1);
                let (path, line) = import_anchor(&graph, &file_modules, &module.module, None)
                    .unwrap_or_else(|| {
                        (
                            module_file_for(&module_files, &module.module)
                                .unwrap_or_else(|| module.module.clone()),
                            1,
                        )
                    });
                findings.push(finding(
                    "high_fan_out",
                    "warning",
                    format!(
                        "Module `{}` has {efferent} outbound imports, over the {max_fan_out} \
                         fan-out bound",
                        module.module
                    ),
                    &path,
                    line,
                    line,
                    Some(format!(
                        "{}: afferent {} efferent {}",
                        module.module, module.afferent, module.efferent
                    )),
                    "Split the module or invert dependencies to reduce fan-out.".to_owned(),
                ));
            }
        }
    }
    let rules_report = if options.rule_enabled(DesignRule::ArchitectureRules) {
        let report = rules::evaluate_config(&graph, &graph_files);
        metrics.architecture_violations = report.offending_total;
        for evaluation in &report.rules {
            if evaluation.status != "fail" {
                continue;
            }
            let name = evaluation.name.clone();
            let kind = evaluation.kind.clone();
            let mut emitted_specific = false;
            if kind == "max_fan_out" && !evaluation.violating_units.is_empty() {
                emitted_specific = true;
                for unit in &evaluation.violating_units {
                    let (path, line) = import_anchor(&graph, &file_modules, unit, None)
                        .unwrap_or_else(|| {
                            (
                                module_file_for(&module_files, unit)
                                    .unwrap_or_else(|| unit.clone()),
                                1,
                            )
                        });
                    findings.push(finding(
                        "architecture_rule",
                        "warning",
                        format!(
                            "Architecture rule `{name}` ({kind}): unit `{unit}` exceeds the \
                             configured bound"
                        ),
                        &path,
                        line,
                        line,
                        Some(format!("rule={name}; unit={unit}")),
                        "Reduce the unit's dependencies or update `.coding/architecture.json`."
                            .to_owned(),
                    ));
                }
            } else if kind == "no_cycles" && !evaluation.cycles.is_empty() {
                emitted_specific = true;
                for cycle in &evaluation.cycles {
                    let labels: Vec<&str> = cycle
                        .iter()
                        .map(|module| module.strip_prefix("module:").unwrap_or(module))
                        .collect();
                    let joined = labels.join(" -> ");
                    let targets: BTreeSet<String> = cycle.iter().cloned().collect();
                    let (path, line) = cycle_anchor(&graph, &file_modules, &module_files, &targets);
                    findings.push(finding(
                        "architecture_rule",
                        "warning",
                        format!("Architecture rule `{name}` ({kind}) forbids cycle: {joined}"),
                        &path,
                        line,
                        line,
                        Some(format!("rule={name}; cycle={joined}")),
                        "Break the forbidden cycle edge or update `.coding/architecture.json`."
                            .to_owned(),
                    ));
                }
            }
            if !emitted_specific {
                for edge in &evaluation.offending_edges {
                    let path = edge
                        .path
                        .clone()
                        .or_else(|| edge.from_file.clone())
                        .unwrap_or_else(|| edge.from.clone());
                    let line = edge.line.unwrap_or(1);
                    findings.push(finding(
                        "architecture_rule",
                        "warning",
                        format!(
                            "Architecture rule `{name}` ({kind}) violated: {} -> {}",
                            edge.from, edge.to
                        ),
                        &path,
                        line,
                        line,
                        Some(format!("rule={name}; from={}; to={}", edge.from, edge.to)),
                        "Remove the forbidden import edge or update `.coding/architecture.json`."
                            .to_owned(),
                    ));
                }
            }
        }
        Some(report)
    } else {
        None
    };

    // Suppression metrics.
    metrics.suppressions_total = suppression_counts.values().copied().sum();
    metrics.suppressions_by_rule = suppressions_by_rule;
    let mut rows: Vec<DesignSuppressionCount> = suppression_counts
        .into_iter()
        .map(|((path, rule), count)| DesignSuppressionCount { path, rule, count })
        .collect();
    metrics.suppressions_truncated = rows.len() > MAX_DESIGN_SUPPRESSION_ROWS;
    rows.truncate(MAX_DESIGN_SUPPRESSION_ROWS);
    metrics.suppressions = rows;

    findings.sort_by(|left, right| {
        (
            left.path.as_str(),
            left.start_line,
            left.end_line,
            left.rule.as_str(),
            left.message.as_str(),
        )
            .cmp(&(
                right.path.as_str(),
                right.start_line,
                right.end_line,
                right.rule.as_str(),
                right.message.as_str(),
            ))
    });
    let findings_total = findings.len();
    let findings_truncated = findings_total > MAX_DESIGN_FINDINGS;
    let severity_counts =
        severity_histogram(findings.iter().map(|finding| finding.severity.as_str()));
    let artifact = if findings_truncated {
        findings_artifact("design", &canonical_family_findings(None, &findings))
    } else {
        None
    };
    findings.truncate(MAX_DESIGN_FINDINGS);

    let scan_complete = partition.files_skipped.cap == 0
        && partition.files_skipped.unreadable == 0
        && partition.files_skipped.too_large == 0
        && !walk_truncated
        && !symbols_truncated;
    let graph_truncated_reason = if graph.truncated {
        "graph truncated at the node/edge cap; graph-derived checks are unverified"
    } else {
        "graph truncated at the full-tree scan cap; graph-derived checks are unverified"
    };
    let complete = scan_complete && !graph_truncated;
    let incomplete_reason = if complete {
        None
    } else if graph_truncated {
        Some(graph_truncated_reason.to_owned())
    } else if partition.files_skipped.cap > 0 {
        Some(format!(
            "coverage incomplete: {} eligible files skipped by the read cap",
            partition.files_skipped.cap
        ))
    } else if walk_truncated {
        Some("coverage incomplete: source walk cap reached".to_owned())
    } else if symbols_truncated {
        Some("coverage incomplete: symbol outline cap reached".to_owned())
    } else {
        Some(format!(
            "coverage incomplete: {} eligible files unreadable or too large",
            partition
                .files_skipped
                .unreadable
                .saturating_add(partition.files_skipped.too_large)
        ))
    };
    let scan_status = if scan_complete {
        FamilyCheckStatus::Computed
    } else {
        FamilyCheckStatus::Unverified
    };

    let structure_check = if structure_enabled {
        FamilyCheck {
            name: "structure_rules".to_owned(),
            status: scan_status,
            reason: incomplete_reason.clone(),
        }
    } else {
        FamilyCheck {
            name: "structure_rules".to_owned(),
            status: FamilyCheckStatus::NotComputed,
            reason: Some("all structure rules are disabled in design.enabled_rules".to_owned()),
        }
    };
    let suppressions_check = if suppressions_enabled {
        FamilyCheck {
            name: "suppressions".to_owned(),
            status: scan_status,
            reason: incomplete_reason.clone(),
        }
    } else {
        FamilyCheck {
            name: "suppressions".to_owned(),
            status: FamilyCheckStatus::NotComputed,
            reason: Some("suppressions rule disabled in design.enabled_rules".to_owned()),
        }
    };
    let new_suppressions_check = if !suppressions_enabled {
        FamilyCheck {
            name: "new_suppressions".to_owned(),
            status: FamilyCheckStatus::NotComputed,
            reason: Some("suppressions rule disabled in design.enabled_rules".to_owned()),
        }
    } else if changed.is_some_and(|spec| !spec.changed_lines.is_empty()) {
        FamilyCheck {
            name: "new_suppressions".to_owned(),
            status: FamilyCheckStatus::Computed,
            reason: None,
        }
    } else {
        FamilyCheck {
            name: "new_suppressions".to_owned(),
            status: FamilyCheckStatus::NotComputed,
            reason: Some("changed_lines not supplied".to_owned()),
        }
    };

    let graph_check = |name: &str, rule: DesignRule| -> FamilyCheck {
        if !options.rule_enabled(rule) {
            return FamilyCheck {
                name: name.to_owned(),
                status: FamilyCheckStatus::NotComputed,
                reason: Some(format!(
                    "{} rule disabled in design.enabled_rules",
                    rule.as_str()
                )),
            };
        }
        if graph_truncated {
            return FamilyCheck {
                name: name.to_owned(),
                status: FamilyCheckStatus::Unverified,
                reason: Some(graph_truncated_reason.to_owned()),
            };
        }
        if !scan_complete {
            return FamilyCheck {
                name: name.to_owned(),
                status: FamilyCheckStatus::Unverified,
                reason: incomplete_reason.clone(),
            };
        }
        if rule == DesignRule::ArchitectureRules
            && let Some(report) = &rules_report
        {
            if let Some(error) = &report.config_error {
                return FamilyCheck {
                    name: name.to_owned(),
                    status: FamilyCheckStatus::Unverified,
                    reason: Some(format!("architecture config error: {error}")),
                };
            }
            if let Some(evaluation) = report
                .rules
                .iter()
                .find(|rule| rule.status == "not_computed")
            {
                return FamilyCheck {
                    name: name.to_owned(),
                    status: FamilyCheckStatus::Unverified,
                    reason: evaluation.reason.clone(),
                };
            }
        }
        FamilyCheck {
            name: name.to_owned(),
            status: FamilyCheckStatus::Computed,
            reason: None,
        }
    };
    let checks = vec![
        structure_check,
        suppressions_check,
        new_suppressions_check,
        graph_check("circular_import", DesignRule::CircularImport),
        graph_check("dead_code", DesignRule::DeadCode),
        graph_check("architecture_rules", DesignRule::ArchitectureRules),
        graph_check("fan_out", DesignRule::FanOut),
    ];

    Ok((
        DesignReport {
            engine: DesignEngine {
                name: DESIGN_ENGINE_NAME,
                version: DESIGN_ENGINE_VERSION,
                contract: DESIGN_CONTRACT,
            },
            metrics,
            findings,
            findings_total,
            findings_truncated,
            coverage: FamilyCoverage {
                complete,
                partition,
            },
            checks,
            severity_counts,
            findings_artifact: None,
        },
        artifact,
    ))
}

fn read_architecture_config(dir: &Path) -> Option<String> {
    let path = dir.join(".coding").join("architecture.json");
    let metadata = std::fs::metadata(&path).ok()?;
    if metadata.len() > MAX_ARCHITECTURE_CONFIG_BYTES {
        return None;
    }
    std::fs::read_to_string(path).ok()
}

fn changed_lines_by_path(changed: Option<&ChangedSpec>) -> BTreeMap<String, Vec<(u32, u32)>> {
    let mut map: BTreeMap<String, Vec<(u32, u32)>> = BTreeMap::new();
    if let Some(spec) = changed {
        for range in &spec.changed_lines {
            map.entry(range.path.clone())
                .or_default()
                .push((range.start_line, range.end_line));
        }
    }
    map
}

fn line_is_changed(ranges: &BTreeMap<String, Vec<(u32, u32)>>, path: &str, line: u32) -> bool {
    ranges.get(path).is_some_and(|list| {
        list.iter()
            .any(|(start, end)| line >= *start && line <= *end)
    })
}

fn is_wildcard_import(lang: DesignLang, line: &str) -> bool {
    match lang {
        DesignLang::Python => PY_WILDCARD_RE.is_match(line),
        DesignLang::Rust => RUST_WILDCARD_RE.is_match(line),
        DesignLang::Java | DesignLang::CSharp => JAVA_WILDCARD_RE.is_match(line),
        DesignLang::JavaScript
        | DesignLang::TypeScript
        | DesignLang::Tsx
        | DesignLang::Go
        | DesignLang::C
        | DesignLang::Cpp => false,
    }
}

/// A source file's lexical view: code with comments and string/char literal contents blanked,
/// plus the comment text alone, both preserving line breaks so line numbers map 1:1.
struct CleanSource {
    code: String,
    comment_lines: Vec<String>,
}

fn clean_source(lang: DesignLang, text: &str) -> CleanSource {
    let chars: Vec<char> = text.chars().collect();
    let mut code: Vec<char> = chars
        .iter()
        .map(|ch| if *ch == '\n' { '\n' } else { ' ' })
        .collect();
    let mut comments: Vec<char> = chars
        .iter()
        .map(|ch| if *ch == '\n' { '\n' } else { ' ' })
        .collect();
    let python = lang.is_python();
    let mut index = 0usize;
    while index < chars.len() {
        let ch = chars[index];
        if ch == '\n' {
            index += 1;
            continue;
        }
        if python && ch == '#' {
            copy_comment_line(&chars, &mut comments, &mut index);
            continue;
        }
        if !python && ch == '/' && chars.get(index + 1) == Some(&'/') {
            copy_comment_line(&chars, &mut comments, &mut index);
            continue;
        }
        if !python && ch == '/' && chars.get(index + 1) == Some(&'*') {
            copy_block_comment(lang, &chars, &mut comments, &mut index);
            continue;
        }
        if lang == DesignLang::Rust
            && ch == 'r'
            && let Some((end, next)) = rust_raw_string(&chars, index)
        {
            blank(&mut code, index, end);
            index = next;
            continue;
        }
        let quote = match ch {
            '"' => Some('"'),
            '\'' => {
                if lang == DesignLang::Rust && is_rust_lifetime(&chars, index) {
                    None
                } else {
                    Some('\'')
                }
            }
            '`' if matches!(
                lang,
                DesignLang::JavaScript | DesignLang::TypeScript | DesignLang::Tsx | DesignLang::Go
            ) =>
            {
                Some('`')
            }
            _ => None,
        };
        if let Some(quote) = quote {
            let (end, next) = string_literal_end(lang, &chars, index, quote);
            blank(&mut code, index, end);
            index = next;
            continue;
        }
        code[index] = ch;
        index += 1;
    }
    let code: String = code.into_iter().collect();
    let comment_text: String = comments.into_iter().collect();
    let comment_lines: Vec<String> = comment_text.lines().map(str::to_owned).collect();
    CleanSource {
        code,
        comment_lines,
    }
}

fn blank(chars: &mut [char], start: usize, end: usize) {
    let limit = end.min(chars.len());
    for ch in chars.iter_mut().take(limit).skip(start) {
        if *ch != '\n' {
            *ch = ' ';
        }
    }
}

fn copy_comment_line(chars: &[char], comments: &mut [char], index: &mut usize) {
    while *index < chars.len() && chars[*index] != '\n' {
        comments[*index] = chars[*index];
        *index += 1;
    }
}

fn copy_block_comment(lang: DesignLang, chars: &[char], comments: &mut [char], index: &mut usize) {
    let nested = lang == DesignLang::Rust;
    let mut depth = 0usize;
    while *index < chars.len() {
        if chars[*index] == '/' && chars.get(*index + 1) == Some(&'*') {
            depth += 1;
            comments[*index] = '/';
            comments[*index + 1] = '*';
            *index += 2;
            continue;
        }
        if chars[*index] == '*' && chars.get(*index + 1) == Some(&'/') {
            comments[*index] = '*';
            comments[*index + 1] = '/';
            *index += 2;
            depth = if nested { depth.saturating_sub(1) } else { 0 };
            if depth == 0 {
                break;
            }
            continue;
        }
        if chars[*index] != '\n' {
            comments[*index] = chars[*index];
        }
        *index += 1;
    }
}

fn rust_raw_string(chars: &[char], index: usize) -> Option<(usize, usize)> {
    let mut probe = index + 1;
    let mut hashes = 0usize;
    while chars.get(probe) == Some(&'#') {
        hashes += 1;
        probe += 1;
    }
    if chars.get(probe) != Some(&'"') {
        return None;
    }
    probe += 1;
    while probe < chars.len() {
        if chars[probe] == '"' {
            let mut after = probe + 1;
            let mut seen = 0usize;
            while seen < hashes && chars.get(after) == Some(&'#') {
                seen += 1;
                after += 1;
            }
            if seen == hashes {
                return Some((after, after));
            }
        }
        probe += 1;
    }
    Some((chars.len(), chars.len()))
}

fn is_rust_lifetime(chars: &[char], index: usize) -> bool {
    let Some(first) = chars.get(index + 1) else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || *first == '_') {
        return false;
    }
    chars.get(index + 2) != Some(&'\'')
}

fn string_literal_end(
    lang: DesignLang,
    chars: &[char],
    index: usize,
    quote: char,
) -> (usize, usize) {
    if lang.is_python()
        && quote != '`'
        && chars.get(index + 1) == Some(&quote)
        && chars.get(index + 2) == Some(&quote)
    {
        let mut probe = index + 3;
        while probe < chars.len() {
            if chars[probe] == '\\' {
                probe += 2;
                continue;
            }
            if chars[probe] == quote
                && chars.get(probe + 1) == Some(&quote)
                && chars.get(probe + 2) == Some(&quote)
            {
                let end = (probe + 3).min(chars.len());
                return (end, end);
            }
            probe += 1;
        }
        return (chars.len(), chars.len());
    }
    let raw_backtick = quote == '`' && lang == DesignLang::Go;
    let multiline = quote == '`'
        && matches!(
            lang,
            DesignLang::JavaScript | DesignLang::TypeScript | DesignLang::Tsx | DesignLang::Go
        );
    let mut probe = index + 1;
    while probe < chars.len() {
        let ch = chars[probe];
        if !raw_backtick && ch == '\\' {
            probe += 2;
            continue;
        }
        if ch == quote {
            let end = probe + 1;
            return (end, end);
        }
        if ch == '\n' && !multiline {
            return (probe, probe);
        }
        probe += 1;
    }
    (chars.len(), chars.len())
}

fn contains_word(haystack: &str, word: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut start = 0usize;
    while let Some(relative) = haystack[start..].find(word) {
        let index = start + relative;
        let before_ok =
            index == 0 || !(bytes[index - 1].is_ascii_alphanumeric() || bytes[index - 1] == b'_');
        let after = index + word.len();
        let after_ok =
            after >= bytes.len() || !(bytes[after].is_ascii_alphanumeric() || bytes[after] == b'_');
        if before_ok && after_ok {
            return true;
        }
        start = index + 1;
    }
    false
}

fn scan_typing_hygiene(
    path: &str,
    lang: DesignLang,
    code_lines: &[&str],
    raw_lines: &[&str],
    findings: &mut Vec<FamilyFinding>,
    metrics: &mut DesignMetrics,
) {
    for (index, code) in code_lines.iter().copied().enumerate() {
        let trimmed = code.trim();
        if trimmed.is_empty() {
            continue;
        }
        let matched = match lang {
            DesignLang::Python => {
                if trimmed.starts_with("import ") || trimmed.starts_with("from ") {
                    false
                } else {
                    contains_word(code, "Any")
                }
            }
            DesignLang::JavaScript | DesignLang::TypeScript | DesignLang::Tsx => {
                JS_WEAK_TYPE_RE.is_match(code)
            }
            DesignLang::Go => code.contains("interface{}") || contains_word(code, "any"),
            DesignLang::Rust
            | DesignLang::C
            | DesignLang::Cpp
            | DesignLang::Java
            | DesignLang::CSharp => false,
        };
        if matched {
            let line_no = u32::try_from(index.saturating_add(1)).unwrap_or(u32::MAX);
            metrics.typing_hygiene_issues = metrics.typing_hygiene_issues.saturating_add(1);
            let evidence = raw_lines
                .get(index)
                .map_or_else(|| trimmed.to_owned(), |line| line.trim().to_owned());
            findings.push(finding(
                "typing_hygiene",
                "warning",
                format!("Weak or untyped annotation on line {line_no}"),
                path,
                line_no,
                line_no,
                Some(evidence),
                "Replace `Any`/`any`/`unknown`/`interface{}` with a concrete type.".to_owned(),
            ));
        }
    }
}

#[allow(clippy::too_many_arguments)] // reason: parallel raw/code/comment views plus the three outputs.
fn scan_suppressions(
    path: &str,
    raw_lines: &[&str],
    code_lines: &[&str],
    comment_lines: &[String],
    lang: DesignLang,
    changed_lines: &BTreeMap<String, Vec<(u32, u32)>>,
    findings: &mut Vec<FamilyFinding>,
    counts: &mut BTreeMap<(String, String), u64>,
    by_rule: &mut BTreeMap<String, u64>,
) {
    let js_family = matches!(
        lang,
        DesignLang::JavaScript | DesignLang::TypeScript | DesignLang::Tsx
    );
    for (index, raw) in raw_lines.iter().copied().enumerate() {
        let line_no = u32::try_from(index.saturating_add(1)).unwrap_or(u32::MAX);
        let code = code_lines.get(index).copied().unwrap_or("");
        let comment = comment_lines.get(index).map_or("", String::as_str);
        let comment_lower = comment.to_ascii_lowercase();
        let trimmed = code.trim_start();
        let kind = if lang.is_python()
            && (comment_lower.contains("# type: ignore")
                || comment_lower.contains("# type:ignore")
                || comment_lower.contains("# pyright: ignore"))
        {
            Some("type_ignore")
        } else if js_family
            && (comment.contains("@ts-ignore") || comment.contains("@ts-expect-error"))
        {
            Some("ts_ignore")
        } else if js_family && contains_word(code, "as any") {
            Some("as_any")
        } else if (trimmed.starts_with("#[") || trimmed.starts_with("#!["))
            && code.contains("allow(")
        {
            Some("allow_attribute")
        } else {
            None
        };
        let Some(kind) = kind else {
            continue;
        };
        *counts
            .entry((path.to_owned(), kind.to_owned()))
            .or_insert(0) += 1;
        *by_rule.entry(kind.to_owned()).or_insert(0) += 1;
        if line_is_changed(changed_lines, path, line_no) {
            findings.push(finding(
                "new_suppression",
                "warning",
                format!("New suppression `{kind}` added on a changed line"),
                path,
                line_no,
                line_no,
                Some(raw.trim().to_owned()),
                "Remove the suppression and fix the underlying warning instead.".to_owned(),
            ));
        }
    }
}

fn function_header(lines: &[&str], symbol: &Symbol) -> String {
    let start = usize::try_from(symbol.start_line)
        .ok()
        .and_then(|line| line.checked_sub(1))
        .unwrap_or(0);
    let end_line = usize::try_from(symbol.end_line)
        .unwrap_or(lines.len())
        .min(lines.len());
    let end = start.saturating_add(MAX_HEADER_LINES).min(end_line);
    lines[start.min(lines.len())..end].join("\n")
}

fn parse_parameters(header: &str) -> Vec<ParameterInfo> {
    let Some(open) = header.find('(') else {
        return Vec::new();
    };
    let mut depth = 0i32;
    let mut close = header.len();
    for (offset, ch) in header[open..].char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    close = open + offset;
                    break;
                }
            }
            _ => {}
        }
    }
    let inner = if close > open + 1 {
        &header[open + 1..close]
    } else {
        return Vec::new();
    };
    let mut parts: Vec<&str> = Vec::new();
    let mut start = 0usize;
    let mut nested = 0i32;
    for (index, ch) in inner.char_indices() {
        match ch {
            '(' | '[' | '{' | '<' => nested += 1,
            ')' | ']' | '}' | '>' => nested -= 1,
            ',' if nested == 0 => {
                parts.push(&inner[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    parts.push(&inner[start..]);
    let mut params = Vec::new();
    for part in parts {
        let raw = part.trim();
        if raw.is_empty() || matches!(raw, "self" | "cls" | "/" | "*" | "&self" | "&mut self") {
            continue;
        }
        let stripped = raw.strip_prefix("mut ").unwrap_or(raw).trim_start();
        let stripped = stripped.strip_prefix("*").unwrap_or(stripped).trim_start();
        let name: String = stripped
            .chars()
            .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_' || *ch == '$')
            .collect();
        if name.is_empty() || matches!(name.as_str(), "self" | "cls") {
            continue;
        }
        let (declaration, default) = split_parameter_default(raw);
        let decl_lower = declaration.to_ascii_lowercase();
        let typed_bool = decl_lower.contains(": bool") || decl_lower.contains(": boolean");
        let default_bool = default.is_some_and(|value| {
            matches!(value.trim().to_ascii_lowercase().as_str(), "true" | "false")
        });
        let flag_name =
            name.starts_with("flag") || name.starts_with("is_") || name.starts_with("has_");
        // An annotation colon lives in the declaration before any `=`; a dict/list default's
        // colon is value syntax, not an annotation.
        let annotated = declaration.contains(':');
        params.push(ParameterInfo {
            name,
            raw: raw.to_owned(),
            annotated,
            boolean_like: typed_bool || default_bool || flag_name,
        });
    }
    params
}

/// Split a parameter at its first top-level `=` into (declaration, default value).
fn split_parameter_default(raw: &str) -> (&str, Option<&str>) {
    let mut depth = 0i32;
    for (index, ch) in raw.char_indices() {
        match ch {
            '(' | '[' | '{' | '<' => depth += 1,
            ')' | ']' | '}' | '>' => depth -= 1,
            '=' if depth == 0 => {
                if raw[index + 1..].starts_with('=') {
                    continue;
                }
                return (raw[..index].trim(), Some(raw[index + 1..].trim()));
            }
            _ => {}
        }
    }
    (raw.trim(), None)
}

struct ParameterInfo {
    name: String,
    raw: String,
    annotated: bool,
    boolean_like: bool,
}

fn has_return_annotation(header: &str, name: &str) -> bool {
    if matches!(
        name,
        "__init__" | "__new__" | "__enter__" | "__exit__" | "__del__"
    ) {
        return true;
    }
    let Some(open) = header.find('(') else {
        return false;
    };
    let mut depth = 0i32;
    for (offset, ch) in header[open..].char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    let rest = &header[open + offset + 1..];
                    let first_line = rest.lines().next().unwrap_or(rest);
                    return first_line.contains("->");
                }
            }
            _ => {}
        }
    }
    false
}

fn nesting_depth(cleaned_code: &str, text: &str, symbol: &Symbol, lang: DesignLang) -> u32 {
    let start = usize::try_from(symbol.start_line)
        .ok()
        .and_then(|line| line.checked_sub(1))
        .unwrap_or(0);
    let lines: Vec<&str> = cleaned_code.lines().collect();
    let end = usize::try_from(symbol.end_line)
        .unwrap_or(lines.len())
        .min(lines.len());
    if start >= end || start >= lines.len() {
        return 0;
    }
    if lang.is_python() {
        if let Some(depth) = python_ast_nesting(text, symbol.start_line) {
            return depth;
        }
        return python_indent_nesting(&lines, start, end);
    }
    let mut depth = 0i32;
    let mut max_depth = 0i32;
    for text_line in &lines[start..end] {
        for ch in text_line.chars() {
            match ch {
                '{' => {
                    depth += 1;
                    if depth > max_depth {
                        max_depth = depth;
                    }
                }
                '}' => depth = (depth - 1).max(0),
                _ => {}
            }
        }
    }
    u32::try_from(max_depth.saturating_sub(1)).unwrap_or(0)
}

/// Python nesting from the parsed block structure: the deepest block inside the function's own
/// body. Dict literals, continued lines and multi-line strings are not blocks.
fn python_ast_nesting(text: &str, start_line: u32) -> Option<u32> {
    let mut parser = Parser::new();
    parser.set_language(&ts_language(DesignLang::Python)).ok()?;
    let tree = parser.parse(text, None)?;
    let node = find_python_function(tree.root_node(), start_line)?;
    Some(python_block_depth(node, 0).saturating_sub(1))
}

fn find_python_function(node: Node<'_>, start_line: u32) -> Option<Node<'_>> {
    let line = u32::try_from(node.start_position().row + 1).ok()?;
    if line == start_line
        && matches!(
            node.kind(),
            "function_definition" | "async_function_definition"
        )
    {
        return Some(node);
    }
    for index in 0..u32::try_from(node.named_child_count()).unwrap_or(u32::MAX) {
        if let Some(child) = node.named_child(index)
            && let Some(found) = find_python_function(child, start_line)
        {
            return Some(found);
        }
    }
    None
}

fn python_block_depth(node: Node<'_>, enclosing_blocks: u32) -> u32 {
    let mut max = enclosing_blocks;
    for index in 0..u32::try_from(node.named_child_count()).unwrap_or(u32::MAX) {
        let Some(child) = node.named_child(index) else {
            continue;
        };
        let next = if child.kind() == "block" {
            enclosing_blocks.saturating_add(1)
        } else {
            enclosing_blocks
        };
        max = max.max(next);
        max = max.max(python_block_depth(child, next));
    }
    max
}

/// Fallback Python nesting over block-opening lines (`...:`), used when the AST parse fails.
fn python_indent_nesting(lines: &[&str], start: usize, end: usize) -> u32 {
    let header_indent = leading_spaces(lines[start]);
    let mut levels: BTreeSet<usize> = BTreeSet::new();
    for text_line in lines[start + 1..end].iter().copied() {
        let trimmed = text_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || !trimmed.ends_with(':') {
            continue;
        }
        let indent = leading_spaces(text_line);
        if indent > header_indent {
            levels.insert(indent);
        }
    }
    u32::try_from(levels.len()).unwrap_or(u32::MAX)
}

fn ts_language(lang: DesignLang) -> Language {
    match lang {
        DesignLang::Rust => Language::new(tree_sitter_rust::LANGUAGE),
        DesignLang::Python => Language::new(tree_sitter_python::LANGUAGE),
        DesignLang::JavaScript => Language::new(tree_sitter_javascript::LANGUAGE),
        DesignLang::TypeScript => Language::new(tree_sitter_typescript::LANGUAGE_TYPESCRIPT),
        DesignLang::Tsx => Language::new(tree_sitter_typescript::LANGUAGE_TSX),
        DesignLang::Go => Language::new(tree_sitter_go::LANGUAGE),
        DesignLang::C => Language::new(tree_sitter_c::LANGUAGE),
        DesignLang::Cpp => Language::new(tree_sitter_cpp::LANGUAGE),
        DesignLang::Java => Language::new(tree_sitter_java::LANGUAGE),
        DesignLang::CSharp => Language::new(tree_sitter_c_sharp::LANGUAGE),
    }
}

fn leading_spaces(line: &str) -> usize {
    line.chars()
        .take_while(|ch| *ch == ' ' || *ch == '\t')
        .count()
}

fn module_file_map(graph: &crate::intelligence::Graph) -> BTreeMap<String, String> {
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    for edge in &graph.edges {
        if edge.kind != EdgeKind::Contains {
            continue;
        }
        if let Some(module) = edge.from.strip_prefix("module:")
            && let Some(file) = edge.to.strip_prefix("file:")
        {
            map.entry(module.to_owned())
                .or_insert_with(|| file.to_owned());
        }
    }
    map
}

fn module_file_for(module_files: &BTreeMap<String, String>, unit: &str) -> Option<String> {
    let key = unit.strip_prefix("module:").unwrap_or(unit);
    module_files.get(key).cloned()
}

/// Which module each file belongs to (`file path` → `module:<name>`), from the graph's
/// `Contains` edges.
fn file_module_map(graph: &crate::intelligence::Graph) -> BTreeMap<String, String> {
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    for edge in &graph.edges {
        if edge.kind != EdgeKind::Contains {
            continue;
        }
        if edge.from.starts_with("module:")
            && let Some(file) = edge.to.strip_prefix("file:")
        {
            map.entry(file.to_owned())
                .or_insert_with(|| edge.from.clone());
        }
    }
    map
}

/// The first resolved import edge in `graph` leaving `from_unit` (a module id or a file path)
/// toward one of `target_units` (same granularity) or anywhere when `target_units` is `None`,
/// with its real source path and line number.
fn import_anchor(
    graph: &crate::intelligence::Graph,
    file_modules: &BTreeMap<String, String>,
    from_unit: &str,
    target_units: Option<&BTreeSet<String>>,
) -> Option<(String, u32)> {
    let from_is_module = from_unit.starts_with("module:");
    for edge in &graph.edges {
        if edge.kind != EdgeKind::Imports {
            continue;
        }
        let Some(from_file) = edge.from.strip_prefix("file:") else {
            continue;
        };
        let Some(to_file) = edge.to.strip_prefix("file:") else {
            continue;
        };
        let from_ok = if from_is_module {
            file_modules
                .get(from_file)
                .is_some_and(|module| module == from_unit)
        } else {
            from_file == from_unit
        };
        if !from_ok {
            continue;
        }
        if let Some(targets) = target_units {
            let target_is_module = targets
                .iter()
                .next()
                .is_some_and(|target| target.starts_with("module:"));
            let to_ok = if target_is_module {
                file_modules
                    .get(to_file)
                    .is_some_and(|module| targets.contains(module))
            } else {
                targets.contains(to_file)
            };
            if !to_ok {
                continue;
            }
        }
        if let Some(line) = edge.line {
            return Some((
                edge.path.clone().unwrap_or_else(|| from_file.to_owned()),
                line,
            ));
        }
    }
    None
}

/// A real source location for one cycle: the first import edge between the cycle's units,
/// falling back to the first unit's file when no edge carries a line.
fn cycle_anchor(
    graph: &crate::intelligence::Graph,
    file_modules: &BTreeMap<String, String>,
    module_files: &BTreeMap<String, String>,
    targets: &BTreeSet<String>,
) -> (String, u32) {
    for unit in targets {
        if let Some(anchor) = import_anchor(graph, file_modules, unit, Some(targets)) {
            return anchor;
        }
    }
    let first = targets.iter().next().map_or("", String::as_str);
    (
        module_file_for(module_files, first).unwrap_or_else(|| first.to_owned()),
        1,
    )
}
