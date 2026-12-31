//! Bounded, deterministic syntax, reference and consistency validation over workspace trees.
//!
//! Syntax validation parses source text with the same tree-sitter grammars the outline uses and
//! reports `ERROR` / `MISSING` nodes as issues. A parse failure is never reported as a pass: an
//! unsupported language, an oversized or empty input, or a missing symbol all produce `valid:
//! false` with an explicit non-`valid` status. Reference and consistency checks are static
//! facts over the selected files and the code graph; they are capped and say so.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use tree_sitter::{Language, Node, Parser};
use utoipa::ToSchema;

use crate::symbols::{self, Outline};
use crate::workspace::Tree;

use super::graph;
use super::snippet_binding::{self, ImportCheck};
use super::{Scope, digest_value, truncate};

pub use super::claim_consistency::{
    CLAIM_CONSISTENCY_SCHEMA, CODE_VALIDATION_SCHEMA, CodeValidationError, CodeValidationReport,
    ConsistencyResponse, check_class_consistency, check_function_consistency,
    check_module_consistency, validate_code, validate_code_with,
};
pub use super::claim_references::{
    CLASS_REFERENCE_SCHEMA, ClassReferenceReport, FILE_REFERENCE_SCHEMA, FUNCTION_REFERENCE_SCHEMA,
    FileReferenceReport, FunctionReferenceReport, validate_class_reference,
    validate_file_reference, validate_function_reference,
};

/// Schema identifier of a workspace syntax report.
pub const SYNTAX_SCHEMA: &str = "coding.syntax_validation/1";
/// Schema identifier of a single snippet report.
pub const SNIPPET_SCHEMA: &str = "coding.snippet_check/1";
/// Schema identifier of a multi-snippet report.
pub const SNIPPETS_SCHEMA: &str = "coding.snippet_check_batch/1";
/// Schema identifier of a reference report.
pub const REFERENCES_SCHEMA: &str = "coding.references/1";
/// Schema identifier of a consistency report.
pub const CONSISTENCY_SCHEMA: &str = "coding.consistency/1";

/// The largest snippet one validation request may carry, in bytes.
pub const MAX_SNIPPET_BYTES: usize = 256 * 1024;
/// The most snippets one batch validation may carry.
pub const MAX_SNIPPETS: usize = 32;
/// The largest combined code size of one snippet batch, in bytes.
pub const MAX_SNIPPET_BATCH_BYTES: usize = 512 * 1024;
/// The most syntax issues one parsed document reports.
pub const MAX_SYNTAX_ISSUES: usize = 100;
/// The most files one deep validation check parses.
pub const MAX_VALIDATION_FILES: usize = 500;
/// The most reference issues one report lists.
pub const MAX_REFERENCE_ITEMS: usize = 500;
/// The most consistency issues one check lists.
pub const MAX_CONSISTENCY_ISSUES: usize = 200;

/// The canonical language names a snippet validator accepts.
pub const SUPPORTED_LANGUAGES: &[&str] = &[
    "rust",
    "python",
    "javascript",
    "typescript",
    "tsx",
    "go",
    "c",
    "cpp",
    "java",
    "csharp",
];

/// How a snippet request is checked: an isolated `snippet` (default) or a proposed `file`
/// replacement for `path` (requires `path` and a workspace `id`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SnippetMode {
    /// The code is a fragment posted with optional file context (default).
    #[default]
    Snippet,
    /// The code is a proposed replacement for the workspace file at `path`.
    File,
}

/// One tri-state check reported in a snippet response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnippetCheck {
    /// Stable check id (`syntax`, `import_binding`, `references`, `symbol_diff`,
    /// `breaking_call_sites`).
    pub id: String,
    /// `computed`, `unverified` or `not_computed`.
    pub status: String,
    /// Why a check abstained or was not computed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Whether a workspace-index or issue cap truncated what this check reads.
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // reason: serde skip_serializing_if takes &bool
fn is_false(value: &bool) -> bool {
    !*value
}

/// One validation issue: a tree-sitter syntax problem or a check-level finding.
///
/// Syntax issues carry `kind` (`error`/`missing`), `node_kind`, `end_line`, `end_column` and
/// `message`; check issues fill them as severity/rule/position/message and add `rule`,
/// `severity`, `path`, `name` and the rule-specific fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyntaxIssue {
    /// `error` or `missing` for a syntax issue.
    pub kind: String,
    /// The tree-sitter node kind that is erroneous or missing; the rule id for a check issue.
    pub node_kind: String,
    /// 1-based start line.
    pub line: u32,
    /// 1-based start column.
    pub column: u32,
    /// 1-based end line.
    pub end_line: u32,
    /// 1-based end column.
    pub end_column: u32,
    /// Bounded human-readable description.
    pub message: String,
    /// Stable check rule id (e.g. `unresolved_import`) for a check issue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// `error` or `warning` for a check issue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    /// Workspace-relative file the issue belongs to, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Referenced name or import label for a check issue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Reference kind for a reference issue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_kind: Option<String>,
    /// Imported module for an import issue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    /// Nearest-name suggestion for an unresolved reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggestion: Option<String>,
    /// Ranked nearest-name suggestions for an unresolved reference (at most 3).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suggestions: Vec<String>,
    /// Symbol name of a breaking-call-site issue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    /// Why a symbol breaks callers: `removed` or `signature_changed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Graph edge confidence for a breaking call site (`resolved`/`syntactic`/`candidate`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<String>,
}

/// One symbol listed in a snippet file-mode diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolSummary {
    /// Symbol name.
    pub name: String,
    /// Outline symbol kind.
    pub kind: String,
    /// Enclosing class/module, when the symbol is nested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// Workspace-relative path.
    pub path: String,
    /// 1-based definition line.
    pub start_line: u32,
    /// One-line signature from the outline (truncated at 200 bytes).
    pub signature: String,
}

/// One symbol present in both the current file and the snippet but changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangedSymbol {
    /// Symbol name.
    pub name: String,
    /// Outline symbol kind.
    pub kind: String,
    /// Enclosing class/module, when nested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// Workspace-relative path.
    pub path: String,
    /// 1-based definition line in the current file.
    pub before_line: u32,
    /// 1-based definition line in the snippet.
    pub after_line: u32,
    /// True when the parsed parameter/return tokens differ.
    pub signature_changed: bool,
    /// `changed`, `unchanged` or `unverified`.
    pub signature_status: String,
    /// True when the body lines differ (a flag, not an issue).
    pub body_changed: bool,
    /// Full current signature line (bounded), not the truncated outline signature.
    pub before_signature: String,
    /// Full snippet signature line (bounded).
    pub after_signature: String,
}

/// Symbol diff between the current workspace file and a `mode: "file"` snippet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolDiff {
    /// Target workspace-relative path.
    pub path: String,
    /// Symbols only in the snippet.
    pub added: Vec<SymbolSummary>,
    /// Symbols only in the current file.
    pub removed: Vec<SymbolSummary>,
    /// Symbols in both whose signature or body differs (or signature is unverified).
    pub changed: Vec<ChangedSymbol>,
    /// Symbols present in both with unchanged signature and body.
    pub unchanged: u64,
}

/// Pointer from the read-only file-mode check to the job path that runs tests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestExecutionHint {
    /// Job kind to submit: `evaluate`.
    pub job_kind: String,
    /// Route that submits the job.
    pub route: String,
    /// Field carrying the proposed file edit: `evaluate.changes`.
    pub changes: String,
    /// Evaluation kind that runs tests: `test`.
    pub kind: String,
    /// Human-readable statement of the execution boundary.
    pub note: String,
}

/// The result of validating one file, symbol span or snippet.
#[allow(clippy::struct_excessive_bools)] // reason: parsed/valid/truncated are distinct honesty flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyntaxReport {
    /// Document schema id.
    pub schema: String,
    /// Whether a tree-sitter parser produced a syntax tree.
    pub parsed: bool,
    /// True only when a syntax tree was parsed and no error/missing node was found.
    pub valid: bool,
    /// `valid`, `parse_error`, `unsupported_language`, `symbol_not_found`, `empty`,
    /// `input_too_large` or `file_too_large`.
    pub status: String,
    /// Canonical language name when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    /// Workspace-relative path, when one was checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// Symbol name that was sliced out, when one was requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    /// Symbol kind selector that was requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_kind: Option<String>,
    /// 1-based first line of the checked slice.
    pub start_line: u32,
    /// 1-based last line of the checked slice.
    pub end_line: u32,
    /// Bytes of source text checked.
    pub bytes_checked: u64,
    /// Syntax issues found, bounded by [`MAX_SYNTAX_ISSUES`].
    pub issues: Vec<SyntaxIssue>,
    /// Whether more syntax issues existed than were listed.
    pub issues_truncated: bool,
    /// Whether the validation stopped at a documented cap.
    pub truncated: bool,
    /// Classified imports for a Python snippet (additive; empty for syntax reports).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub imports: Vec<ImportCheck>,
    /// Labels of failing imports (additive).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unresolved_imports: Vec<String>,
    /// `workspace` when imports were classified statically, else `not_computed` (additive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub import_resolution: Option<String>,
    /// Why import binding or execution was not computed (additive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_computed_reason: Option<String>,
    /// Combined tri-state verdict for a snippet: `valid`, `issues`, `unverified` or `not_computed`
    /// (additive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<String>,
    /// Per-check tri-state statuses for a snippet report (additive; empty for syntax reports).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checks: Vec<SnippetCheck>,
    /// Execution is Pod-only; static validation reports it as `not_computed` (additive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution: Option<ExecutionStatus>,
    /// Symbol diff for `mode: "file"` checks (additive; absent in snippet mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_diff: Option<SymbolDiff>,
    /// Test-execution path for `mode: "file"` checks (additive; absent in snippet mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_execution: Option<TestExecutionHint>,
    /// Content digest of the report without this field.
    pub digest: String,
}

/// Static statement about optional execution: always `not_computed` in this service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionStatus {
    /// `not_computed`.
    pub status: String,
    /// Why execution was not run.
    pub reason: String,
    /// Always false: nothing was executed.
    pub executed: bool,
}

/// Validate one workspace file or a symbol/class slice inside it.
///
/// `symbol_kind` narrows a symbol name to a family: `function` (functions/methods), `class`
/// (classes, structs, interfaces, enums, traits, unions, types, impls, namespaces) or a literal
/// tree-sitter/outline kind. `None` means any kind.
#[must_use]
#[allow(clippy::too_many_lines)] // reason: one file/symbol parse pipeline with explicit statuses.
pub fn validate_workspace_path(
    tree: &Tree,
    path: &str,
    symbol: Option<&str>,
    symbol_kind: Option<&str>,
) -> SyntaxReport {
    let mut report = SyntaxReport {
        schema: SYNTAX_SCHEMA.to_owned(),
        parsed: false,
        valid: false,
        status: "empty".to_owned(),
        language: None,
        file: Some(path.to_owned()),
        symbol: symbol.map(str::to_owned),
        symbol_kind: symbol_kind.map(str::to_owned),
        start_line: 1,
        end_line: 1,
        bytes_checked: 0,
        issues: Vec::new(),
        issues_truncated: false,
        truncated: false,
        imports: Vec::new(),
        unresolved_imports: Vec::new(),
        import_resolution: None,
        not_computed_reason: None,
        verdict: None,
        checks: Vec::new(),
        execution: None,
        symbol_diff: None,
        test_execution: None,
        digest: String::new(),
    };
    let Some(file) = tree.get(path) else {
        "symbol_not_found".clone_into(&mut report.status);
        return seal_report(report);
    };
    let language_name = path_language(path);
    report.language = Some(language_name.unwrap_or_else(|| symbols::language_name(path)));
    if file.symlink {
        "unsupported_language".clone_into(&mut report.status);
        return seal_report(report);
    }
    let Ok(text) = std::str::from_utf8(&file.data) else {
        "unsupported_language".clone_into(&mut report.status);
        return seal_report(report);
    };
    if text.as_bytes().contains(&0) {
        "unsupported_language".clone_into(&mut report.status);
        return seal_report(report);
    }
    if u64::try_from(file.data.len()).unwrap_or(u64::MAX) > super::MAX_INTELLIGENCE_BYTES {
        "file_too_large".clone_into(&mut report.status);
        report.truncated = true;
        return seal_report(report);
    }
    let Some((language, _)) = language_for_path(path) else {
        "unsupported_language".clone_into(&mut report.status);
        return seal_report(report);
    };
    let text_lower = text.trim();
    if text_lower.is_empty() {
        "empty".clone_into(&mut report.status);
        return seal_report(report);
    }

    if let Some(target) = symbol {
        let mut outline = Outline::default();
        symbols::parse_file(path, text, &mut outline);
        let lines: Vec<&str> = text.lines().collect();
        let matched = outline.symbols.iter().find(|candidate| {
            let qualified = candidate.parent.as_ref().map_or_else(
                || candidate.name.clone(),
                |parent| format!("{parent}.{}", candidate.name),
            );
            (candidate.name == target || qualified == target)
                && symbol_kind.is_none_or(|selector| kind_matches(selector, &candidate.kind))
        });
        let Some(symbol) = matched else {
            "symbol_not_found".clone_into(&mut report.status);
            return seal_report(report);
        };
        let start = usize::try_from(symbol.start_line.saturating_sub(1)).unwrap_or(0);
        let end = usize::try_from(symbol.end_line)
            .unwrap_or(lines.len())
            .min(lines.len());
        if start >= end || start >= lines.len() {
            "symbol_not_found".clone_into(&mut report.status);
            return seal_report(report);
        }
        let slice = lines[start..end].join("\n");
        report.start_line = symbol.start_line;
        report.end_line = symbol.end_line;
        report.bytes_checked = u64::try_from(slice.len()).unwrap_or(u64::MAX);
        let (parsed, issues, issues_truncated) = parse_issues(
            &slice,
            &language,
            symbol.start_line.saturating_sub(1),
            MAX_SYNTAX_ISSUES,
        );
        report.parsed = parsed;
        report.valid = parsed && issues.is_empty();
        report.issues_truncated = issues_truncated;
        report.truncated = issues_truncated;
        report.issues = issues;
        report.status = if report.valid {
            "valid".to_owned()
        } else {
            "parse_error".to_owned()
        };
        return seal_report(report);
    }

    let total_lines = u32::try_from(text.lines().count())
        .unwrap_or(u32::MAX)
        .max(1);
    report.start_line = 1;
    report.end_line = total_lines;
    report.bytes_checked = u64::try_from(text.len()).unwrap_or(u64::MAX);
    let (parsed, issues, issues_truncated) = parse_issues(text, &language, 0, MAX_SYNTAX_ISSUES);
    report.parsed = parsed;
    report.valid = parsed && issues.is_empty();
    report.issues_truncated = issues_truncated;
    report.truncated = issues_truncated;
    report.issues = issues;
    report.status = if report.valid {
        "valid".to_owned()
    } else if parsed {
        "parse_error".to_owned()
    } else {
        "unsupported_language".to_owned()
    };
    seal_report(report)
}

/// Validate one code snippet under an explicit language name.
///
/// The snippet is bounded by [`MAX_SNIPPET_BYTES`]; an oversized or empty snippet is reported
/// with `valid: false` and its own status, never as a pass.
#[must_use]
pub fn validate_snippet(language: &str, code: &str) -> SyntaxReport {
    validate_snippet_with_context(Some(language), code, None, None)
}

/// Validate one snippet and, when a workspace tree is supplied, classify its Python imports
/// and imported-symbol bindings statically. Execution is never run here (Pod-only) and is
/// reported `not_computed`.
#[must_use]
pub fn validate_snippet_with_tree(language: &str, code: &str, tree: Option<&Tree>) -> SyntaxReport {
    validate_snippet_with_context(Some(language), code, tree, None)
}

/// Validate one snippet in the context of the workspace file it is for.
///
/// When `language` is omitted it is inferred from the `path` extension. `path` also gives
/// relative Python imports their package context. Execution is never run here and is reported
/// `not_computed`.
#[must_use]
pub fn validate_snippet_with_context(
    language: Option<&str>,
    code: &str,
    tree: Option<&Tree>,
    path: Option<&str>,
) -> SyntaxReport {
    let resolved = language
        .map(str::to_owned)
        .or_else(|| path.and_then(path_language))
        .unwrap_or_default();
    validate_snippet_with_mode(&resolved, code, tree, path, SnippetMode::Snippet)
}

/// Whether snippet checks treat `language` as Python, the one language whose snippets are bound
/// against workspace files.
#[must_use]
pub fn is_python_snippet(language: &str) -> bool {
    snippet_binding::is_python_language(language)
        || language_canonical(language).as_deref() == Some("python")
}

/// Validate one snippet with an explicit check mode (`snippet` or `file`).
///
/// `mode` selects the severity of unresolved references (`warning` in `snippet` mode, `error`
/// in `file` mode) and enables the file comparison checks in `file` mode.
#[must_use]
pub fn validate_snippet_with_mode(
    language: &str,
    code: &str,
    tree: Option<&Tree>,
    path: Option<&str>,
    mode: SnippetMode,
) -> SyntaxReport {
    let mut report = validate_snippet_syntax(language, code);
    report.file = path.map(str::to_owned);
    apply_snippet_checks(&mut report, language, code, tree, path, mode);
    if let Ok(digest) = digest_value(&report) {
        report.digest = digest;
    }
    report
}

/// Resolve the language for a snippet request: an explicit language wins; otherwise the path
/// extension decides.
///
/// # Errors
///
/// A message naming the missing or uninferable language; the route renders it as a typed `400`.
pub fn resolve_snippet_language(
    language: Option<&str>,
    path: Option<&str>,
) -> Result<String, String> {
    if let Some(language) = language {
        return Ok(language.to_owned());
    }
    if let Some(path) = path {
        return path_language(path).ok_or_else(|| {
            format!("cannot infer snippet language from path {path:?}; pass language explicitly")
        });
    }
    Err("language is required when path is not set".to_owned())
}

#[allow(clippy::too_many_lines, clippy::if_not_else)] // reason: one snippet check pipeline with explicit statuses.
fn apply_snippet_checks(
    report: &mut SyntaxReport,
    language: &str,
    code: &str,
    tree: Option<&Tree>,
    path: Option<&str>,
    mode: SnippetMode,
) {
    let syntax_computed = report.parsed;
    if syntax_computed {
        report.checks.push(SnippetCheck {
            id: "syntax".to_owned(),
            status: "computed".to_owned(),
            reason: None,
            truncated: false,
        });
    } else {
        let reason = match report.status.as_str() {
            "input_too_large" => "snippet exceeds the size cap; nothing was checked",
            "empty" => "empty snippet; nothing was checked",
            _ => "language has no parser",
        }
        .to_owned();
        report.checks.push(SnippetCheck {
            id: "syntax".to_owned(),
            status: "not_computed".to_owned(),
            reason: Some(reason),
            truncated: false,
        });
    }
    let python = snippet_binding::is_python_language(language)
        || report.language.as_deref() == Some("python");
    if !python {
        let reason = format!(
            "import classification is implemented for Python only; {language} was not checked"
        );
        report.import_resolution = Some("not_computed".to_owned());
        report.not_computed_reason = Some(reason.clone());
        report.checks.push(SnippetCheck {
            id: "import_binding".to_owned(),
            status: "not_computed".to_owned(),
            reason: Some(reason),
            truncated: false,
        });
    } else {
        report.execution = Some(ExecutionStatus {
            status: "not_computed".to_owned(),
            reason: "execution is Pod-only and is not run by static validation".to_owned(),
            executed: false,
        });
        let not_computed_reason = match report.status.as_str() {
            "parse_error" => Some(
                "syntax error: imports cannot be read from code that does not parse".to_owned(),
            ),
            "empty" => Some("empty snippet; nothing was checked".to_owned()),
            "input_too_large" => {
                Some("snippet exceeds the size cap; nothing was checked".to_owned())
            }
            "unsupported_language" => {
                Some("language has no parser; imports were not checked".to_owned())
            }
            _ => None,
        };
        if let Some(reason) = not_computed_reason {
            report.import_resolution = Some("not_computed".to_owned());
            report.not_computed_reason = Some(reason.clone());
            report.checks.push(SnippetCheck {
                id: "import_binding".to_owned(),
                status: "not_computed".to_owned(),
                reason: Some(reason),
                truncated: false,
            });
        } else if report.status == "valid" {
            let analysis = snippet_binding::analyze_python_imports(code, tree, path);
            for check in &analysis.imports {
                if check.guarded {
                    continue;
                }
                let failed = check.status == "unresolved"
                    || check.symbol_status.as_deref() == Some("missing");
                if failed {
                    let label = match &check.name {
                        Some(name) => format!("{}.{name}", check.module),
                        None => check.module.clone(),
                    };
                    report.issues.push(SyntaxIssue {
                        kind: "error".to_owned(),
                        node_kind: "unresolved_import".to_owned(),
                        line: check.line,
                        column: 1,
                        end_line: check.line,
                        end_column: 1,
                        message: format!("import {label} is unresolved in the workspace"),
                        rule: Some("unresolved_import".to_owned()),
                        severity: Some("error".to_owned()),
                        path: path.map(str::to_owned),
                        name: Some(label),
                        reference_kind: None,
                        module: Some(check.module.clone()),
                        suggestion: None,
                        suggestions: Vec::new(),
                        symbol: None,
                        reason: None,
                        confidence: None,
                    });
                }
            }
            report.imports = analysis.imports;
            report.unresolved_imports = analysis.unresolved_imports;
            report.import_resolution = Some(analysis.import_resolution.clone());
            report.not_computed_reason = analysis.not_computed_reason.clone();
            let import_check = if analysis.import_resolution == "workspace" {
                if analysis.verdict == "not_computed" {
                    SnippetCheck {
                        id: "import_binding".to_owned(),
                        status: "unverified".to_owned(),
                        reason: analysis
                            .not_computed_reason
                            .clone()
                            .or_else(|| Some("some imports could not be checked".to_owned())),
                        truncated: false,
                    }
                } else {
                    SnippetCheck {
                        id: "import_binding".to_owned(),
                        status: "computed".to_owned(),
                        reason: None,
                        truncated: false,
                    }
                }
            } else {
                SnippetCheck {
                    id: "import_binding".to_owned(),
                    status: "not_computed".to_owned(),
                    reason: analysis.not_computed_reason.clone(),
                    truncated: false,
                }
            };
            report.checks.push(import_check);
        } else {
            let status = report.status.clone();
            let reason =
                format!("syntax status {status} was not recognised; imports were not checked");
            report.import_resolution = Some("not_computed".to_owned());
            report.not_computed_reason = Some(reason.clone());
            report.checks.push(SnippetCheck {
                id: "import_binding".to_owned(),
                status: "not_computed".to_owned(),
                reason: Some(reason),
                truncated: false,
            });
        }
    }
    apply_reference_check(report, language, code, tree, path, mode);
    if mode == SnippetMode::File {
        apply_file_checks(report, language, code, tree, path);
    }
    let verdict = snippet_verdict(&report.issues, &report.checks);
    report.verdict = Some(verdict);
}

fn apply_file_checks(
    report: &mut SyntaxReport,
    language: &str,
    code: &str,
    tree: Option<&Tree>,
    path: Option<&str>,
) {
    let (Some(tree), Some(path)) = (tree, path) else {
        let reason = "file mode requires a workspace and path".to_owned();
        report.checks.push(SnippetCheck {
            id: "symbol_diff".to_owned(),
            status: "not_computed".to_owned(),
            reason: Some(reason.clone()),
            truncated: false,
        });
        report.checks.push(SnippetCheck {
            id: "breaking_call_sites".to_owned(),
            status: "not_computed".to_owned(),
            reason: Some(reason),
            truncated: false,
        });
        return;
    };
    if report.status != "valid" {
        let reason = format!(
            "snippet status {} was not valid; file comparison was not computed",
            report.status
        );
        report.checks.push(SnippetCheck {
            id: "symbol_diff".to_owned(),
            status: "not_computed".to_owned(),
            reason: Some(reason.clone()),
            truncated: false,
        });
        report.checks.push(SnippetCheck {
            id: "breaking_call_sites".to_owned(),
            status: "not_computed".to_owned(),
            reason: Some(reason),
            truncated: false,
        });
        return;
    }
    let outcome = match super::snippet_file::check_file_mode(language, code, tree, path) {
        Ok(outcome) => outcome,
        Err(reason) => {
            report.checks.push(SnippetCheck {
                id: "symbol_diff".to_owned(),
                status: "unverified".to_owned(),
                reason: Some(reason.clone()),
                truncated: false,
            });
            report.checks.push(SnippetCheck {
                id: "breaking_call_sites".to_owned(),
                status: "unverified".to_owned(),
                reason: Some(reason),
                truncated: false,
            });
            return;
        }
    };
    report.symbol_diff = Some(outcome.symbol_diff);
    report.test_execution = Some(outcome.test_execution);
    report.issues.extend(outcome.issues);
    if outcome.truncated {
        report.truncated = true;
        report.issues_truncated = true;
    }
    if outcome.breaking_truncated {
        report.truncated = true;
    }
    report.checks.push(SnippetCheck {
        id: "symbol_diff".to_owned(),
        status: outcome.symbol_diff_status,
        reason: outcome.symbol_diff_reason,
        truncated: false,
    });
    report.checks.push(SnippetCheck {
        id: "breaking_call_sites".to_owned(),
        status: outcome.breaking_status,
        reason: outcome.breaking_reason,
        truncated: outcome.breaking_truncated || outcome.truncated,
    });
}

fn apply_reference_check(
    report: &mut SyntaxReport,
    language: &str,
    code: &str,
    tree: Option<&Tree>,
    path: Option<&str>,
    mode: SnippetMode,
) {
    let canonical = report
        .language
        .clone()
        .unwrap_or_else(|| language.trim().to_ascii_lowercase());
    let python = snippet_binding::is_python_language(language) || canonical == "python";
    if !python {
        report.checks.push(SnippetCheck {
            id: "references".to_owned(),
            status: "not_computed".to_owned(),
            reason: Some(format!("no reference resolver for {canonical}")),
            truncated: false,
        });
        return;
    }
    let not_computed_reason = match report.status.as_str() {
        "parse_error" => {
            Some("syntax error: references cannot be read from code that does not parse")
        }
        "empty" => Some("empty snippet; nothing was checked"),
        "input_too_large" => Some("snippet exceeds the size cap; nothing was checked"),
        "unsupported_language" => Some("language has no parser; references were not checked"),
        _ => None,
    };
    if let Some(reason) = not_computed_reason {
        report.checks.push(SnippetCheck {
            id: "references".to_owned(),
            status: "not_computed".to_owned(),
            reason: Some(reason.to_owned()),
            truncated: false,
        });
        return;
    }
    if report.status != "valid" {
        let status = report.status.clone();
        report.checks.push(SnippetCheck {
            id: "references".to_owned(),
            status: "not_computed".to_owned(),
            reason: Some(format!(
                "syntax status {status} was not recognised; references were not checked"
            )),
            truncated: false,
        });
        return;
    }
    let Some(tree) = tree else {
        report.checks.push(SnippetCheck {
            id: "references".to_owned(),
            status: "unverified".to_owned(),
            reason: Some("no workspace supplied; workspace references were not checked".to_owned()),
            truncated: false,
        });
        return;
    };
    let outcome = super::snippet_references::check_python_references(code, tree, path, mode);
    report.issues.extend(outcome.issues);
    if outcome.truncated {
        report.truncated = true;
        report.issues_truncated = true;
    }
    if outcome.index_truncated {
        report.truncated = true;
    }
    report.checks.push(SnippetCheck {
        id: "references".to_owned(),
        status: outcome.status,
        reason: outcome.reason,
        truncated: outcome.truncated || outcome.index_truncated,
    });
}

fn snippet_verdict(issues: &[SyntaxIssue], checks: &[SnippetCheck]) -> String {
    if !issues.is_empty() {
        return "issues".to_owned();
    }
    if checks.iter().all(|check| check.status == "computed") {
        return "valid".to_owned();
    }
    if checks.iter().any(|check| check.status == "computed") {
        return "unverified".to_owned();
    }
    "not_computed".to_owned()
}

fn validate_snippet_syntax(language: &str, code: &str) -> SyntaxReport {
    let mut report = SyntaxReport {
        schema: SNIPPET_SCHEMA.to_owned(),
        parsed: false,
        valid: false,
        status: "empty".to_owned(),
        language: language_canonical(language),
        file: None,
        symbol: None,
        symbol_kind: None,
        start_line: 1,
        end_line: u32::try_from(code.lines().count())
            .unwrap_or(u32::MAX)
            .max(1),
        bytes_checked: u64::try_from(code.len()).unwrap_or(u64::MAX),
        issues: Vec::new(),
        issues_truncated: false,
        truncated: false,
        imports: Vec::new(),
        unresolved_imports: Vec::new(),
        import_resolution: None,
        not_computed_reason: None,
        verdict: None,
        checks: Vec::new(),
        execution: None,
        symbol_diff: None,
        test_execution: None,
        digest: String::new(),
    };
    if code.len() > MAX_SNIPPET_BYTES {
        "input_too_large".clone_into(&mut report.status);
        report.truncated = true;
        return seal_report(report);
    }
    if code.trim().is_empty() {
        "empty".clone_into(&mut report.status);
        return seal_report(report);
    }
    let Some((parsed_language, canonical)) = language_for_name(language) else {
        "unsupported_language".clone_into(&mut report.status);
        return seal_report(report);
    };
    report.language = Some(canonical.to_owned());
    let (parsed, issues, issues_truncated) =
        parse_issues(code, &parsed_language, 0, MAX_SYNTAX_ISSUES);
    report.parsed = parsed;
    report.valid = parsed && issues.is_empty();
    report.issues_truncated = issues_truncated;
    report.truncated = issues_truncated;
    report.issues = issues;
    report.status = if report.valid {
        "valid".to_owned()
    } else if parsed {
        "parse_error".to_owned()
    } else {
        "unsupported_language".to_owned()
    };
    seal_report(report)
}

/// One named snippet in a batch validation request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnippetItem {
    /// Optional label echoed in the result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Language name (one of [`SUPPORTED_LANGUAGES`] or an alias); inferred from `path` when
    /// omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    /// Source text to parse; bounded by [`MAX_SNIPPET_BYTES`].
    pub code: String,
    /// Optional workspace-relative path of the file the snippet is for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Optional check mode (`snippet` or `file`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<SnippetMode>,
}

/// One named snippet validation result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedSnippetReport {
    /// Label from the request, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Per-snippet syntax result.
    pub report: SyntaxReport,
}

/// The batch snippet validation result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnippetsReport {
    /// Document schema id.
    pub schema: String,
    /// Results in request order.
    pub results: Vec<NamedSnippetReport>,
    /// True only when every snippet parsed cleanly.
    pub all_valid: bool,
    /// Whether any snippet was truncated at a cap.
    pub truncated: bool,
    /// Content digest without this field.
    pub digest: String,
}

/// Validate a bounded batch of snippets.
///
/// # Errors
///
/// A message when the batch exceeds [`MAX_SNIPPETS`] or [`MAX_SNIPPET_BATCH_BYTES`].
pub fn validate_snippets(items: &[SnippetItem]) -> Result<SnippetsReport, String> {
    validate_snippets_with_tree(items, None)
}

/// Validate a bounded batch of snippets, binding Python imports against `tree` when supplied.
///
/// # Errors
///
/// A message when the batch exceeds [`MAX_SNIPPETS`] or [`MAX_SNIPPET_BATCH_BYTES`].
pub fn validate_snippets_with_tree(
    items: &[SnippetItem],
    tree: Option<&Tree>,
) -> Result<SnippetsReport, String> {
    if items.is_empty() {
        return Err("snippets must name at least one snippet".to_owned());
    }
    if items.len() > MAX_SNIPPETS {
        return Err(format!(
            "snippets carries {} items; the cap is {MAX_SNIPPETS} items",
            items.len()
        ));
    }
    let total: usize = items.iter().map(|item| item.code.len()).sum();
    if total > MAX_SNIPPET_BATCH_BYTES {
        return Err(format!(
            "snippets carry {total} bytes; the cap is {MAX_SNIPPET_BATCH_BYTES} bytes (512 KiB)"
        ));
    }
    if let Some(over) = items
        .iter()
        .find(|item| item.code.len() > MAX_SNIPPET_BYTES)
    {
        return Err(format!(
            "snippet is {} bytes; the cap is {MAX_SNIPPET_BYTES} bytes (256 KiB)",
            over.code.len()
        ));
    }
    let mut results = Vec::with_capacity(items.len());
    for item in items {
        let language = resolve_snippet_language(item.language.as_deref(), item.path.as_deref())?;
        results.push(NamedSnippetReport {
            name: item.name.clone(),
            report: validate_snippet_with_mode(
                &language,
                &item.code,
                tree,
                item.path.as_deref(),
                item.mode.unwrap_or_default(),
            ),
        });
    }
    let all_valid = results.iter().all(|item| item.report.valid);
    let truncated = results.iter().any(|item| item.report.truncated);
    let mut report = SnippetsReport {
        schema: SNIPPETS_SCHEMA.to_owned(),
        results,
        all_valid,
        truncated,
        digest: String::new(),
    };
    if let Ok(digest) = digest_value(&report) {
        report.digest = digest;
    }
    Ok(report)
}

/// One import reference found in a file and its deterministic resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReference {
    /// File containing the import.
    pub file: String,
    /// Raw import statement as written.
    pub import: String,
    /// Resolved workspace file, when one matches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved: Option<String>,
    /// Whether the import names a local workspace path rather than an external package.
    pub local: bool,
}

/// One call name referenced in a file that matches no declared symbol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnresolvedCall {
    /// File containing the call.
    pub file: String,
    /// 1-based line.
    pub line: u32,
    /// Called identifier.
    pub name: String,
}

/// The reference-check result over selected files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReferenceReport {
    /// Document schema id.
    pub schema: String,
    /// Method statement.
    pub method: String,
    /// Files parsed.
    pub files_checked: u64,
    /// Files skipped (binary, unsupported or non-UTF-8).
    pub files_skipped: u64,
    /// Declared symbols found across the checked files.
    pub symbols: u64,
    /// Total import statements found.
    pub imports_total: u64,
    /// Imports resolved to a workspace file.
    pub imports_resolved: u64,
    /// Local imports that did not resolve.
    pub imports_unresolved: u64,
    /// Imports treated as external packages.
    pub imports_external: u64,
    /// Bounded sample of import references (sorted deterministically).
    pub imports: Vec<ImportReference>,
    /// Total call-like identifier uses checked.
    pub calls_total: u64,
    /// Total calls that matched no declared symbol or builtin.
    pub unresolved_calls_total: u64,
    /// Bounded list of unresolved calls.
    pub unresolved_calls: Vec<UnresolvedCall>,
    /// Whether a list or file cap truncated this report.
    pub truncated: bool,
    /// Content digest without this field.
    pub digest: String,
}

/// Run reference checks over a workspace tree (optionally one file) for `scope`.
///
/// # Errors
///
/// A message when a path is invalid or a scope glob does not compile.
#[allow(clippy::too_many_lines)] // reason: one import + call reference pass with caps.
pub fn check_references(
    tree: &Tree,
    path: Option<&str>,
    scope: &Scope,
) -> Result<ReferenceReport, String> {
    let selected = select_files(tree, path, scope)?;
    let files_set: BTreeSet<&str> = selected.keys().copied().collect();
    let mut report = ReferenceReport {
        schema: REFERENCES_SCHEMA.to_owned(),
        method: "tree_sitter_outline_plus_resolver_and_call_name_scan".to_owned(),
        files_checked: 0,
        files_skipped: 0,
        symbols: 0,
        imports_total: 0,
        imports_resolved: 0,
        imports_unresolved: 0,
        imports_external: 0,
        imports: Vec::new(),
        calls_total: 0,
        unresolved_calls_total: 0,
        unresolved_calls: Vec::new(),
        truncated: false,
        digest: String::new(),
    };
    let mut outline = Outline::default();
    let mut declared: BTreeSet<String> = BTreeSet::new();
    let mut file_list: Vec<(&str, &str)> = Vec::new();
    for (path, text) in &selected {
        if !symbols::supports_path(path) {
            report.files_skipped += 1;
            continue;
        }
        let before = outline.symbols.len();
        let parsed_before = outline.files_parsed;
        symbols::parse_file(path, text, &mut outline);
        if outline.files_parsed == parsed_before {
            report.files_skipped += 1;
            continue;
        }
        report.files_checked += 1;
        for symbol in &outline.symbols[before..] {
            declared.insert(symbol.name.clone());
        }
        file_list.push((path, text));
    }
    report.symbols = u64::try_from(declared.len()).unwrap_or(u64::MAX);
    report.truncated |= outline.truncated;

    for (path, _text) in &file_list {
        for entry in outline.imports.iter().filter(|entry| entry.path == *path) {
            for raw in &entry.imports {
                report.imports_total += 1;
                let resolved = graph::resolve_import(path, raw, &files_set);
                let local = is_local_import(path, raw);
                if resolved.is_some() {
                    report.imports_resolved += 1;
                } else if local {
                    report.imports_unresolved += 1;
                } else {
                    report.imports_external += 1;
                }
                if report.imports.len() < MAX_REFERENCE_ITEMS {
                    report.imports.push(ImportReference {
                        file: (*path).to_owned(),
                        import: truncate(raw, 300),
                        resolved,
                        local,
                    });
                } else {
                    report.truncated = true;
                }
            }
        }
    }
    report.imports.sort_by(|a, b| {
        (a.file.as_str(), a.import.as_str()).cmp(&(b.file.as_str(), b.import.as_str()))
    });

    for (path, text) in &file_list {
        for (index, line) in text.lines().enumerate() {
            for capture in CALL_RE.captures_iter(line) {
                let Some(ident) = capture.get(1) else {
                    continue;
                };
                let name = ident.as_str();
                if CALL_BUILTINS.contains(&name) || name.len() > 100 {
                    continue;
                }
                report.calls_total += 1;
                if declared.contains(name) {
                    continue;
                }
                report.unresolved_calls_total += 1;
                if report.unresolved_calls.len() < MAX_REFERENCE_ITEMS {
                    report.unresolved_calls.push(UnresolvedCall {
                        file: (*path).to_owned(),
                        line: u32::try_from(index + 1).unwrap_or(u32::MAX),
                        name: name.to_owned(),
                    });
                } else {
                    report.truncated = true;
                }
            }
        }
    }
    report.unresolved_calls.sort_by(|a, b| {
        (a.file.as_str(), a.line, a.name.as_str()).cmp(&(b.file.as_str(), b.line, b.name.as_str()))
    });
    report.truncated |= selected.len() > MAX_VALIDATION_FILES;
    if let Ok(digest) = digest_value(&report) {
        report.digest = digest;
    }
    Ok(report)
}

/// One consistency check result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsistencyCheck {
    /// Stable check id.
    pub id: String,
    /// `pass`, `fail` or `not_computed`.
    pub status: String,
    /// Why a check could not be computed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Total issues found (may exceed `issues.len()`).
    pub issues_total: u64,
    /// Bounded issues listed for this check.
    pub issues: Vec<ConsistencyIssue>,
    /// Whether a cap truncated this check.
    pub truncated: bool,
}

/// One consistency issue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsistencyIssue {
    /// Check id the issue belongs to.
    pub check: String,
    /// Workspace-relative file, when the issue is tied to one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// 1-based line, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    /// Bounded description.
    pub message: String,
}

/// The consistency report over selected files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsistencyReport {
    /// Document schema id.
    pub schema: String,
    /// Method statement.
    pub method: String,
    /// Checks run in a fixed order.
    pub checks: Vec<ConsistencyCheck>,
    /// Number of checks that passed.
    pub passed: u64,
    /// Number of checks that failed.
    pub failed: u64,
    /// Number of checks that could not be computed.
    pub not_computed: u64,
    /// Files parsed for deep checks.
    pub files_checked: u64,
    /// Files whose language had no parser.
    pub files_unsupported: u64,
    /// Symbols outlined.
    pub symbols: u64,
    /// Whether a selection or parse cap truncated coverage.
    pub truncated: bool,
    /// Content digest without this field.
    pub digest: String,
}

/// Run deterministic consistency and code checks over a workspace tree.
///
/// Checks: duplicate symbol definitions in one file, unresolved relative imports, unresolved
/// route handlers, duplicate SQL table definitions and per-file syntax parse errors.
///
/// # Errors
///
/// A message when a scope glob does not compile.
#[allow(clippy::too_many_lines)] // reason: five deterministic checks share one selection pass.
pub fn consistency(tree: &Tree, scope: &Scope) -> Result<ConsistencyReport, String> {
    let selected = select_files(tree, None, scope)?;
    let files: BTreeMap<&str, &str> = selected.iter().map(|(path, text)| (*path, *text)).collect();
    let graph_doc = graph::build(tree, &files);
    let mut report = ConsistencyReport {
        schema: CONSISTENCY_SCHEMA.to_owned(),
        method: "deterministic_static_consistency_checks".to_owned(),
        checks: Vec::new(),
        passed: 0,
        failed: 0,
        not_computed: 0,
        files_checked: 0,
        files_unsupported: 0,
        symbols: 0,
        truncated: graph_doc.truncated,
        digest: String::new(),
    };
    let mut outline = Outline::default();
    let mut files_checked = 0u64;
    let mut files_unsupported = 0u64;
    for (path, text) in &files {
        if !symbols::supports_path(path) {
            files_unsupported += 1;
            continue;
        }
        let before = outline.files_parsed;
        symbols::parse_file(path, text, &mut outline);
        if outline.files_parsed > before {
            files_checked += 1;
        } else {
            files_unsupported += 1;
        }
    }
    report.files_checked = files_checked;
    report.files_unsupported = files_unsupported;
    report.symbols = u64::try_from(outline.symbols.len()).unwrap_or(u64::MAX);
    report.truncated |= outline.truncated;

    // 1. Duplicate symbol definitions within one file.
    let mut duplicate_issues = Vec::new();
    let mut duplicate_total = 0u64;
    let mut seen_defs: BTreeMap<(String, String, String, String), Vec<u32>> = BTreeMap::new();
    for symbol in &outline.symbols {
        let key = (
            symbol.path.clone(),
            symbol.parent.clone().unwrap_or_default(),
            symbol.kind.clone(),
            symbol.name.clone(),
        );
        seen_defs.entry(key).or_default().push(symbol.start_line);
    }
    for ((file, parent, kind, name), lines) in &seen_defs {
        if lines.len() > 1 {
            duplicate_total += 1;
            if duplicate_issues.len() < MAX_CONSISTENCY_ISSUES {
                let qualified = if parent.is_empty() {
                    name.clone()
                } else {
                    format!("{parent}.{name}")
                };
                duplicate_issues.push(ConsistencyIssue {
                    check: "duplicate_symbol".to_owned(),
                    file: Some(file.clone()),
                    line: lines.first().copied(),
                    message: format!(
                        "symbol {qualified} ({kind}) is defined {} times in {file}",
                        lines.len()
                    ),
                });
            }
        }
    }
    report.checks.push(make_check(
        "duplicate_symbol",
        duplicate_total,
        duplicate_issues,
        outline.truncated,
        "symbol_cap_truncated",
    ));

    // 2. Unresolved relative imports.
    let files_set: BTreeSet<&str> = files.keys().copied().collect();
    let mut unresolved_imports = Vec::new();
    let mut unresolved_import_total = 0u64;
    for path in files.keys() {
        let Some(entry) = outline.imports.iter().find(|entry| entry.path == *path) else {
            continue;
        };
        for raw in &entry.imports {
            if graph::resolve_import(path, raw, &files_set).is_none() && is_local_import(path, raw)
            {
                unresolved_import_total += 1;
                if unresolved_imports.len() < MAX_CONSISTENCY_ISSUES {
                    unresolved_imports.push(ConsistencyIssue {
                        check: "unresolved_import".to_owned(),
                        file: Some((*path).to_owned()),
                        line: None,
                        message: format!(
                            "local import did not resolve to a workspace file: {}",
                            truncate(raw, 200)
                        ),
                    });
                }
            }
        }
    }
    report.checks.push(make_check(
        "unresolved_import",
        unresolved_import_total,
        unresolved_imports,
        outline.truncated,
        "symbol_cap_truncated",
    ));

    // 3. Route handlers with no resolved handler symbol.
    let mut route_issues = Vec::new();
    let mut route_total = 0u64;
    let mut handled_routes: BTreeSet<&str> = BTreeSet::new();
    for edge in &graph_doc.edges {
        if edge.kind == super::EdgeKind::RouteHandler
            && edge.confidence != super::Confidence::Candidate
        {
            handled_routes.insert(edge.from.as_str());
        }
    }
    for node in &graph_doc.nodes {
        if node.kind != super::NodeKind::Route {
            continue;
        }
        let Some(handler) = node.attrs.get("handler") else {
            continue;
        };
        if !handled_routes.contains(node.id.as_str()) {
            route_total += 1;
            if route_issues.len() < MAX_CONSISTENCY_ISSUES {
                route_issues.push(ConsistencyIssue {
                    check: "unresolved_route_handler".to_owned(),
                    file: node.path.clone(),
                    line: node.start_line,
                    message: format!(
                        "route {} on {} names handler {handler} with no resolved handler symbol",
                        node.name,
                        node.attrs.get("route").map_or("", String::as_str)
                    ),
                });
            }
        }
    }
    report.checks.push(make_check(
        "unresolved_route_handler",
        route_total,
        route_issues,
        graph_doc.truncated,
        "graph_truncated",
    ));

    // 4. Duplicate SQL table definitions.
    let mut table_issues = Vec::new();
    let mut table_total = 0u64;
    let mut tables: BTreeMap<String, Vec<(String, u32)>> = BTreeMap::new();
    for (path, text) in &files {
        if !super::has_extension(path, "sql") {
            continue;
        }
        for table in graph::parse_sql_tables(path, text) {
            tables
                .entry(table.name)
                .or_default()
                .push(((*path).to_owned(), table.line));
        }
    }
    let mut table_names: Vec<&String> = tables.keys().collect();
    table_names.sort();
    for table_name in table_names {
        let Some(hits) = tables.get(table_name) else {
            continue;
        };
        if hits.len() > 1 {
            table_total += 1;
            if table_issues.len() < MAX_CONSISTENCY_ISSUES {
                let first = hits.first().cloned().unwrap_or_default();
                table_issues.push(ConsistencyIssue {
                    check: "duplicate_table".to_owned(),
                    file: Some(first.0.clone()),
                    line: Some(first.1),
                    message: format!(
                        "table {table_name} is declared {} times ({}:{})",
                        hits.len(),
                        first.0,
                        first.1
                    ),
                });
            }
        }
    }
    report.checks.push(make_check(
        "duplicate_table",
        table_total,
        table_issues,
        false,
        "",
    ));

    // 5. Syntax parse errors across each supported file (bounded).
    let mut syntax_issues = Vec::new();
    let mut syntax_total = 0u64;
    let mut syntax_checked = 0usize;
    let mut syntax_truncated = false;
    for (path, text) in &files {
        let Some((language, _canonical)) = language_for_path(path) else {
            continue;
        };
        if syntax_checked >= MAX_VALIDATION_FILES {
            syntax_truncated = true;
            break;
        }
        syntax_checked += 1;
        let (parsed, issues, _issues_truncated) = parse_issues(text, &language, 0, 1);
        if !parsed || !issues.is_empty() {
            syntax_total += 1;
            if syntax_issues.len() < MAX_CONSISTENCY_ISSUES {
                let issue = issues.first();
                syntax_issues.push(ConsistencyIssue {
                    check: "syntax_error".to_owned(),
                    file: Some((*path).to_owned()),
                    line: issue.map(|issue| issue.line),
                    message: issue.map_or_else(
                        || "file could not be parsed".to_owned(),
                        |issue| format!("{} at {}:{}", issue.message, issue.line, issue.column),
                    ),
                });
            }
        }
    }
    report.checks.push(make_check(
        "syntax_error",
        syntax_total,
        syntax_issues,
        syntax_truncated,
        "file_cap_reached",
    ));

    for check in &report.checks {
        match check.status.as_str() {
            "pass" => report.passed += 1,
            "fail" => report.failed += 1,
            _ => report.not_computed += 1,
        }
        report.truncated |= check.truncated;
    }
    if let Ok(digest) = digest_value(&report) {
        report.digest = digest;
    }
    Ok(report)
}

fn make_check(
    id: &str,
    total: u64,
    issues: Vec<ConsistencyIssue>,
    underlying_truncated: bool,
    truncated_reason: &str,
) -> ConsistencyCheck {
    let listed = u64::try_from(issues.len()).unwrap_or(u64::MAX);
    let truncated = total > listed || underlying_truncated;
    let (status, reason) = if total > 0 {
        ("fail".to_owned(), None)
    } else if underlying_truncated {
        ("not_computed".to_owned(), Some(truncated_reason.to_owned()))
    } else {
        ("pass".to_owned(), None)
    };
    ConsistencyCheck {
        id: id.to_owned(),
        status,
        reason,
        issues_total: total,
        issues,
        truncated,
    }
}

fn select_files<'a>(
    tree: &'a Tree,
    path: Option<&str>,
    scope: &Scope,
) -> Result<BTreeMap<&'a str, &'a str>, String> {
    if let Some(path) = path {
        let (key, file) = tree
            .get_key_value(path)
            .ok_or_else(|| format!("file {path:?} is not in the workspace"))?;
        if file.symlink {
            return Err(format!("file {path:?} is a symlink"));
        }
        let text = std::str::from_utf8(&file.data)
            .map_err(|_| format!("file {path:?} is not UTF-8 text"))?;
        if text.as_bytes().contains(&0) {
            return Err(format!("file {path:?} is binary"));
        }
        if u64::try_from(file.data.len()).unwrap_or(u64::MAX) > super::MAX_INTELLIGENCE_BYTES {
            return Err(format!("file {path:?} exceeds the intelligence byte cap"));
        }
        let mut selected = BTreeMap::new();
        selected.insert(key.as_str(), text);
        return Ok(selected);
    }
    scope.select(tree)
}

fn seal_report(mut report: SyntaxReport) -> SyntaxReport {
    if let Ok(digest) = digest_value(&report) {
        report.digest = digest;
    }
    report
}

fn kind_matches(selector: &str, actual: &str) -> bool {
    match selector.trim().to_ascii_lowercase().as_str() {
        "" | "any" => true,
        "function" | "fn" | "method" => matches!(actual, "function" | "method"),
        "class" => matches!(
            actual,
            "class"
                | "struct"
                | "interface"
                | "enum"
                | "trait"
                | "union"
                | "type"
                | "impl"
                | "namespace"
        ),
        other => actual == other,
    }
}

/// Collect bounded syntax issues for one file path using the path's tree-sitter grammar.
///
/// Returns `(parsed, issues, truncated)` exactly like the workspace validator: `parsed` is false
/// when the path has no supported grammar or the parser could not run.
pub(crate) fn syntax_issues_for_path(
    path: &str,
    text: &str,
    issue_cap: usize,
) -> (bool, Vec<SyntaxIssue>, bool) {
    let Some((language, _)) = language_for_path(path) else {
        return (false, Vec::new(), false);
    };
    parse_issues(text, &language, 0, issue_cap)
}

/// Parse `text` and collect bounded syntax issues. Returns `(parsed, issues, truncated)`.
fn parse_issues(
    text: &str,
    language: &Language,
    line_offset: u32,
    issue_cap: usize,
) -> (bool, Vec<SyntaxIssue>, bool) {
    let mut parser = Parser::new();
    if parser.set_language(language).is_err() {
        return (false, Vec::new(), false);
    }
    let Some(tree) = parser.parse(text, None) else {
        return (false, Vec::new(), false);
    };
    let root = tree.root_node();
    if !root.has_error() {
        return (true, Vec::new(), false);
    }
    let mut issues = Vec::new();
    let mut truncated = false;
    let mut stack: Vec<Node<'_>> = vec![root];
    while let Some(node) = stack.pop() {
        let is_error = node.is_error();
        let is_missing = node.is_missing();
        if is_error || is_missing {
            if issues.len() < issue_cap {
                let start = node.start_position();
                let end = node.end_position();
                let row_offset = line_offset;
                let kind = if is_missing { "missing" } else { "error" };
                let node_kind = node.kind().to_owned();
                let message = if is_missing {
                    format!("missing {node_kind}")
                } else {
                    "syntax error".to_owned()
                };
                issues.push(SyntaxIssue {
                    kind: kind.to_owned(),
                    node_kind: truncate(&node_kind, 80),
                    line: u32::try_from(start.row)
                        .unwrap_or(u32::MAX)
                        .saturating_add(1)
                        .saturating_add(row_offset),
                    column: u32::try_from(start.column)
                        .unwrap_or(u32::MAX)
                        .saturating_add(1),
                    end_line: u32::try_from(end.row)
                        .unwrap_or(u32::MAX)
                        .saturating_add(1)
                        .saturating_add(row_offset),
                    end_column: u32::try_from(end.column)
                        .unwrap_or(u32::MAX)
                        .saturating_add(1),
                    message,
                    rule: None,
                    severity: None,
                    path: None,
                    name: None,
                    reference_kind: None,
                    module: None,
                    suggestion: None,
                    suggestions: Vec::new(),
                    symbol: None,
                    reason: None,
                    confidence: None,
                });
            } else {
                truncated = true;
            }
            continue;
        }
        if !node.has_error() {
            continue;
        }
        let mut cursor = node.walk();
        let children: Vec<Node<'_>> = node.children(&mut cursor).collect();
        for child in children.into_iter().rev() {
            stack.push(child);
        }
    }
    // A tree that reported an error but exposed no error/missing node is still not a pass.
    if issues.is_empty() {
        issues.push(SyntaxIssue {
            kind: "error".to_owned(),
            node_kind: "ERROR".to_owned(),
            line: 1u32.saturating_add(line_offset),
            column: 1,
            end_line: 1u32.saturating_add(line_offset),
            end_column: 1,
            message: "syntax error".to_owned(),
            rule: None,
            severity: None,
            path: None,
            name: None,
            reference_kind: None,
            module: None,
            suggestion: None,
            suggestions: Vec::new(),
            symbol: None,
            reason: None,
            confidence: None,
        });
        truncated = false;
    }
    (true, issues, truncated)
}

fn language_for_path(path: &str) -> Option<(Language, &'static str)> {
    let ext = path
        .rsplit_once('.')
        .map(|(_, ext)| ext.to_ascii_lowercase())?;
    Some(match ext.as_str() {
        "rs" => (Language::new(tree_sitter_rust::LANGUAGE), "rust"),
        "py" => (Language::new(tree_sitter_python::LANGUAGE), "python"),
        "js" | "jsx" | "mjs" | "cjs" => (
            Language::new(tree_sitter_javascript::LANGUAGE),
            "javascript",
        ),
        "ts" | "mts" | "cts" => (
            Language::new(tree_sitter_typescript::LANGUAGE_TYPESCRIPT),
            "typescript",
        ),
        "tsx" => (Language::new(tree_sitter_typescript::LANGUAGE_TSX), "tsx"),
        "go" => (Language::new(tree_sitter_go::LANGUAGE), "go"),
        "c" | "h" => (Language::new(tree_sitter_c::LANGUAGE), "c"),
        "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" => {
            (Language::new(tree_sitter_cpp::LANGUAGE), "cpp")
        }
        "java" => (Language::new(tree_sitter_java::LANGUAGE), "java"),
        "cs" => (Language::new(tree_sitter_c_sharp::LANGUAGE), "csharp"),
        _ => return None,
    })
}

fn language_for_name(name: &str) -> Option<(Language, &'static str)> {
    let canonical = language_canonical(name)?;
    match canonical.as_str() {
        "rust" => Some((Language::new(tree_sitter_rust::LANGUAGE), "rust")),
        "python" => Some((Language::new(tree_sitter_python::LANGUAGE), "python")),
        "javascript" => Some((
            Language::new(tree_sitter_javascript::LANGUAGE),
            "javascript",
        )),
        "typescript" => Some((
            Language::new(tree_sitter_typescript::LANGUAGE_TYPESCRIPT),
            "typescript",
        )),
        "tsx" => Some((Language::new(tree_sitter_typescript::LANGUAGE_TSX), "tsx")),
        "go" => Some((Language::new(tree_sitter_go::LANGUAGE), "go")),
        "c" => Some((Language::new(tree_sitter_c::LANGUAGE), "c")),
        "cpp" => Some((Language::new(tree_sitter_cpp::LANGUAGE), "cpp")),
        "java" => Some((Language::new(tree_sitter_java::LANGUAGE), "java")),
        "csharp" => Some((Language::new(tree_sitter_c_sharp::LANGUAGE), "csharp")),
        _ => None,
    }
}

fn language_canonical(name: &str) -> Option<String> {
    let lowered = name.trim().to_ascii_lowercase();
    let canonical = match lowered.as_str() {
        "rust" | "rs" => "rust",
        "python" | "py" => "python",
        "javascript" | "js" | "jsx" => "javascript",
        "typescript" | "ts" => "typescript",
        "tsx" => "tsx",
        "go" => "go",
        "c" => "c",
        "cpp" | "c++" | "cxx" => "cpp",
        "java" => "java",
        "csharp" | "c#" | "cs" => "csharp",
        _ => return None,
    };
    Some(canonical.to_owned())
}

fn path_language(path: &str) -> Option<String> {
    language_for_path(path).map(|(_, canonical)| canonical.to_owned())
}

fn is_local_import(path: &str, raw: &str) -> bool {
    let ext = path
        .rsplit_once('.')
        .map_or_default(|(_, ext)| ext.to_ascii_lowercase());
    let trimmed = raw.trim();
    match ext.as_str() {
        "rs" => {
            trimmed.starts_with("use crate")
                || trimmed.starts_with("use self")
                || trimmed.starts_with("use super")
        }
        "py" => trimmed.starts_with('.') || trimmed.starts_with("from ."),
        "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts" => JS_SPECIFIER
            .captures(trimmed)
            .and_then(|capture| capture.get(1))
            .is_some_and(|specifier| specifier.as_str().starts_with('.')),
        "c" | "h" | "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" => {
            trimmed.contains("#include") && trimmed.contains('"')
        }
        _ => false,
    }
}

static CALL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[^A-Za-z0-9_.:$])([A-Za-z_][A-Za-z0-9_]*)\s*\(").expect("call name regex")
});
static JS_SPECIFIER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"['"]([^'"]+)['"]"#).expect("js specifier regex"));

const CALL_BUILTINS: &[&str] = &[
    "if",
    "for",
    "while",
    "switch",
    "catch",
    "return",
    "match",
    "loop",
    "sizeof",
    "typeof",
    "print",
    "println",
    "printf",
    "format",
    "len",
    "range",
    "str",
    "int",
    "float",
    "bool",
    "list",
    "dict",
    "set",
    "tuple",
    "open",
    "super",
    "isinstance",
    "issubclass",
    "enumerate",
    "zip",
    "map",
    "filter",
    "sum",
    "min",
    "max",
    "abs",
    "any",
    "all",
    "sorted",
    "reversed",
    "iter",
    "next",
    "type",
    "getattr",
    "setattr",
    "hasattr",
    "Object",
    "require",
    "console",
    "fmt",
    "make",
    "new",
    "cap",
    "append",
    "copy",
    "delete",
    "panic",
    "recover",
    "close",
    "error",
    "parse",
    "assert",
    "assert_eq",
    "assert_ne",
    "vec",
    "Some",
    "None",
    "Ok",
    "Err",
    "String",
    "Vec",
    "Box",
    "Arc",
    "Rc",
    "Result",
    "Option",
    "vec!",
    "println!",
    "format!",
    "eprintln!",
    "dbg!",
    "write!",
    "writeln!",
    "todo!",
    "unimplemented!",
    "panic!",
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intelligence::tests::tree_of;

    #[test]
    fn valid_and_invalid_snippets_are_distinguished() {
        let good = validate_snippet("rust", "pub fn ok() -> i32 { 1 }\n");
        assert!(good.parsed);
        assert!(good.valid);
        assert_eq!(good.status, "valid");
        assert_eq!(good.issues.len(), 0);

        let bad = validate_snippet("rust", "pub fn broken( {\n");
        assert!(bad.parsed);
        assert!(!bad.valid);
        assert_eq!(bad.status, "parse_error");
        assert_ne!(bad.issues.len(), 0);
        assert_eq!(bad.issues[0].line, 1);
    }

    #[test]
    fn unsupported_empty_and_oversized_snippets_never_pass() {
        let unsupported = validate_snippet("haskell", "main = putStrLn \"hi\"\n");
        assert!(!unsupported.parsed);
        assert!(!unsupported.valid);
        assert_eq!(unsupported.status, "unsupported_language");

        let empty = validate_snippet("python", "   \n");
        assert!(!empty.valid);
        assert_eq!(empty.status, "empty");

        let huge = "x".repeat(MAX_SNIPPET_BYTES + 1);
        let oversized = validate_snippet("python", &huge);
        assert!(!oversized.valid);
        assert_eq!(oversized.status, "input_too_large");
        assert!(oversized.truncated);
    }

    #[test]
    fn multi_line_python_snippet_reports_parse_error_line() {
        let report = validate_snippet("python", "def ok():\n    return 1\n\ndef bad(:\n    pass\n");
        assert!(!report.valid);
        assert_eq!(report.status, "parse_error");
        assert!(report.issues.iter().any(|issue| issue.line == 4));
    }

    #[test]
    fn snippet_batch_is_bounded_and_reports_all_valid() {
        let items = vec![
            SnippetItem {
                name: Some("good".to_owned()),
                language: Some("go".to_owned()),
                code: "package main\n\nfunc main() {}\n".to_owned(),
                path: None,
                mode: None,
            },
            SnippetItem {
                name: Some("bad".to_owned()),
                language: Some("go".to_owned()),
                code: "package main\n\nfunc main( {\n".to_owned(),
                path: None,
                mode: None,
            },
        ];
        let report = validate_snippets(&items).expect("batch");
        assert_eq!(report.results.len(), 2);
        assert!(!report.all_valid);
        assert!(report.results[0].report.valid);
        assert!(!report.results[1].report.valid);

        let too_many: Vec<SnippetItem> = (0..=MAX_SNIPPETS)
            .map(|_| SnippetItem {
                name: None,
                language: Some("rust".to_owned()),
                code: "fn f() {}".to_owned(),
                path: None,
                mode: None,
            })
            .collect();
        assert!(validate_snippets(&too_many).is_err());
    }

    #[test]
    fn workspace_file_and_symbol_validation() {
        let tree = tree_of(&[(
            "src/lib.rs",
            "pub fn good() -> i32 { 1 }\n\npub struct Broken {\n    x: i32,\n}\n",
        )]);
        let file = validate_workspace_path(&tree, "src/lib.rs", None, None);
        assert!(file.valid, "{:?}", file.issues);
        let function = validate_workspace_path(&tree, "src/lib.rs", Some("good"), Some("function"));
        assert!(function.valid);
        assert_eq!(function.start_line, 1);
        assert_eq!(function.end_line, 1);
        let class = validate_workspace_path(&tree, "src/lib.rs", Some("Broken"), Some("class"));
        assert!(class.valid);
        let missing = validate_workspace_path(&tree, "src/lib.rs", Some("nope"), None);
        assert!(!missing.valid);
        assert_eq!(missing.status, "symbol_not_found");
        let unsupported = validate_workspace_path(
            &tree_of(&[("README.md", "# hi\n")]),
            "README.md",
            None,
            None,
        );
        assert!(!unsupported.valid);
        assert_eq!(unsupported.status, "unsupported_language");
    }

    #[test]
    fn reference_check_reports_unresolved_relative_import_and_call() {
        let tree = tree_of(&[
            (
                "src/lib.rs",
                "mod missing;\nuse crate::nowhere::thing;\npub fn known() { mystery(); }\n",
            ),
            ("src/other.rs", "pub fn other() { known(); }\n"),
        ]);
        let report = check_references(&tree, None, &Scope::default()).expect("refs");
        assert!(report.files_checked >= 2);
        assert!(report.imports_unresolved >= 1);
        assert!(
            report
                .unresolved_calls
                .iter()
                .any(|call| call.name == "mystery" && call.line == 3),
            "{:?}",
            report.unresolved_calls
        );
    }

    #[test]
    fn consistency_finds_duplicate_symbol_syntax_error_and_dangling_route() {
        let tree = tree_of(&[
            (
                "src/lib.rs",
                "pub fn dup() {}\npub fn dup() {}\npub fn broken( {\n",
            ),
            (
                "src/app.rs",
                "pub fn setup() { axum::Router::new().route(\"/api/x\", get(missing_handler)); }\n",
            ),
        ]);
        let report = consistency(&tree, &Scope::default()).expect("consistency");
        let by_id = |id: &str| report.checks.iter().find(|check| check.id == id).expect(id);
        assert_eq!(by_id("duplicate_symbol").status, "fail");
        assert_eq!(by_id("syntax_error").status, "fail");
        assert!(by_id("unresolved_route_handler").issues_total >= 1);
        assert!(report.failed >= 3);
    }

    #[test]
    fn consistency_passes_clean_tree() {
        let tree = tree_of(&[(
            "src/lib.rs",
            "pub fn alpha() -> i32 { 1 }\npub fn beta() { alpha(); }\n",
        )]);
        let report = consistency(&tree, &Scope::default()).expect("consistency");
        assert_eq!(report.failed, 0, "{:?}", report.checks);
        assert_eq!(report.not_computed, 0);
        assert!(report.passed >= 4);
    }
}
