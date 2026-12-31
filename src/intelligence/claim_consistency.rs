//! Description consistency checks and composite `/api/validation/code` validation.
//!
//! The consistency endpoints check two things and abstain on the third:
//!
//! * **structural**: every parameter the description explicitly names exists in the parsed
//!   signature (`:param x:`, `@param x`, an `Args:`/`Parameters:` entry, or `x` in quotes);
//! * **documentation completeness**: whether the description mentions the code's parameters,
//!   returns, exceptions, I/O operations and name (a computed score, never a semantic verdict);
//! * **semantic**: always `not_computed` with an explicit reason -- no rule here reads what the
//!   implementation computes.
//!
//! The composite check reports `syntax`, `imports` and `lint` each tri-state (`valid`/`invalid`/
//! `not_computed`); an unreadable file makes every requested type `not_computed`, and lint runs
//! deterministic in-process checks (no subprocess, no network).

#![allow(clippy::too_many_lines)]
#![allow(clippy::missing_errors_doc)]
#![allow(clippy::missing_panics_doc)]
#![allow(clippy::single_match_else)]
#![allow(clippy::map_unwrap_or)]
#![allow(clippy::uninlined_format_args)]
#![allow(clippy::collapsible_if)]
#![allow(clippy::assigning_clones)]
#![allow(clippy::manual_map)]
#![allow(clippy::needless_lifetimes)]
#![allow(clippy::doc_markdown)]
#![allow(clippy::option_if_let_else)]
#![allow(clippy::match_same_arms)]
#![allow(clippy::similar_names)]
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use tree_sitter::Node;

use crate::workspace::{Tree, validate_path};

use super::snippet_binding::{self, ImportAnalysis, ImportCheck};
use super::validation::{self, MAX_SYNTAX_ISSUES};
use super::{MAX_INTELLIGENCE_BYTES, digest_value};
use crate::runner::result::FamilyFinding;
use crate::runner::test_quality::{self, bdd, bdd_config};

/// Schema identifier of a consistency-check report.
pub const CLAIM_CONSISTENCY_SCHEMA: &str = "coding.claim_consistency/1";
/// Schema identifier of a composite code validation report.
pub const CODE_VALIDATION_SCHEMA: &str = "coding.code_validation/1";
/// The checks the consistency endpoints actually perform.
pub const CHECKS_PERFORMED: &[&str] = &[
    "parameters_mentioned_in_description",
    "return_mentioned_in_description",
    "exceptions_mentioned_in_description",
    "io_operations_mentioned_in_description",
    "naming_agrees_with_description",
];
/// Explicit reason semantic consistency is never claimed.
pub const SEMANTIC_NOT_COMPUTED_REASON: &str = "Semantic equivalence between the description \
and the implementation was NOT computed. The checks behind this endpoint verify only whether \
the description MENTIONS the code's parameters, returns, exceptions, I/O operations and name. \
A function whose body contradicts its description is indistinguishable here from a correct one, \
so only the structural parameter verdict and the documentation-completeness score are computed.";

/// The web validation types this service computes.
pub const COMPUTABLE_VALIDATION_TYPES: &[&str] = &["syntax", "imports", "lint", "tests"];

/// One consistency-check response (structural verdict + documentation completeness).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConsistencyResponse {
    /// Document schema id.
    pub schema: String,
    /// Structural verdict when at least one parameter was named; otherwise `null`.
    pub consistent: Option<bool>,
    /// Why `consistent` is `null` or false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consistent_reason: Option<String>,
    /// Every described parameter exists in the signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structural_consistent: Option<bool>,
    /// Always `not_computed`: semantic equivalence is not checked.
    pub semantic: String,
    /// Parameters the description explicitly names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub described_parameters: Vec<String>,
    /// Parameters in the parsed signature.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signature_parameters: Vec<String>,
    /// Described parameters absent from the signature.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_parameters: Vec<String>,
    /// Always `true`: the semantic claim is not computed.
    pub not_computed: bool,
    /// Explicit reason semantic equivalence is not computed.
    pub not_computed_reason: String,
    /// Documentation completeness verdict (score >= 0.7).
    pub documentation_consistent: bool,
    /// Documentation completeness score in 0..=1.
    pub documentation_score: f64,
    /// Checks that ran.
    pub checks_performed: Vec<String>,
    /// Compatibility field: the documentation-completeness score.
    pub confidence: f64,
    /// Documentation issues found.
    pub issues: Vec<String>,
    /// Suggestion for the documentation issues.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggestion: Option<String>,
    /// Content digest without this field.
    pub digest: String,
}

/// Refusal from composite code validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodeValidationError {
    /// The request named validation types this service does not compute.
    UnsupportedTypes(String),
    /// The request path or body was invalid.
    BadRequest(String),
    /// The requested file is not in the workspace.
    FileNotFound(String),
}

impl std::fmt::Display for CodeValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedTypes(message)
            | Self::BadRequest(message)
            | Self::FileNotFound(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for CodeValidationError {}

/// One syntax error item in the composite report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationError {
    /// `syntax` for parse errors.
    #[serde(rename = "type")]
    pub kind: String,
    /// Bounded message.
    pub message: String,
    /// 1-based line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    /// 1-based column/offset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
}

/// One per-type result in the composite report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypeResult {
    /// `valid`, `invalid` or `not_computed`.
    pub status: String,
    /// Why a type was not computed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Syntax errors when the type is `syntax`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<ValidationError>,
    /// Human-readable syntax error lines.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub syntax_errors: Vec<String>,
    /// Classified imports when the type is `imports`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub imports: Vec<ImportCheck>,
    /// Failing import labels.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unresolved_imports: Vec<String>,
    /// Import resolution status (`workspace` or `not_computed`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub import_resolution: Option<String>,
    /// Tool name for lint results.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    /// Lint issues.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub issues: Vec<String>,
    /// A short note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// The composite `/api/validation/code` report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeValidationReport {
    /// Document schema id.
    pub schema: String,
    /// Whether the combined status is `not_computed`.
    pub not_computed: bool,
    /// Combined status: any `invalid` -> `invalid`, else any `not_computed` -> `not_computed`, else `valid`.
    pub status: String,
    /// Present only when the combined status is computed (`valid` or `invalid`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid: Option<bool>,
    /// Combined not-computed reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Syntax errors copied from the syntax result.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<ValidationError>,
    /// Human-readable syntax errors when syntax was requested.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub syntax_errors: Vec<String>,
    /// Per-type results in request order.
    pub results: BTreeMap<String, TypeResult>,
    /// Requested validation type string.
    pub validation_type: String,
    /// Workspace-relative file path.
    pub file_path: String,
    /// Workspace id.
    pub id: String,
    /// Content digest without this field.
    pub digest: String,
}

// ─────────────────────────────────────────────────────────────────────────────
// Description parsing (structural parameters)
// ─────────────────────────────────────────────────────────────────────────────

static PARAM_CUES: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    vec![
        Regex::new(r":param\s+(?:[^\s:]+\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*:").expect(":param cue"),
        Regex::new(r"@param\s+(?:\{[^}]*\}\s*)?([A-Za-z_][A-Za-z0-9_]*)").expect("@param cue"),
        Regex::new(
            r#"(?i)\b(?:param(?:eter)?|arg(?:ument)?)s?\s+[`'"]([A-Za-z_][A-Za-z0-9_]*)[`'"]"#,
        )
        .expect("quoted parameter cue"),
    ]
});

const SECTION_HEADERS: &[&str] = &["Args", "Arguments", "Parameters", "Params"];
const OTHER_HEADERS: &[&str] = &[
    "Return",
    "Returns",
    "Yield",
    "Yields",
    "Raises",
    "Example",
    "Examples",
    "Note",
    "Notes",
    "Attributes",
    "See Also",
    "Warning",
    "Warnings",
];

fn header_word(line: &str) -> &str {
    let mut word = line.trim();
    if let Some(stripped) = word.strip_suffix(':') {
        word = stripped.trim_end();
    }
    word
}

fn section_entry_name(line: &str) -> Option<String> {
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0usize;
    let n = chars.len();
    while i < n && chars[i].is_whitespace() {
        i += 1;
    }
    let mut leading_stars = 0;
    while i < n && chars[i] == '*' && leading_stars < 2 {
        i += 1;
        leading_stars += 1;
    }
    if i < n && chars[i] == '*' {
        return None;
    }
    if i >= n || !(chars[i].is_ascii_alphabetic() || chars[i] == '_') {
        return None;
    }
    let name_start = i;
    i += 1;
    while i < n && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
        i += 1;
    }
    let name: String = chars[name_start..i].iter().collect();
    while i < n && chars[i].is_whitespace() {
        i += 1;
    }
    if i < n && chars[i] == '(' {
        let close = chars[i + 1..].iter().position(|&c| c == ')')?;
        i = i + 1 + close + 1;
        while i < n && chars[i].is_whitespace() {
            i += 1;
        }
    }
    if i < n && chars[i] == ':' {
        Some(name)
    } else {
        None
    }
}

/// Parameter names the description EXPLICITLY names, in first-seen order.
#[must_use]
pub fn described_parameters(description: &str) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for cue in PARAM_CUES.iter() {
        for capture in cue.captures_iter(description) {
            if let Some(name) = capture.get(1) {
                names.push(name.as_str().to_owned());
            }
        }
    }
    let mut in_section = false;
    let mut entry_indent: Option<usize> = None;
    for line in description.split('\n') {
        let header = header_word(line);
        if SECTION_HEADERS.contains(&header) {
            in_section = true;
            entry_indent = None;
            continue;
        }
        if OTHER_HEADERS.contains(&header) || (in_section && line.trim().is_empty()) {
            in_section = false;
            continue;
        }
        let stripped = line.trim();
        if !in_section || (!stripped.is_empty() && stripped.chars().all(|c| c == '-' || c == '=')) {
            continue;
        }
        if in_section && stripped.is_empty() {
            continue;
        }
        let indent = line.chars().take_while(|c| c.is_whitespace()).count();
        if let Some(entry) = section_entry_name(line)
            && entry_indent.is_none_or(|current| current == indent)
        {
            entry_indent = Some(indent);
            names.push(entry);
        }
    }
    let mut seen = BTreeSet::new();
    names.retain(|name| name != "self" && name != "cls" && seen.insert(name.clone()));
    names
}

// ─────────────────────────────────────────────────────────────────────────────
// Python signature inspection
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct SignatureInfo {
    name: String,
    params: Vec<String>,
    has_return_value: bool,
    return_type: Option<String>,
    exception_types: Vec<String>,
    has_try: bool,
    attributes: Vec<String>,
}

fn first_identifier(node: Node<'_>, source: &[u8]) -> Option<String> {
    if node.kind() == "identifier" {
        return node.utf8_text(source).ok().map(str::to_owned);
    }
    for index in 0..u32::try_from(node.named_child_count()).unwrap_or(u32::MAX) {
        let child = node.named_child(index)?;
        if let Some(found) = first_identifier(child, source) {
            return Some(found);
        }
    }
    None
}

fn parameter_names(parameters: Node<'_>, source: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    for index in 0..u32::try_from(parameters.named_child_count()).unwrap_or(u32::MAX) {
        let Some(child) = parameters.named_child(index) else {
            continue;
        };
        let name = match child.kind() {
            "identifier" => child.utf8_text(source).ok().map(str::to_owned),
            "default_parameter"
            | "typed_parameter"
            | "typed_default_parameter"
            | "list_splat_pattern"
            | "dictionary_splat_pattern" => child
                .child_by_field_name("name")
                .and_then(|n| n.utf8_text(source).ok().map(str::to_owned))
                .or_else(|| first_identifier(child, source)),
            _ => first_identifier(child, source),
        };
        if let Some(name) = name
            && name != "self"
            && name != "cls"
        {
            out.push(name);
        }
    }
    out
}

fn decorator_wrapped(node: Node<'_>) -> Node<'_> {
    if node.kind() == "decorated_definition" {
        for index in 0..u32::try_from(node.named_child_count()).unwrap_or(u32::MAX) {
            if let Some(child) = node.named_child(index)
                && matches!(
                    child.kind(),
                    "function_definition" | "async_function_definition" | "class_definition"
                )
            {
                return child;
            }
        }
    }
    node
}

fn top_level_definition<'a>(root: Node<'a>, kind: &str) -> Option<Node<'a>> {
    for index in 0..u32::try_from(root.named_child_count()).unwrap_or(u32::MAX) {
        let Some(child) = root.named_child(index) else {
            continue;
        };
        let node = decorator_wrapped(child);
        let matches = match kind {
            "function" => matches!(
                node.kind(),
                "function_definition" | "async_function_definition"
            ),
            "class" => node.kind() == "class_definition",
            _ => false,
        };
        if matches {
            return Some(node);
        }
    }
    None
}

fn class_body_nodes(class: Node<'_>) -> Vec<Node<'_>> {
    let Some(body) = class.child_by_field_name("body") else {
        return Vec::new();
    };
    (0..u32::try_from(body.named_child_count()).unwrap_or(u32::MAX))
        .filter_map(|index| body.named_child(index))
        .collect()
}

fn class_init<'a>(class: Node<'a>, source: &[u8]) -> Option<Node<'a>> {
    for child in class_body_nodes(class) {
        let node = decorator_wrapped(child);
        if matches!(
            node.kind(),
            "function_definition" | "async_function_definition"
        ) && node
            .child_by_field_name("name")
            .and_then(|name| name.utf8_text(source).ok())
            == Some("__init__")
        {
            return Some(node);
        }
    }
    None
}

fn collect_descendants<'a>(node: Node<'a>, kind: &str, out: &mut Vec<Node<'a>>) {
    if node.kind() == kind {
        out.push(node);
    }
    for index in 0..u32::try_from(node.named_child_count()).unwrap_or(u32::MAX) {
        if let Some(child) = node.named_child(index) {
            collect_descendants(child, kind, out);
        }
    }
}

fn annotated_class_attributes(class: Node<'_>, source: &[u8], text: &str) -> Vec<String> {
    let mut attrs = Vec::new();
    for child in class_body_nodes(class) {
        let mut assignments = Vec::new();
        collect_descendants(child, "assignment", &mut assignments);
        for assignment in assignments {
            if assignment.child_by_field_name("type").is_none() {
                continue;
            }
            if let Some(left) = assignment.child_by_field_name("left")
                && left.kind() == "identifier"
                && let Ok(name) = left.utf8_text(source)
            {
                attrs.push(name.to_owned());
            }
        }
    }
    if attrs.is_empty() {
        // Fallback: annotated attributes at the class body's own indent.
        let mut in_class = false;
        let mut indent = 0usize;
        for line in text.lines() {
            if line.trim_start().starts_with("class ") && line.trim_end().ends_with(':') {
                indent = line.chars().take_while(|c| c.is_whitespace()).count();
                in_class = true;
                continue;
            }
            if !in_class {
                continue;
            }
            let stripped = line.trim();
            if stripped.is_empty() || stripped.starts_with('#') {
                continue;
            }
            let line_indent = line.chars().take_while(|c| c.is_whitespace()).count();
            if line_indent <= indent {
                in_class = false;
                continue;
            }
            if stripped.starts_with("def ") || stripped.starts_with("async def ") {
                continue;
            }
            if let Some((left, _)) = stripped.split_once(':')
                && let Some(name) = left.split_whitespace().next()
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                && !name.is_empty()
            {
                attrs.push(name.to_owned());
            }
        }
    }
    attrs.sort();
    attrs.dedup();
    attrs
}

fn signature_info(code: &str, kind: &str) -> Option<SignatureInfo> {
    let parsed = snippet_binding::python_tree(code)?;
    if snippet_binding::python_has_parse_error(&parsed) {
        return None;
    }
    let root = parsed.root_node();
    let source = code.as_bytes();
    let node = top_level_definition(root, kind)?;
    let name = node
        .child_by_field_name("name")
        .and_then(|name| name.utf8_text(source).ok())
        .unwrap_or("")
        .to_owned();
    let function_for_params = if kind == "class" {
        class_init(node, source)
    } else {
        Some(node)
    };
    let params = function_for_params
        .and_then(|function| function.child_by_field_name("parameters"))
        .map_or_else(Vec::new, |parameters| parameter_names(parameters, source));
    let mut has_return_value = false;
    let mut return_type = None;
    if let Some(function) = function_for_params {
        let mut returns = Vec::new();
        collect_descendants(function, "return_statement", &mut returns);
        has_return_value = returns.iter().any(|node| node.named_child_count() > 0);
        return_type = function
            .child_by_field_name("return_type")
            .and_then(|node| node.utf8_text(source).ok())
            .map(collapse_type);
        if return_type.is_none() {
            return_type = return_type_from_signature(code);
        }
    }
    let mut try_nodes = Vec::new();
    collect_descendants(node, "try_statement", &mut try_nodes);
    let has_try = !try_nodes.is_empty();
    let mut exception_types = Vec::new();
    let mut excepts = Vec::new();
    collect_descendants(node, "except_clause", &mut excepts);
    for except in excepts {
        if let Ok(text) = except.utf8_text(source) {
            let rest = text.trim().strip_prefix("except").unwrap_or("").trim();
            if rest.starts_with(':') {
                continue;
            }
            let head = rest.split(" as ").next().unwrap_or(rest);
            let head = head.trim_end_matches(':').trim();
            for token in head.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
                if !token.is_empty() && token.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                {
                    exception_types.push(token.to_owned());
                }
            }
        }
    }
    exception_types.sort();
    exception_types.dedup();
    let attributes = if kind == "class" {
        annotated_class_attributes(node, source, code)
    } else {
        Vec::new()
    };
    Some(SignatureInfo {
        name,
        params,
        has_return_value,
        return_type,
        exception_types,
        has_try,
        attributes,
    })
}

fn collapse_type(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

static RETURN_TYPE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\)\s*->\s*([^:\n]+):").expect("return type regex"));

fn return_type_from_signature(code: &str) -> Option<String> {
    let head = code.split(":\n").next().unwrap_or(code);
    RETURN_TYPE_RE
        .captures(head)
        .and_then(|capture| capture.get(1))
        .map(|value| collapse_type(value.as_str()))
}

// ─────────────────────────────────────────────────────────────────────────────
// Documentation completeness
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct DocIssue {
    severity: &'static str,
    description: String,
}

fn doc_issue_weight(severity: &str) -> f64 {
    match severity {
        "high" => 1.0,
        "medium" => 0.7,
        "low" => 0.3,
        _ => 0.5,
    }
}

fn io_categories(code: &str) -> Vec<&'static str> {
    let lowered = code.to_ascii_lowercase();
    let mut out = Vec::new();
    let checks: &[(&'static str, &[&str])] = &[
        (
            "database",
            &["sql", "database", "query(", "cursor", "execute("],
        ),
        (
            "file",
            &["open(", "read(", "write(", "pathlib", "os.path", "file"],
        ),
        (
            "network",
            &[
                "requests", "httpx", "urllib", "socket", "http://", "https://", "fetch(",
            ],
        ),
        ("async", &["async def", "await "]),
    ];
    for (category, needles) in checks {
        if needles.iter().any(|needle| lowered.contains(needle)) {
            out.push(*category);
        }
    }
    out
}

fn documentation_issues(
    code: &str,
    description: &str,
    kind: &str,
    info: Option<&SignatureInfo>,
) -> Vec<DocIssue> {
    let mut issues = Vec::new();
    if code.trim().is_empty() {
        issues.push(DocIssue {
            severity: "high",
            description: match kind {
                "class" => "Empty class code provided".to_owned(),
                _ => "Empty function code provided".to_owned(),
            },
        });
        return issues;
    }
    if description.trim().is_empty() {
        issues.push(DocIssue {
            severity: "high",
            description: match kind {
                "class" => "Empty class code or description provided".to_owned(),
                _ => "Empty description provided".to_owned(),
            },
        });
        return issues;
    }
    let lowered = description.to_lowercase();
    if let Some(info) = info {
        for param in &info.params {
            if !description.contains(param.as_str()) {
                issues.push(DocIssue {
                    severity: "medium",
                    description: format!("Parameter '{param}' is not mentioned in the description"),
                });
            }
        }
        if kind == "class" {
            for attr in &info.attributes {
                if !description.contains(attr.as_str()) {
                    issues.push(DocIssue {
                        severity: "medium",
                        description: format!(
                            "Class attribute '{attr}' is not mentioned in the description"
                        ),
                    });
                }
            }
        }
        if kind == "function" && info.has_return_value && !lowered.contains("return") {
            issues.push(DocIssue {
                severity: "medium",
                description: "Function returns values but this is not mentioned in description"
                    .to_owned(),
            });
        }
        if let Some(return_type) = &info.return_type
            && !description.contains(return_type.as_str())
        {
            issues.push(DocIssue {
                severity: "low",
                description: format!("Return type '{return_type}' is not mentioned in description"),
            });
        }
        if info.has_try
            && !["exception", "error", "catch", "handle", "try", "except"]
                .iter()
                .any(|word| lowered.contains(word))
        {
            issues.push(DocIssue {
                severity: "low",
                description: "Function handles exceptions but this is not mentioned in description"
                    .to_owned(),
            });
        }
        for exception_type in &info.exception_types {
            if !description.contains(exception_type.as_str()) {
                issues.push(DocIssue {
                    severity: "low",
                    description: format!(
                        "Function handles '{exception_type}' exceptions but this is not mentioned \
                         in description"
                    ),
                });
            }
        }
        for category in io_categories(code) {
            let mentioned = lowered.contains(category)
                || match category {
                    "file" => ["file", "read", "write", "io", "input", "output"]
                        .iter()
                        .any(|word| lowered.contains(word)),
                    "database" => ["database", "sql", "storage", "persist"]
                        .iter()
                        .any(|word| lowered.contains(word)),
                    "network" => ["network", "http", "request", "fetch", "url"]
                        .iter()
                        .any(|word| lowered.contains(word)),
                    "async" => ["async", "await", "concurrent"]
                        .iter()
                        .any(|w| lowered.contains(w)),
                    _ => false,
                };
            if !mentioned {
                issues.push(DocIssue {
                    severity: "low",
                    description: format!(
                        "Code performs {category} operations but this is not mentioned in \
                         description"
                    ),
                });
            }
        }
        if !info.name.is_empty() {
            let name_tokens: Vec<&str> = info
                .name
                .trim_matches('_')
                .split('_')
                .filter(|token| token.len() >= 3)
                .collect();
            let name_in_description = lowered.contains(&info.name.to_lowercase())
                || (!name_tokens.is_empty()
                    && name_tokens
                        .iter()
                        .all(|token| lowered.contains(&token.to_lowercase())));
            if !name_in_description && !name_tokens.is_empty() {
                issues.push(DocIssue {
                    severity: "low",
                    description: format!("Name '{}' is not mentioned in description", info.name),
                });
            }
        }
    } else {
        issues.push(DocIssue {
            severity: "high",
            description: match kind {
                "class" => "Failed to parse class code".to_owned(),
                _ => "Failed to parse function code".to_owned(),
            },
        });
    }
    issues
}

fn documentation_score(issues: &[DocIssue]) -> f64 {
    let penalty: f64 = issues
        .iter()
        .map(|issue| doc_issue_weight(issue.severity) * 0.1)
        .sum();
    (1.0 - penalty.clamp(0.0, 1.0)).max(0.0)
}

fn consistency_response(
    code: Option<&str>,
    description: Option<&str>,
    kind: &str,
) -> ConsistencyResponse {
    let empty_issues: Vec<DocIssue> = Vec::new();
    let (consistent, structural_consistent, described, signature, missing, consistent_reason) =
        if let (Some(code), Some(description)) = (code, description) {
            let described = described_parameters(description);
            let info = signature_info(code, kind);
            match info {
                None => (
                    None,
                    None,
                    described,
                    Vec::new(),
                    Vec::new(),
                    Some(format!(
                        "The code has no parseable top-level {kind} definition."
                    )),
                ),
                Some(info) if described.is_empty() => (
                    None,
                    None,
                    described,
                    info.params,
                    Vec::new(),
                    Some(
                        "The description names no parameter explicitly (`:param x:`, `@param x`, \
                         an Args:/Parameters: entry, or parameter `x` in quotes/backticks), so \
                         there is nothing structural to check; semantic consistency is not \
                         computed."
                            .to_owned(),
                    ),
                ),
                Some(info) => {
                    let missing: Vec<String> = described
                        .iter()
                        .filter(|name| !info.params.contains(name))
                        .cloned()
                        .collect();
                    let structural = missing.is_empty();
                    (
                        Some(structural),
                        Some(structural),
                        described,
                        info.params.clone(),
                        missing.clone(),
                        if structural {
                            None
                        } else {
                            Some(format!(
                                "The description names parameter(s) the signature does not have: \
                                 {missing:?}."
                            ))
                        },
                    )
                }
            }
        } else {
            (
                None,
                None,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Some(
                    "No single signature to check: structural consistency applies to one function \
                     or class against its description."
                        .to_owned(),
                ),
            )
        };
    let issues = if let (Some(code), Some(description)) = (code, description) {
        let info = signature_info(code, kind);
        documentation_issues(code, description, kind, info.as_ref())
    } else {
        empty_issues
    };
    let score = documentation_score(&issues);
    let score = if code.is_some_and(|text| text.trim().is_empty())
        || description.is_some_and(|text| text.trim().is_empty())
        || (code.is_some() && signature_info(code.unwrap_or_default(), kind).is_none())
    {
        0.0
    } else {
        score
    };
    let issue_texts: Vec<String> = issues
        .iter()
        .map(|issue| issue.description.clone())
        .collect();
    let suggestion = issue_texts
        .first()
        .map(|first| format!("Resolve the documentation issue: {first}"));
    let mut response = ConsistencyResponse {
        schema: CLAIM_CONSISTENCY_SCHEMA.to_owned(),
        consistent,
        consistent_reason,
        structural_consistent,
        semantic: "not_computed".to_owned(),
        described_parameters: described,
        signature_parameters: signature,
        missing_parameters: missing,
        not_computed: true,
        not_computed_reason: SEMANTIC_NOT_COMPUTED_REASON.to_owned(),
        documentation_consistent: score >= 0.7,
        documentation_score: score,
        checks_performed: CHECKS_PERFORMED
            .iter()
            .map(|name| (*name).to_owned())
            .collect(),
        confidence: score,
        issues: issue_texts,
        suggestion,
        digest: String::new(),
    };
    if let Ok(digest) = digest_value(&response) {
        response.digest = digest;
    }
    response
}

/// Check a function's description against its code (structural parameter presence and
/// documentation completeness; semantic consistency is always `not_computed`).
#[must_use]
pub fn check_function_consistency(code: &str, description: &str) -> ConsistencyResponse {
    consistency_response(Some(code), Some(description), "function")
}

/// Check a class's description against its code (structural `__init__`/attribute parameters and
/// documentation completeness; semantic consistency is always `not_computed`).
#[must_use]
pub fn check_class_consistency(code: &str, description: &str) -> ConsistencyResponse {
    consistency_response(Some(code), Some(description), "class")
}

/// Check consistency across multiple Python modules (parsing, naming and import patterns).
///
/// # Errors
///
/// A message when `modules` and `module_paths` have different lengths.
///
/// # Panics
///
/// Panics only if the built-in naming-pattern regular expressions fail to compile.
pub fn check_module_consistency(
    modules: &[String],
    module_paths: &[String],
) -> Result<ConsistencyResponse, String> {
    if modules.len() != module_paths.len() {
        return Err("modules and module_paths must have the same length".to_owned());
    }
    let mut indexed: BTreeMap<String, String> = BTreeMap::new();
    for (path, code) in module_paths.iter().zip(modules.iter()) {
        indexed.insert(path.clone(), code.clone());
    }
    let mut issues: Vec<DocIssue> = Vec::new();
    let snake = Regex::new(r"^[a-z][a-z0-9_]*$").expect("snake regex");
    let camel = Regex::new(r"^[a-z][a-zA-Z0-9]*$").expect("camel regex");
    let pascal = Regex::new(r"^[A-Z][A-Za-z0-9]*$").expect("pascal regex");
    let mut snake_modules = BTreeSet::new();
    let mut camel_modules = BTreeSet::new();
    let mut mixed_modules = BTreeSet::new();
    let mut non_pascal_classes = BTreeSet::new();
    let mut mixed_imports = BTreeSet::new();
    for (module_name, code) in &indexed {
        let Some(parsed) = snippet_binding::python_tree(code) else {
            issues.push(DocIssue {
                severity: "high",
                description: format!("Failed to parse module {module_name}"),
            });
            continue;
        };
        if snippet_binding::python_has_parse_error(&parsed) {
            issues.push(DocIssue {
                severity: "high",
                description: format!("Failed to parse module {module_name}"),
            });
            continue;
        }
        let mut functions = Vec::new();
        let mut classes = Vec::new();
        let mut import_froms = Vec::new();
        let mut imports = Vec::new();
        collect_descendants(parsed.root_node(), "function_definition", &mut functions);
        collect_descendants(
            parsed.root_node(),
            "async_function_definition",
            &mut functions,
        );
        collect_descendants(parsed.root_node(), "class_definition", &mut classes);
        collect_descendants(
            parsed.root_node(),
            "import_from_statement",
            &mut import_froms,
        );
        collect_descendants(parsed.root_node(), "import_statement", &mut imports);
        let source = code.as_bytes();
        let mut snake_count = 0usize;
        let mut camel_count = 0usize;
        for function in functions {
            let Some(name) = function
                .child_by_field_name("name")
                .and_then(|name| name.utf8_text(source).ok())
            else {
                continue;
            };
            if name.starts_with('_') {
                continue;
            }
            if snake.is_match(name) {
                snake_count += 1;
            } else if camel.is_match(name) {
                camel_count += 1;
            }
        }
        if snake_count > 0 && camel_count > 0 {
            mixed_modules.insert(module_name.clone());
        } else if snake_count > 0 {
            snake_modules.insert(module_name.clone());
        } else if camel_count > 0 {
            camel_modules.insert(module_name.clone());
        }
        for class in classes {
            if let Some(name) = class
                .child_by_field_name("name")
                .and_then(|name| name.utf8_text(source).ok())
                && !pascal.is_match(name)
            {
                non_pascal_classes.insert(module_name.clone());
            }
        }
        let relative = import_froms.iter().any(|node| {
            node.utf8_text(source)
                .is_ok_and(|text| text.trim_start().starts_with("from ."))
        });
        let absolute = !imports.is_empty()
            || import_froms.iter().any(|node| {
                node.utf8_text(source)
                    .is_ok_and(|text| !text.trim_start().starts_with("from ."))
            });
        if relative && absolute {
            mixed_imports.insert(module_name.clone());
        }
    }
    if !mixed_modules.is_empty() {
        issues.push(DocIssue {
            severity: "medium",
            description: format!("Inconsistent function naming within modules: {mixed_modules:?}"),
        });
    }
    if !snake_modules.is_empty() && !camel_modules.is_empty() {
        let mut all: BTreeSet<&String> = BTreeSet::new();
        all.extend(snake_modules.iter());
        all.extend(camel_modules.iter());
        issues.push(DocIssue {
            severity: "medium",
            description: format!("Inconsistent function naming across modules: {all:?}"),
        });
    }
    if !non_pascal_classes.is_empty() {
        issues.push(DocIssue {
            severity: "medium",
            description: format!("Non-PascalCase class names found: {non_pascal_classes:?}"),
        });
    }
    if !mixed_imports.is_empty() {
        issues.push(DocIssue {
            severity: "medium",
            description: format!("Mixed relative and absolute imports: {mixed_imports:?}"),
        });
    }
    let score = documentation_score(&issues);
    let issue_texts: Vec<String> = issues
        .iter()
        .map(|issue| issue.description.clone())
        .collect();
    let mut response = ConsistencyResponse {
        schema: CLAIM_CONSISTENCY_SCHEMA.to_owned(),
        consistent: None,
        consistent_reason: Some(
            "No single signature to check: structural consistency applies to one function or \
             class against its description."
                .to_owned(),
        ),
        structural_consistent: None,
        semantic: "not_computed".to_owned(),
        described_parameters: Vec::new(),
        signature_parameters: Vec::new(),
        missing_parameters: Vec::new(),
        not_computed: true,
        not_computed_reason: SEMANTIC_NOT_COMPUTED_REASON.to_owned(),
        documentation_consistent: score >= 0.7,
        documentation_score: score,
        checks_performed: CHECKS_PERFORMED
            .iter()
            .map(|name| (*name).to_owned())
            .collect(),
        confidence: score,
        issues: issue_texts,
        suggestion: issues
            .first()
            .map(|issue| format!("Resolve the module issue: {}", issue.description)),
        digest: String::new(),
    };
    if let Ok(digest) = digest_value(&response) {
        response.digest = digest;
    }
    Ok(response)
}

// ─────────────────────────────────────────────────────────────────────────────
// Composite /api/validation/code
// ─────────────────────────────────────────────────────────────────────────────

fn requested_types(validation_type: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for part in validation_type.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        if seen.insert(trimmed.to_owned()) {
            out.push(trimmed.to_owned());
        }
    }
    out
}

fn is_python_path(path: &str) -> bool {
    path.rsplit_once('.')
        .is_some_and(|(_, ext)| matches!(ext.to_ascii_lowercase().as_str(), "py" | "pyw"))
}

fn syntax_type_result(tree: &Tree, path: &str, _code: &str) -> TypeResult {
    let report = validation::validate_workspace_path(tree, path, None, None);
    match report.status.as_str() {
        "valid" | "empty" => TypeResult {
            status: "valid".to_owned(),
            reason: None,
            errors: Vec::new(),
            syntax_errors: Vec::new(),
            imports: Vec::new(),
            unresolved_imports: Vec::new(),
            import_resolution: None,
            tool: None,
            issues: Vec::new(),
            note: None,
        },
        "parse_error" => {
            let errors: Vec<ValidationError> = report
                .issues
                .iter()
                .take(MAX_SYNTAX_ISSUES)
                .map(|issue| ValidationError {
                    kind: "syntax".to_owned(),
                    message: issue.message.clone(),
                    line: Some(issue.line),
                    offset: Some(issue.column),
                })
                .collect();
            let syntax_errors: Vec<String> = report
                .issues
                .iter()
                .take(MAX_SYNTAX_ISSUES)
                .map(|issue| format!("{} (line {})", issue.message, issue.line))
                .collect();
            TypeResult {
                status: "invalid".to_owned(),
                reason: None,
                errors,
                syntax_errors,
                imports: Vec::new(),
                unresolved_imports: Vec::new(),
                import_resolution: None,
                tool: None,
                issues: Vec::new(),
                note: None,
            }
        }
        other => TypeResult {
            status: "not_computed".to_owned(),
            reason: Some(format!(
                "syntax validation is not computed for this file ({other}); no verdict is \
                 asserted."
            )),
            errors: Vec::new(),
            syntax_errors: Vec::new(),
            imports: Vec::new(),
            unresolved_imports: Vec::new(),
            import_resolution: None,
            tool: None,
            issues: Vec::new(),
            note: None,
        },
    }
}

fn imports_type_result(tree: &Tree, path: &str, code: &str, syntax_status: &str) -> TypeResult {
    if !is_python_path(path) {
        return TypeResult {
            status: "not_computed".to_owned(),
            reason: Some(
                "Validation is implemented for Python (*.py) only (python only). No verdict is \
                 asserted for this file type."
                    .to_owned(),
            ),
            errors: Vec::new(),
            syntax_errors: Vec::new(),
            imports: Vec::new(),
            unresolved_imports: Vec::new(),
            import_resolution: None,
            tool: None,
            issues: Vec::new(),
            note: None,
        };
    }
    if syntax_status == "invalid" {
        return TypeResult {
            status: "not_computed".to_owned(),
            reason: Some(
                "syntax error: imports cannot be read from a file that does not parse".to_owned(),
            ),
            errors: Vec::new(),
            syntax_errors: Vec::new(),
            imports: Vec::new(),
            unresolved_imports: Vec::new(),
            import_resolution: None,
            tool: None,
            issues: Vec::new(),
            note: None,
        };
    }
    let has_imports = snippet_binding::python_has_imports(code);
    match has_imports {
        Some(false) => TypeResult {
            status: "valid".to_owned(),
            reason: None,
            errors: Vec::new(),
            syntax_errors: Vec::new(),
            imports: Vec::new(),
            unresolved_imports: Vec::new(),
            import_resolution: Some("workspace".to_owned()),
            tool: None,
            issues: Vec::new(),
            note: Some("no imports".to_owned()),
        },
        None => TypeResult {
            status: "not_computed".to_owned(),
            reason: Some(
                "syntax error: imports cannot be read from a file that does not parse".to_owned(),
            ),
            errors: Vec::new(),
            syntax_errors: Vec::new(),
            imports: Vec::new(),
            unresolved_imports: Vec::new(),
            import_resolution: None,
            tool: None,
            issues: Vec::new(),
            note: None,
        },
        Some(true) => {
            let analysis: ImportAnalysis =
                snippet_binding::analyze_python_imports(code, Some(tree), Some(path));
            TypeResult {
                status: analysis.verdict.clone(),
                reason: if analysis.verdict == "not_computed" {
                    analysis.not_computed_reason.clone()
                } else {
                    None
                },
                errors: Vec::new(),
                syntax_errors: Vec::new(),
                imports: analysis.imports,
                unresolved_imports: analysis.unresolved_imports,
                import_resolution: Some(analysis.import_resolution),
                tool: None,
                issues: Vec::new(),
                note: None,
            }
        }
    }
}

fn lint_type_result(path: &str, code: &str, syntax_status: &str) -> TypeResult {
    if !is_python_path(path) {
        return TypeResult {
            status: "not_computed".to_owned(),
            reason: Some(
                "lint is computed for Python only in-process (no external linter is executed); \
                 no verdict is asserted for this file type."
                    .to_owned(),
            ),
            errors: Vec::new(),
            syntax_errors: Vec::new(),
            imports: Vec::new(),
            unresolved_imports: Vec::new(),
            import_resolution: None,
            tool: None,
            issues: Vec::new(),
            note: None,
        };
    }
    if syntax_status == "invalid" {
        return TypeResult {
            status: "not_computed".to_owned(),
            reason: Some(
                "syntax error: lint is not computed for a file that does not parse".to_owned(),
            ),
            errors: Vec::new(),
            syntax_errors: Vec::new(),
            imports: Vec::new(),
            unresolved_imports: Vec::new(),
            import_resolution: None,
            tool: None,
            issues: Vec::new(),
            note: None,
        };
    }
    let Some(parsed) = snippet_binding::python_tree(code) else {
        return TypeResult {
            status: "not_computed".to_owned(),
            reason: Some("python parser unavailable; lint is not computed".to_owned()),
            errors: Vec::new(),
            syntax_errors: Vec::new(),
            imports: Vec::new(),
            unresolved_imports: Vec::new(),
            import_resolution: None,
            tool: None,
            issues: Vec::new(),
            note: None,
        };
    };
    if snippet_binding::python_has_parse_error(&parsed) {
        return TypeResult {
            status: "not_computed".to_owned(),
            reason: Some(
                "syntax error: lint is not computed for a file that does not parse".to_owned(),
            ),
            errors: Vec::new(),
            syntax_errors: Vec::new(),
            imports: Vec::new(),
            unresolved_imports: Vec::new(),
            import_resolution: None,
            tool: None,
            issues: Vec::new(),
            note: None,
        };
    }
    let source = code.as_bytes();
    let mut issues = Vec::new();
    let mut import_nodes = Vec::new();
    collect_descendants(parsed.root_node(), "import_statement", &mut import_nodes);
    collect_descendants(
        parsed.root_node(),
        "import_from_statement",
        &mut import_nodes,
    );
    let mut cleaned_bytes = code.as_bytes().to_vec();
    let mut imported: Vec<(String, u32)> = Vec::new();
    for node in &import_nodes {
        let Ok(text) = node.utf8_text(source) else {
            continue;
        };
        let line = u32::try_from(node.start_position().row + 1).unwrap_or(u32::MAX);
        if text.trim_start().starts_with("import ") {
            let body = text.trim_start().trim_start_matches("import ").trim();
            for item in body.split(',') {
                let trimmed = item.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let local = trimmed.split_once(" as ").map_or_else(
                    || trimmed.split('.').next().unwrap_or(trimmed).trim(),
                    |(_, alias)| alias.trim(),
                );
                if !local.is_empty() {
                    imported.push((local.to_owned(), line));
                }
            }
        } else if let Some(position) = text.find(" import ") {
            let body = text[position + " import ".len()..]
                .trim()
                .trim_start_matches('(')
                .trim_end_matches(')');
            for item in body.split(',') {
                let trimmed = item.trim();
                if trimmed.is_empty() || trimmed == "*" || trimmed.starts_with('#') {
                    continue;
                }
                let local = trimmed.split_once(" as ").map_or_else(
                    || trimmed.split_whitespace().next().unwrap_or(trimmed),
                    |(_, alias)| alias.trim(),
                );
                if !local.is_empty() {
                    imported.push((local.to_owned(), line));
                }
            }
        }
        let start = node.start_byte().min(cleaned_bytes.len());
        let end = node.end_byte().min(cleaned_bytes.len());
        for byte in &mut cleaned_bytes[start..end] {
            if *byte != b'\n' && *byte != b'\r' {
                *byte = b' ';
            }
        }
    }
    let cleaned = String::from_utf8_lossy(&cleaned_bytes);
    let ident_lookup = Regex::new(r"[A-Za-z_][A-Za-z0-9_]*").expect("identifier regex");
    for (name, line) in &imported {
        let used = ident_lookup
            .find_iter(&cleaned)
            .any(|found| found.as_str() == name);
        if !used {
            issues.push(format!("F401: '{name}' imported but unused (line {line})"));
        }
    }
    let mut excepts = Vec::new();
    collect_descendants(parsed.root_node(), "except_clause", &mut excepts);
    for except in excepts {
        if let Ok(text) = except.utf8_text(source) {
            let rest = text.trim().strip_prefix("except").unwrap_or("").trim();
            if rest.starts_with(':') {
                let line = u32::try_from(except.start_position().row + 1).unwrap_or(u32::MAX);
                issues.push(format!("E722: bare except (line {line})"));
            }
        }
    }
    issues.sort();
    issues.dedup();
    TypeResult {
        status: if issues.is_empty() {
            "valid".to_owned()
        } else {
            "invalid".to_owned()
        },
        reason: None,
        errors: Vec::new(),
        syntax_errors: Vec::new(),
        imports: Vec::new(),
        unresolved_imports: Vec::new(),
        import_resolution: None,
        tool: Some("in-process-python-lint".to_owned()),
        issues,
        note: None,
    }
}

/// The `tests` result for the findings about the file at `path`. A test that cannot fail makes the file
/// `invalid`; a `low` finding is listed only. With `not_judged` a file without such a test is
/// `not_computed`.
fn tests_verdict(
    path: &str,
    findings: &[FamilyFinding],
    not_judged: Option<String>,
    note: Option<String>,
) -> TypeResult {
    let status = if findings.iter().any(|finding| finding.severity != "low") {
        "invalid"
    } else if not_judged.is_some() {
        "not_computed"
    } else {
        "valid"
    };
    TypeResult {
        status: status.to_owned(),
        reason: not_judged,
        errors: Vec::new(),
        syntax_errors: Vec::new(),
        imports: Vec::new(),
        unresolved_imports: Vec::new(),
        import_resolution: None,
        tool: note.is_some().then(|| "in-process-test-quality".to_owned()),
        issues: findings
            .iter()
            .map(|finding| {
                // A step definition is in another file than the feature that is judged.
                let elsewhere = if finding.path == path {
                    String::new()
                } else {
                    format!("{} ", finding.path)
                };
                format!(
                    "{} {}: {} ({elsewhere}line {}). {}",
                    finding.severity,
                    finding.rule,
                    finding.message,
                    finding.start_line,
                    finding.hint
                )
            })
            .collect(),
        note,
    }
}

/// Judge the scenarios of one feature file with the step definitions and the step list in
/// `tree`. `defining` names the files that may define steps, when they were looked for.
fn feature_type_result(tree: &Tree, path: &str, defining: Option<&BTreeSet<String>>) -> TypeResult {
    let text = |path: &str| {
        let file = tree.get(path).filter(|file| !file.symlink)?;
        std::str::from_utf8(&file.data).ok()
    };
    let mut sources = BTreeMap::new();
    let mut helpers: Vec<&str> = Vec::new();
    for (path, _) in tree
        .iter()
        .filter(|(path, file)| !file.symlink && bdd::may_define_steps(path))
    {
        if let Some(text) = text(path) {
            sources.insert(path.as_str(), text);
        } else {
            helpers.push(path);
        }
    }
    // Under a name of their own, step functions are not found by looking for the usual ones.
    let defining = defining.filter(|_| !bdd::renames_steps(&sources));
    let mut missing = bdd::Unread::default();
    let undefined: Vec<&str> = helpers
        .iter()
        .copied()
        .filter(|path| defining.is_none_or(|defining| defining.contains(*path)))
        .collect();
    let count = undefined.len();
    let unread =
        (count > 0).then(|| format!("{count} source files that may define steps were not read"));
    missing.add_sources("source files that may define steps, not read", undefined);
    if !helpers.is_empty() {
        missing
            .tags
            .get_or_insert_with(|| format!("source files not read: {}", helpers.len()));
    }
    missing.helpers = helpers;
    let report = bdd::check(&bdd::Input {
        features: text(path).map(|text| (path, text)).into_iter().collect(),
        sources,
        step_list: tree
            .get(bdd_config::CONFIG_NAME)
            .map(|file| {
                if file.symlink {
                    Err(format!("{} is not a regular file", bdd_config::CONFIG_NAME))
                } else {
                    bdd_config::parse(&file.data)
                }
            })
            .transpose(),
        verified: BTreeSet::new(),
        unread: missing,
    });
    let mut note = match report.scenarios_found {
        0 => "no scenarios were found in this file".to_owned(),
        found => format!("scenarios found: {found}"),
    };
    if let Some(unread) = unread {
        note = format!("{note}; {unread}");
    }
    tests_verdict(path, &report.findings, report.not_judged, Some(note))
}

/// Judge the tests in one file. Other files in `tree` are read only for the helpers and step
/// definitions they hold.
fn tests_type_result(
    tree: &Tree,
    path: &str,
    syntax_status: &str,
    defining: Option<&BTreeSet<String>>,
) -> TypeResult {
    if bdd::is_feature(path) {
        return feature_type_result(tree, path, defining);
    }
    let not_computed = |reason: &str| tests_verdict(path, &[], Some(reason.to_owned()), None);
    if test_quality::source_lang(path).is_none() {
        return not_computed(
            "tests are read in Rust, Python, JavaScript, TypeScript, Go, Java, C#, C, C++ and Gherkin \
             feature files only",
        );
    }
    if syntax_status == "invalid" {
        return not_computed("syntax error: tests are not judged in a file that does not parse");
    }
    let files: BTreeMap<&str, Option<&str>> = tree
        .iter()
        .map(|(path, file)| {
            let text = std::str::from_utf8(&file.data).ok();
            (path.as_str(), text.filter(|_| !file.symlink))
        })
        .collect();
    let quality = test_quality::check_one(path, &files);
    let names: Vec<String> = quality
        .undecided
        .iter()
        .map(|finding| format!("line {}", finding.start_line))
        .collect();
    let undecided = (!names.is_empty()).then(|| {
        format!(
            "no assertion was found in the tests at {}, but they call functions that may assert \
             and whose definition was not read; run the `tests` analysis for a verdict",
            names.join(", ")
        )
    });
    let note = match quality.tests_found {
        0 => "no tests were found in this file".to_owned(),
        found => format!("tests found: {found}"),
    };
    let note = match quality.scenario_functions {
        0 => note,
        bound => format!(
            "{note}; functions bound to a scenario of a feature file, to be judged there: {bound}"
        ),
    };
    tests_verdict(path, &quality.findings, undecided, Some(note))
}

/// Run the composite `/api/validation/code` check over a workspace file.
///
/// # Errors
///
/// [`CodeValidationError::UnsupportedTypes`] when the request names a validation type this
/// service does not compute, or `file_path` is not a valid workspace path.
pub fn validate_code(
    tree: &Tree,
    id: &str,
    file_path: &str,
    validation_type: &str,
) -> Result<CodeValidationReport, CodeValidationError> {
    validate_code_with(tree, id, file_path, validation_type, None)
}

/// As [`validate_code`], for a tree of which not every file was loaded. `step_files` names every
/// file that may define BDD steps, so that the other files that were not loaded do not count.
///
/// # Errors
///
/// As [`validate_code`].
pub fn validate_code_with(
    tree: &Tree,
    id: &str,
    file_path: &str,
    validation_type: &str,
    step_files: Option<&BTreeSet<String>>,
) -> Result<CodeValidationReport, CodeValidationError> {
    validate_path(file_path)
        .map_err(|error| CodeValidationError::BadRequest(format!("invalid file_path: {error}")))?;
    let requested = requested_types(validation_type);
    let unsupported: Vec<&String> = requested
        .iter()
        .filter(|name| !COMPUTABLE_VALIDATION_TYPES.contains(&name.as_str()))
        .collect();
    if requested.is_empty() || !unsupported.is_empty() {
        return Err(CodeValidationError::UnsupportedTypes(format!(
            "validation_type '{validation_type}' is not computed by this service. Supported: \
             {COMPUTABLE_VALIDATION_TYPES:?} (or a comma-separated list of them). Semantic and \
             style analysis live in coding-analysis (/api/analysis/...), security analysis in \
             coding-security (/api/security/...). Refusing rather than returning an empty issue \
             list, which previously read as a clean bill of health."
        )));
    }
    let Some(file) = tree.get(file_path) else {
        return Err(CodeValidationError::FileNotFound(format!(
            "'{file_path}' does not exist in workspace '{id}'."
        )));
    };
    let incomplete_reason = if file.symlink {
        Some("the file is a symlink entry".to_owned())
    } else if std::str::from_utf8(&file.data).is_err() {
        Some("the file is not valid UTF-8".to_owned())
    } else if file.data.contains(&0) {
        Some("the file is binary (contains NUL)".to_owned())
    } else if u64::try_from(file.data.len()).unwrap_or(u64::MAX) > MAX_INTELLIGENCE_BYTES {
        Some(format!(
            "the file is larger than the {MAX_INTELLIGENCE_BYTES}-byte read budget"
        ))
    } else {
        None
    };
    if let Some(detail) = incomplete_reason {
        let reason =
            format!("The file could not be read completely, so nothing was checked: {detail}");
        let mut results = BTreeMap::new();
        for vtype in &requested {
            results.insert(
                vtype.clone(),
                TypeResult {
                    status: "not_computed".to_owned(),
                    reason: Some(reason.clone()),
                    errors: Vec::new(),
                    syntax_errors: Vec::new(),
                    imports: Vec::new(),
                    unresolved_imports: Vec::new(),
                    import_resolution: None,
                    tool: None,
                    issues: Vec::new(),
                    note: None,
                },
            );
        }
        let mut report = CodeValidationReport {
            schema: CODE_VALIDATION_SCHEMA.to_owned(),
            not_computed: true,
            status: "not_computed".to_owned(),
            valid: None,
            reason: Some(reason),
            errors: Vec::new(),
            syntax_errors: Vec::new(),
            results,
            validation_type: validation_type.to_owned(),
            file_path: file_path.to_owned(),
            id: id.to_owned(),
            digest: String::new(),
        };
        if let Ok(digest) = digest_value(&report) {
            report.digest = digest;
        }
        return Ok(report);
    }
    let code = std::str::from_utf8(&file.data).unwrap_or_default();
    let mut results = BTreeMap::new();
    let syntax_status = if requested.iter().any(|name| name == "syntax") {
        let syntax = syntax_type_result(tree, file_path, code);
        let status = syntax.status.clone();
        results.insert("syntax".to_owned(), syntax);
        status
    } else {
        // Imports/lint need the parse state even when syntax was not requested.
        let syntax = syntax_type_result(tree, file_path, code);
        syntax.status
    };
    if requested.iter().any(|name| name == "imports") {
        let imports = imports_type_result(tree, file_path, code, &syntax_status);
        results.insert("imports".to_owned(), imports);
    }
    if requested.iter().any(|name| name == "lint") {
        let lint = lint_type_result(file_path, code, &syntax_status);
        results.insert("lint".to_owned(), lint);
    }
    if requested.iter().any(|name| name == "tests") {
        let tests = tests_type_result(tree, file_path, &syntax_status, step_files);
        results.insert("tests".to_owned(), tests);
    }
    let statuses: Vec<&str> = results
        .values()
        .map(|result| result.status.as_str())
        .collect();
    let status = if statuses.contains(&"invalid") {
        "invalid"
    } else if statuses.contains(&"not_computed") {
        "not_computed"
    } else {
        "valid"
    };
    let errors = results
        .get("syntax")
        .map_or_else(Vec::new, |result| result.errors.clone());
    let syntax_errors = if results.contains_key("syntax") {
        results
            .get("syntax")
            .map_or_else(Vec::new, |result| result.syntax_errors.clone())
    } else {
        Vec::new()
    };
    let mut report = CodeValidationReport {
        schema: CODE_VALIDATION_SCHEMA.to_owned(),
        not_computed: status == "not_computed",
        status: status.to_owned(),
        valid: (status != "not_computed").then_some(status == "valid"),
        reason: if status == "not_computed" {
            results.values().find_map(|result| result.reason.clone())
        } else {
            None
        },
        errors,
        syntax_errors,
        results,
        validation_type: validation_type.to_owned(),
        file_path: file_path.to_owned(),
        id: id.to_owned(),
        digest: String::new(),
    };
    if let Ok(digest) = digest_value(&report) {
        report.digest = digest;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intelligence::tests::tree_of;

    #[test]
    fn structural_consistency_checks_described_parameters() {
        let desc = "Adds two numbers.\n\nArgs:\n    a (int): first\n    b (int): second\n";
        let ok = check_function_consistency("def add(a, b):\n    return a + b\n", desc);
        assert_eq!(ok.consistent, Some(true));
        assert_eq!(ok.structural_consistent, Some(true));
        assert_eq!(ok.semantic, "not_computed");
        assert!(ok.not_computed);
        assert!(
            ok.not_computed_reason
                .to_lowercase()
                .contains("semantic equivalence")
        );
        assert_eq!(
            ok.described_parameters,
            vec!["a".to_owned(), "b".to_owned()]
        );
        let bad = check_function_consistency("def add(a, c):\n    return a + c\n", desc);
        assert_eq!(bad.consistent, Some(false));
        assert_eq!(bad.missing_parameters, vec!["b".to_owned()]);
    }

    #[test]
    fn no_named_parameter_and_unparseable_code_abstain() {
        let none = check_function_consistency(
            "def add(a, b):\n    return a - b\n",
            "Adds the parameters together and returns the result",
        );
        assert_eq!(none.consistent, None);
        assert_eq!(none.structural_consistent, None);
        assert!(
            none.consistent_reason
                .as_deref()
                .is_some_and(|reason| reason.contains("names no parameter"))
        );
        let broken = check_function_consistency("def f(:\n", ":param x: v");
        assert_eq!(broken.consistent, None);
        assert!(
            broken
                .consistent_reason
                .as_deref()
                .is_some_and(|reason| reason.contains("parseable"))
        );
        let class_ok = check_class_consistency(
            "class P:\n    def __init__(self, name):\n        self.name = name\n",
            "A person.\n:param name: the name",
        );
        assert_eq!(class_ok.consistent, Some(true));
        let class_bad = check_class_consistency(
            "class P:\n    def __init__(self, name):\n        self.name = name\n",
            "A person.\n:param age: the age",
        );
        assert_eq!(class_bad.consistent, Some(false));
    }

    #[test]
    fn each_cue_names_a_parameter_and_continuation_is_not_a_parameter() {
        for desc in [
            ":param x: the value\n:param ghost: nope",
            "@param {int} ghost the value",
            "Uses the argument 'ghost'.",
            "Parameters\n----------\nghost : int\n    the value\n",
        ] {
            let response = check_function_consistency("def f(x):\n    return x\n", desc);
            assert!(
                response.missing_parameters.contains(&"ghost".to_owned()),
                "{desc}: {:?}",
                response.described_parameters
            );
        }
        let continuation = check_function_consistency(
            "def f(x=5):\n    return x\n",
            "Args:\n    x (int): the value.\n        Default: 5\n",
        );
        assert_eq!(continuation.described_parameters, vec!["x".to_owned()]);
        assert_eq!(continuation.consistent, Some(true));
    }

    #[test]
    fn module_consistency_checks_lengths_and_abstains() {
        let response = check_module_consistency(
            &["import os".to_owned(), "import sys".to_owned()],
            &["a.py".to_owned(), "b.py".to_owned()],
        )
        .expect("module");
        assert_eq!(response.consistent, None);
        assert_eq!(response.semantic, "not_computed");
        assert!(check_module_consistency(&["a".to_owned()], &[]).is_err());
    }

    #[test]
    fn composite_code_validation_reports_each_type_tri_state() {
        let tree = tree_of(&[
            ("src/good.py", "import os\nprint(os.name)\n"),
            ("src/bad.py", "import ghost_mod\n"),
            ("src/unused.py", "import os\nx = 1\n"),
            ("src/broken.py", "def f(:\n    pass\n"),
            ("src/main.go", "package main\n"),
        ]);
        let good = validate_code(&tree, "ws", "src/good.py", "syntax,imports,lint").expect("code");
        assert_eq!(good.status, "valid", "{:?}", good.results);
        assert_eq!(good.valid, Some(true));
        assert!(!good.not_computed);
        let bad_import = validate_code(&tree, "ws", "src/bad.py", "imports").expect("code");
        assert_eq!(bad_import.status, "invalid");
        assert_eq!(bad_import.valid, Some(false));
        let unused = validate_code(&tree, "ws", "src/unused.py", "lint").expect("code");
        assert_eq!(unused.status, "invalid");
        assert!(
            unused.results["lint"]
                .issues
                .iter()
                .any(|issue| issue.contains("F401"))
        );
        let broken = validate_code(&tree, "ws", "src/broken.py", "syntax").expect("code");
        assert_eq!(broken.status, "invalid");
        assert_ne!(broken.errors, Vec::<ValidationError>::new());
        let go = validate_code(&tree, "ws", "src/main.go", "syntax,imports,lint").expect("code");
        assert_eq!(go.status, "not_computed");
        assert_eq!(go.valid, None);
        assert_eq!(go.results["imports"].status, "not_computed");
        assert!(validate_code(&tree, "ws", "src/good.py", "semantic").is_err());
    }

    #[test]
    fn unreadable_file_makes_every_type_not_computed() {
        let mut tree = Tree::new();
        tree.insert(
            "src/link.py".to_owned(),
            crate::workspace::TreeFile::link("target.py"),
        );
        let report =
            validate_code(&tree, "ws", "src/link.py", "syntax,imports,lint").expect("code");
        assert_eq!(report.status, "not_computed");
        assert!(report.not_computed);
        assert_eq!(report.valid, None);
        for key in ["syntax", "imports", "lint"] {
            assert_eq!(report.results[key].status, "not_computed");
        }
    }
}
