//! Deterministic post-match false-positive filters.
//!
//! Ported from the Python `services/finding_filters.py`, with the same evaluation order and the
//! same counted reasons (a suppression is never silent):
//!
//! * `inline_suppression` — a comment on the finding's line (Python statement spans extended over
//!   unbalanced brackets, semgrep line-start only) carries `nosec`, `noqa: Sxxx`, `pragma:
//!   allowlist secret` or `nosemgrep` (semgrep only). A marker inside a string literal waives
//!   nothing.
//! * `assert_in_tests` — bandit `B101` in a test path.
//! * `credential_label` — source files only: a hardcoded-credential line whose every quoted
//!   literal is a mapping key, an enum-style label, or a label equal to its assigned name (or a
//!   pure template reference). Dotenv files get the narrower placeholder rule.
//! * `object_id` — an id-named `MongoDB` `ObjectId` hex literal whose line has no other hex runs.
//! * `sql_constant_interpolation` — a Python `.execute(f"...")` whose interpolations are all
//!   constants proven from the module AST.
//! * `test_path_downgraded` — any other finding in a test path is lowered to LOW, except
//!   provider-specific real-secret detections (a bare PEM header is still downgraded).
//!
//! Every rule fails closed: anything it cannot prove keeps the finding.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};

use regex::Regex;

use super::inline::{self, SqlConstants};
use super::rules::{Candidate, Severity, vuln_type_key};

/// Reason: an inline marker comment suppressed the finding.
pub const REASON_INLINE: &str = "inline_suppression";
/// Reason: bandit `B101` (assert) in a test path.
pub const REASON_ASSERT_IN_TESTS: &str = "assert_in_tests";
/// Reason: credential label / placeholder suppression.
pub const REASON_CREDENTIAL_LABEL: &str = "credential_label";
/// Reason: `MongoDB` `ObjectId` identifier suppression.
pub const REASON_OBJECT_ID: &str = "object_id";
/// Reason: Python SQL f-string interpolates only proven constants.
pub const REASON_SQL_CONSTANT: &str = "sql_constant_interpolation";
/// Reason: finding in a test path was downgraded to LOW.
pub const REASON_TEST_DOWNGRADE: &str = "test_path_downgraded";

/// Statement-span extension cap (lines after the reported line).
const MAX_SPAN_LINES: usize = 15;
/// Lines after a PEM header searched for key material.
const KEY_MATERIAL_LINES: usize = 5;
const OBJECT_ID_EPOCH_MIN: u64 = 1_230_768_000; // 2009-01-01T00:00:00Z

const TEST_DIRS: &[&str] = &["tests", "test", "e2e", "__tests__", "testdata"];
const LABEL_SOURCE_EXTS: &[&str] = &[
    "py", "pyi", "js", "jsx", "ts", "tsx", "mjs", "cjs", "go", "java", "kt", "rb", "php", "cs",
    "rs",
];
const PHP_EXT: &str = "php";
const PLACEHOLDER_VALUES: &[&str] = &[
    "changeme",
    "change_me",
    "changeit",
    "change_it",
    "placeholder",
    "example",
    "sample",
    "dummy",
    "fake",
    "tbd",
    "todo",
    "none",
    "null",
    "secret",
    "password",
    "passwd",
    "token",
    "apikey",
    "api_key",
];

/// Increment a reason counter.
pub fn bump(counts: &mut BTreeMap<String, u32>, reason: &str) {
    let entry = counts.entry(reason.to_owned()).or_insert(0);
    *entry = entry.saturating_add(1);
}

// ─────────────────────────────────────────────────────────────────────────────
// Test / fixture paths
// ─────────────────────────────────────────────────────────────────────────────

/// True when `file_path` (relative to `root` when given) is a test or fixture file.
#[must_use]
#[allow(clippy::case_sensitive_file_extension_comparisons)] // reason: matches the Python rule's exact suffixes.
pub fn is_test_path(file_path: &str, root: Option<&str>) -> bool {
    let mut relative = file_path;
    if let Some(root) = root
        && let Some(stripped) = file_path.strip_prefix(root)
        && (stripped.is_empty() || stripped.starts_with('/') || stripped.starts_with('\\'))
    {
        let stripped = stripped.trim_start_matches(['/', '\\']);
        if !stripped.starts_with("..") {
            relative = stripped;
        }
    }
    let parts: Vec<&str> = relative
        .split(['/', '\\'])
        .filter(|part| !part.is_empty())
        .collect();
    let Some((base, dirs)) = parts.split_last() else {
        return false;
    };
    if dirs.iter().any(|part| TEST_DIRS.contains(part)) {
        return true;
    }
    if *base == "conftest.py" || base.ends_with("_test.go") {
        return true;
    }
    if let Some((stem, ext)) = base.rsplit_once('.')
        && matches!(ext, "js" | "ts" | "jsx" | "tsx" | "mjs")
        && (stem.ends_with(".test") || stem.ends_with(".spec"))
    {
        return true;
    }
    false
}

/// True for Python source paths.
#[must_use]
pub fn is_python(path: &str) -> bool {
    extension(path).is_some_and(|ext| matches!(ext.as_str(), "py" | "pyi" | "pyw"))
}

fn extension(path: &str) -> Option<String> {
    let base = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let (_, ext) = base.rsplit_once('.')?;
    Some(ext.to_ascii_lowercase())
}

fn is_label_source(path: &str) -> bool {
    extension(path).is_some_and(|ext| LABEL_SOURCE_EXTS.contains(&ext.as_str()))
}

fn is_dotenv_file(path: &str) -> bool {
    let base = path.rsplit(['/', '\\']).next().unwrap_or(path);
    base == ".env" || base.starts_with(".env.")
}

// ─────────────────────────────────────────────────────────────────────────────
// Comment extraction
// ─────────────────────────────────────────────────────────────────────────────

/// Python comment text by 1-based line, via tree-sitter-python.
///
/// A file that does not parse has NO comments: a marker inside a string literal must never be
/// mistaken for a comment (mirrors Python's `tokenize` behaviour).
#[must_use]
pub fn python_comments(text: &str) -> BTreeMap<u32, String> {
    let mut out = BTreeMap::new();
    let mut parser = tree_sitter::Parser::new();
    if parser
        .set_language(&tree_sitter::Language::new(tree_sitter_python::LANGUAGE))
        .is_err()
    {
        return out;
    }
    let Some(tree) = parser.parse(text, None) else {
        return out;
    };
    let root = tree.root_node();
    if root.has_error() {
        return out;
    }
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind() == "comment" {
            let line = u32::try_from(node.start_position().row + 1).unwrap_or(u32::MAX);
            let comment = text.get(node.byte_range()).unwrap_or("").to_owned();
            out.insert(line, comment);
            continue;
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            stack.push(child);
        }
    }
    out
}

fn comment_starts(path: &str) -> &'static [&'static str] {
    let ext = extension(path).unwrap_or_default();
    if matches!(
        ext.as_str(),
        "js" | "jsx"
            | "ts"
            | "tsx"
            | "mjs"
            | "cjs"
            | "java"
            | "go"
            | "rs"
            | "c"
            | "h"
            | "cpp"
            | "cc"
            | "cxx"
            | "hpp"
            | "cs"
            | "swift"
            | "kt"
    ) {
        return &["//"];
    }
    if ext.as_str() == PHP_EXT {
        return &["//", "#"];
    }
    &["#"]
}

fn line_comment(line: &str, starts: &[&str], open_backtick: bool) -> (Option<String>, bool) {
    let bytes = line.as_bytes();
    let mut quote: Option<u8> = open_backtick.then_some(b'`');
    let mut index = 0;
    while index < bytes.len() {
        let c = bytes[index];
        if let Some(q) = quote {
            if c == b'\\' {
                index += 2;
                continue;
            }
            if c == q {
                quote = None;
            }
            index += 1;
            continue;
        }
        if c == b'"' || c == b'\'' || c == b'`' {
            quote = Some(c);
            index += 1;
            continue;
        }
        for marker in starts {
            let marker_bytes = marker.as_bytes();
            if bytes.get(index..index + marker_bytes.len()) == Some(marker_bytes) {
                let is_comment =
                    *marker != "#" || index == 0 || bytes[index - 1].is_ascii_whitespace();
                if is_comment {
                    let text = line.get(index..).unwrap_or("").to_owned();
                    return (Some(text), quote == Some(b'`'));
                }
            }
        }
        index += 1;
    }
    (None, quote == Some(b'`'))
}

fn comment_texts_for(path: &str, lines: &[&str], text: &str, python: bool) -> Vec<Option<String>> {
    if python {
        let comments = python_comments(text);
        return lines
            .iter()
            .enumerate()
            .map(|(index, _)| {
                u32::try_from(index + 1)
                    .ok()
                    .and_then(|line| comments.get(&line).cloned())
            })
            .collect();
    }
    let starts = comment_starts(path);
    let mut out = Vec::with_capacity(lines.len());
    let mut open_backtick = false;
    for line in lines {
        let (comment, next_open) = line_comment(line, starts, open_backtick);
        open_backtick = next_open;
        out.push(comment);
    }
    out
}

#[cfg(test)]
fn comment_texts(path: &str, lines: &[&str], text: &str) -> Vec<Option<String>> {
    comment_texts_for(path, lines, text, is_python(path))
}

fn bracket_delta(
    line: &str,
    open_string: Option<String>,
    starts: &[&str],
) -> (i32, Option<String>) {
    let bytes = line.as_bytes();
    let mut depth = 0i32;
    let mut quote = open_string;
    let mut index = 0;
    while index < bytes.len() {
        if let Some(q) = &quote {
            let q_bytes = q.as_bytes();
            if bytes[index] == b'\\' {
                index += 2;
                continue;
            }
            if bytes.get(index..index + q_bytes.len()) == Some(q_bytes) {
                index += q_bytes.len();
                quote = None;
                continue;
            }
            index += 1;
            continue;
        }
        if starts
            .iter()
            .any(|marker| bytes.get(index..index + marker.len()) == Some(marker.as_bytes()))
        {
            break;
        }
        if bytes
            .get(index..index + 3)
            .is_some_and(|window| window == b"\"\"\"")
        {
            quote = Some("\"\"\"".to_owned());
            index += 3;
            continue;
        }
        if bytes
            .get(index..index + 3)
            .is_some_and(|window| window == b"'''")
        {
            quote = Some("'''".to_owned());
            index += 3;
            continue;
        }
        match bytes[index] {
            b'"' | b'\'' | b'`' => {
                quote = Some((bytes[index] as char).to_string());
                index += 1;
                continue;
            }
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            _ => {}
        }
        index += 1;
    }
    if quote.as_deref() == Some("\"") || quote.as_deref() == Some("'") {
        quote = None;
    }
    (depth, quote)
}

/// 1-based inclusive `(start, end)` of the finding's statement: `line_start`, extended forward
/// while brackets opened on it are unbalanced (cap [`MAX_SPAN_LINES`]).
#[must_use]
pub fn statement_span(lines: &[&str], line_start: u32, path: &str) -> (u32, u32) {
    let start = line_start.max(1);
    let Ok(start_usize) = usize::try_from(start) else {
        return (start, start);
    };
    if start_usize > lines.len() {
        return (start, start);
    }
    let starts = comment_starts(path);
    let last = lines.len().min(start_usize.saturating_add(MAX_SPAN_LINES));
    let mut depth = 0i32;
    let mut open_string: Option<String> = None;
    for index in start_usize..=last {
        let Some(line) = lines.get(index - 1) else {
            break;
        };
        let (delta, next_open) = bracket_delta(line, open_string, starts);
        open_string = next_open;
        depth += delta;
        if depth <= 0 && open_string.is_none() {
            return (start, u32::try_from(index).unwrap_or(u32::MAX));
        }
    }
    (start, start)
}

// ─────────────────────────────────────────────────────────────────────────────
// Inline suppression markers
// ─────────────────────────────────────────────────────────────────────────────

static NOSEC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bnosec\b(?:[\s:]+([BS]\d{3}(?:\s*,\s*[BS]\d{3})*))?")
        .expect("nosec marker regex compiles")
});
static NOQA: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bnoqa\s*:\s*([A-Z]+\d+(?:[\s,]+[A-Z]+\d+)*)").expect("noqa marker regex compiles")
});
static ALLOWLIST_SECRET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"pragma:\s*allowlist[ -]secret").expect("allowlist marker regex compiles")
});
static NOSEMGREP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bnosemgrep\b(?:\s*:\s*([\w.\-]+(?:\s*,\s*[\w.\-]+)*))?")
        .expect("nosemgrep marker regex compiles")
});
static RULE_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[BS](\d{3})$").expect("rule id regex compiles"));

fn split_ids(raw: Option<&str>) -> Vec<String> {
    let Some(raw) = raw else {
        return Vec::new();
    };
    raw.split([' ', '\t', ',', ':'])
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect()
}

fn marker_code_to_key(code: &str) -> Option<&'static str> {
    let matched = RULE_ID.captures(code.trim())?;
    let digits: u32 = matched.get(1)?.as_str().parse().ok()?;
    Some(match digits {
        608 | 610 | 611 => "sql_injection",
        602 | 603 | 604 | 605 | 606 | 607 | 609 => "command_injection",
        105..=107 => "hardcoded_credentials",
        303 | 304 | 305 | 324 => "weak_cryptography",
        301 | 302 | 307 | 403 | 506 => "deserialization",
        313..=320 | 405..=411 => "xml_injection",
        _ => "information_disclosure",
    })
}

fn ids_cover(ids: &[String], candidate: &Candidate, vuln_key: &str) -> bool {
    if candidate.engine == "bandit"
        && let Some(own) = RULE_ID.captures(candidate.rule_id.trim())
        && let Some(own_digits) = own.get(1)
    {
        return ids.iter().any(|id| {
            RULE_ID
                .captures(id.trim())
                .and_then(|caps| caps.get(1).map(|m| m.as_str() == own_digits.as_str()))
                .unwrap_or(false)
        });
    }
    ids.iter()
        .any(|id| marker_code_to_key(id) == Some(vuln_key))
}

fn comment_suppresses(comment: &str, candidate: &Candidate) -> bool {
    let vuln_key = vuln_type_key(&candidate.rule_id, candidate.category);
    if let Some(caps) = NOSEC.captures(comment) {
        let ids = split_ids(caps.get(1).map(|m| m.as_str()));
        if ids.is_empty() || ids_cover(&ids, candidate, vuln_key) {
            return true;
        }
    }
    if let Some(caps) = NOQA.captures(comment) {
        let ids: Vec<String> = split_ids(caps.get(1).map(|m| m.as_str()))
            .into_iter()
            .filter(|id| RULE_ID.is_match(id))
            .collect();
        if ids_cover(&ids, candidate, vuln_key) {
            return true;
        }
    }
    if ALLOWLIST_SECRET.is_match(comment) && vuln_key == "hardcoded_credentials" {
        return true;
    }
    if candidate.engine == "semgrep"
        && let Some(caps) = NOSEMGREP.captures(comment)
    {
        let ids = split_ids(caps.get(1).map(|m| m.as_str()));
        if ids.is_empty()
            || ids.iter().any(|id| {
                candidate.rule_id == *id || candidate.rule_id.ends_with(&format!(".{id}"))
            })
        {
            return true;
        }
    }
    false
}

fn inline_suppressed(
    lines: &[&str],
    comments: &[Option<String>],
    candidate: &Candidate,
    python: bool,
) -> bool {
    let line_start = candidate.line.max(1);
    let (start, end) = if candidate.engine != "semgrep" && python {
        statement_span(lines, line_start, &candidate.path)
    } else {
        (line_start, line_start)
    };
    let start = usize::try_from(start).unwrap_or(usize::MAX);
    let end = usize::try_from(end).unwrap_or(usize::MAX).min(lines.len());
    for line in start..=end {
        if let Some(comment) = comments
            .get(line.saturating_sub(1))
            .and_then(Option::as_deref)
            && comment_suppresses(comment, candidate)
        {
            return true;
        }
    }
    false
}

// ─────────────────────────────────────────────────────────────────────────────
// Credential labels / template references
// ─────────────────────────────────────────────────────────────────────────────

static CREDENTIAL_WORD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)password|passwd|secret|token|key|credential|auth")
        .expect("credential word regex compiles")
});
static LABEL_CHARS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z]+(?:[._:][A-Za-z]+)+$").expect("label chars regex compiles")
});
static TEMPLATE_REF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}|\{\{.*?\}\}|%\([^)]*\)[a-z]")
        .expect("template reference regex compiles")
});
static TEMPLATE_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"["'`]|\b(?:default|coalesce|or|printf)\b"#)
        .expect("template value regex compiles")
});
static STATEMENT_HEAD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^\s*(?:if|elif|else|while|for|with|lambda|case|match|assert|return|yield|def|except|try)\b",
    )
    .expect("statement head regex compiles")
});
static DOTTED_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z_][A-Za-z0-9_\-]*(?:\.[A-Za-z_][A-Za-z0-9_\-]*)+$")
        .expect("dotted key regex compiles")
});
static ENUM_LABEL_VALUE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z._:\-]+$").expect("enum label value regex compiles"));
/// Token shapes a provider issues; also used to redact job logs.
pub(crate) static PROVIDER_SHAPE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\bA(?:KIA|SIA)[0-9A-Z]{16}\b|\bxox[baprs]-[0-9A-Za-z-]{10,}|-----BEGIN (?:[A-Z0-9]{1,20} ){0,3}PRIVATE KEY-----|\bgh[pousr]_[A-Za-z0-9]{36,}|\bgithub_pat_[A-Za-z0-9_]{22,}|\b[sr]k_live_[0-9A-Za-z]{16,}|\bAIza[0-9A-Za-z_\-]{35}|\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*",
    )
    .expect("provider shape regex compiles")
});
static ASSIGNMENT_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z_][A-Za-z0-9_.\-]*$").expect("assignment name regex compiles")
});
static PLACEHOLDER_PATTERN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:your(?:_.*)?|.*_placeholder|replace_me|not_a_real.*|<[^>]*>|\*+|x{3,})")
        .expect("placeholder pattern regex compiles")
});
static NAMED_HEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"([A-Za-z_][A-Za-z0-9_.\-]*)[\"']?\s*[:=]\s*[\"']([0-9a-fA-F]{16,})[\"']"#)
        .expect("named hex regex compiles")
});
static PEM_HEADER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"BEGIN (?:[A-Z0-9]{1,20} ){0,3}PRIVATE KEY").expect("PEM header regex compiles")
});
static KEY_MATERIAL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z0-9+/=]{40,}").expect("key material regex compiles"));

#[derive(Debug, Clone)]
struct Literal {
    start: usize,
    end: usize,
    value: String,
}

fn quoted_literals(line: &str) -> Vec<Literal> {
    let bytes = line.as_bytes();
    let mut out = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'\\' {
            index += 2;
            continue;
        }
        if byte == b'"' || byte == b'\'' {
            let quote = byte;
            let start = index;
            index += 1;
            let value_start = index;
            while index < bytes.len() {
                if bytes[index] == b'\\' && index + 1 < bytes.len() {
                    index += 2;
                    continue;
                }
                if bytes[index] == quote {
                    break;
                }
                index += 1;
            }
            if index >= bytes.len() {
                break;
            }
            let value_end = index;
            index += 1;
            let value = line.get(value_start..value_end).unwrap_or("").to_owned();
            out.push(Literal {
                start,
                end: index,
                value,
            });
            continue;
        }
        index += 1;
    }
    out
}

/// The first quoted literal value on `text`, if any (used to inspect secret candidates).
#[must_use]
pub fn first_quoted_value(text: &str) -> Option<String> {
    quoted_literals(text)
        .into_iter()
        .next()
        .map(|literal| literal.value)
}

/// True when `value` is nothing but pure template references (`${VAR}`, `{{ .Values.x }}`,
/// `%(name)s`), without a default or literal fallback.
#[must_use]
pub fn is_template_reference(value: &str) -> bool {
    let stripped = value.trim();
    if stripped.is_empty() {
        return false;
    }
    let mut position = 0;
    let mut saw = false;
    for matched in TEMPLATE_REF.find_iter(stripped) {
        if !stripped
            .get(position..matched.start())
            .unwrap_or("")
            .trim()
            .is_empty()
        {
            return false;
        }
        let text = matched.as_str();
        if text.starts_with("{{") {
            let inner = text
                .strip_prefix("{{")
                .and_then(|rest| rest.strip_suffix("}}"))
                .unwrap_or(text);
            if TEMPLATE_VALUE.is_match(inner) {
                return false;
            }
        }
        saw = true;
        position = matched.end();
    }
    saw && stripped.get(position..).unwrap_or("").trim().is_empty()
}

fn normalised(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '-' | '.' | ':' => '_',
            other => other,
        })
        .collect::<String>()
        .to_ascii_lowercase()
}

/// A label/identifier or pure template reference, not a secret value.
#[must_use]
pub fn is_credential_label(value: &str, name: Option<&str>) -> bool {
    let stripped = value.trim();
    if stripped.is_empty() {
        return false;
    }
    if is_template_reference(stripped) {
        return true;
    }
    if !(LABEL_CHARS.is_match(stripped) && CREDENTIAL_WORD.is_match(stripped)) {
        return false;
    }
    if stripped.matches('.').count() >= 2 {
        return true;
    }
    let Some(name) = name else {
        return false;
    };
    let cleaned = name.trim_matches(|c| c == '"' || c == '\'');
    let last = cleaned.rsplit('.').next().unwrap_or("");
    !last.is_empty() && normalised(last) == normalised(stripped)
}

fn is_mapping_key(line: &str, literal: &Literal) -> bool {
    let bytes = line.as_bytes();
    let mut after = literal.end;
    while after < bytes.len() && (bytes[after] == b' ' || bytes[after] == b'\t') {
        after += 1;
    }
    if after >= bytes.len() || bytes[after] != b':' {
        return false;
    }
    if bytes.get(after + 1) == Some(&b':') {
        return false;
    }
    if STATEMENT_HEAD.is_match(line) {
        return false;
    }
    let prefix = line.get(..literal.start).unwrap_or("").trim_end();
    if !(prefix.is_empty() || prefix.ends_with('{') || prefix.ends_with(',')) {
        return false;
    }
    let rest = line.get(after + 1..).unwrap_or("").trim_start();
    !rest.is_empty() && !rest.starts_with('#')
}

fn dotted_key_before(line: &str, lit_start: usize) -> Option<String> {
    let before = line.get(..lit_start)?;
    let trimmed = before.trim_end();
    let without_colon = trimmed.strip_suffix(':')?;
    if without_colon.ends_with(':') || without_colon.ends_with('=') {
        return None;
    }
    let head = without_colon.trim_end();
    let bytes = head.as_bytes();
    let mut start = bytes.len();
    while start > 0
        && (bytes[start - 1].is_ascii_alphanumeric()
            || matches!(bytes[start - 1], b'_' | b'.' | b'-'))
    {
        start -= 1;
    }
    if start > 0 && matches!(bytes[start - 1], b'"' | b'\'' | b'.') {
        return None;
    }
    let key = head.get(start..)?;
    if !DOTTED_KEY.is_match(key) {
        return None;
    }
    Some(key.to_owned())
}

fn name_before(line: &str, lit_start: usize) -> Option<String> {
    let before = line.get(..lit_start)?;
    let bytes = before.as_bytes();
    let mut end = bytes.len();
    while end > 0 && (bytes[end - 1] == b' ' || bytes[end - 1] == b'\t') {
        end -= 1;
    }
    if end == 0 {
        return None;
    }
    let op = bytes[end - 1];
    if op != b':' && op != b'=' {
        return None;
    }
    if end >= 2 && matches!(bytes[end - 2], b'=' | b'!' | b'<' | b'>' | b':') {
        return None;
    }
    let mut head_end = end - 1;
    while head_end > 0 && (bytes[head_end - 1] == b' ' || bytes[head_end - 1] == b'\t') {
        head_end -= 1;
    }
    if head_end > 0 && matches!(bytes[head_end - 1], b'"' | b'\'') {
        head_end -= 1;
    }
    let mut start = head_end;
    while start > 0
        && (bytes[start - 1].is_ascii_alphanumeric()
            || matches!(bytes[start - 1], b'_' | b'.' | b'-'))
    {
        start -= 1;
    }
    let candidate = before.get(start..head_end)?;
    if candidate.is_empty() || !ASSIGNMENT_NAME.is_match(candidate) {
        return None;
    }
    Some(candidate.to_owned())
}

fn is_enum_label_value(line: &str, literal: &Literal) -> bool {
    let Some(key) = dotted_key_before(line, literal.start) else {
        return false;
    };
    let tail = key.rsplit('.').next().unwrap_or(&key);
    if !CREDENTIAL_WORD.is_match(tail) {
        return false;
    }
    let value = literal.value.as_str();
    ENUM_LABEL_VALUE.is_match(value)
        && CREDENTIAL_WORD.is_match(value)
        && !PROVIDER_SHAPE.is_match(value)
}

fn parse_bare_assignment(line: &str) -> Option<(String, String)> {
    let trimmed = line.trim();
    let bytes = trimmed.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'=' || byte == b':' {
            let next = bytes.get(index + 1).copied();
            let prev = index.checked_sub(1).and_then(|i| bytes.get(i).copied());
            if next == Some(byte) || (byte == b':' && next == Some(b'=')) {
                index += 1;
                continue;
            }
            if matches!(prev, Some(b'=' | b'!' | b'<' | b'>' | b':')) {
                index += 1;
                continue;
            }
            let raw_name = trimmed.get(..index)?.trim_end();
            let name = raw_name
                .strip_suffix('"')
                .or_else(|| raw_name.strip_suffix('\''))
                .unwrap_or(raw_name);
            if !ASSIGNMENT_NAME.is_match(name) {
                return None;
            }
            let value = trimmed.get(index + 1..)?.trim();
            let value = value.trim_end_matches([',', ';']);
            if value.starts_with('"') || value.starts_with('\'') || value.starts_with('#') {
                return None;
            }
            return Some((name.to_owned(), value.trim().to_owned()));
        }
        index += 1;
    }
    None
}

/// True only when EVERY quoted literal on `line` is a mapping key, an enum label value, or a
/// label assigned to its own name (with no quoted literal: the unquoted value must be a label).
#[must_use]
pub fn line_is_credential_label(line: &str) -> bool {
    let literals = quoted_literals(line);
    if literals.is_empty() {
        return parse_bare_assignment(line)
            .is_some_and(|(name, value)| is_credential_label(&value, Some(&name)));
    }
    for literal in &literals {
        if is_mapping_key(line, literal) || is_enum_label_value(line, literal) {
            continue;
        }
        let name = name_before(line, literal.start);
        if !is_credential_label(&literal.value, name.as_deref()) {
            return false;
        }
    }
    true
}

fn continuation_is_label(line: &str) -> bool {
    if quoted_literals(line).is_empty() && parse_bare_assignment(line).is_none() {
        return true;
    }
    line_is_credential_label(line)
}

fn strip_dotenv_quotes(value: &str) -> &str {
    let trimmed = value.trim();
    if trimmed.len() >= 2 {
        let bytes = trimmed.as_bytes();
        let first = bytes[0];
        if (first == b'"' || first == b'\'') && bytes[bytes.len() - 1] == first {
            return trimmed.get(1..trimmed.len() - 1).unwrap_or("").trim();
        }
    }
    trimmed
}

/// A dotenv value that is clearly a label/placeholder, never a secret.
#[must_use]
pub fn is_dotenv_placeholder(value: &str, name: Option<&str>) -> bool {
    let stripped = strip_dotenv_quotes(value);
    if stripped.is_empty() {
        return true;
    }
    if is_template_reference(stripped) {
        return true;
    }
    let normalised_value = normalised(stripped);
    if name.is_some_and(|name| normalised_value == normalised(name)) {
        return true;
    }
    let full_match = PLACEHOLDER_PATTERN
        .find(&normalised_value)
        .is_some_and(|matched| matched.start() == 0 && matched.end() == normalised_value.len());
    PLACEHOLDER_VALUES.contains(&normalised_value.as_str()) || full_match
}

fn parse_dotenv_assignment(line: &str) -> Option<(String, String)> {
    let trimmed = line.trim();
    let trimmed = trimmed
        .strip_prefix("export ")
        .map_or(trimmed, str::trim_start);
    let (name, value) = trimmed.split_once('=')?;
    let name = name.trim();
    if !ASSIGNMENT_NAME.is_match(name) {
        return None;
    }
    Some((name.to_owned(), value.trim().to_owned()))
}

/// True when a dotenv assignment line carries only a placeholder value.
#[must_use]
pub fn line_is_dotenv_placeholder(line: &str) -> bool {
    parse_dotenv_assignment(line)
        .is_some_and(|(name, value)| is_dotenv_placeholder(&value, Some(&name)))
}

fn is_hardcoded_credential(candidate: &Candidate) -> bool {
    matches!(
        candidate.rule_id.as_str(),
        "hardcoded_password_1"
            | "detect-secrets:Secret Keyword"
            | "B105"
            | "B106"
            | "B107"
            | "SEC011"
            | "generic_high_entropy_secret"
    ) || candidate.category == super::rules::Category::HardcodedCredentials
}

fn is_credential_label_candidate(candidate: &Candidate) -> bool {
    if !(is_label_source(&candidate.path) || is_dotenv_file(&candidate.path)) {
        return false;
    }
    if !is_hardcoded_credential(candidate) {
        return false;
    }
    if matches!(
        candidate.rule_id.as_str(),
        "SEC012" | "SEC013" | "SEC014" | "SEC016"
    ) {
        return false;
    }
    let value = candidate.secret_value.as_deref().unwrap_or("");
    !(PROVIDER_SHAPE.is_match(&candidate.matched) || PROVIDER_SHAPE.is_match(value))
}

fn is_hex_secret_candidate(candidate: &Candidate) -> bool {
    matches!(
        candidate.rule_id.as_str(),
        "SEC011" | "generic_high_entropy_secret" | "detect-secrets:Hex High Entropy String"
    )
}

// ─────────────────────────────────────────────────────────────────────────────
// `MongoDB` `ObjectId`s
// ─────────────────────────────────────────────────────────────────────────────

/// True when `value` is a `MongoDB` `ObjectId` (24 lowercase hex chars whose 8-char timestamp is
/// between 2009-01-01 and `now + 366 days`).
#[must_use]
#[allow(clippy::cast_precision_loss)] // reason: the clock bound is a float seconds value like the Python original.
pub fn is_object_id_at(value: &str, now: f64) -> bool {
    if value.len() != 24
        || !value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return false;
    }
    let Ok(timestamp) = u64::from_str_radix(&value[..8], 16) else {
        return false;
    };
    let upper = now + 366.0 * 86_400.0;
    timestamp >= OBJECT_ID_EPOCH_MIN && (timestamp as f64) <= upper
}

fn unix_now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |duration| duration.as_secs_f64())
}

/// True when `value` is a `MongoDB` `ObjectId` relative to the current clock.
#[must_use]
pub fn is_object_id(value: &str) -> bool {
    is_object_id_at(value, unix_now())
}

fn is_id_name(name: &str) -> bool {
    if matches!(name, "id" | "Id" | "ID" | "uuid" | "guid") {
        return true;
    }
    if let Some(tail) = name.rsplit(['_', '-', '.']).next()
        && matches!(tail, "id" | "Id" | "ID" | "uuid" | "guid")
    {
        return true;
    }
    if name.ends_with("uuid") || name.ends_with("guid") {
        return true;
    }
    for suffix in ["Id", "ID"] {
        if let Some(prefix) = name.strip_suffix(suffix)
            && prefix
                .chars()
                .last()
                .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        {
            return true;
        }
    }
    false
}

/// True only when an id-named key on `line` is assigned a `MongoDB` `ObjectId` AND every hex-like
/// run on the line is an `ObjectId`.
#[must_use]
pub fn hex_is_identifier(line: &str) -> bool {
    let now = unix_now();
    let named_oid = NAMED_HEX.captures_iter(line).any(|caps| {
        let name = caps.get(1).map_or("", |m| m.as_str());
        let value = caps.get(2).map_or("", |m| m.as_str());
        is_id_name(name) && !CREDENTIAL_WORD.is_match(name) && is_object_id_at(value, now)
    });
    if !named_oid {
        return false;
    }
    let bytes = line.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index].is_ascii_hexdigit() {
            let start = index;
            while index < bytes.len() && bytes[index].is_ascii_hexdigit() {
                index += 1;
            }
            if index - start >= 16
                && !line
                    .get(start..index)
                    .is_some_and(|run| is_object_id_at(run, now))
            {
                return false;
            }
        } else {
            index += 1;
        }
    }
    true
}

// ─────────────────────────────────────────────────────────────────────────────
// Provider-specific real-secret detections
// ─────────────────────────────────────────────────────────────────────────────

fn is_bare_pem_header(candidate: &Candidate, lines: &[&str]) -> bool {
    let is_pem = candidate.rule_id == "SEC013"
        || PEM_HEADER.is_match(&candidate.matched)
        || (candidate.matched.contains("PRIVATE KEY")
            && PROVIDER_SHAPE.is_match(&candidate.matched));
    if !is_pem || lines.is_empty() || candidate.line == 0 {
        return false;
    }
    let first = candidate.line as usize - 1;
    if first >= lines.len() {
        return false;
    }
    let end = (first + 1 + KEY_MATERIAL_LINES).min(lines.len());
    let window = &lines[first..end];
    let header_line = window[0];
    let after = PEM_HEADER
        .find(header_line)
        .and_then(|matched| header_line.get(matched.end()..))
        .unwrap_or(header_line);
    let mut text = after.to_owned();
    for line in &window[1..] {
        text.push('\n');
        text.push_str(line);
    }
    !KEY_MATERIAL.is_match(&text)
}

fn is_provider_secret(candidate: &Candidate, lines: &[&str]) -> bool {
    if matches!(
        candidate.rule_id.as_str(),
        "SEC012" | "SEC013" | "SEC014" | "SEC016"
    ) {
        return true;
    }
    if PROVIDER_SHAPE.is_match(&candidate.matched) {
        return true;
    }
    lines
        .get(candidate.line.saturating_sub(1) as usize)
        .is_some_and(|line| PROVIDER_SHAPE.is_match(line))
}

// ─────────────────────────────────────────────────────────────────────────────
// Filter context / entry point
// ─────────────────────────────────────────────────────────────────────────────

enum ConstantsCache {
    Uncomputed,
    Computed(Option<SqlConstants>),
}

/// Per-buffer filter state (lines, comments, test-path flag and lazily proven SQL constants).
pub struct FilterContext<'a> {
    /// File path (or `<snippet>`).
    pub path: &'a str,
    /// Source text.
    pub text: &'a str,
    /// Source lines (index 0 = line 1).
    pub lines: Vec<&'a str>,
    /// Comment text per line (index 0 = line 1), marker searches only this text.
    pub comments: Vec<Option<String>>,
    /// Whether the path is a test/fixture path.
    pub in_tests: bool,
    /// Whether the path is Python.
    pub is_python: bool,
    constants: RefCell<ConstantsCache>,
}

impl<'a> FilterContext<'a> {
    /// Build filter state for one buffer.
    #[must_use]
    pub fn new(path: &'a str, text: &'a str) -> Self {
        Self::build(path, text, is_python(path))
    }

    /// Build filter state with an explicit language hint (for snippets whose path has no
    /// extension).
    #[must_use]
    pub fn for_language(path: &'a str, text: &'a str, language: Option<&str>) -> Self {
        Self::build(path, text, is_python(path) || language == Some("python"))
    }

    fn build(path: &'a str, text: &'a str, python: bool) -> Self {
        let lines: Vec<&str> = text.split('\n').collect();
        let comments = comment_texts_for(path, &lines, text, python);
        Self {
            path,
            text,
            lines,
            comments,
            in_tests: is_test_path(path, None),
            is_python: python,
            constants: RefCell::new(ConstantsCache::Uncomputed),
        }
    }

    fn constants(&self) -> Option<SqlConstants> {
        let mut slot = self.constants.borrow_mut();
        if matches!(*slot, ConstantsCache::Uncomputed) {
            *slot = ConstantsCache::Computed(inline::module_constants(self.text));
        }
        match &*slot {
            ConstantsCache::Uncomputed => None,
            ConstantsCache::Computed(value) => value.clone(),
        }
    }
}

/// Apply the false-positive filters to one candidate, counting every drop/downgrade by reason.
#[must_use]
pub fn apply_one(
    mut candidate: Candidate,
    context: &FilterContext<'_>,
    suppressed: &mut BTreeMap<String, u32>,
) -> Option<Candidate> {
    let line = context
        .lines
        .get(candidate.line.saturating_sub(1) as usize)
        .copied()
        .unwrap_or("");

    if !context.lines.is_empty()
        && inline_suppressed(
            &context.lines,
            &context.comments,
            &candidate,
            context.is_python,
        )
    {
        bump(suppressed, REASON_INLINE);
        return None;
    }
    if context.in_tests && candidate.engine == "bandit" && candidate.rule_id == "B101" {
        bump(suppressed, REASON_ASSERT_IN_TESTS);
        return None;
    }
    if !line.is_empty() && is_credential_label_candidate(&candidate) {
        if is_dotenv_file(&candidate.path) {
            if line_is_dotenv_placeholder(line) {
                bump(suppressed, REASON_CREDENTIAL_LABEL);
                return None;
            }
        } else {
            let (start, end) = if context.is_python {
                statement_span(&context.lines, candidate.line, &candidate.path)
            } else {
                (candidate.line, candidate.line)
            };
            let start = start as usize;
            let end = end as usize;
            let continuations_ok = (start + 1..=end).all(|index| {
                context
                    .lines
                    .get(index.saturating_sub(1))
                    .copied()
                    .is_none_or(continuation_is_label)
            });
            if line_is_credential_label(line) && continuations_ok {
                bump(suppressed, REASON_CREDENTIAL_LABEL);
                return None;
            }
        }
    }
    if !line.is_empty()
        && is_hex_secret_candidate(&candidate)
        && candidate.secret_value.as_deref().is_some_and(is_object_id)
        && hex_is_identifier(line)
    {
        bump(suppressed, REASON_OBJECT_ID);
        return None;
    }
    let is_sql_build_candidate = candidate.rule_id == "SEC001"
        || (candidate.engine == inline::INLINE_ENGINE
            && candidate.category == super::rules::Category::SqlInjection);
    if !context.lines.is_empty() && is_sql_build_candidate {
        let (start, end) = statement_span(&context.lines, candidate.line, &candidate.path);
        let start = start as usize;
        let end = end as usize;
        let statement = context
            .lines
            .get(start.saturating_sub(1)..end.min(context.lines.len()))
            .map_or_else(String::new, |slice| slice.join("\n"));
        let proven = context.constants();
        if inline::statement_is_constant(&statement, proven.as_ref()) {
            bump(suppressed, REASON_SQL_CONSTANT);
            return None;
        }
    }
    if context.in_tests
        && candidate.severity > Severity::Low
        && (!is_provider_secret(&candidate, &context.lines)
            || is_bare_pem_header(&candidate, &context.lines))
    {
        candidate.severity = Severity::Low;
        bump(suppressed, REASON_TEST_DOWNGRADE);
    }
    Some(candidate)
}

/// Apply the filters to a batch of candidates.
#[must_use]
pub fn apply_filters(
    candidates: Vec<Candidate>,
    text: &str,
    path: &str,
    suppressed: &mut BTreeMap<String, u32>,
) -> Vec<Candidate> {
    let context = FilterContext::new(path, text);
    candidates
        .into_iter()
        .filter_map(|candidate| apply_one(candidate, &context, suppressed))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_paths_distinguish_tests_from_production_names() {
        assert!(is_test_path("tests/a.py", None));
        assert!(is_test_path("pkg/test/a.py", None));
        assert!(is_test_path("app/x_test.go", None));
        assert!(is_test_path("web/a.test.tsx", None));
        assert!(is_test_path("app/conftest.py", None));
        assert!(!is_test_path("app/db.py", None));
        assert!(!is_test_path("app/testing.py", None));
        assert!(!is_test_path("app/ab_test.py", None));
        assert!(!is_test_path("api/specs/h.py", None));
        assert!(!is_test_path("app/fixtures/x.py", None));
        assert!(!is_test_path(
            "/tmp/tests/repo/app/db.py",
            Some("/tmp/tests/repo")
        ));
    }

    #[test]
    fn credential_labels_suppress_labels_but_keep_plausible_passwords() {
        for line in [
            "CLIENT_SECRET_BASIC = \"client_secret_basic\"",
            "PRIVATE_KEY_JWT = \"private_key_jwt\"",
            "StaffAction.UPDATE_PASSWORD: \"UPDATE_PASSWORD\",",
            "\"sms_api_key\": \"admin.form.error.sms_api_key\",",
            "password = \"${DB_PASSWORD}\"",
            "token: \"{{ vault_token }}\"",
            "password = \"%(password)s\"",
            "token: \"{{ .Values.pw }}\"",
        ] {
            assert!(line_is_credential_label(line), "{line}");
        }
        for line in [
            "password = \"hunter2hunter2\"",
            "KC_BOOTSTRAP_ADMIN_PASSWORD: admin",
            "password = \"${A}hunter2\"",
            "DB_PASSWORD=${DB_PASSWORD:-Pr0dS3cret!2024}",
            "password = \"${DB_PASSWORD-hunter2xyz}\"",
            "password = \"{{ .Values.pw | default \\\"hunter2xyz\\\" }}\"",
            "AUTH = {\"method\": \"client_secret_basic\", \"password\": \"Tr0ub4dor&3xyz\"}",
            "DB_PASSWORD = \"postgres_password\"",
            "password = \"\"",
            "password = \"password\"",
            "password = \"super-secret-password\"",
            "password = \"my.secret\"",
            "PlayOutcome.NO_SECRET = \"simulator_no_secret\"",
            "PlayOutcome.NO_SECRET: \"hunter2hunter2\"",
            "SecretKind.AWS_KEY: \"AKIAIOSFODNN7EXAMPLE\"",
        ] {
            assert!(!line_is_credential_label(line), "{line}");
        }
        assert!(line_is_credential_label(
            "PlayOutcome.NO_SECRET: \"simulator_no_secret\","
        ));
    }

    #[test]
    fn dotenv_placeholders_are_narrow() {
        for line in [
            "API_KEY=api_key",
            "API_KEY=\"your-api-key-here\"",
            "DB_PASSWORD=${DB_PASSWORD}",
            "DB_PASSWORD=",
            "SECRET_KEY=changeme",
            "TOKEN=<your-token>",
            "POSTGRES_PASSWORD=postgres_password",
        ] {
            assert!(line_is_dotenv_placeholder(line), "{line}");
        }
        for line in [
            "DB_PASSWORD=hunter2",
            "API_KEY=\"sk_live_51H8xQ2\"",
            "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "SMTP_PASSWORD=correct-horse-battery-staple",
            "API_KEY=9f3c2b7a1e",
        ] {
            assert!(!line_is_dotenv_placeholder(line), "{line}");
        }
    }

    #[test]
    fn object_ids_are_recognised_by_timestamp_and_shape() {
        let now = 1_790_000_000.0;
        assert!(is_object_id_at("5eff0e2eb10162499bc9f932", now));
        assert!(is_object_id_at("627c0663e98eca854178bba6", now));
        assert!(!is_object_id_at("ffffffffb10162499bc9f932", now));
        assert!(!is_object_id_at("00000000b10162499bc9f932", now));
        assert!(!is_object_id_at("5EFF0E2EB10162499BC9F932", now));
        assert!(!is_object_id_at("5eff0e2eb10162499bc9f9", now));
        assert!(hex_is_identifier("\"id\": \"5eff0e2eb10162499bc9f932\","));
        assert!(hex_is_identifier(
            "flow_uuid = \"627c0663e98eca854178bba6\""
        ));
        assert!(!hex_is_identifier(
            "session_id = \"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\""
        ));
        assert!(!hex_is_identifier(
            "API_SECRET = \"5f2b8c1d9e3a4b7c6d8e9f01\""
        ));
        assert!(!hex_is_identifier(
            "client_secret_id = \"65a1b2c3d4e5f60718293a4b\""
        ));
    }

    #[test]
    fn statement_span_ignores_brackets_inside_strings() {
        let lines = vec![
            "db.execute(",
            "    f\"CREATE TABLE {t} (id INTEGER PRIMARY KEY CHECK (id = 1), \"",
            ")",
            "x = 1  # nosec",
        ];
        assert_eq!(statement_span(&lines, 1, "app.py"), (1, 3));
    }

    #[test]
    fn python_markers_inside_strings_are_not_comments() {
        let code = "subprocess.call(cmd + \"#nosec\", shell=True)\n";
        let comments = comment_texts("app.py", &[code.trim_end()], code);
        assert!(comments[0].is_none());
        let code = "os.system(cmd)  # nosec\n";
        let comments = comment_texts("app.py", &[code.trim_end()], code);
        assert!(comments[0].as_deref().is_some_and(|c| c.contains("nosec")));
    }

    #[test]
    fn unparseable_python_has_no_comments() {
        let code = "x = (\ny = \"\"\"\nos.system(c)  # nosec\n";
        let comments = python_comments(code);
        assert_eq!(comments.len(), 0);
    }
}
