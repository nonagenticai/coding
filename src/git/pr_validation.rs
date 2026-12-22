//! Deterministic pull-request validation over two workspace trees.
//!
//! This module is intentionally rule-based: it computes a diff, changed files/symbols, impact
//! over the code graph, deterministic security/context findings and a bounded score. It makes
//! no network call and no model call; semantic review needs an external model and is reported as
//! not performed.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use similar::{ChangeTag, TextDiff};

use crate::intelligence;
use crate::intelligence::impact::ImpactReport;
use crate::symbols;
use crate::workspace::{DiffSummary, Tree, diff_trees, sha256_hex};

/// Schema identifier of the PR validation evidence bundle.
pub const PR_VALIDATION_SCHEMA: &str = "coding.pr_validation/1";
/// Largest number of findings one bundle carries.
pub const MAX_FINDINGS: usize = 500;
/// Largest number of changed symbols one bundle carries.
pub const MAX_CHANGED_SYMBOLS: usize = 500;
/// Largest number of recommended tests one bundle carries.
pub const MAX_TEST_RECOMMENDATIONS: usize = 100;
/// Largest number of scanned lines per changed file.
const MAX_SCAN_LINES_PER_FILE: usize = 10_000;
/// Longest evidence snippet attached to one finding.
const MAX_EVIDENCE_BYTES: usize = 240;
/// Largest number of breaking-change records one bundle carries.
pub const MAX_BREAKING_CHANGES: usize = 200;
/// Largest number of symbol-change records one bundle carries.
pub const MAX_SYMBOL_CHANGES: usize = 500;
/// Largest total test-file bytes read for symbol-to-test correlation.
const MAX_TEST_CORRELATION_BYTES: usize = 2 * 1024 * 1024;
/// Largest single documentation file read for stale-reference checks.
const MAX_DOC_BYTES: usize = 256 * 1024;
/// Cyclomatic complexity at or above which a changed function is high severity.
const COMPLEXITY_HIGH: u32 = 25;
/// Cyclomatic complexity at or above which a changed function is medium severity.
const COMPLEXITY_MEDIUM: u32 = 15;
/// Function length in lines at or above which a changed function is medium severity.
const FUNCTION_LINES_HIGH: u32 = 250;
/// Function length in lines at or above which a changed function is low severity.
const FUNCTION_LINES_MEDIUM: u32 = 100;
/// Parameter count above which a changed function is reported.
const PARAMETERS_LOW: usize = 6;
/// Most changed symbols correlated against test file content.
const MAX_SYMBOL_COVERAGE: usize = 200;
/// Most diff blocks one file's logic-safety pass examines.
const MAX_LOGIC_BLOCKS: usize = 200;
/// Most removed/added lines kept per diff block for logic-safety checks.
const MAX_BLOCK_LINES: usize = 200;

/// One changed-file summary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangedFiles {
    /// Paths present only in the head tree.
    pub added: Vec<String>,
    /// Paths present in both trees with different bytes or mode.
    pub modified: Vec<String>,
    /// Paths present only in the base tree.
    pub removed: Vec<String>,
}

/// One deterministic finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrFinding {
    /// Stable rule identifier.
    pub rule: String,
    /// `security`, `compatibility`, `logic`, `performance`, `maintainability`, `context` or
    /// `quality`.
    pub category: String,
    /// `critical`, `high`, `medium`, `low` or `info`.
    pub severity: String,
    /// Workspace-relative path.
    pub file: String,
    /// 1-based line in the head file when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    /// Human-readable statement of the fact.
    pub message: String,
    /// Bounded evidence snippet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
}

/// One recommended test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestRecommendation {
    /// Test path when a concrete test file is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Why this test is recommended.
    pub reason: String,
}

/// Deterministic score and risk bucket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationScore {
    /// 0 (worst) to 100 (no deterministic findings).
    pub value: u32,
    /// `clean`, `low`, `medium`, `high` or `critical`.
    pub risk_level: String,
    /// Counts and penalty per rule/severity.
    pub breakdown: Vec<ScorePenalty>,
}

/// One score penalty line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScorePenalty {
    pub rule: String,
    pub count: usize,
    pub penalty: u32,
}

/// The impact section of the evidence bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationImpact {
    /// Whether impact computation completed.
    pub computed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<ImpactReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// One symbol-level AST diff record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolChange {
    /// Workspace-relative path.
    pub file: String,
    /// Symbol name.
    pub symbol: String,
    /// Symbol kind (`function`, `struct`, `class`, ...).
    pub kind: String,
    /// `added`, `removed`, `signature_changed` or `visibility_changed`.
    pub change: String,
    /// Whether the symbol was part of the public API on either side.
    pub public: bool,
    /// Normalised outline signature on the base side.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<String>,
    /// Normalised outline signature on the head side.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// 1-based line on the head side when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    /// Whether consumers of this symbol can break.
    pub breaking: bool,
}

/// One breaking public API change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakingChange {
    /// Workspace-relative path.
    pub file: String,
    /// Symbol name.
    pub symbol: String,
    /// `removed_symbol`, `signature_changed` or `visibility_reduced`.
    pub kind: String,
    /// `high`, `medium` or `low`.
    pub severity: String,
    /// 1-based line in the head file when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    /// Normalised signature before the change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<String>,
    /// Normalised signature after the change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// Deterministic statement of the API break.
    pub message: String,
}

/// Richer test-coverage correlation summary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestCoverageSummary {
    /// Test files in the change set.
    pub changed_test_files: Vec<String>,
    /// Non-test files in the change set.
    pub changed_source_files: Vec<String>,
    /// Changed head symbols examined against test file content.
    pub changed_symbols_checked: usize,
    /// Changed symbols whose name appears in an existing test file.
    pub symbols_with_matching_test: Vec<String>,
    /// Changed symbols with no test file naming them.
    pub symbols_without_matching_test: Vec<String>,
}

/// One documentation reference to a path absent from the head tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaleDocReference {
    /// Documentation file carrying the reference.
    pub path: String,
    /// 1-based line in the documentation file, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    /// Referenced path that is absent from the head tree.
    pub reference: String,
}

/// Documentation-sync summary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentationSyncSummary {
    /// Documentation files in the change set.
    pub docs_changed: Vec<String>,
    /// Whether the head tree contains any documentation file.
    pub docs_present_in_repo: bool,
    /// Whether any public symbol was added, removed, changed or hidden.
    pub public_api_changed: bool,
    /// References in changed documentation that name no head file.
    pub stale_references: Vec<StaleDocReference>,
}

struct Rule {
    id: &'static str,
    category: &'static str,
    severity: &'static str,
    message: &'static str,
}

static RULES: LazyLock<Vec<(Rule, Regex)>> = LazyLock::new(|| {
    const PATTERNS: &[(&str, &str, &str, &str, &str)] = &[
        (
            "hardcoded_private_key",
            "security",
            "critical",
            "private key material appears in the diff",
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
        ),
        (
            "hardcoded_secret",
            "security",
            "high",
            "credential-like literal assigned in source; use a secret reference",
            r#"(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token|private[_-]?key)\b\s*[:=]\s*["'][^"'\s]{6,}["']"#,
        ),
        (
            "cloud_access_key",
            "security",
            "high",
            "cloud access key identifier appears in the diff",
            r"AKIA[0-9A-Z]{16}",
        ),
        (
            "github_token",
            "security",
            "high",
            "GitHub token-shaped literal appears in the diff",
            r"(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})",
        ),
        (
            "dynamic_code_execution",
            "security",
            "high",
            "dynamic code execution construct added",
            r"\b(eval|exec)\s*\(",
        ),
        (
            "subprocess_command",
            "security",
            "medium",
            "external command execution added; verify inputs are bounded and not user-controlled",
            r"\b(os\.system|subprocess\.(Popen|run|call)|Command::new)\b",
        ),
        (
            "possible_sql_concatenation",
            "security",
            "medium",
            "SQL statement appears in a formatted/concatenated string",
            r#"(?i)(format!|f["']|\+).*\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b"#,
        ),
        (
            "weak_crypto",
            "security",
            "low",
            "MD5 or SHA-1 referenced; prefer SHA-256 or stronger",
            r"(?i)\b(md5|sha1)\b",
        ),
        (
            "shell_true",
            "security",
            "high",
            "subprocess started with shell=True; command injection risk if any argument is untrusted",
            r"(?i)\bsubprocess\.[A-Za-z_]+\([^)]*shell\s*=\s*True",
        ),
        (
            "inner_html_assignment",
            "security",
            "high",
            "innerHTML assignment added; untrusted markup can execute script",
            r"\.innerHTML\s*=",
        ),
        (
            "insecure_random",
            "security",
            "low",
            "non-cryptographic random module imported; not suitable for tokens or secrets",
            r"^\s*(?:import\s+random\b|from\s+random\s+import\b)",
        ),
        (
            "commented_security_control",
            "security",
            "high",
            "security check appears commented out",
            r"(?i)^\s*(?://|#)\s*(?:auth|authenticate|authorize|require_auth|check_permission|csrf|permission)\b",
        ),
        (
            "unwrap_or_panic",
            "quality",
            "low",
            "unwrap/expect/panic added in non-test code",
            r"\.(unwrap|expect)\s*\(|\bpanic!\s*\(",
        ),
        (
            "todo_marker",
            "context",
            "info",
            "TODO/FIXME/HACK marker added",
            r"\b(TODO|FIXME|HACK|XXX)\b",
        ),
    ];
    PATTERNS
        .iter()
        .filter_map(|(id, category, severity, message, pattern)| {
            Regex::new(pattern).ok().map(|regex| {
                (
                    Rule {
                        id,
                        category,
                        severity,
                        message,
                    },
                    regex,
                )
            })
        })
        .collect()
});

fn is_test_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.starts_with("tests/")
        || lower.contains("/tests/")
        || lower.ends_with("_test.rs")
        || lower.ends_with("_test.py")
        || lower.ends_with(".test.ts")
        || lower.ends_with(".test.js")
        || lower.ends_with(".spec.ts")
        || lower.ends_with(".spec.js")
        || lower
            .rsplit('/')
            .next()
            .is_some_and(|name| name.starts_with("test_"))
}

fn clip(text: &str, max: usize) -> String {
    let trimmed = text.trim();
    if trimmed.len() <= max {
        return trimmed.to_owned();
    }
    let mut end = max;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &trimmed[..end])
}

/// Compute the changed paths between two trees (byte or mode difference counts).
#[must_use]
pub fn changed_files(base: &Tree, head: &Tree) -> ChangedFiles {
    let mut changed = ChangedFiles::default();
    for (path, head_file) in head {
        match base.get(path) {
            None => changed.added.push(path.clone()),
            Some(base_file)
                if base_file.data != head_file.data
                    || base_file.executable != head_file.executable
                    || base_file.symlink != head_file.symlink =>
            {
                changed.modified.push(path.clone());
            }
            Some(_) => {}
        }
    }
    for path in base.keys() {
        if !head.contains_key(path) {
            changed.removed.push(path.clone());
        }
    }
    changed.added.sort();
    changed.modified.sort();
    changed.removed.sort();
    changed
}

/// All paths that changed between two trees, sorted.
#[must_use]
pub fn changed_paths(base: &Tree, head: &Tree) -> Vec<String> {
    let files = changed_files(base, head);
    files
        .added
        .into_iter()
        .chain(files.modified)
        .chain(files.removed)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Parse the head-side changed files into symbols, bounded and deterministic.
#[must_use]
pub fn changed_symbols(head: &Tree, files: &ChangedFiles) -> Vec<symbols::Symbol> {
    let mut outline = symbols::Outline::default();
    let mut found = Vec::new();
    for path in files.added.iter().chain(files.modified.iter()) {
        if found.len() >= MAX_CHANGED_SYMBOLS {
            break;
        }
        let Some(file) = head.get(path) else {
            continue;
        };
        if file.symlink || !symbols::supports_path(path) {
            continue;
        }
        let Ok(text) = std::str::from_utf8(&file.data) else {
            continue;
        };
        let before = outline.symbols.len();
        symbols::parse_file(path, text, &mut outline);
        for symbol in &outline.symbols[before..] {
            if found.len() >= MAX_CHANGED_SYMBOLS {
                break;
            }
            found.push(symbol.clone());
        }
    }
    found
}

fn added_lines(old: &str, new: &str) -> Vec<(u32, String)> {
    let mut out = Vec::new();
    let diff = TextDiff::from_lines(old, new);
    for change in diff.iter_all_changes() {
        if change.tag() != ChangeTag::Insert {
            continue;
        }
        let Some(line_number) = change.new_index() else {
            continue;
        };
        if out.len() >= MAX_SCAN_LINES_PER_FILE {
            break;
        }
        out.push((
            u32::try_from(line_number + 1).unwrap_or(u32::MAX),
            change.value().to_owned(),
        ));
    }
    out
}

/// Run the deterministic security and context rules over the added lines of one changed file.
#[must_use]
pub fn scan_file(path: &str, base: &Tree, head: &Tree) -> Vec<PrFinding> {
    let Some(head_file) = head.get(path) else {
        return Vec::new();
    };
    if head_file.symlink || crate::workspace::is_binary(&head_file.data) {
        return Vec::new();
    }
    let Ok(new_text) = std::str::from_utf8(&head_file.data) else {
        return Vec::new();
    };
    let old_text = base
        .get(path)
        .filter(|file| !file.symlink)
        .and_then(|file| std::str::from_utf8(&file.data).ok())
        .unwrap_or("");
    let lines = added_lines(old_text, new_text);
    let test_file = is_test_path(path);
    let mut findings = Vec::new();
    for (line_no, raw) in lines {
        let line = raw.trim_end_matches(['\r', '\n']);
        for (rule, regex) in RULES.iter() {
            if findings.len() >= MAX_FINDINGS {
                break;
            }
            if rule.id == "unwrap_or_panic" && test_file {
                continue;
            }
            if rule.id == "hardcoded_secret" && line.contains("env::var") {
                continue;
            }
            if regex.is_match(line) {
                findings.push(PrFinding {
                    rule: rule.id.to_owned(),
                    category: rule.category.to_owned(),
                    severity: rule.severity.to_owned(),
                    file: path.to_owned(),
                    line: Some(line_no),
                    message: rule.message.to_owned(),
                    evidence: Some(clip(line, MAX_EVIDENCE_BYTES)),
                });
            }
        }
    }
    findings
}

fn context_findings(files: &ChangedFiles) -> Vec<PrFinding> {
    let mut findings = Vec::new();
    let changed_tests: Vec<&String> = files
        .added
        .iter()
        .chain(files.modified.iter())
        .chain(files.removed.iter())
        .filter(|path| is_test_path(path))
        .collect();
    let source_changed: Vec<&String> = files
        .added
        .iter()
        .chain(files.modified.iter())
        .chain(files.removed.iter())
        .filter(|path| !is_test_path(path))
        .collect();

    for path in files.added.iter().chain(files.modified.iter()) {
        let lower = path.to_ascii_lowercase();
        if lower.starts_with("migrations/")
            || std::path::Path::new(&lower)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("sql"))
        {
            findings.push(PrFinding {
                rule: "migration_changed".to_owned(),
                category: "context".to_owned(),
                severity: "info".to_owned(),
                file: path.clone(),
                line: None,
                message:
                    "migration or SQL changed; verify forward-only migration and Postgres tests"
                        .to_owned(),
                evidence: None,
            });
        }
        let file_name = path.rsplit('/').next().unwrap_or(path);
        if matches!(
            file_name,
            "Cargo.toml"
                | "Cargo.lock"
                | "package.json"
                | "package-lock.json"
                | "pyproject.toml"
                | "requirements.txt"
                | "uv.lock"
                | "go.mod"
                | "go.sum"
        ) {
            findings.push(PrFinding {
                rule: "dependency_manifest_changed".to_owned(),
                category: "context".to_owned(),
                severity: "info".to_owned(),
                file: path.clone(),
                line: None,
                message: "dependency manifest changed; verify lockfile and build reproducibility"
                    .to_owned(),
                evidence: None,
            });
        }
    }

    if !source_changed.is_empty() && changed_tests.is_empty() {
        let mut listed = 0usize;
        for path in &source_changed {
            if listed >= 20 || findings.len() >= MAX_FINDINGS {
                break;
            }
            let name = path.rsplit('/').next().unwrap_or(path);
            if symbols::supports_path(path)
                || std::path::Path::new(path)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("sql"))
            {
                findings.push(PrFinding {
                    rule: "test_gap".to_owned(),
                    category: "context".to_owned(),
                    severity: "low".to_owned(),
                    file: (*path).clone(),
                    line: None,
                    message: format!(
                        "source file {name} changed with no test path in the same change set"
                    ),
                    evidence: None,
                });
                listed += 1;
            }
        }
    }
    findings
}

fn score(findings: &[PrFinding]) -> ValidationScore {
    const PENALTY: &[(&str, u32)] = &[
        ("critical", 50),
        ("high", 25),
        ("medium", 10),
        ("low", 4),
        ("info", 0),
    ];
    let mut by_severity: BTreeMap<&str, usize> = BTreeMap::new();
    for finding in findings {
        *by_severity.entry(finding.severity.as_str()).or_default() += 1;
    }
    let mut breakdown = Vec::new();
    let mut penalty_total: u32 = 0;
    let mut has_high_or_critical = false;
    let mut has_medium = false;
    for (severity, penalty) in PENALTY {
        let count = by_severity.get(severity).copied().unwrap_or(0);
        if count == 0 {
            continue;
        }
        let total = u32::try_from(count)
            .unwrap_or(u32::MAX)
            .saturating_mul(*penalty);
        penalty_total = penalty_total.saturating_add(total);
        if *severity == "critical" || *severity == "high" {
            has_high_or_critical = true;
        }
        if *severity == "medium" {
            has_medium = true;
        }
        breakdown.push(ScorePenalty {
            rule: (*severity).to_owned(),
            count,
            penalty: total,
        });
    }
    let value = 100u32.saturating_sub(penalty_total);
    let risk_level = if findings.is_empty() {
        "clean"
    } else if value < 40 || by_severity.contains_key("critical") {
        "critical"
    } else if value < 70 || has_high_or_critical {
        "high"
    } else if value < 90 || has_medium {
        "medium"
    } else {
        "low"
    };
    ValidationScore {
        value,
        risk_level: risk_level.to_owned(),
        breakdown,
    }
}

fn test_recommendations(
    head: &Tree,
    files: &ChangedFiles,
    impact: Option<&ImpactReport>,
    coverage_matches: &[(String, String)],
) -> Vec<TestRecommendation> {
    let mut out: Vec<TestRecommendation> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for (test, symbol) in coverage_matches {
        if out.len() >= MAX_TEST_RECOMMENDATIONS {
            break;
        }
        if seen.insert(test.clone()) {
            out.push(TestRecommendation {
                path: Some(test.clone()),
                reason: format!("test file references changed symbol {symbol}"),
            });
        }
    }
    if let Some(impact) = impact {
        for test in &impact.affected.tests {
            if out.len() >= MAX_TEST_RECOMMENDATIONS {
                break;
            }
            if seen.insert(test.clone()) {
                out.push(TestRecommendation {
                    path: Some(test.clone()),
                    reason: "affected test identified by the code graph impact closure".to_owned(),
                });
            }
        }
    }
    let test_paths: Vec<&String> = head.keys().filter(|path| is_test_path(path)).collect();
    for path in files.added.iter().chain(files.modified.iter()) {
        if out.len() >= MAX_TEST_RECOMMENDATIONS {
            break;
        }
        if is_test_path(path) {
            if seen.insert(path.clone()) {
                out.push(TestRecommendation {
                    path: Some(path.clone()),
                    reason: "test file changed in this diff".to_owned(),
                });
            }
            continue;
        }
        let stem = path
            .rsplit('/')
            .next()
            .and_then(|name| name.split('.').next())
            .unwrap_or(path);
        if stem.len() < 3 {
            continue;
        }
        for test in &test_paths {
            if out.len() >= MAX_TEST_RECOMMENDATIONS {
                break;
            }
            if test.contains(stem) && seen.insert((*test).clone()) {
                out.push(TestRecommendation {
                    path: Some((*test).clone()),
                    reason: format!("test path names changed file stem {stem}"),
                });
            }
        }
    }
    if out.is_empty()
        && (!files.added.is_empty() || !files.modified.is_empty() || !files.removed.is_empty())
    {
        out.push(TestRecommendation {
            path: None,
            reason: "run the repository test suite for the changed language/profile".to_owned(),
        });
    }
    out
}

static SELECT_STAR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bselect\s+\*\s+from\b").expect("select star regex"));
static SYNC_HTTP_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\brequests\.(?:get|post|put|delete)\s*\(").expect("http regex"));
static DB_QUERY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\.(?:query|execute|fetch|fetch_one|fetch_all|find|find_one)\s*\(|session\.execute\s*\(",
    )
    .expect("db query regex")
});
static REGEX_IN_LOOP_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:re\.(?:search|match|findall|sub)|Regex::new)\s*\(").expect("regex loop regex")
});
static LOOP_LINE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*(?:for\b|while\b|loop\b)").expect("loop regex"));
static ERROR_HANDLING_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:try|catch|except|finally|raise|throw)\b|\.map_err\s*\(|return\s+Err\s*\(|return\s+None\b",
    )
    .expect("error handling regex")
});
static DOC_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[A-Za-z0-9_./-]+\.(?:rs|py|ts|tsx|js|jsx|go|java|cs|sql|json|toml|yaml|yml|md)")
        .expect("doc path regex")
});

const SECURITY_CONTROL_TOKENS: &[&str] = &[
    "authenticate",
    "authorize",
    "require_auth",
    "is_admin",
    "check_permission",
    "permission",
    "csrf",
    "rate_limit",
    "sanitize",
    "escape_html",
    "validate_",
    "verify_",
    "encrypt",
    "decrypt",
    "allowlist",
    "access_control",
];

const OPERATOR_INVERSIONS: &[(&str, &str, &str)] = &[
    ("&&", "||", "boolean AND changed to OR"),
    ("||", "&&", "boolean OR changed to AND"),
    (" and ", " or ", "boolean and changed to or"),
    (" or ", " and ", "boolean or changed to and"),
    ("==", "!=", "equality changed to inequality"),
    ("!=", "==", "inequality changed to equality"),
    (
        "<=",
        ">=",
        "less-than-or-equal changed to greater-than-or-equal",
    ),
    (
        ">=",
        "<=",
        "greater-than-or-equal changed to less-than-or-equal",
    ),
    ("<", ">", "less-than changed to greater-than"),
    (">", "<", "greater-than changed to less-than"),
    ("true", "false", "true changed to false"),
    ("false", "true", "false changed to true"),
    ("True", "False", "True changed to False"),
    ("False", "True", "False changed to True"),
];

fn normalize_ws(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn normalize_signature(signature: &str) -> String {
    let trimmed = signature.trim();
    let head = trimmed.split('{').next().unwrap_or(trimmed).trim();
    let head = head.trim_end_matches(':').trim();
    normalize_ws(head)
}

fn is_public_symbol(path: &str, symbol: &symbols::Symbol) -> bool {
    if matches!(symbol.kind.as_str(), "impl" | "module" | "namespace")
        || symbol.name.starts_with('<')
    {
        return false;
    }
    let ext = path
        .rsplit_once('.')
        .map_or(String::new(), |(_, ext)| ext.to_ascii_lowercase());
    match ext.as_str() {
        "rs" => symbol
            .signature
            .split_whitespace()
            .any(|token| token == "pub"),
        "py" => {
            !symbol.name.starts_with('_')
                && symbol
                    .parent
                    .as_deref()
                    .is_none_or(|parent| !parent.starts_with('_'))
        }
        "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" | "mts" | "cts" => {
            symbol.signature.contains("export ")
        }
        "go" => symbol.name.chars().next().is_some_and(char::is_uppercase),
        "java" | "cs" => {
            symbol.signature.contains("public") || symbol.signature.contains("protected")
        }
        _ => false,
    }
}

fn outline_of(path: &str, tree: &Tree) -> Vec<symbols::Symbol> {
    if !symbols::supports_path(path) {
        return Vec::new();
    }
    let Some(file) = tree.get(path) else {
        return Vec::new();
    };
    if file.symlink {
        return Vec::new();
    }
    let Ok(text) = std::str::from_utf8(&file.data) else {
        return Vec::new();
    };
    let mut outline = symbols::Outline::default();
    symbols::parse_file(path, text, &mut outline);
    outline.symbols
}

fn symbol_key(symbol: &symbols::Symbol) -> (String, String, String) {
    (
        symbol.parent.clone().unwrap_or_default(),
        symbol.kind.clone(),
        symbol.name.clone(),
    )
}

#[allow(clippy::too_many_lines)] // reason: one public-symbol comparison pass over changed files.
fn ast_diff(
    base: &Tree,
    head: &Tree,
    files: &ChangedFiles,
) -> (Vec<SymbolChange>, Vec<BreakingChange>, bool, bool) {
    let relevant: BTreeSet<&str> = files
        .added
        .iter()
        .chain(files.modified.iter())
        .chain(files.removed.iter())
        .map(String::as_str)
        .collect();
    let mut changes: Vec<SymbolChange> = Vec::new();
    let mut breaking: Vec<BreakingChange> = Vec::new();
    let mut public_api_changed = false;
    for path in relevant {
        let base_symbols = outline_of(path, base);
        let head_symbols = outline_of(path, head);
        let base_map: BTreeMap<(String, String, String), &symbols::Symbol> = base_symbols
            .iter()
            .map(|symbol| (symbol_key(symbol), symbol))
            .collect();
        let head_map: BTreeMap<(String, String, String), &symbols::Symbol> = head_symbols
            .iter()
            .map(|symbol| (symbol_key(symbol), symbol))
            .collect();
        for (key, head_symbol) in &head_map {
            let head_signature = normalize_signature(&head_symbol.signature);
            match base_map.get(key) {
                None => {
                    let public = is_public_symbol(path, head_symbol);
                    if public {
                        public_api_changed = true;
                    }
                    changes.push(SymbolChange {
                        file: path.to_owned(),
                        symbol: head_symbol.name.clone(),
                        kind: head_symbol.kind.clone(),
                        change: "added".to_owned(),
                        public,
                        before: None,
                        after: Some(head_signature),
                        line: Some(head_symbol.start_line),
                        breaking: false,
                    });
                }
                Some(base_symbol) => {
                    let base_public = is_public_symbol(path, base_symbol);
                    let head_public = is_public_symbol(path, head_symbol);
                    let base_signature = normalize_signature(&base_symbol.signature);
                    let public = base_public || head_public;
                    let symbol = head_symbol.name.clone();
                    let kind = head_symbol.kind.clone();
                    if base_public && !head_public {
                        public_api_changed = true;
                        let message = format!(
                            "public symbol {symbol} ({kind}) in {path} is no longer public"
                        );
                        changes.push(SymbolChange {
                            file: path.to_owned(),
                            symbol: symbol.clone(),
                            kind: kind.clone(),
                            change: "visibility_changed".to_owned(),
                            public,
                            before: Some(base_signature.clone()),
                            after: Some(head_signature.clone()),
                            line: Some(head_symbol.start_line),
                            breaking: true,
                        });
                        breaking.push(BreakingChange {
                            file: path.to_owned(),
                            symbol,
                            kind: "visibility_reduced".to_owned(),
                            severity: "high".to_owned(),
                            line: Some(head_symbol.start_line),
                            before: Some(base_signature),
                            after: Some(head_signature),
                            message,
                        });
                    } else if base_signature != head_signature {
                        let is_breaking = public;
                        if public {
                            public_api_changed = true;
                        }
                        changes.push(SymbolChange {
                            file: path.to_owned(),
                            symbol: symbol.clone(),
                            kind: kind.clone(),
                            change: "signature_changed".to_owned(),
                            public,
                            before: Some(base_signature.clone()),
                            after: Some(head_signature.clone()),
                            line: Some(head_symbol.start_line),
                            breaking: is_breaking,
                        });
                        if is_breaking {
                            breaking.push(BreakingChange {
                                file: path.to_owned(),
                                symbol: symbol.clone(),
                                kind: "signature_changed".to_owned(),
                                severity: if base_public { "high" } else { "medium" }.to_owned(),
                                line: Some(head_symbol.start_line),
                                before: Some(base_signature),
                                after: Some(head_signature),
                                message: format!(
                                    "public symbol {symbol} ({kind}) signature changed in {path}"
                                ),
                            });
                        }
                    } else if !base_public && head_public {
                        public_api_changed = true;
                        changes.push(SymbolChange {
                            file: path.to_owned(),
                            symbol,
                            kind,
                            change: "visibility_changed".to_owned(),
                            public,
                            before: Some(base_signature),
                            after: Some(head_signature),
                            line: Some(head_symbol.start_line),
                            breaking: false,
                        });
                    }
                }
            }
        }
        for (key, base_symbol) in &base_map {
            if head_map.contains_key(key) {
                continue;
            }
            let public = is_public_symbol(path, base_symbol);
            if public {
                public_api_changed = true;
            }
            let base_signature = normalize_signature(&base_symbol.signature);
            let symbol = base_symbol.name.clone();
            let kind = base_symbol.kind.clone();
            changes.push(SymbolChange {
                file: path.to_owned(),
                symbol: symbol.clone(),
                kind: kind.clone(),
                change: "removed".to_owned(),
                public,
                before: Some(base_signature.clone()),
                after: None,
                line: None,
                breaking: public,
            });
            if public {
                breaking.push(BreakingChange {
                    file: path.to_owned(),
                    symbol: symbol.clone(),
                    kind: "removed_symbol".to_owned(),
                    severity: "high".to_owned(),
                    line: None,
                    before: Some(base_signature),
                    after: None,
                    message: format!("public symbol {symbol} ({kind}) was removed from {path}"),
                });
            }
        }
    }
    changes.sort_by(|left, right| {
        (
            left.file.as_str(),
            left.symbol.as_str(),
            left.kind.as_str(),
            left.change.as_str(),
        )
            .cmp(&(
                right.file.as_str(),
                right.symbol.as_str(),
                right.kind.as_str(),
                right.change.as_str(),
            ))
    });
    changes.dedup();
    breaking.sort_by(|left, right| {
        (left.file.as_str(), left.symbol.as_str(), left.kind.as_str()).cmp(&(
            right.file.as_str(),
            right.symbol.as_str(),
            right.kind.as_str(),
        ))
    });
    breaking.dedup();
    let mut truncated = false;
    if changes.len() > MAX_SYMBOL_CHANGES {
        changes.truncate(MAX_SYMBOL_CHANGES);
        truncated = true;
    }
    if breaking.len() > MAX_BREAKING_CHANGES {
        breaking.truncate(MAX_BREAKING_CHANGES);
        truncated = true;
    }
    (changes, breaking, public_api_changed, truncated)
}

fn breaking_findings(changes: &[BreakingChange]) -> Vec<PrFinding> {
    changes
        .iter()
        .map(|change| {
            let rule = match change.kind.as_str() {
                "removed_symbol" => "removed_public_symbol",
                "signature_changed" => "public_signature_changed",
                "visibility_reduced" => "public_visibility_reduced",
                _ => "public_api_changed",
            };
            let evidence = format!(
                "{} -> {}",
                change.before.as_deref().unwrap_or("(absent)"),
                change.after.as_deref().unwrap_or("(absent)")
            );
            PrFinding {
                rule: rule.to_owned(),
                category: "compatibility".to_owned(),
                severity: change.severity.clone(),
                file: change.file.clone(),
                line: change.line,
                message: change.message.clone(),
                evidence: Some(clip(&evidence, MAX_EVIDENCE_BYTES)),
            }
        })
        .collect()
}

struct ChangeBlock {
    removed: Vec<(u32, String)>,
    added: Vec<(u32, String)>,
}

fn change_blocks(old: &str, new: &str) -> Vec<ChangeBlock> {
    let mut blocks = Vec::new();
    let mut removed: Vec<(u32, String)> = Vec::new();
    let mut added: Vec<(u32, String)> = Vec::new();
    let diff = TextDiff::from_lines(old, new);
    for change in diff.iter_all_changes() {
        let text = change.value().trim_end_matches(['\r', '\n']).to_owned();
        match change.tag() {
            ChangeTag::Delete => {
                let line = change
                    .old_index()
                    .map_or(0, |index| u32::try_from(index + 1).unwrap_or(u32::MAX));
                removed.push((line, text));
            }
            ChangeTag::Insert => {
                let line = change
                    .new_index()
                    .map_or(0, |index| u32::try_from(index + 1).unwrap_or(u32::MAX));
                added.push((line, text));
            }
            ChangeTag::Equal => {
                if !removed.is_empty() || !added.is_empty() {
                    blocks.push(bounded_block(
                        std::mem::take(&mut removed),
                        std::mem::take(&mut added),
                    ));
                    if blocks.len() >= MAX_LOGIC_BLOCKS {
                        return blocks;
                    }
                }
            }
        }
    }
    if !removed.is_empty() || !added.is_empty() {
        blocks.push(bounded_block(removed, added));
    }
    blocks
}

fn bounded_block(mut removed: Vec<(u32, String)>, mut added: Vec<(u32, String)>) -> ChangeBlock {
    removed.truncate(MAX_BLOCK_LINES);
    added.truncate(MAX_BLOCK_LINES);
    ChangeBlock { removed, added }
}

fn replace_operator(text: &str, from: &str, to: &str) -> Option<String> {
    let check_left = from
        .chars()
        .next()
        .is_some_and(|ch| ch.is_alphanumeric() || ch == '_');
    let check_right = from
        .chars()
        .last()
        .is_some_and(|ch| ch.is_alphanumeric() || ch == '_');
    let mut search = 0usize;
    while let Some(relative) = text[search..].find(from) {
        let start = search + relative;
        let end = start + from.len();
        let left_ok = !check_left
            || text[..start]
                .chars()
                .last()
                .is_none_or(|ch| !(ch.is_alphanumeric() || ch == '_'));
        let right_ok = !check_right
            || text[end..]
                .chars()
                .next()
                .is_none_or(|ch| !(ch.is_alphanumeric() || ch == '_'));
        if left_ok && right_ok {
            let mut replaced = String::with_capacity(text.len() + to.len());
            replaced.push_str(&text[..start]);
            replaced.push_str(to);
            replaced.push_str(&text[end..]);
            return Some(replaced);
        }
        search = end.max(search + 1);
        if search >= text.len() {
            break;
        }
    }
    None
}

fn operator_inversion(old: &str, new: &str) -> Option<&'static str> {
    let old_norm = normalize_ws(old);
    let new_norm = normalize_ws(new);
    if old_norm == new_norm {
        return None;
    }
    for (from, to, description) in OPERATOR_INVERSIONS {
        if let Some(replaced) = replace_operator(&old_norm, from, to)
            && normalize_ws(&replaced) == new_norm
        {
            return Some(*description);
        }
    }
    None
}

fn negation_change(old: &str, new: &str) -> Option<&'static str> {
    let old_norm = normalize_ws(old);
    let new_norm = normalize_ws(new);
    if old_norm == new_norm {
        return None;
    }
    if old_norm.contains(" not ") {
        let stripped = normalize_ws(&old_norm.replacen(" not ", " ", 1));
        if stripped == new_norm {
            return Some("negation operator removed");
        }
    }
    if new_norm.contains(" not ") {
        let stripped = normalize_ws(&new_norm.replacen(" not ", " ", 1));
        if stripped == old_norm {
            return Some("negation operator added");
        }
    }
    if !old_norm.contains("!=") && !new_norm.contains("!=") {
        let old_bangs = old_norm.matches('!').count();
        let new_bangs = new_norm.matches('!').count();
        if old_bangs != new_bangs
            && normalize_ws(&old_norm.replace('!', "")) == normalize_ws(&new_norm.replace('!', ""))
        {
            return Some(if old_bangs > new_bangs {
                "negation operator removed"
            } else {
                "negation operator added"
            });
        }
    }
    None
}

#[allow(clippy::too_many_lines)] // reason: one diff-block pass for logic, security and error checks.
fn logic_safety_findings(
    path: &str,
    base_text: &str,
    head_text: &str,
    test_file: bool,
) -> Vec<PrFinding> {
    if test_file {
        return Vec::new();
    }
    let mut findings = Vec::new();
    for block in change_blocks(base_text, head_text) {
        if findings.len() >= MAX_FINDINGS {
            break;
        }
        let old_joined = block
            .removed
            .iter()
            .map(|(_, text)| text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let new_joined = block
            .added
            .iter()
            .map(|(_, text)| text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let old_lower = old_joined.to_ascii_lowercase();
        let new_lower = new_joined.to_ascii_lowercase();
        let line_hint = block.added.first().map(|(line, _)| *line);
        for token in SECURITY_CONTROL_TOKENS {
            if findings.len() >= MAX_FINDINGS {
                break;
            }
            if old_lower.contains(*token) && !new_lower.contains(*token) {
                let evidence_line = block
                    .removed
                    .iter()
                    .find(|(_, text)| text.to_ascii_lowercase().contains(*token))
                    .map_or_else(|| token.to_string(), |(_, text)| text.clone());
                findings.push(PrFinding {
                    rule: "security_control_removed".to_owned(),
                    category: "security".to_owned(),
                    severity: "high".to_owned(),
                    file: path.to_owned(),
                    line: line_hint,
                    message: format!(
                        "security control '{token}' present before the change is absent after it"
                    ),
                    evidence: Some(clip(&evidence_line, MAX_EVIDENCE_BYTES)),
                });
            }
        }
        let old_errors = ERROR_HANDLING_RE.find_iter(&old_joined).count();
        let new_errors = ERROR_HANDLING_RE.find_iter(&new_joined).count();
        if findings.len() >= MAX_FINDINGS {
            break;
        }
        if old_errors > new_errors {
            let evidence_line = block
                .removed
                .iter()
                .find(|(_, text)| ERROR_HANDLING_RE.is_match(text.as_str()))
                .map_or_else(
                    || format!("{old_errors} error-handling constructs -> {new_errors}"),
                    |(_, text)| text.clone(),
                );
            findings.push(PrFinding {
                rule: "error_handling_removed".to_owned(),
                category: "logic".to_owned(),
                severity: "medium".to_owned(),
                file: path.to_owned(),
                line: line_hint,
                message: format!(
                    "error handling was removed or reduced ({old_errors} -> {new_errors} constructs)"
                ),
                evidence: Some(clip(&evidence_line, MAX_EVIDENCE_BYTES)),
            });
        }
        if block.removed.len() <= 200 && block.added.len() <= 200 {
            'pairs: for (new_line_no, new_line) in &block.added {
                if findings.len() >= MAX_FINDINGS {
                    break 'pairs;
                }
                for (_, old_line) in &block.removed {
                    let old_trim = old_line.trim();
                    let new_trim = new_line.trim();
                    if old_trim == new_trim {
                        continue;
                    }
                    if let Some(description) = operator_inversion(old_trim, new_trim) {
                        findings.push(PrFinding {
                            rule: "logic_operator_inversion".to_owned(),
                            category: "logic".to_owned(),
                            severity: "medium".to_owned(),
                            file: path.to_owned(),
                            line: Some(*new_line_no),
                            message: format!("{description} in a modified line"),
                            evidence: Some(clip(
                                &format!("{old_trim} -> {new_trim}"),
                                MAX_EVIDENCE_BYTES,
                            )),
                        });
                        break;
                    }
                    if let Some(description) = negation_change(old_trim, new_trim) {
                        findings.push(PrFinding {
                            rule: "logic_condition_negation".to_owned(),
                            category: "logic".to_owned(),
                            severity: "medium".to_owned(),
                            file: path.to_owned(),
                            line: Some(*new_line_no),
                            message: format!("{description} in a modified condition"),
                            evidence: Some(clip(
                                &format!("{old_trim} -> {new_trim}"),
                                MAX_EVIDENCE_BYTES,
                            )),
                        });
                        break;
                    }
                }
            }
        }
    }
    findings
}

fn indent_width(line: &str) -> usize {
    line.chars()
        .take_while(|ch| ch.is_whitespace())
        .map(|ch| if ch == '\t' { 4 } else { 1 })
        .sum()
}

fn enclosing_loop_count(head_text: &str, line_no: u32) -> usize {
    let lines: Vec<&str> = head_text.lines().collect();
    let index = usize::try_from(line_no.saturating_sub(1)).unwrap_or(usize::MAX);
    if index >= lines.len() {
        return 0;
    }
    let mut indent_limit = indent_width(lines[index]);
    let mut count = 0usize;
    for line in lines[..index].iter().rev() {
        if line.trim().is_empty() {
            continue;
        }
        let indent = indent_width(line);
        if indent < indent_limit {
            if LOOP_LINE_RE.is_match(line) {
                count += 1;
            }
            indent_limit = indent;
        }
    }
    count
}

fn performance_findings(path: &str, lines: &[(u32, String)], head_text: &str) -> Vec<PrFinding> {
    let mut findings = Vec::new();
    for (line_no, raw) in lines {
        if findings.len() >= MAX_FINDINGS {
            break;
        }
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let mut push = |rule: &str, severity: &str, message: String| {
            findings.push(PrFinding {
                rule: rule.to_owned(),
                category: "performance".to_owned(),
                severity: severity.to_owned(),
                file: path.to_owned(),
                line: Some(*line_no),
                message,
                evidence: Some(clip(line, MAX_EVIDENCE_BYTES)),
            });
        };
        if SELECT_STAR_RE.is_match(line) {
            push(
                "performance_select_star",
                "medium",
                "SELECT * query fetches unnecessary columns".to_owned(),
            );
        }
        if SYNC_HTTP_RE.is_match(line) {
            push(
                "performance_sync_http",
                "medium",
                "synchronous HTTP request inside application code can block".to_owned(),
            );
        }
        let enclosing_loops = enclosing_loop_count(head_text, *line_no);
        if LOOP_LINE_RE.is_match(line) {
            let total = enclosing_loops + 1;
            if total >= 3 {
                push(
                    "performance_nested_loops",
                    "high",
                    format!("loop nesting depth {total} causes cubic complexity"),
                );
            } else if total == 2 {
                push(
                    "performance_nested_loops",
                    "medium",
                    "nested loop causes quadratic complexity".to_owned(),
                );
            }
        }
        if enclosing_loops > 0 && DB_QUERY_RE.is_match(line) {
            push(
                "performance_db_query_in_loop",
                "high",
                format!(
                    "database query inside {enclosing_loops} enclosing loop(s) causes an N+1 pattern"
                ),
            );
        }
        if enclosing_loops > 0 && REGEX_IN_LOOP_RE.is_match(line) {
            push(
                "performance_regex_in_loop",
                "medium",
                "regular expression compiled or evaluated inside a loop".to_owned(),
            );
        }
    }
    findings
}

fn parameter_count(signature: &str) -> Option<usize> {
    let open = signature.find('(')?;
    let mut depth = 0usize;
    let mut angle = 0usize;
    let mut params = 0usize;
    let mut current_nonempty = false;
    for ch in signature[open..].chars() {
        match ch {
            '(' => {
                depth += 1;
            }
            ')' => {
                if depth == 1 {
                    if current_nonempty {
                        params += 1;
                    }
                    return Some(params);
                }
                depth = depth.saturating_sub(1);
            }
            ',' if depth == 1 && angle == 0 => {
                if current_nonempty {
                    params += 1;
                    current_nonempty = false;
                }
            }
            '<' if depth >= 1 => {
                angle += 1;
                current_nonempty = true;
            }
            '>' if depth >= 1 => {
                angle = angle.saturating_sub(1);
                current_nonempty = true;
            }
            other if depth == 1 && !other.is_whitespace() => {
                current_nonempty = true;
            }
            _ => {}
        }
    }
    None
}

#[allow(clippy::too_many_lines)] // reason: complexity, length and parameter checks over one outline.
fn maintainability_findings(
    path: &str,
    head_text: &str,
    changed_lines: &BTreeSet<u32>,
    file_added: bool,
) -> Vec<PrFinding> {
    let mut findings = Vec::new();
    let touches_changed =
        |start: u32, end: u32| file_added || changed_lines.range(start..=end).next().is_some();
    for metric in symbols::function_metrics(path, head_text, 500) {
        if findings.len() >= MAX_FINDINGS {
            break;
        }
        if !touches_changed(metric.start_line, metric.end_line) {
            continue;
        }
        if metric.complexity >= COMPLEXITY_MEDIUM {
            let (severity, threshold) = if metric.complexity >= COMPLEXITY_HIGH {
                ("high", COMPLEXITY_HIGH)
            } else {
                ("medium", COMPLEXITY_MEDIUM)
            };
            findings.push(PrFinding {
                rule: "maintainability_high_complexity".to_owned(),
                category: "maintainability".to_owned(),
                severity: severity.to_owned(),
                file: path.to_owned(),
                line: Some(metric.start_line),
                message: format!(
                    "function {} has cyclomatic complexity {} (threshold {threshold})",
                    metric.name, metric.complexity
                ),
                evidence: Some(clip(&metric.name, MAX_EVIDENCE_BYTES)),
            });
        }
        if metric.lines >= FUNCTION_LINES_MEDIUM {
            let (severity, threshold) = if metric.lines >= FUNCTION_LINES_HIGH {
                ("medium", FUNCTION_LINES_HIGH)
            } else {
                ("low", FUNCTION_LINES_MEDIUM)
            };
            findings.push(PrFinding {
                rule: "maintainability_long_function".to_owned(),
                category: "maintainability".to_owned(),
                severity: severity.to_owned(),
                file: path.to_owned(),
                line: Some(metric.start_line),
                message: format!(
                    "function {} is {} lines long (threshold {threshold})",
                    metric.name, metric.lines
                ),
                evidence: Some(clip(&metric.name, MAX_EVIDENCE_BYTES)),
            });
        }
    }
    let mut outline = symbols::Outline::default();
    symbols::parse_file(path, head_text, &mut outline);
    for symbol in &outline.symbols {
        if findings.len() >= MAX_FINDINGS {
            break;
        }
        if !matches!(symbol.kind.as_str(), "function" | "method") {
            continue;
        }
        if !touches_changed(symbol.start_line, symbol.end_line) {
            continue;
        }
        if let Some(count) = parameter_count(&symbol.signature)
            && count > PARAMETERS_LOW
        {
            findings.push(PrFinding {
                rule: "maintainability_long_parameter_list".to_owned(),
                category: "maintainability".to_owned(),
                severity: "low".to_owned(),
                file: path.to_owned(),
                line: Some(symbol.start_line),
                message: format!(
                    "function {} has {count} parameters (threshold {PARAMETERS_LOW})",
                    symbol.name
                ),
                evidence: Some(clip(&symbol.signature, MAX_EVIDENCE_BYTES)),
            });
        }
    }
    findings
}

fn analyzer_findings(path: &str, base: &Tree, head: &Tree) -> Vec<PrFinding> {
    let Some(head_file) = head.get(path) else {
        return Vec::new();
    };
    if head_file.symlink || crate::workspace::is_binary(&head_file.data) {
        return Vec::new();
    }
    let Ok(new_text) = std::str::from_utf8(&head_file.data) else {
        return Vec::new();
    };
    let old_text = base
        .get(path)
        .filter(|file| !file.symlink)
        .and_then(|file| std::str::from_utf8(&file.data).ok())
        .unwrap_or("");
    let test_file = is_test_path(path);
    let added = added_lines(old_text, new_text);
    let mut findings = logic_safety_findings(path, old_text, new_text, test_file);
    if !test_file {
        findings.extend(performance_findings(path, &added, new_text));
        let changed_lines: BTreeSet<u32> = added.iter().map(|(line, _)| *line).collect();
        findings.extend(maintainability_findings(
            path,
            new_text,
            &changed_lines,
            base.get(path).is_none(),
        ));
    }
    findings
}

fn is_doc_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let ext = lower.rsplit_once('.').map_or("", |(_, ext)| ext);
    matches!(ext, "md" | "mdx" | "rst" | "txt" | "adoc")
        || (lower.starts_with("docs/") && matches!(ext, "html"))
}

fn documentation_checks(
    head: &Tree,
    files: &ChangedFiles,
    paths: &[String],
    symbol_changes: &[SymbolChange],
) -> (DocumentationSyncSummary, Vec<PrFinding>) {
    let docs_changed: Vec<String> = paths
        .iter()
        .filter(|path| is_doc_path(path))
        .cloned()
        .collect();
    let docs_present_in_repo = head.keys().any(|path| is_doc_path(path));
    let public_api_changed = symbol_changes.iter().any(|change| {
        change.public
            && matches!(
                change.change.as_str(),
                "added" | "removed" | "signature_changed" | "visibility_changed"
            )
    });
    let mut stale = Vec::new();
    let mut findings = Vec::new();
    for path in files.added.iter().chain(files.modified.iter()) {
        if !is_doc_path(path) {
            continue;
        }
        let Some(file) = head.get(path) else {
            continue;
        };
        if file.symlink || file.data.len() > MAX_DOC_BYTES {
            continue;
        }
        let Ok(text) = std::str::from_utf8(&file.data) else {
            continue;
        };
        let mut refs_on_file = 0usize;
        for (index, line) in text.lines().enumerate() {
            if refs_on_file >= 50 || findings.len() >= MAX_FINDINGS {
                break;
            }
            let line_no = u32::try_from(index + 1).unwrap_or(u32::MAX);
            for found in DOC_PATH_RE.find_iter(line) {
                if refs_on_file >= 50 || findings.len() >= MAX_FINDINGS {
                    break;
                }
                let raw_ref = found.as_str();
                let prefix = &line[..found.start()];
                if prefix.contains("://")
                    || prefix.trim_end().ends_with("www.")
                    || raw_ref.starts_with('/')
                    || raw_ref.starts_with("../")
                {
                    continue;
                }
                let reference = raw_ref.trim_start_matches("./");
                if !reference.contains('/') {
                    continue;
                }
                if head.contains_key(reference) {
                    continue;
                }
                refs_on_file += 1;
                stale.push(StaleDocReference {
                    path: (*path).clone(),
                    line: Some(line_no),
                    reference: reference.to_owned(),
                });
                findings.push(PrFinding {
                    rule: "documentation_stale_reference".to_owned(),
                    category: "context".to_owned(),
                    severity: "low".to_owned(),
                    file: (*path).clone(),
                    line: Some(line_no),
                    message: format!(
                        "documentation references {reference}, which is not a file in the head tree"
                    ),
                    evidence: Some(clip(reference, MAX_EVIDENCE_BYTES)),
                });
            }
        }
    }
    if docs_present_in_repo && public_api_changed && docs_changed.is_empty() {
        let file = symbol_changes
            .iter()
            .find(|change| change.public && change.breaking)
            .or_else(|| symbol_changes.iter().find(|change| change.public))
            .map_or_else(String::new, |change| change.file.clone());
        findings.push(PrFinding {
            rule: "documentation_drift".to_owned(),
            category: "context".to_owned(),
            severity: "low".to_owned(),
            file,
            line: None,
            message: "public API changed but no documentation file was updated".to_owned(),
            evidence: None,
        });
    }
    (
        DocumentationSyncSummary {
            docs_changed,
            docs_present_in_repo,
            public_api_changed,
            stale_references: stale,
        },
        findings,
    )
}

fn test_coverage(
    head: &Tree,
    files: &ChangedFiles,
    changed_symbols: &[symbols::Symbol],
) -> (TestCoverageSummary, Vec<(String, String)>) {
    let mut changed_test_files: Vec<String> = files
        .added
        .iter()
        .chain(files.modified.iter())
        .chain(files.removed.iter())
        .filter(|path| is_test_path(path))
        .cloned()
        .collect();
    changed_test_files.sort();
    changed_test_files.dedup();
    let mut changed_source_files: Vec<String> = files
        .added
        .iter()
        .chain(files.modified.iter())
        .chain(files.removed.iter())
        .filter(|path| !is_test_path(path))
        .cloned()
        .collect();
    changed_source_files.sort();
    changed_source_files.dedup();
    let mut test_texts: Vec<(String, &str)> = Vec::new();
    let mut total_bytes = 0usize;
    for path in head.keys().filter(|path| is_test_path(path)) {
        let Some(file) = head.get(path) else {
            continue;
        };
        if file.symlink {
            continue;
        }
        if total_bytes.saturating_add(file.data.len()) > MAX_TEST_CORRELATION_BYTES {
            break;
        }
        let Ok(text) = std::str::from_utf8(&file.data) else {
            continue;
        };
        total_bytes = total_bytes.saturating_add(file.data.len());
        test_texts.push((path.clone(), text));
    }
    let mut with_test: BTreeSet<String> = BTreeSet::new();
    let mut without_test: BTreeSet<String> = BTreeSet::new();
    let mut pairs: Vec<(String, String)> = Vec::new();
    let mut checked = 0usize;
    for symbol in changed_symbols {
        if is_test_path(&symbol.path) {
            continue;
        }
        if symbol.name.len() < 3 || checked >= MAX_SYMBOL_COVERAGE {
            continue;
        }
        checked += 1;
        let matched: Vec<&str> = test_texts
            .iter()
            .filter(|(_, text)| text.contains(symbol.name.as_str()))
            .map(|(path, _)| path.as_str())
            .collect();
        if matched.is_empty() {
            without_test.insert(symbol.name.clone());
        } else {
            with_test.insert(symbol.name.clone());
            for test in matched.into_iter().take(20) {
                if pairs.len() >= MAX_TEST_RECOMMENDATIONS {
                    break;
                }
                pairs.push((test.to_owned(), symbol.name.clone()));
            }
        }
    }
    (
        TestCoverageSummary {
            changed_test_files,
            changed_source_files,
            changed_symbols_checked: checked,
            symbols_with_matching_test: with_test.into_iter().collect(),
            symbols_without_matching_test: without_test.into_iter().collect(),
        },
        pairs,
    )
}

/// Build the complete deterministic validation evidence bundle.
#[must_use]
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn build_bundle(
    workspace_id: &str,
    base_revision: i64,
    head_revision: i64,
    base: &Tree,
    head: &Tree,
) -> Value {
    let files = changed_files(base, head);
    let paths = changed_paths(base, head);
    let symbols_changed = changed_symbols(head, &files);
    let (symbol_changes, breaking_changes, public_api_changed, ast_truncated) =
        ast_diff(base, head, &files);
    let (documentation_summary, documentation_findings) =
        documentation_checks(head, &files, &paths, &symbol_changes);
    let (test_coverage_summary, coverage_matches) = test_coverage(head, &files, &symbols_changed);

    let base_bytes: BTreeMap<String, Vec<u8>> = base
        .iter()
        .map(|(path, file)| (path.clone(), file.data.clone()))
        .collect();
    let head_bytes: BTreeMap<String, Vec<u8>> = head
        .iter()
        .map(|(path, file)| (path.clone(), file.data.clone()))
        .collect();
    let diff: DiffSummary = diff_trees(&base_bytes, &head_bytes, None);

    let impact = match intelligence::impact_document(head, &intelligence::Scope::default(), &paths)
    {
        Ok(report) => ValidationImpact {
            computed: true,
            report: Some(report),
            error: None,
        },
        Err(error) => ValidationImpact {
            computed: false,
            report: None,
            error: Some(error),
        },
    };

    let mut findings = Vec::new();
    for path in &paths {
        if findings.len() >= MAX_FINDINGS {
            break;
        }
        let file_findings = scan_file(path, base, head)
            .into_iter()
            .chain(analyzer_findings(path, base, head));
        for finding in file_findings {
            if findings.len() >= MAX_FINDINGS {
                break;
            }
            findings.push(finding);
        }
    }
    for finding in context_findings(&files)
        .into_iter()
        .chain(breaking_findings(&breaking_changes))
        .chain(documentation_findings)
    {
        if findings.len() >= MAX_FINDINGS {
            break;
        }
        findings.push(finding);
    }
    findings.sort_by(|left, right| {
        (
            left.file.as_str(),
            left.line.unwrap_or(0),
            left.rule.as_str(),
            left.message.as_str(),
        )
            .cmp(&(
                right.file.as_str(),
                right.line.unwrap_or(0),
                right.rule.as_str(),
                right.message.as_str(),
            ))
    });
    findings.dedup_by(|left, right| {
        left.file == right.file && left.line == right.line && left.rule == right.rule
    });

    let score = score(&findings);
    let tests = test_recommendations(head, &files, impact.report.as_ref(), &coverage_matches);
    let breaking_count = breaking_changes.len();
    let ast_diff_doc = json!({
        "files_compared": files.added.len() + files.modified.len() + files.removed.len(),
        "changes_total": symbol_changes.len(),
        "added_symbols": symbol_changes.iter().filter(|change| change.change == "added").count(),
        "removed_symbols": symbol_changes.iter().filter(|change| change.change == "removed").count(),
        "signature_changes": symbol_changes.iter().filter(|change| change.change == "signature_changed").count(),
        "visibility_changes": symbol_changes.iter().filter(|change| change.change == "visibility_changed").count(),
        "breaking_changes_total": breaking_count,
        "changes": symbol_changes,
        "truncated": ast_truncated
    });
    let analyzers_doc = json!({
        "security": {"method": "deterministic_regex_patterns", "semantic": false},
        "compatibility": {"method": "symbol_outline_diff", "public_api_changed": public_api_changed, "breaking_changes": breaking_count},
        "logic_safety": {"method": "diff_block_operator_inversion_security_control_and_error_handling_checks"},
        "performance": {"method": "added_line_loop_and_query_heuristics"},
        "maintainability": {"method": "symbols::function_metrics_and_outline_parameter_count", "complexity_medium": COMPLEXITY_MEDIUM, "complexity_high": COMPLEXITY_HIGH, "function_lines_medium": FUNCTION_LINES_MEDIUM, "function_lines_high": FUNCTION_LINES_HIGH, "parameter_threshold": PARAMETERS_LOW},
        "test_coverage": {"method": "changed_symbol_name_in_test_content"},
        "documentation": {"method": "changed_doc_reference_and_public_api_drift_checks"}
    });

    let mut bundle = json!({
        "schema": PR_VALIDATION_SCHEMA,
        "workspace_id": workspace_id,
        "base_revision": base_revision,
        "head_revision": head_revision,
        "changed_files": files,
        "changed_paths": paths,
        "changed_symbols": symbols_changed,
        "diff": diff,
        "impact": impact,
        "ast_diff": ast_diff_doc,
        "breaking_changes": breaking_changes,
        "test_coverage": test_coverage_summary,
        "documentation_sync": documentation_summary,
        "analyzers": analyzers_doc,
        "findings": findings,
        "score": score,
        "tests_recommended": tests,
        "semantic_review": {
            "performed": false,
            "status": "not_performed",
            "note": "semantic review needs an external model; this bundle is deterministic static evidence only"
        },
        "limitations": [
            "deterministic rule-based validation only; no model call was made",
            "semantic review needs an external model and is not performed here",
            "API breaking-change detection compares bounded first-line symbol outlines; signature changes past the outline line and runtime behaviour changes are not detected",
            "logic, performance and maintainability heuristics are deterministic line and outline checks, not a semantic proof",
            "absence of findings is not proof that the change is correct or secure"
        ]
    });
    let digest = serde_json::to_vec(&bundle).map_or_default(|bytes| sha256_hex(&bytes));
    if let Some(object) = bundle.as_object_mut() {
        object.insert("digest".to_owned(), Value::String(digest));
    }
    bundle
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;
    use crate::workspace::TreeFile;

    fn tree(files: &[(&str, &str)]) -> Tree {
        files
            .iter()
            .map(|(path, text)| {
                (
                    (*path).to_owned(),
                    TreeFile::regular(text.as_bytes().to_vec(), false),
                )
            })
            .collect()
    }

    #[test]
    fn deterministic_bundle_scores_and_marks_semantic_review_unperformed() {
        let base = tree(&[("src/lib.rs", "pub fn a() {}\n")]);
        let head = tree(&[
            (
                "src/lib.rs",
                "pub fn a() {}\nlet password = \"hunter2-secret\";\neval(\"x\");\n",
            ),
            ("tests/lib_test.rs", "#[test] fn t() {}\n"),
        ]);
        let first = build_bundle("ws-1", 0, 2, &base, &head);
        let second = build_bundle("ws-1", 0, 2, &base, &head);
        assert_eq!(first, second, "bundle is deterministic");
        assert_eq!(first["schema"], PR_VALIDATION_SCHEMA);
        assert_eq!(first["semantic_review"]["performed"], false);
        assert!(
            first["semantic_review"]["note"]
                .as_str()
                .is_some_and(|note| note.contains("external model"))
        );
        let findings = first["findings"].as_array().expect("findings");
        assert!(
            findings
                .iter()
                .any(|f| f["rule"] == "dynamic_code_execution")
        );
        assert!(findings.iter().any(|f| f["rule"] == "hardcoded_secret"));
        assert_eq!(first["score"]["risk_level"], "high");
        assert_eq!(first["changed_files"]["modified"], json!(["src/lib.rs"]));
        assert_eq!(
            first["changed_files"]["added"],
            json!(["tests/lib_test.rs"])
        );
        assert!(
            first["tests_recommended"]
                .as_array()
                .is_some_and(|t| t.iter().any(|entry| entry["path"] == "tests/lib_test.rs"))
        );
        assert!(first["digest"].as_str().is_some_and(|d| d.len() == 64));
    }

    #[test]
    fn clean_change_without_findings_scores_clean_and_still_states_limit() {
        let base = tree(&[("src/a.rs", "pub fn one() -> u32 { 1 }\n")]);
        let head = tree(&[
            (
                "src/a.rs",
                "pub fn one() -> u32 { 1 }\npub fn two() -> u32 { 2 }\n",
            ),
            ("tests/a_test.rs", "#[test] fn t() {}\n"),
        ]);
        let bundle = build_bundle("ws-2", 1, 2, &base, &head);
        assert_eq!(bundle["score"]["value"], 100);
        assert_eq!(bundle["score"]["risk_level"], "clean");
        assert_eq!(bundle["semantic_review"]["status"], "not_performed");
        assert!(bundle["findings"].as_array().is_some_and(Vec::is_empty));
    }

    #[test]
    fn missing_test_change_is_a_weak_test_gap_signal_not_a_correctness_verdict() {
        let base = tree(&[("src/b.rs", "pub fn x() {}\n")]);
        let head = tree(&[("src/b.rs", "pub fn x() { let _ = 1; }\n")]);
        let bundle = build_bundle("ws-3", 0, 1, &base, &head);
        let findings = bundle["findings"].as_array().expect("findings");
        assert!(findings.iter().any(|f| f["rule"] == "test_gap"));
        assert!(
            bundle["limitations"]
                .as_array()
                .is_some_and(|limits| limits.iter().any(|line| line
                    .as_str()
                    .is_some_and(|text| text.contains("semantic review"))))
        );
    }

    #[test]
    fn test_files_do_not_raise_unwrap_findings() {
        let base = tree(&[]);
        let head = tree(&[(
            "tests/x_test.py",
            "def test_x():\n    x = maybe().unwrap()\n",
        )]);
        let findings = scan_file("tests/x_test.py", &base, &head);
        assert!(!findings.iter().any(|f| f.rule == "unwrap_or_panic"));
    }

    #[test]
    fn changed_symbols_are_bounded_and_parsed_only_for_changed_files() {
        let head = tree(&[
            ("src/a.rs", "pub fn alpha() {}\npub struct Beta;\n"),
            ("src/b.rs", "pub fn beta() {}\n"),
        ]);
        let files = ChangedFiles {
            added: vec!["src/a.rs".to_owned()],
            modified: vec![],
            removed: vec![],
        };
        let changed = changed_symbols(&head, &files);
        let names: Vec<&str> = changed.iter().map(|s| s.name.as_str()).collect();
        assert!(names.contains(&"alpha"));
        assert!(names.contains(&"Beta"));
        assert!(!names.contains(&"beta"));
    }

    #[test]
    fn ast_diff_reports_public_signature_and_removal_breaks() {
        let base = tree(&[(
            "src/lib.rs",
            "pub fn alpha(a: u32) -> u32 { a }\npub fn keep() -> u32 { 1 }\n",
        )]);
        let head = tree(&[(
            "src/lib.rs",
            "pub fn alpha(a: u32, b: u32) -> u32 { a + b }\n",
        )]);
        let bundle = build_bundle("ws-break", 0, 1, &base, &head);
        let breaking = bundle["breaking_changes"].as_array().expect("breaking");
        assert!(
            breaking
                .iter()
                .any(|change| change["symbol"] == "alpha" && change["kind"] == "signature_changed"),
            "{breaking:?}"
        );
        assert!(
            breaking
                .iter()
                .any(|change| change["symbol"] == "keep" && change["kind"] == "removed_symbol"),
            "{breaking:?}"
        );
        assert_eq!(bundle["ast_diff"]["removed_symbols"], 1);
        assert_eq!(bundle["ast_diff"]["signature_changes"], 1);
        let rules: Vec<&str> = bundle["findings"]
            .as_array()
            .expect("findings")
            .iter()
            .filter_map(|finding| finding["rule"].as_str())
            .collect();
        assert!(rules.contains(&"removed_public_symbol"), "{rules:?}");
        assert!(rules.contains(&"public_signature_changed"), "{rules:?}");
    }

    #[test]
    fn line_diff_detects_inversion_security_removal_and_error_handling_loss() {
        let base = tree(&[(
            "src/lib.rs",
            "pub fn check(user: &User) -> Result<bool, Error> {\n    authenticate(user);\n    if user.age < 0 {\n        return Err(Error::Invalid);\n    }\n    Ok(user.age > 18 && user.active)\n}\n",
        )]);
        let head = tree(&[(
            "src/lib.rs",
            "pub fn check(user: &User) -> Result<bool, Error> {\n    Ok(user.age > 18 || user.active)\n}\n",
        )]);
        let findings = analyzer_findings("src/lib.rs", &base, &head);
        let rules: Vec<&str> = findings.iter().map(|f| f.rule.as_str()).collect();
        assert!(rules.contains(&"logic_operator_inversion"), "{rules:?}");
        assert!(rules.contains(&"security_control_removed"), "{rules:?}");
        assert!(rules.contains(&"error_handling_removed"), "{rules:?}");

        let neg_base = tree(&[(
            "src/neg.rs",
            "pub fn ok(x: bool) -> bool {\n    x && ready()\n}\n",
        )]);
        let neg_head = tree(&[(
            "src/neg.rs",
            "pub fn ok(x: bool) -> bool {\n    !x && ready()\n}\n",
        )]);
        let findings = analyzer_findings("src/neg.rs", &neg_base, &neg_head);
        assert!(
            findings
                .iter()
                .any(|finding| finding.rule == "logic_condition_negation"),
            "{findings:?}"
        );
    }

    #[test]
    fn context_analyzers_flag_performance_and_maintainability_on_changed_code() {
        let empty = tree(&[]);
        let perf_head = tree(&[(
            "src/perf.rs",
            "pub fn scan(db: &Db, items: &[Item]) -> Vec<Row> {\n    for item in items {\n        let rows = db.query(\"SELECT * FROM items\");\n        for inner in rows {\n            let more = db.execute(inner);\n            examine(more);\n        }\n    }\n    for other in items {\n        if re.search(pattern, other) {}\n    }\n}\n",
        )]);
        let findings = analyzer_findings("src/perf.rs", &empty, &perf_head);
        let rules: Vec<&str> = findings.iter().map(|f| f.rule.as_str()).collect();
        assert!(rules.contains(&"performance_select_star"), "{rules:?}");
        assert!(rules.contains(&"performance_db_query_in_loop"), "{rules:?}");
        assert!(rules.contains(&"performance_nested_loops"), "{rules:?}");
        assert!(rules.contains(&"performance_regex_in_loop"), "{rules:?}");

        let mut source = String::from(
            "pub fn busy(a: u32, b: u32, c: u32, d: u32, e: u32, f: u32, g: u32) -> u32 {\n    let mut total = a;\n",
        );
        for index in 0..20 {
            writeln!(
                source,
                "    if total == {index} {{\n        total += {index};\n    }}"
            )
            .expect("write");
        }
        for index in 0..70 {
            writeln!(source, "    let _ = {index};").expect("write");
        }
        source.push_str("    total\n}\n");
        let complex_head = tree(&[("src/complex.rs", source.as_str())]);
        let findings = analyzer_findings("src/complex.rs", &empty, &complex_head);
        let rules: Vec<&str> = findings.iter().map(|f| f.rule.as_str()).collect();
        assert!(
            rules.contains(&"maintainability_high_complexity"),
            "{rules:?}"
        );
        assert!(
            rules.contains(&"maintainability_long_function"),
            "{rules:?}"
        );
        assert!(
            rules.contains(&"maintainability_long_parameter_list"),
            "{rules:?}"
        );
    }

    #[test]
    fn documentation_and_test_coverage_checks_are_grounded() {
        let base = tree(&[("src/lib.rs", "pub fn one() -> u32 { 1 }\n")]);
        let head = tree(&[
            ("src/lib.rs", "pub fn one() -> u32 { 1 }\n"),
            (
                "docs/guide.md",
                "See `src/lib.rs` and `src/missing.rs` for details.\n",
            ),
        ]);
        let bundle = build_bundle("ws-docs", 0, 1, &base, &head);
        let sync = &bundle["documentation_sync"];
        assert_eq!(sync["docs_present_in_repo"], true);
        let stale = sync["stale_references"].as_array().expect("stale");
        assert_eq!(stale.len(), 1, "{stale:?}");
        assert_eq!(stale[0]["reference"], "src/missing.rs");
        assert!(
            bundle["findings"]
                .as_array()
                .expect("findings")
                .iter()
                .any(|finding| finding["rule"] == "documentation_stale_reference")
        );

        // Documentation drift: public API removed while docs exist and stay unchanged.
        let drift_base = tree(&[
            ("src/lib.rs", "pub fn legacy() -> u32 { 1 }\n"),
            ("docs/README.md", "# Service\n"),
        ]);
        let drift_head = tree(&[("src/lib.rs", ""), ("docs/README.md", "# Service\n")]);
        let bundle = build_bundle("ws-drift", 0, 1, &drift_base, &drift_head);
        assert_eq!(bundle["documentation_sync"]["public_api_changed"], true);
        assert!(
            bundle["findings"]
                .as_array()
                .expect("findings")
                .iter()
                .any(|finding| finding["rule"] == "documentation_drift")
        );

        // Test coverage correlation names changed symbols present in test file content.
        let cov_base = tree(&[
            ("src/lib.rs", "pub fn compute(x: u32) -> u32 { x + 1 }\n"),
            (
                "tests/test_lib.rs",
                "#[test]\nfn test_compute() { assert_eq!(compute(1), 2); }\n",
            ),
        ]);
        let cov_head = tree(&[
            ("src/lib.rs", "pub fn compute(x: u32) -> u32 { x + 2 }\n"),
            (
                "tests/test_lib.rs",
                "#[test]\nfn test_compute() { assert_eq!(compute(1), 2); }\n",
            ),
        ]);
        let bundle = build_bundle("ws-cov", 0, 1, &cov_base, &cov_head);
        assert_eq!(
            bundle["test_coverage"]["symbols_with_matching_test"],
            json!(["compute"])
        );
        assert!(
            bundle["tests_recommended"]
                .as_array()
                .expect("recommended")
                .iter()
                .any(|entry| {
                    entry["path"] == "tests/test_lib.rs"
                        && entry["reason"].as_str().is_some_and(|reason| {
                            reason.contains("references changed symbol compute")
                        })
                })
        );
    }
}
