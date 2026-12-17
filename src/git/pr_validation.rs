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
    /// `security`, `context` or `quality`.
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

fn added_lines<'a>(old: &'a str, new: &'a str) -> Vec<(u32, &'a str)> {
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
            change.value(),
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
) -> Vec<TestRecommendation> {
    let mut out: Vec<TestRecommendation> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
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
        for finding in scan_file(path, base, head) {
            if findings.len() >= MAX_FINDINGS {
                break;
            }
            findings.push(finding);
        }
    }
    for finding in context_findings(&files) {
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
    let tests = test_recommendations(head, &files, impact.report.as_ref());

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
}
