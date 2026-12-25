//! Deterministic audit of closed GitHub work against a repository snapshot.
//!
//! The audit joins a normalized closure snapshot (closed issues, merged/closed PRs, changed
//! paths and added lines) with a source tree. It is pure: no network, clock, model or process
//! execution. The snapshot is supplied by the caller; capture is a separate concern.
//!
//! Rules are lexical and structural, never a judgement about intent. A rule reports the
//! evidence it found and classifies it as `confirmed`, `tracked_debt` (an open issue is named)
//! or `unverified` (the snapshot or tree was truncated, so an absence claim cannot be
//! confirmed); `not_substantiated` is never emitted. Findings carry content fingerprints so
//! `recheck` can compare against a completed baseline audit.

use std::collections::{BTreeMap, BTreeSet};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgPool;
use std::sync::LazyLock;
use utoipa::ToSchema;

use crate::domain::{JobError, JobInput, JobKind, JobStatus};
use crate::error::AppError;
use crate::github_app::GitHubApp;
use crate::intelligence::digest_value;
use crate::store::{self, JobClaim};
use crate::worker::{app_to_job, invalid_spec};
use crate::workspace::{Tree, sha256_hex};

/// Schema identifier of a closure audit result document.
pub const CLOSURE_AUDIT_SCHEMA: &str = "coding.closure_audit/1";
/// Schema identifier of the immutable snapshot the audit reads.
pub const CLOSURE_SNAPSHOT_SCHEMA: &str = "coding.closures/1";
/// Schema identifier of a `closure_audit` snapshot job's result, which an audit can reference.
pub const CLOSURE_SNAPSHOT_EXPORT_SCHEMA: &str = "coding.closures.export/1";
/// Stable rule-set version, included in every result so a rule change is visible.
pub const RULE_SET: &str = "v5";
/// Largest snapshot accepted. The snapshot is bounded facts, not full diffs; 64 MiB holds a
/// full conveyor history (1.5k issues and 1.5k pull bodies averaging ~12k chars).
pub const MAX_SNAPSHOT_BYTES: usize = 64 * 1024 * 1024;
/// The most findings one audit result lists.
pub const MAX_FINDINGS: usize = 5_000;

/// The closed input of a `closure_audit` job.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ClosureAuditSpec {
    /// `audit` (default), `snapshot` or `recheck`; `recheck` requires `baseline_job_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// Normalized closure snapshot. Omitted means an empty snapshot (no findings).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<ClosureSnapshot>,
    /// Completed baseline audit job id for `recheck` mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_job_id: Option<String>,
    /// Completed snapshot job id for `audit`/`recheck` modes; mutually exclusive with `snapshot`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_job_id: Option<String>,
    /// Allowlisted `owner/name` repository for `snapshot` mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    /// Most closed issues captured in snapshot mode (1..=5000, default 500).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_issues: Option<u32>,
    /// Most closed pull requests captured in snapshot mode (1..=2000, default 200).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_pulls: Option<u32>,
    /// Optional caller-supplied snapshot time label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_of: Option<String>,
}

/// One normalized closure snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ClosureSnapshot {
    /// Must equal [`CLOSURE_SNAPSHOT_SCHEMA`] when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_of: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub issues: Vec<ClosedIssue>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pulls: Vec<ClosedPull>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open_issues: Vec<u64>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
    /// Sections cut by a capture cap (`issues`, `pulls`, `open_issues`, `comments`, `files`,
    /// `links`, `bodies`). An empty list with `truncated=true` is treated conservatively as all
    /// sections.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub truncated_sections: Vec<String>,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(value: &bool) -> bool {
    !*value
}

/// A closed issue in the snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ClosedIssue {
    pub number: u64,
    #[serde(default)]
    pub title: String,
    /// GitHub state reason (`completed` or `not_planned`); absent is treated as completed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_reason: Option<String>,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub comments: Vec<String>,
    /// Merged or closed PR numbers linked as closing this issue.
    #[serde(default)]
    pub closing_prs: Vec<u64>,
}

/// A merged or closed pull request in the snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ClosedPull {
    pub number: u64,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub merged: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_commit: Option<String>,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub comments: Vec<String>,
    #[serde(default)]
    pub closing_issues: Vec<u64>,
    #[serde(default)]
    pub files: Vec<PullFile>,
}

/// One file changed by a pull request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PullFile {
    pub path: String,
    /// Added lines from the PR's patch that carry an unfinished marker or gate bypass,
    /// bounded per file by the snapshot producer.
    #[serde(default)]
    pub added_lines: Vec<String>,
}

/// One deterministic closure-audit finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Finding {
    /// Stable rule id, e.g. `closure.no_merged_pr`.
    pub rule_id: String,
    /// `info`, `low`, `medium`, `high` or `critical`.
    pub severity: String,
    pub category: String,
    /// `confirmed`, `tracked_debt` or `unverified`.
    pub classification: String,
    pub message: String,
    /// `issue#<n>` or `pr#<n>`.
    pub closed_ref: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default)]
    pub line: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr: Option<u64>,
    /// Bounded quoted evidence from the snapshot or current tree.
    pub evidence: String,
    /// Stable content fingerprint independent of line numbers.
    pub fingerprint: String,
}

/// Count summary for one audit.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AuditSummary {
    pub total: u64,
    pub by_severity: BTreeMap<String, u64>,
    pub by_rule: BTreeMap<String, u64>,
    pub by_classification: BTreeMap<String, u64>,
}

/// One fingerprint present in both baseline and current audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct UnchangedFinding {
    pub fingerprint: String,
    pub rule_id: String,
    pub severity: String,
    pub closed_ref: String,
    pub path: String,
    pub line: u32,
}

/// Recheck comparison counts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RecheckCounts {
    pub new: u64,
    pub fixed: u64,
    pub unchanged: u64,
}

/// Recheck comparison against a completed baseline audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RecheckReport {
    pub baseline_job_id: String,
    pub baseline_findings: usize,
    pub current_findings: usize,
    pub new: Vec<Finding>,
    pub fixed: Vec<Finding>,
    pub unchanged: Vec<UnchangedFinding>,
    pub counts: RecheckCounts,
}

/// Pure scan output before the worker adds job metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClosureAuditScan {
    pub findings: Vec<Finding>,
    pub summary: AuditSummary,
    pub files_scanned: u64,
    pub items_checked: u64,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub source_truncated: bool,
    pub digest: String,
}

/// The complete audit result document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClosureAuditResult {
    pub schema: String,
    pub mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub as_of: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_commit: Option<String>,
    pub snapshot_digest: String,
    pub rule_set: String,
    pub findings: Vec<Finding>,
    pub summary: AuditSummary,
    pub files_scanned: u64,
    pub items_checked: u64,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub source_truncated: bool,
    pub digest: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recheck: Option<RecheckReport>,
}

/// Validate the closed audit specification on request.
///
/// # Errors
///
/// A message naming the invalid mode, missing baseline or oversized snapshot.
pub fn validate_spec(spec: &ClosureAuditSpec) -> Result<(), String> {
    let mode = spec.mode.as_deref().unwrap_or("audit");
    if !matches!(mode, "audit" | "snapshot" | "recheck") {
        return Err("input.closure_audit.mode must be audit, snapshot or recheck".to_owned());
    }
    if let Some(snapshot_id) = &spec.snapshot_job_id
        && snapshot_id.trim().is_empty()
    {
        return Err("input.closure_audit.snapshot_job_id must not be empty".to_owned());
    }
    match mode {
        "snapshot" => {
            if spec.repo.as_deref().unwrap_or("").is_empty() {
                return Err("input.closure_audit.repo is required for mode snapshot".to_owned());
            }
            if spec.baseline_job_id.is_some() {
                return Err(
                    "input.closure_audit.baseline_job_id is only valid for mode recheck".to_owned(),
                );
            }
            if spec.snapshot_job_id.is_some() {
                return Err(
                    "input.closure_audit.snapshot_job_id is only valid for modes audit and recheck"
                        .to_owned(),
                );
            }
            if spec.snapshot.is_some() {
                return Err("input.closure_audit.snapshot is not used by mode snapshot".to_owned());
            }
        }
        "recheck" => {
            if spec.baseline_job_id.as_deref().unwrap_or("").is_empty() {
                return Err(
                    "input.closure_audit.baseline_job_id is required for mode recheck".to_owned(),
                );
            }
            reject_snapshot_only_fields(spec)?;
        }
        _ => {
            if spec.baseline_job_id.is_some() {
                return Err(
                    "input.closure_audit.baseline_job_id is only valid for mode recheck".to_owned(),
                );
            }
            reject_snapshot_only_fields(spec)?;
        }
    }
    if spec.snapshot.is_some() && spec.snapshot_job_id.is_some() {
        return Err(
            "input.closure_audit.snapshot and snapshot_job_id are mutually exclusive".to_owned(),
        );
    }
    if let Some(limit) = spec.max_issues
        && !(1..=5000).contains(&limit)
    {
        return Err("input.closure_audit.max_issues must be 1..=5000".to_owned());
    }
    if let Some(limit) = spec.max_pulls
        && !(1..=2000).contains(&limit)
    {
        return Err("input.closure_audit.max_pulls must be 1..=2000".to_owned());
    }
    if let Some(snapshot) = &spec.snapshot {
        validate_snapshot(snapshot)?;
    }
    Ok(())
}

fn reject_snapshot_only_fields(spec: &ClosureAuditSpec) -> Result<(), String> {
    if spec.repo.is_some() {
        return Err("input.closure_audit.repo is only valid for mode snapshot".to_owned());
    }
    if spec.max_issues.is_some() {
        return Err("input.closure_audit.max_issues is only valid for mode snapshot".to_owned());
    }
    if spec.max_pulls.is_some() {
        return Err("input.closure_audit.max_pulls is only valid for mode snapshot".to_owned());
    }
    if spec.as_of.is_some() {
        return Err("input.closure_audit.as_of is only valid for mode snapshot".to_owned());
    }
    Ok(())
}

fn validate_snapshot(snapshot: &ClosureSnapshot) -> Result<(), String> {
    if let Some(schema) = &snapshot.schema
        && schema != CLOSURE_SNAPSHOT_SCHEMA
    {
        return Err(format!(
            "input.closure_audit.snapshot.schema must be {CLOSURE_SNAPSHOT_SCHEMA}"
        ));
    }
    if snapshot.issues.len() > 20_000 || snapshot.pulls.len() > 20_000 {
        return Err(
            "input.closure_audit.snapshot carries more than 20000 issues or pulls".to_owned(),
        );
    }
    let bytes = serde_json::to_string(snapshot)
        .map_err(|error| format!("snapshot could not be serialised: {error}"))?
        .len();
    if bytes > MAX_SNAPSHOT_BYTES {
        return Err(format!(
            "input.closure_audit.snapshot serialises to {bytes} bytes, over the {MAX_SNAPSHOT_BYTES}-byte cap"
        ));
    }
    Ok(())
}

fn canonicalize(snapshot: &mut ClosureSnapshot) {
    snapshot.issues.sort_by_key(|issue| issue.number);
    snapshot.pulls.sort_by_key(|pull| pull.number);
    for pull in &mut snapshot.pulls {
        pull.closing_issues.sort_unstable();
        pull.closing_issues.dedup();
        pull.files.sort_by(|a, b| a.path.cmp(&b.path));
        for file in &mut pull.files {
            file.added_lines.sort();
            file.added_lines.dedup();
        }
    }
    snapshot.open_issues.sort_unstable();
    snapshot.open_issues.dedup();
    snapshot.truncated_sections.sort();
    snapshot.truncated_sections.dedup();
    for issue in &mut snapshot.issues {
        issue.closing_prs.sort_unstable();
        issue.closing_prs.dedup();
    }
}

/// Whether the snapshot section is known incomplete: named in `truncated_sections`, or the
/// legacy `truncated=true` without any section names (conservative for older snapshots).
fn section_truncated(snapshot: &ClosureSnapshot, section: &str) -> bool {
    snapshot
        .truncated_sections
        .iter()
        .any(|name| name == section)
        || (snapshot.truncated && snapshot.truncated_sections.is_empty())
}

/// A comment carrying an unfinished-work marker (case-sensitive uppercase word).
static COMMENT_TODO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?x)
        (?:^|\s)(?://[/!]?|/\*+|\*|\#|--|<!--)\s*(?:TODO|FIXME|XXX|HACK)\b
        ",
    )
    .expect("comment todo regex compiles")
});
static RUST_STUB: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:todo|unimplemented)!\s*\(").expect("rust stub regex compiles")
});
static PY_STUB: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\braise\s+NotImplementedError\b|\bNotImplementedError\s*\(")
        .expect("python stub regex compiles")
});
static JS_STUB: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"throw\s+new\s+Error\(\s*['"]not implemented"#)
        .expect("javascript stub regex compiles")
});
static RUST_IGNORE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*\#\[ignore\s*\]").expect("rust ignore regex compiles"));
static PY_SKIP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"@?pytest\.mark\.(?:skip|xfail)\b|@unittest\.skip\b")
        .expect("python skip regex compiles")
});
static JS_SKIP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\b(?:it|test|describe)\.skip\s*\(\s*(?:['"`]|\))"#)
        .expect("javascript skip regex compiles")
});
static WORKFLOW_BYPASS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bcontinue-on-error\s*:\s*true\b|^\s*if\s*:\s*false\b")
        .expect("workflow bypass regex compiles")
});

fn path_extension(path: &str) -> String {
    path.rsplit_once('.')
        .map_or_else(String::new, |(_, ext)| ext.to_ascii_lowercase())
}

fn is_javascript(extension: &str) -> bool {
    matches!(extension, "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs")
}

fn line_has_stub_marker(path: &str, line: &str) -> bool {
    if COMMENT_TODO.is_match(line) {
        return true;
    }
    let extension = path_extension(path);
    match extension.as_str() {
        "rs" => RUST_STUB.is_match(line),
        "py" => PY_STUB.is_match(line),
        _ if is_javascript(&extension) => JS_STUB.is_match(line),
        _ => false,
    }
}

fn line_has_gate_bypass(path: &str, line: &str) -> bool {
    let extension = path_extension(path);
    match extension.as_str() {
        "rs" => RUST_IGNORE.is_match(line),
        "py" => PY_SKIP.is_match(line),
        _ if is_javascript(&extension) => JS_SKIP.is_match(line),
        "yml" | "yaml" if path.starts_with(".github/workflows/") => WORKFLOW_BYPASS.is_match(line),
        _ => false,
    }
}

/// Whether a changed path can carry a code-level closure marker. Documentation, evidence and
/// data files mention markers (`todo` statuses, `#[ignore]` prose) without being unfinished
/// code; only source files and workflow files are read by the code rules.
#[must_use]
pub fn is_rule_scope_path(path: &str) -> bool {
    let extension = path_extension(path);
    let source = matches!(
        extension.as_str(),
        "rs" | "py"
            | "js"
            | "jsx"
            | "ts"
            | "tsx"
            | "mjs"
            | "cjs"
            | "go"
            | "java"
            | "cs"
            | "c"
            | "h"
            | "cc"
            | "cpp"
            | "hpp"
            | "rb"
            | "php"
            | "swift"
            | "kt"
            | "kts"
            | "scala"
            | "sh"
            | "bash"
            | "sql"
    );
    source
        || (path.starts_with(".github/workflows/") && matches!(extension.as_str(), "yml" | "yaml"))
}

/// Whether an added line in `path` is relevant to one of the code-level closure rules.
#[must_use]
pub(crate) fn is_rule_relevant_added_line(path: &str, line: &str) -> bool {
    line_has_stub_marker(path, line) || line_has_gate_bypass(path, line)
}

/// Explicit deferral phrases. A heading or an `Out of scope` section is not a deferral, and
/// bare "deferred", "follow-up" (including the template's "follow-up unit" wording) or "phase 2"
/// occurrences were mostly prose mentions rather than deferred work.
const DEFERRAL_TERMS: &[&str] = &[
    "deferred to",
    "deferred until",
    "deferred for",
    "deferred after",
    "is deferred",
    "are deferred",
    "be deferred",
    "was deferred",
    "were deferred",
    "remains deferred",
    "still deferred",
    "deferred:",
    "deferred;",
    "deferred (",
    "**deferred",
    "not implemented yet",
    "not yet implemented",
    "follow-up issue",
    "follow-up task",
    "follow-up work",
    "in a follow-up",
    "follow-up:",
];

/// Run the fixed closure rules over one tree and one snapshot.
///
/// # Errors
///
/// A snapshot or tree problem that makes the audit undefined.
pub fn scan_tree(tree: &Tree, snapshot: &ClosureSnapshot) -> Result<ClosureAuditScan, String> {
    scan_tree_with(tree, snapshot, false)
}

/// [`scan_tree`] with the source-tree completeness reported by the materialiser.
///
/// # Errors
///
/// The same errors as [`scan_tree`].
#[allow(clippy::too_many_lines)]
pub fn scan_tree_with(
    tree: &Tree,
    snapshot: &ClosureSnapshot,
    source_truncated: bool,
) -> Result<ClosureAuditScan, String> {
    let mut snapshot = snapshot.clone();
    canonicalize(&mut snapshot);
    validate_snapshot(&snapshot)?;

    let open: BTreeSet<u64> = snapshot.open_issues.iter().copied().collect();
    let pulls: BTreeMap<u64, &ClosedPull> = snapshot
        .pulls
        .iter()
        .map(|pull| (pull.number, pull))
        .collect();
    let open_truncated = section_truncated(&snapshot, "open_issues");
    let pulls_truncated = section_truncated(&snapshot, "pulls");
    let links_truncated = section_truncated(&snapshot, "links");
    // Issue bodies, issue comments and closing PR bodies are the text the DoD, deferral and
    // evidence rules read. When that capture was cut, the missing tail may hold the open
    // tracker or the closing evidence, so a text-dependent finding cannot be `confirmed`.
    let text_truncated =
        section_truncated(&snapshot, "comments") || section_truncated(&snapshot, "bodies");
    // `files` truncation caps a pull's changed-file list; it does not make the source tree
    // incomplete, so only the materialiser's own completeness bounds `claim.missing_path`.
    let tree_incomplete = source_truncated;
    let template_lines = template_checklist_lines(tree);
    let tree_suffixes = tree_path_suffixes(tree);
    let tree_top_levels = tree_top_levels(tree);
    let mut findings = Vec::new();

    for issue in &snapshot.issues {
        if let Some(reason) = &issue.state_reason
            && !reason.eq_ignore_ascii_case("completed")
        {
            continue;
        }
        let closed_ref = format!("issue#{}", issue.number);
        let mut closing: Vec<&ClosedPull> = Vec::new();
        let mut known_numbers: BTreeSet<u64> = BTreeSet::new();
        for number in &issue.closing_prs {
            if let Some(pull) = pulls.get(number)
                && known_numbers.insert(*number)
            {
                closing.push(*pull);
            }
        }
        for pull in &snapshot.pulls {
            if pull.closing_issues.contains(&issue.number) && known_numbers.insert(pull.number) {
                closing.push(pull);
            }
        }
        let unknown_closing: Vec<u64> = issue
            .closing_prs
            .iter()
            .copied()
            .filter(|number| !pulls.contains_key(number))
            .collect();
        let merged: Vec<&ClosedPull> = closing.iter().copied().filter(|pull| pull.merged).collect();
        if merged.is_empty() {
            let unverified = !unknown_closing.is_empty() || pulls_truncated || links_truncated;
            let mut parts: Vec<String> = Vec::new();
            if closing.is_empty() && unknown_closing.is_empty() {
                parts.push("no linked pull request in the closure snapshot".to_owned());
            }
            if !closing.is_empty() {
                parts.push(format!(
                    "linked PR(s) {} not merged",
                    closing
                        .iter()
                        .map(|pull| format!("#{}", pull.number))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            if !unknown_closing.is_empty() {
                parts.push(format!(
                    "linked PR(s) {} absent from the snapshot pulls",
                    unknown_closing
                        .iter()
                        .map(|number| format!("#{number}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            if unverified {
                parts.push("capture truncated, so closure cannot be confirmed".to_owned());
            }
            let rule_id = if closing.is_empty() && unknown_closing.is_empty() {
                "closure.no_merged_pr"
            } else {
                "closure.unmerged_pr"
            };
            findings.push(make_finding(
                rule_id,
                if unverified { "low" } else { "high" },
                "closure",
                if unverified {
                    "unverified"
                } else {
                    "confirmed"
                },
                &closed_ref,
                String::new(),
                0,
                None,
                closing
                    .first()
                    .map(|pull| pull.number)
                    .or_else(|| unknown_closing.first().copied()),
                "Completed issue has no merged closing pull request.",
                parts.join("; "),
            ));
        }

        let issue_text = joined_text(issue);
        let tracker = referenced_open_issue(&issue_text, &open);
        // Text-dependent findings (including `claim.missing_path`, whose promised paths come
        // from `issue.body`) lose confirmation when comment or body capture was cut. An open
        // tracker still wins as `tracked_debt`.
        let text_class = if tracker.is_some() {
            "tracked_debt"
        } else if open_truncated || text_truncated {
            "unverified"
        } else {
            "confirmed"
        };

        let dod = dod_lines(&issue.body);
        let table = parse_dod_table(&dod);
        for (line, claim) in unchecked_boxes(&dod, &template_lines, &table) {
            findings.push(make_finding(
                "closure.unchecked_dod",
                "medium",
                "completeness",
                text_class,
                &closed_ref,
                String::new(),
                line,
                None,
                None,
                "Definition of Done contains an unchecked task box.",
                claim,
            ));
        }
        // An issue's DoD evidence table often stays at its template placeholders while the
        // closing merged PR body records the scenario result. That is recorded evidence, not a
        // gap, so a row whose `@verify` scenario id appears beside a pass/evidence marker in a
        // merged closing PR body or an issue comment is not reported.
        let closing_evidence = closing_evidence_text(&merged, issue);
        for (line, row) in &table.unfilled {
            if verify_row_evidenced(row, &closing_evidence) {
                continue;
            }
            findings.push(make_finding(
                "closure.unfilled_dod",
                "medium",
                "completeness",
                text_class,
                &closed_ref,
                String::new(),
                *line,
                None,
                None,
                "Definition of Done evidence cell is empty or a placeholder.",
                row.clone(),
            ));
        }

        if let Some((term, quote)) = first_deferral(&issue_text)
            && tracker.is_none()
        {
            findings.push(make_finding(
                "closure.detached_deferral",
                "medium",
                "completeness",
                text_class,
                &closed_ref,
                String::new(),
                0,
                None,
                None,
                &format!(
                    "Closed issue records deferred work ({term}) with no open tracking issue."
                ),
                quote,
            ));
        }

        for path in dod_promised_paths(&dod) {
            // A DoD path is satisfied when it exists at the root, is a fragment of a real tree
            // path (relative references such as `routes/channels.rs`), or names a path under a
            // leading directory the tree does not have (a cross-repository or runtime path).
            // A path the DoD promises to delete or retire is absent by design.
            if tree.contains_key(&path)
                || tree_suffixes.contains(&path)
                || !starts_with_tree_top_level(&path, &tree_top_levels)
            {
                continue;
            }
            let classification = if tree_incomplete {
                "unverified"
            } else {
                text_class
            };
            findings.push(make_finding(
                "claim.missing_path",
                "low",
                "completeness",
                classification,
                &closed_ref,
                String::new(),
                0,
                None,
                None,
                "A path named in the closed issue's Definition of Done is absent from the tree.",
                path,
            ));
        }

        for pull in merged {
            for file in &pull.files {
                if !is_rule_scope_path(&file.path) {
                    continue;
                }
                let Some(entry) = tree.get(&file.path) else {
                    continue;
                };
                if entry.symlink {
                    continue;
                }
                let Ok(text) = std::str::from_utf8(&entry.data) else {
                    continue;
                };
                let lines: Vec<&str> = text.lines().collect();
                for added in &file.added_lines {
                    let marker = added.trim();
                    if marker.is_empty() || marker.len() > 512 {
                        continue;
                    }
                    let matched = lines
                        .iter()
                        .position(|line| line.trim() == marker)
                        .map(|line| (line, ""));
                    if let Some((index, _)) = matched {
                        let (rule_id, category, message) = if line_has_stub_marker(
                            &file.path, marker,
                        ) {
                            (
                                "code.stub_in_claimed_path",
                                "completeness",
                                "An unfinished marker added by the closing PR is still present in the claimed path.",
                            )
                        } else if line_has_gate_bypass(&file.path, marker) {
                            (
                                "gate.softened_gate",
                                "verification",
                                "A skipped or softened check added by the closing PR is still present in the claimed path.",
                            )
                        } else {
                            continue;
                        };
                        findings.push(make_finding(
                            rule_id,
                            if rule_id == "gate.softened_gate" {
                                "high"
                            } else {
                                "medium"
                            },
                            category,
                            "confirmed",
                            &closed_ref,
                            file.path.clone(),
                            u32::try_from(index + 1).unwrap_or(u32::MAX),
                            pull.merge_commit.clone(),
                            Some(pull.number),
                            message,
                            marker.to_owned(),
                        ));
                    }
                }
            }
        }
    }

    findings.sort_by(|a, b| {
        (
            a.rule_id.as_str(),
            a.closed_ref.as_str(),
            a.path.as_str(),
            a.line,
            a.fingerprint.as_str(),
        )
            .cmp(&(
                b.rule_id.as_str(),
                b.closed_ref.as_str(),
                b.path.as_str(),
                b.line,
                b.fingerprint.as_str(),
            ))
    });
    let mut truncated = snapshot.truncated;
    if findings.len() > MAX_FINDINGS {
        findings.truncate(MAX_FINDINGS);
        truncated = true;
    }
    let summary = summarize(&findings);
    let digest = digest_value(&findings).unwrap_or_default();
    let files_scanned = u64::try_from(tree.len()).unwrap_or(u64::MAX);
    let items_checked =
        u64::try_from(snapshot.issues.len() + snapshot.pulls.len()).unwrap_or(u64::MAX);
    Ok(ClosureAuditScan {
        findings,
        summary,
        files_scanned,
        items_checked,
        truncated,
        source_truncated,
        digest,
    })
}

#[allow(clippy::too_many_arguments, clippy::needless_pass_by_value)]
fn make_finding(
    rule_id: &str,
    severity: &str,
    category: &str,
    classification: &str,
    closed_ref: &str,
    path: String,
    line: u32,
    commit: Option<String>,
    pr: Option<u64>,
    message: &str,
    evidence: String,
) -> Finding {
    let detail = evidence.trim();
    let bounded: String = detail.chars().take(512).collect();
    let fingerprint = sha256_hex(
        format!("coding.closure_audit.fingerprint/v1\n{rule_id}\n{closed_ref}\n{path}\n{bounded}")
            .as_bytes(),
    );
    Finding {
        rule_id: rule_id.to_owned(),
        severity: severity.to_owned(),
        category: category.to_owned(),
        classification: classification.to_owned(),
        message: message.to_owned(),
        closed_ref: closed_ref.to_owned(),
        path,
        line,
        commit,
        pr,
        evidence: bounded,
        fingerprint,
    }
}

fn summarize(findings: &[Finding]) -> AuditSummary {
    let mut by_severity = BTreeMap::new();
    let mut by_rule = BTreeMap::new();
    let mut by_classification = BTreeMap::new();
    for finding in findings {
        *by_severity.entry(finding.severity.clone()).or_insert(0) += 1;
        *by_rule.entry(finding.rule_id.clone()).or_insert(0) += 1;
        *by_classification
            .entry(finding.classification.clone())
            .or_insert(0) += 1;
    }
    AuditSummary {
        total: u64::try_from(findings.len()).unwrap_or(u64::MAX),
        by_severity,
        by_rule,
        by_classification,
    }
}

fn joined_text(issue: &ClosedIssue) -> String {
    let mut text = issue.body.clone();
    for comment in &issue.comments {
        text.push('\n');
        text.push_str(comment);
    }
    text
}

/// Lines under a Definition of Done / acceptance heading, with their 1-based body line number.
fn dod_lines(body: &str) -> Vec<(u32, String)> {
    let mut out = Vec::new();
    let mut in_dod = false;
    let mut heading_level = 0usize;
    for (index, line) in body.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            let level = trimmed.chars().take_while(|ch| *ch == '#').count();
            let title = trimmed.trim_start_matches('#').trim().to_ascii_lowercase();
            let heading_is_dod = title.contains("definition of done")
                || title == "dod"
                || title.contains("acceptance criteria")
                || title == "acceptance";
            if heading_is_dod {
                in_dod = true;
                heading_level = level;
            } else if in_dod && level <= heading_level {
                in_dod = false;
            }
            continue;
        }
        if in_dod {
            out.push((
                u32::try_from(index + 1).unwrap_or(u32::MAX),
                trimmed.to_owned(),
            ));
        }
    }
    out
}

/// A Definition of Done evidence table: unfilled `@verify` rows and filled-row count.
#[derive(Debug, Default)]
struct DodTable {
    has_evidence_table: bool,
    filled_rows: usize,
    unfilled: Vec<(u32, String)>,
}

fn split_cells(line: &str) -> Vec<&str> {
    line.trim()
        .trim_matches('|')
        .split('|')
        .map(str::trim)
        .collect()
}

fn is_table_separator(line: &str) -> bool {
    let trimmed = line.trim();
    if !trimmed.starts_with('|') {
        return false;
    }
    let cells = split_cells(trimmed);
    !cells.is_empty()
        && cells.iter().all(|cell| {
            !cell.is_empty() && cell.chars().all(|ch| ch == '-' || ch == ':' || ch == ' ')
        })
}

fn is_placeholder_evidence(cell: &str) -> bool {
    let cleaned = cell
        .trim()
        .trim_matches(|ch| matches!(ch, '`' | '*' | '_'))
        .trim()
        .to_ascii_lowercase();
    matches!(
        cleaned.as_str(),
        "" | "-" | "—" | "–" | "?" | "pending" | "todo" | "to do" | "tbd" | "tba" | "n/a"
    )
}

fn parse_dod_table(lines: &[(u32, String)]) -> DodTable {
    let mut table = DodTable::default();
    let mut index = 0usize;
    while index < lines.len() {
        let (_, line) = &lines[index];
        if line.starts_with('|')
            && index + 1 < lines.len()
            && is_table_separator(&lines[index + 1].1)
        {
            let cells = split_cells(line);
            if let Some(column) = cells
                .iter()
                .position(|cell| cell.to_ascii_lowercase().contains("evidence"))
            {
                table.has_evidence_table = true;
                let mut row = index + 2;
                while row < lines.len() && lines[row].1.starts_with('|') {
                    let (line_number, row_text) = &lines[row];
                    if row_text.contains("@verify") {
                        let row_cells = split_cells(row_text);
                        let cell = row_cells.get(column).copied().unwrap_or("");
                        if is_placeholder_evidence(cell) {
                            table.unfilled.push((*line_number, row_text.clone()));
                        } else {
                            table.filled_rows += 1;
                        }
                    }
                    row += 1;
                }
                index = row;
                continue;
            }
        }
        index += 1;
    }
    table
}

/// Normalized text used to compare checklist lines with the repository's issue template.
fn normalize_text(text: &str) -> String {
    let stripped: String = text
        .chars()
        .filter(|ch| !matches!(ch, '`' | '*'))
        .collect::<String>()
        .to_ascii_lowercase();
    stripped.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn token_set(text: &str) -> BTreeSet<String> {
    const STOP: &[&str] = &[
        "the", "a", "an", "and", "or", "to", "of", "in", "is", "it", "at", "for", "with", "by",
        "on", "that", "this", "be", "as", "are", "not", "no", "when", "where", "all", "its",
        "their", "if", "pr", "one", "new", "still", "any",
    ];
    text.split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_'))
        .filter(|word| !word.is_empty() && !STOP.contains(word))
        .map(str::to_owned)
        .collect()
}

fn jaccard(a: &BTreeSet<String>, b: &BTreeSet<String>) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let intersection = a.intersection(b).count();
    let union = a.union(b).count();
    #[allow(clippy::cast_precision_loss)]
    {
        intersection as f64 / union as f64
    }
}

/// Checklist lines declared by the repository's issue templates (`.github/ISSUE_TEMPLATE/**`).
fn template_checklist_lines(tree: &Tree) -> Vec<String> {
    let mut lines: BTreeSet<String> = BTreeSet::new();
    for (path, entry) in tree {
        if !path.starts_with(".github/ISSUE_TEMPLATE/") || entry.symlink {
            continue;
        }
        let Ok(text) = std::str::from_utf8(&entry.data) else {
            continue;
        };
        let mut current: Option<String> = None;
        for raw in text.lines() {
            let trimmed = raw.trim();
            if trimmed.starts_with("- [ ]") || trimmed.starts_with("* [ ]") {
                if let Some(previous) = current.take() {
                    lines.insert(previous);
                }
                current = Some(trimmed.to_owned());
            } else if let Some(previous) = current.as_mut() {
                let continuation = !trimmed.is_empty()
                    && !trimmed.starts_with('#')
                    && !trimmed.starts_with("- ")
                    && !trimmed.starts_with("* ")
                    && !trimmed.starts_with('|')
                    && !trimmed.starts_with("```")
                    && !trimmed.starts_with("~~~");
                if continuation {
                    previous.push(' ');
                    previous.push_str(trimmed);
                } else if let Some(done) = current.take() {
                    lines.insert(done);
                }
            }
        }
        if let Some(previous) = current.take() {
            lines.insert(previous);
        }
    }
    lines
        .into_iter()
        .map(|line| normalize_text(&line))
        .filter(|line| !line.is_empty())
        .collect()
}

/// Unchecked Definition of Done boxes that are not template scaffolding.
fn unchecked_boxes(
    lines: &[(u32, String)],
    templates: &[String],
    table: &DodTable,
) -> Vec<(u32, String)> {
    let mut unchecked: Vec<(u32, String)> = Vec::new();
    let mut checked = 0usize;
    for (line_number, line) in lines {
        if line.starts_with("- [ ]") || line.starts_with("* [ ]") {
            unchecked.push((*line_number, line.clone()));
        } else if line.starts_with("- [x]")
            || line.starts_with("- [X]")
            || line.starts_with("* [x]")
            || line.starts_with("* [X]")
        {
            checked += 1;
        }
    }
    // A filled per-scenario evidence table with no ticked box means the checklist is the
    // template's static reminder list, not the completion record.
    let scaffold = table.has_evidence_table && table.filled_rows > 0 && checked == 0;
    if scaffold {
        return Vec::new();
    }
    let template_sets: Vec<BTreeSet<String>> =
        templates.iter().map(|text| token_set(text)).collect();
    unchecked
        .into_iter()
        .filter(|(_, line)| {
            let normalized = normalize_text(line);
            if templates.iter().any(|template| template == &normalized) {
                return false;
            }
            let set = token_set(&normalized);
            !template_sets
                .iter()
                .any(|template| jaccard(&set, template) >= 0.3)
        })
        .map(|(line_number, line)| (line_number, line.chars().take(512).collect()))
        .collect()
}

fn is_out_of_scope_title(title: &str) -> bool {
    matches!(
        title,
        "out of scope"
            | "out-of-scope"
            | "non-goals"
            | "non goals"
            | "not in scope"
            | "excluded"
            | "exclusions"
    )
}

/// The text a deferral may be claimed in: fenced code blocks, headings and explicitly
/// out-of-scope sections are excluded, because declaring something out of scope is not
/// deferring promised work.
fn deferral_corpus(text: &str) -> String {
    let mut out = String::new();
    let mut in_fence = false;
    let mut skip_level: Option<usize> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        if trimmed.starts_with('#') {
            let level = trimmed.chars().take_while(|ch| *ch == '#').count();
            if let Some(skip) = skip_level {
                if level <= skip {
                    skip_level = None;
                } else {
                    continue;
                }
            }
            let title = trimmed.trim_start_matches('#').trim().to_ascii_lowercase();
            if is_out_of_scope_title(&title) {
                skip_level = Some(level);
            }
            continue;
        }
        if skip_level.is_some() {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn first_deferral(text: &str) -> Option<(&'static str, String)> {
    let corpus = deferral_corpus(text);
    let lower = corpus.to_ascii_lowercase();
    for term in DEFERRAL_TERMS {
        let Some(position) = lower.find(term) else {
            continue;
        };
        let start = corpus[..position]
            .char_indices()
            .next_back()
            .map_or(0, |(index, _)| index);
        let quote: String = corpus[start..].chars().take(240).collect();
        return Some((term, quote.chars().take(512).collect()));
    }
    None
}

fn referenced_open_issue(text: &str, open: &BTreeSet<u64>) -> Option<u64> {
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'#' {
            let start = index + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            if end > start
                && let Ok(number) = text[start..end].parse::<u64>()
                && open.contains(&number)
            {
                return Some(number);
            }
        }
        index += 1;
    }
    None
}

/// Whether a backticked token names a promised file path rather than a branch, symbol,
/// template or command. A path carries `/` and a final segment with a file extension, and never
/// a `::`/`:` symbol selector, a `<...>` placeholder or a glob character.
fn is_promised_path(token: &str) -> bool {
    if token.len() <= 2
        || token.len() > 240
        || !token.contains('/')
        || token.starts_with('/')
        || token.starts_with('~')
        || token.contains('$')
        || token.contains("://")
        || token.contains(char::is_whitespace)
        || token.contains('*')
        || token.contains('{')
        || token.contains('}')
        || token.contains('<')
        || token.contains('>')
        || token.contains(':')
        || token.contains("...")
        || token.contains('…')
        || token.contains('@')
        || token.ends_with('/')
        || token
            .split('/')
            .rev()
            .skip(1)
            .any(is_extension_list_segment)
    {
        return false;
    }
    let Some((_, file)) = token.rsplit_once('/') else {
        return false;
    };
    let Some((_, extension)) = file.rsplit_once('.') else {
        return false;
    };
    !extension.is_empty()
        && extension.len() <= 8
        && extension.chars().all(|ch| ch.is_ascii_alphanumeric())
}

/// A path-like list of bare extensions (`foo.py/.sh/.rs`) is prose, not a promised file path.
fn is_extension_list_segment(segment: &str) -> bool {
    const EXTENSIONS: &[&str] = &[
        ".py", ".sh", ".rs", ".ts", ".tsx", ".js", ".jsx", ".go", ".java", ".cs", ".c", ".h",
        ".rb", ".php", ".md", ".json", ".yaml", ".yml", ".toml", ".html", ".css", ".sql",
    ];
    EXTENSIONS
        .iter()
        .any(|extension| segment.eq_ignore_ascii_case(extension))
}

fn promised_paths(body: &str) -> BTreeSet<String> {
    let mut paths = BTreeSet::new();
    let mut rest = body;
    while let Some(start) = rest.find('`') {
        rest = &rest[start + 1..];
        let Some(end) = rest.find('`') else {
            break;
        };
        let token = rest[..end].trim();
        let token = token.strip_prefix("./").unwrap_or(token);
        rest = &rest[end + 1..];
        if is_promised_path(token) {
            paths.insert(token.to_owned());
        }
    }
    paths
}

/// Removal wording: a Definition of Done line that promises deleting or retiring a path
/// expects that path to be absent from the tree.
static REMOVAL_PROMISE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:delete[sd]?|deleting|remov(?:e|es|ed|ing)|retire[sd]?|retiring)\b")
        .expect("removal promise regex compiles")
});

/// Negative-existence wording: a Definition of Done line that promises a path is absent
/// (`never writes`, `no ... exists`, `does not exist`) expects that path to be absent from
/// the tree rather than present in it.
static NEGATIVE_EXISTENCE_PROMISE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?ix)
        \bnever \s+ (?: writes? | writing | creates? | creating | vendors? | vendoring
                      | stores? | storing | commits? | committing ) \b
        | \b (?: does | do | did | must | should | will | can ) \s+ not \s+ exists? \b
        | \b doesn't \s+ exist \b
        | \b no \b [^.;\n]{0,80}? \b exists? \b
        ",
    )
    .expect("negative existence promise regex compiles")
});

/// Illustrative Gherkin `Given`/`When` clauses describe example inputs or actions, not
/// promised artefacts, so paths named there are not `DoD` path promises.
static ILLUSTRATIVE_GHERKIN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^\s*(?:[-*+]\s*)?(?:\[[ xX]\]\s*)?(?:Given|When)\b")
        .expect("illustrative Gherkin regex compiles")
});

/// Split a Definition of Done line into clauses on top-level `;` and sentence-ending `. `
/// outside backticked spans. Suppression applies to the clause naming a path, not every path
/// on the line.
fn line_clauses(line: &str) -> Vec<&str> {
    let mut clauses = Vec::new();
    let bytes = line.as_bytes();
    let mut start = 0usize;
    let mut in_backticks = false;
    for (index, byte) in bytes.iter().copied().enumerate() {
        match byte {
            b'`' => in_backticks = !in_backticks,
            b';' if !in_backticks => {
                if index > start {
                    clauses.push(&line[start..index]);
                }
                start = index + 1;
            }
            b'.' if !in_backticks
                && (index + 1 == bytes.len() || bytes[index + 1].is_ascii_whitespace()) =>
            {
                if index + 1 > start {
                    clauses.push(&line[start..=index]);
                }
                start = index + 1;
            }
            _ => {}
        }
    }
    if start < line.len() {
        clauses.push(&line[start..]);
    }
    if clauses.is_empty() {
        clauses.push(line);
    }
    clauses
}

/// Promised paths from the Definition of Done lines, excluding a path named only in a clause
/// that promises deleting, retiring or never writing it, and paths named in illustrative
/// Gherkin `Given`/`When` clauses.
fn dod_promised_paths(lines: &[(u32, String)]) -> BTreeSet<String> {
    let mut seen: BTreeMap<String, bool> = BTreeMap::new();
    for (_, line) in lines {
        for clause in line_clauses(line) {
            if ILLUSTRATIVE_GHERKIN.is_match(clause) {
                continue;
            }
            let absent_promise =
                REMOVAL_PROMISE.is_match(clause) || NEGATIVE_EXISTENCE_PROMISE.is_match(clause);
            for path in promised_paths(clause) {
                *seen.entry(path).or_default() |= !absent_promise;
            }
        }
    }
    seen.into_iter()
        .filter_map(|(path, kept)| kept.then_some(path))
        .collect()
}

/// Every suffix of every tree path after its leading segments (`a/b/c.rs` -> `b/c.rs`,
/// `c.rs`), used to resolve a `DoD` path written relative to a directory rather than the root.
fn tree_path_suffixes(tree: &Tree) -> BTreeSet<String> {
    let mut suffixes = BTreeSet::new();
    for key in tree.keys() {
        let mut rest = key.as_str();
        while let Some((_, tail)) = rest.split_once('/') {
            suffixes.insert(tail.to_owned());
            rest = tail;
        }
    }
    suffixes
}

fn tree_top_levels(tree: &Tree) -> BTreeSet<String> {
    tree.keys()
        .map(|key| {
            key.split('/')
                .next()
                .map_or_else(String::new, str::to_owned)
        })
        .filter(|top| !top.is_empty())
        .collect()
}

fn starts_with_tree_top_level(path: &str, top_levels: &BTreeSet<String>) -> bool {
    if top_levels.is_empty() {
        return true;
    }
    path.split('/')
        .next()
        .is_some_and(|top| top_levels.contains(top))
}

/// Merged closing pull bodies and issue comments joined by newlines for evidence lookups.
fn closing_evidence_text(merged: &[&ClosedPull], issue: &ClosedIssue) -> String {
    let mut corpus = String::new();
    for pull in merged {
        corpus.push_str(&pull.body);
        corpus.push('\n');
    }
    for comment in &issue.comments {
        corpus.push_str(comment);
        corpus.push('\n');
    }
    corpus
}

static VERIFY_ID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"@verify=([A-Za-z0-9][A-Za-z0-9._-]*)").expect("verify id regex compiles")
});
static EVIDENCE_INDICATOR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:pass(?:es|ed)?|ok|green|exit\s*0|verified|succeeded|evidence)\b")
        .expect("evidence indicator regex compiles")
});

fn contains_id_token(line: &str, id: &str) -> bool {
    let bytes = line.as_bytes();
    let mut start = 0usize;
    while let Some(offset) = line[start..].find(id) {
        let index = start + offset;
        let end = index + id.len();
        let before_ok = index == 0
            || !bytes[index - 1].is_ascii_alphanumeric()
                && !matches!(bytes[index - 1], b'.' | b'_' | b'-');
        let after_ok = end == bytes.len()
            || !bytes[end].is_ascii_alphanumeric() && !matches!(bytes[end], b'.' | b'_' | b'-');
        if before_ok && after_ok {
            return true;
        }
        start = index + id.len().max(1);
    }
    false
}

/// Whether a `@verify` `DoD` table row's scenario is recorded in the closing-PR bodies or issue
/// comments: a line carries the scenario id beside a pass/evidence marker.
fn verify_row_evidenced(row: &str, corpus: &str) -> bool {
    let mut ids: Vec<&str> = Vec::new();
    for capture in VERIFY_ID.captures_iter(row) {
        if let Some(matched) = capture.get(1) {
            ids.push(matched.as_str());
        }
    }
    if ids.is_empty() {
        return false;
    }
    corpus.lines().any(|line| {
        EVIDENCE_INDICATOR.is_match(line) && ids.iter().any(|id| contains_id_token(line, id))
    })
}

/// Compare current findings' fingerprints against a baseline.
#[must_use]
pub fn build_recheck(
    baseline: &[Finding],
    current: &[Finding],
    baseline_job_id: &str,
) -> RecheckReport {
    let baseline_by_fp: BTreeMap<&str, &Finding> = baseline
        .iter()
        .map(|finding| (finding.fingerprint.as_str(), finding))
        .collect();
    let current_by_fp: BTreeMap<&str, &Finding> = current
        .iter()
        .map(|finding| (finding.fingerprint.as_str(), finding))
        .collect();
    let mut new_findings: Vec<Finding> = current
        .iter()
        .filter(|finding| !baseline_by_fp.contains_key(finding.fingerprint.as_str()))
        .cloned()
        .collect();
    let mut fixed_findings: Vec<Finding> = baseline
        .iter()
        .filter(|finding| !current_by_fp.contains_key(finding.fingerprint.as_str()))
        .cloned()
        .collect();
    new_findings.sort_by(sort_finding);
    fixed_findings.sort_by(sort_finding);
    let mut unchanged: Vec<UnchangedFinding> = current
        .iter()
        .filter(|finding| baseline_by_fp.contains_key(finding.fingerprint.as_str()))
        .map(|finding| UnchangedFinding {
            fingerprint: finding.fingerprint.clone(),
            rule_id: finding.rule_id.clone(),
            severity: finding.severity.clone(),
            closed_ref: finding.closed_ref.clone(),
            path: finding.path.clone(),
            line: finding.line,
        })
        .collect();
    unchanged.sort_by(|a, b| {
        (
            a.closed_ref.as_str(),
            a.path.as_str(),
            a.line,
            a.rule_id.as_str(),
            a.fingerprint.as_str(),
        )
            .cmp(&(
                b.closed_ref.as_str(),
                b.path.as_str(),
                b.line,
                b.rule_id.as_str(),
                b.fingerprint.as_str(),
            ))
    });
    RecheckReport {
        baseline_job_id: baseline_job_id.to_owned(),
        baseline_findings: baseline.len(),
        current_findings: current.len(),
        counts: RecheckCounts {
            new: u64::try_from(new_findings.len()).unwrap_or(u64::MAX),
            fixed: u64::try_from(fixed_findings.len()).unwrap_or(u64::MAX),
            unchanged: u64::try_from(unchanged.len()).unwrap_or(u64::MAX),
        },
        new: new_findings,
        fixed: fixed_findings,
        unchanged,
    }
}

fn sort_finding(a: &Finding, b: &Finding) -> std::cmp::Ordering {
    (
        a.rule_id.as_str(),
        a.closed_ref.as_str(),
        a.path.as_str(),
        a.line,
        a.fingerprint.as_str(),
    )
        .cmp(&(
            b.rule_id.as_str(),
            b.closed_ref.as_str(),
            b.path.as_str(),
            b.line,
            b.fingerprint.as_str(),
        ))
}

/// Execute one `closure_audit` claim in the worker process.
///
/// # Errors
///
/// `invalid_job_spec` for a malformed input, unknown mode or missing baseline; the same source
/// errors as `hunt`; and `baseline_not_found` when a recheck baseline is absent.
#[allow(clippy::too_many_lines)]
pub async fn execute(
    pool: &PgPool,
    github_app: Option<&GitHubApp>,
    claim: JobClaim,
) -> Result<Value, JobError> {
    if claim.kind != JobKind::ClosureAudit {
        return Err(invalid_spec(format!(
            "{} is not the closure_audit job kind",
            claim.kind.as_str()
        )));
    }
    let input: JobInput = serde_json::from_value(claim.input.clone())
        .map_err(|error| invalid_spec(format!("the job input is not a valid JobInput: {error}")))?;
    let Some(spec) = input.closure_audit.clone() else {
        return Err(invalid_spec(
            "kind closure_audit requires input.closure_audit {mode?, snapshot?, baseline_job_id?}"
                .to_owned(),
        ));
    };
    validate_spec(&spec).map_err(invalid_spec)?;
    let mode = spec.mode.clone().unwrap_or_else(|| "audit".to_owned());
    if mode == "snapshot" {
        let allowlist = crate::tenant_github::source_allowlist(pool, &claim.tenant_id)
            .await
            .map_err(app_to_job)?;
        let snapshot =
            crate::closure_snapshot::fetch_with_allowlist(github_app, &spec, &allowlist).await?;
        let mut canonical = snapshot.clone();
        canonicalize(&mut canonical);
        let snapshot_digest = digest_value(&canonical)
            .map_err(|error| invalid_spec(format!("snapshot digest failed: {error}")))?;
        return Ok(serde_json::json!({
            "status": "succeeded",
            "schema": CLOSURE_SNAPSHOT_EXPORT_SCHEMA,
            "snapshot_digest": snapshot_digest,
            "snapshot": snapshot,
        }));
    }
    let snapshot = if let Some(snapshot_id) = spec.snapshot_job_id.clone() {
        load_snapshot_job(pool, &claim, &snapshot_id).await?
    } else {
        spec.snapshot.clone().unwrap_or_default()
    };
    let mut canonical = snapshot.clone();
    canonicalize(&mut canonical);
    let snapshot_digest = digest_value(&canonical)
        .map_err(|error| invalid_spec(format!("snapshot digest failed: {error}")))?;
    let source = materialize_source(pool, github_app, &claim, &input, &snapshot).await?;
    let scan = scan_tree_with(&source.tree, &snapshot, source.truncated).map_err(invalid_spec)?;
    let recheck = if mode == "recheck" {
        let baseline_id = spec.baseline_job_id.clone().unwrap_or_default();
        let baseline = load_baseline(pool, &claim, &baseline_id).await?;
        Some(build_recheck(&baseline, &scan.findings, &baseline_id))
    } else {
        None
    };
    let source_commit = source.commit.or_else(|| canonical.source_commit.clone());
    let result = ClosureAuditResult {
        schema: CLOSURE_AUDIT_SCHEMA.to_owned(),
        mode,
        repo: canonical.repo.clone(),
        as_of: canonical.as_of.clone(),
        source_commit,
        snapshot_digest,
        rule_set: RULE_SET.to_owned(),
        findings: scan.findings,
        summary: scan.summary,
        files_scanned: scan.files_scanned,
        items_checked: scan.items_checked,
        truncated: scan.truncated,
        source_truncated: scan.source_truncated,
        digest: scan.digest,
        recheck,
    };
    let mut value = serde_json::to_value(&result).map_err(|error| {
        invalid_spec(format!(
            "closure audit result could not be serialised: {error}"
        ))
    })?;
    let Value::Object(ref mut object) = value else {
        return Err(invalid_spec(
            "closure audit result is not a JSON object".to_owned(),
        ));
    };
    object.insert("status".to_owned(), Value::String("succeeded".to_owned()));
    if !source.workspaces.is_empty() {
        object.insert("workspaces".to_owned(), Value::Array(source.workspaces));
    }
    Ok(value)
}

struct ClosureTree {
    tree: Tree,
    workspaces: Vec<Value>,
    commit: Option<String>,
    truncated: bool,
}

/// Materialise the audit tree. A git source fetches the path listing plus only the contents the
/// rules read, so a large repository (conveyor: 23k files, 438 MB) is never downloaded whole.
async fn materialize_source(
    pool: &PgPool,
    github_app: Option<&GitHubApp>,
    claim: &JobClaim,
    input: &JobInput,
    snapshot: &ClosureSnapshot,
) -> Result<ClosureTree, JobError> {
    if let Some(crate::domain::Source::Git { url, git_ref, .. }) = input.source.as_ref() {
        let Some(repo) = crate::github_app::github_repo_from_url(url) else {
            return Err(invalid_spec(format!(
                "kind closure_audit runs worker-side with no Pod: a git source must be a github.com \
                 repository URL, not {url:?}"
            )));
        };
        let allowlist = crate::tenant_github::source_allowlist(pool, &claim.tenant_id)
            .await
            .map_err(app_to_job)?;
        let content_paths: Vec<String> = snapshot
            .pulls
            .iter()
            .flat_map(|pull| pull.files.iter())
            .filter(|file| !file.added_lines.is_empty())
            .map(|file| file.path.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let fetched = crate::workspace_git::fetch_tree_with_paths(
            github_app,
            &allowlist,
            &repo,
            git_ref,
            &content_paths,
        )
        .await
        .map_err(app_to_job)?;
        return Ok(ClosureTree {
            tree: fetched.tree,
            workspaces: Vec::new(),
            commit: Some(fetched.commit),
            truncated: fetched.truncated,
        });
    }
    let source = crate::hunt::materialize(pool, github_app, claim, input).await?;
    Ok(ClosureTree {
        tree: source.tree,
        workspaces: source.workspaces,
        commit: source.commit,
        truncated: false,
    })
}

async fn load_snapshot_job(
    pool: &PgPool,
    claim: &JobClaim,
    snapshot_id: &str,
) -> Result<ClosureSnapshot, JobError> {
    let job = store::get_job(pool, &claim.tenant_id, snapshot_id)
        .await
        .map_err(|error| match error {
            AppError::NotFound(message) => JobError {
                code: "snapshot_not_found".to_owned(),
                message: format!("snapshot job not found for this tenant: {message}"),
                details: None,
                retryable: false,
            },
            AppError::BadRequest(message) => {
                invalid_spec(format!("invalid snapshot job id: {message}"))
            }
            other => app_to_job(other),
        })?;
    if job.kind != JobKind::ClosureAudit {
        return Err(invalid_spec(format!(
            "snapshot job {snapshot_id} is kind {}; snapshot_job_id needs a closure_audit job",
            job.kind.as_str()
        )));
    }
    if job.status != JobStatus::Succeeded {
        return Err(invalid_spec(format!(
            "snapshot job {snapshot_id} is {}; snapshot_job_id needs a succeeded job",
            job.status.as_str()
        )));
    }
    let Some(result) = job.result else {
        return Err(invalid_spec(format!(
            "snapshot job {snapshot_id} has no result"
        )));
    };
    if result.get("schema").and_then(Value::as_str) != Some(CLOSURE_SNAPSHOT_EXPORT_SCHEMA) {
        return Err(invalid_spec(format!(
            "snapshot job {snapshot_id} result is not a {CLOSURE_SNAPSHOT_EXPORT_SCHEMA} document"
        )));
    }
    let Some(value) = result.get("snapshot").cloned() else {
        return Err(invalid_spec(format!(
            "snapshot job {snapshot_id} result has no snapshot"
        )));
    };
    let snapshot: ClosureSnapshot = serde_json::from_value(value).map_err(|error| {
        invalid_spec(format!(
            "snapshot job {snapshot_id} snapshot is malformed: {error}"
        ))
    })?;
    validate_snapshot(&snapshot).map_err(invalid_spec)?;
    Ok(snapshot)
}

async fn load_baseline(
    pool: &PgPool,
    claim: &JobClaim,
    baseline_id: &str,
) -> Result<Vec<Finding>, JobError> {
    let job = store::get_job(pool, &claim.tenant_id, baseline_id)
        .await
        .map_err(|error| match error {
            AppError::NotFound(message) => JobError {
                code: "baseline_not_found".to_owned(),
                message: format!("baseline job not found for this tenant: {message}"),
                details: None,
                retryable: false,
            },
            AppError::BadRequest(message) => {
                invalid_spec(format!("invalid baseline job id: {message}"))
            }
            other => app_to_job(other),
        })?;
    if job.kind != JobKind::ClosureAudit {
        return Err(invalid_spec(format!(
            "baseline job {baseline_id} is kind {}; recheck needs a closure_audit job",
            job.kind.as_str()
        )));
    }
    if job.status != JobStatus::Succeeded {
        return Err(invalid_spec(format!(
            "baseline job {baseline_id} is {}; recheck needs a succeeded closure_audit job",
            job.status.as_str()
        )));
    }
    let Some(result) = job.result else {
        return Err(invalid_spec(format!(
            "baseline job {baseline_id} has no result"
        )));
    };
    if result.get("schema").and_then(Value::as_str) != Some(CLOSURE_AUDIT_SCHEMA) {
        return Err(invalid_spec(format!(
            "baseline job {baseline_id} result is not a {CLOSURE_AUDIT_SCHEMA} document"
        )));
    }
    let Some(items) = result.get("findings").and_then(Value::as_array) else {
        return Err(invalid_spec(format!(
            "baseline job {baseline_id} result has no findings array"
        )));
    };
    items
        .iter()
        .map(|item| {
            serde_json::from_value::<Finding>(item.clone())
                .map_err(|error| invalid_spec(format!("baseline finding is malformed: {error}")))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::TreeFile;

    fn tree_of(files: &[(&str, &str)]) -> Tree {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(
                (*path).to_owned(),
                TreeFile::regular(text.as_bytes().to_vec(), false),
            );
        }
        tree
    }

    fn issue(number: u64, body: &str, closing_prs: Vec<u64>) -> ClosedIssue {
        ClosedIssue {
            number,
            title: "closed work".to_owned(),
            state_reason: Some("completed".to_owned()),
            body: body.to_owned(),
            comments: Vec::new(),
            closing_prs,
        }
    }

    #[test]
    fn no_merged_pr_is_a_confirmed_closure_gap() {
        let snapshot = ClosureSnapshot {
            schema: Some(CLOSURE_SNAPSHOT_SCHEMA.to_owned()),
            issues: vec![issue(10, "nothing here", Vec::new())],
            ..ClosureSnapshot::default()
        };
        let scan = scan_tree(&tree_of(&[]), &snapshot).expect("scan");
        assert_eq!(scan.findings.len(), 1);
        assert_eq!(scan.findings[0].rule_id, "closure.no_merged_pr");
        assert_eq!(scan.findings[0].classification, "confirmed");
    }

    #[test]
    fn unchecked_dod_box_is_reported_only_in_the_dod_section() {
        let body =
            "## Summary\n- [ ] not done\n\n## Definition of Done\n- [x] done\n- [ ] open box\n";
        let snapshot = ClosureSnapshot {
            schema: Some(CLOSURE_SNAPSHOT_SCHEMA.to_owned()),
            issues: vec![issue(11, body, vec![1])],
            pulls: vec![ClosedPull {
                number: 1,
                merged: true,
                closing_issues: vec![11],
                ..ClosedPull::default()
            }],
            ..ClosureSnapshot::default()
        };
        let scan = scan_tree(&tree_of(&[]), &snapshot).expect("scan");
        let dod: Vec<&Finding> = scan
            .findings
            .iter()
            .filter(|finding| finding.rule_id == "closure.unchecked_dod")
            .collect();
        assert_eq!(dod.len(), 1);
        assert!(dod[0].evidence.contains("open box"));
        assert_eq!(dod[0].line, 6);
    }

    #[test]
    fn deferral_with_open_tracker_is_tracked_debt_not_confirmed() {
        let snapshot = ClosureSnapshot {
            schema: Some(CLOSURE_SNAPSHOT_SCHEMA.to_owned()),
            issues: vec![issue(
                12,
                "This is deferred to phase 2; follow-up issue in #99.",
                Vec::new(),
            )],
            open_issues: vec![99],
            ..ClosureSnapshot::default()
        };
        let scan = scan_tree(&tree_of(&[]), &snapshot).expect("scan");
        let finding = scan
            .findings
            .iter()
            .find(|finding| finding.rule_id == "closure.detached_deferral");
        assert!(finding.is_none(), "open tracker makes it tracked debt");
    }

    #[test]
    fn stub_added_by_closing_pr_is_found_only_in_claimed_path() {
        let snapshot = ClosureSnapshot {
            schema: Some(CLOSURE_SNAPSHOT_SCHEMA.to_owned()),
            issues: vec![issue(13, "Implement it.", vec![2])],
            pulls: vec![ClosedPull {
                number: 2,
                merged: true,
                merge_commit: Some("abc123".to_owned()),
                closing_issues: vec![13],
                files: vec![
                    PullFile {
                        path: "src/lib.rs".to_owned(),
                        added_lines: vec!["todo!()".to_owned()],
                    },
                    PullFile {
                        path: "src/other.rs".to_owned(),
                        added_lines: vec!["TODO".to_owned()],
                    },
                ],
                ..ClosedPull::default()
            }],
            ..ClosureSnapshot::default()
        };
        let tree = tree_of(&[
            ("src/lib.rs", "pub fn done() {\n    todo!()\n}\n"),
            ("src/other.rs", "// TODO outside claimed path\n"),
        ]);
        let scan = scan_tree(&tree, &snapshot).expect("scan");
        let stubs: Vec<&Finding> = scan
            .findings
            .iter()
            .filter(|finding| finding.rule_id == "code.stub_in_claimed_path")
            .collect();
        assert_eq!(stubs.len(), 1);
        assert_eq!(stubs[0].path, "src/lib.rs");
        assert_eq!(stubs[0].line, 2);
        assert_eq!(stubs[0].commit.as_deref(), Some("abc123"));
    }

    #[test]
    fn softened_gate_is_reported_for_an_added_skip() {
        let snapshot = ClosureSnapshot {
            schema: Some(CLOSURE_SNAPSHOT_SCHEMA.to_owned()),
            issues: vec![issue(14, "Done.", vec![3])],
            pulls: vec![ClosedPull {
                number: 3,
                merged: true,
                closing_issues: vec![14],
                files: vec![PullFile {
                    path: "tests/a.py".to_owned(),
                    added_lines: vec!["@pytest.mark.skip".to_owned()],
                }],
                ..ClosedPull::default()
            }],
            ..ClosureSnapshot::default()
        };
        let tree = tree_of(&[("tests/a.py", "@pytest.mark.skip\ndef test_x():\n    pass\n")]);
        let scan = scan_tree(&tree, &snapshot).expect("scan");
        assert!(
            scan.findings
                .iter()
                .any(|finding| finding.rule_id == "gate.softened_gate")
        );
    }

    #[test]
    fn missing_promised_path_is_reported() {
        let snapshot = ClosureSnapshot {
            schema: Some(CLOSURE_SNAPSHOT_SCHEMA.to_owned()),
            issues: vec![issue(
                15,
                "## Definition of Done\nDone: `docs/plan.md`.",
                vec![4],
            )],
            pulls: vec![ClosedPull {
                number: 4,
                merged: true,
                closing_issues: vec![15],
                ..ClosedPull::default()
            }],
            ..ClosureSnapshot::default()
        };
        let scan = scan_tree(&tree_of(&[]), &snapshot).expect("scan");
        assert!(
            scan.findings
                .iter()
                .any(|finding| finding.rule_id == "claim.missing_path")
        );
    }

    #[test]
    fn missing_promised_path_calibration_excludes_resolved_fragments_and_deletions() {
        let snapshot = ClosureSnapshot {
            schema: Some(CLOSURE_SNAPSHOT_SCHEMA.to_owned()),
            issues: vec![issue(
                16,
                "## Definition of Done\n\
                 - [x] path fragment `routes/channels.rs` exists under crates/api\n\
                 - [x] cross-repo path `gitops-production/deploy/app.yaml`\n\
                 - [x] delete the retired script `scripts/ci/retired.py`\n\
                 - [x] extension list `foo.py/.sh/.rs` and ellipsis `.../out/artifact.d`\n\
                 - [ ] genuinely missing `docs/absent.md`\n",
                vec![5],
            )],
            pulls: vec![ClosedPull {
                number: 5,
                merged: true,
                closing_issues: vec![16],
                ..ClosedPull::default()
            }],
            ..ClosureSnapshot::default()
        };
        let tree = tree_of(&[
            (
                "crates/api/src/routes/channels.rs",
                "pub fn channels() {}\n",
            ),
            ("docs/README.md", "readme\n"),
        ]);
        let scan = scan_tree(&tree, &snapshot).expect("scan");
        let missing: Vec<&Finding> = scan
            .findings
            .iter()
            .filter(|finding| finding.rule_id == "claim.missing_path")
            .collect();
        assert_eq!(missing.len(), 1, "{missing:?}");
        assert_eq!(missing[0].evidence, "docs/absent.md");
    }

    #[test]
    fn input_order_does_not_change_the_result_or_digest() {
        let mut first = ClosureSnapshot {
            schema: Some(CLOSURE_SNAPSHOT_SCHEMA.to_owned()),
            issues: vec![issue(20, "x", Vec::new()), issue(10, "y", Vec::new())],
            ..ClosureSnapshot::default()
        };
        let mut second = first.clone();
        first.issues.reverse();
        second.open_issues = vec![2, 1];
        first.open_issues = vec![1, 2];
        let one = scan_tree(&tree_of(&[]), &first).expect("scan");
        let two = scan_tree(&tree_of(&[]), &second).expect("scan");
        assert_eq!(one, two);
    }

    #[test]
    fn moving_a_stub_line_preserves_its_fingerprint() {
        let snapshot = ClosureSnapshot {
            schema: Some(CLOSURE_SNAPSHOT_SCHEMA.to_owned()),
            issues: vec![issue(21, "Done.", vec![5])],
            pulls: vec![ClosedPull {
                number: 5,
                merged: true,
                closing_issues: vec![21],
                files: vec![PullFile {
                    path: "src/lib.rs".to_owned(),
                    added_lines: vec!["todo!()".to_owned()],
                }],
                ..ClosedPull::default()
            }],
            ..ClosureSnapshot::default()
        };
        let before = scan_tree(&tree_of(&[("src/lib.rs", "todo!()\n")]), &snapshot).expect("a");
        let after = scan_tree(
            &tree_of(&[("src/lib.rs", "// moved\n\ntodo!()\n")]),
            &snapshot,
        )
        .expect("b");
        assert_eq!(
            before.findings[0].fingerprint,
            after.findings[0].fingerprint
        );
        assert_ne!(before.findings[0].line, after.findings[0].line);
    }

    #[test]
    fn recheck_reports_new_fixed_and_unchanged_by_fingerprint() {
        let unchanged = make_finding(
            "closure.no_merged_pr",
            "high",
            "closure",
            "confirmed",
            "issue#1",
            String::new(),
            0,
            None,
            None,
            "missing",
            "evidence".to_owned(),
        );
        let fixed = make_finding(
            "closure.no_merged_pr",
            "high",
            "closure",
            "confirmed",
            "issue#2",
            String::new(),
            0,
            None,
            None,
            "missing",
            "evidence two".to_owned(),
        );
        let new = make_finding(
            "closure.unchecked_dod",
            "medium",
            "completeness",
            "confirmed",
            "issue#3",
            String::new(),
            4,
            None,
            None,
            "unchecked",
            "- [ ] item".to_owned(),
        );
        let report = build_recheck(
            &[unchanged.clone(), fixed.clone()],
            &[unchanged, new.clone()],
            "base",
        );
        assert_eq!(report.counts.new, 1);
        assert_eq!(report.counts.fixed, 1);
        assert_eq!(report.counts.unchanged, 1);
        assert_eq!(report.new[0].fingerprint, new.fingerprint);
    }

    #[test]
    fn negative_existence_and_illustrative_gherkin_paths_are_not_promised() {
        // Issue #1721 B09.3 wording: the Verify line names the taxonomy and role-map files and
        // also says no vocabulary file exists under conveyor; the And line says never writes.
        let issue_1721 = r"## Parts and acceptance criteria

```gherkin
  @verify=B09.3
  Scenario: Labels come only from the pinned taxonomy and role map
    Given the vocabulary snapshot loaded from content_ref
    When an article names an invented topic, an unknown role id, four primary roles, or an unknown RQ stance
    Then each is refused with a vocabulary rule id
    And conveyor records the taxonomy and role-map digests and never writes either file
  Verify: `cargo-guard.py test -p conveyor-blog --test vocabulary -- unknown_label_refused_and_digests_recorded` reports `vocab.unknown_topic`, `vocab.unknown_role`, `roles.too_many_primary`, `vocab.unknown_stance`; `contract-evidence.json` carries the sha256 of `docs/blog/taxonomy.json` and `docs/blog/role-map.md` at content_ref, and no vocabulary file exists under conveyor.
```
";
        // Issue #2017 SK1 wording: the Given clause names an intentionally absent script.
        let issue_2017 = r"## Parts and acceptance criteria

```gherkin
  @verify=SK1
  Scenario: a drifted skill path fails the check
    Given a skill body naming `scripts/does-not-exist.sh`
    When the build reads `docs/illustrative/input.json`
    Then it exits 1 and names the missing path
```
";
        let snapshot = ClosureSnapshot {
            schema: Some(CLOSURE_SNAPSHOT_SCHEMA.to_owned()),
            issues: vec![
                issue(1721, issue_1721, vec![1]),
                issue(2017, issue_2017, vec![1]),
                issue(
                    1722,
                    "## Definition of Done\n\
                     - [x] `docs/absent/never.md` does not exist\n\
                     - [ ] genuinely promised `docs/absent/real.md`\n",
                    vec![1],
                ),
            ],
            pulls: vec![ClosedPull {
                number: 1,
                merged: true,
                closing_issues: vec![1721, 2017, 1722],
                ..ClosedPull::default()
            }],
            ..ClosureSnapshot::default()
        };
        let findings = scan_tree(&tree_of(&[]), &snapshot).expect("scan").findings;
        let missing: Vec<&str> = findings
            .iter()
            .filter(|finding| finding.rule_id == "claim.missing_path")
            .map(|finding| finding.evidence.as_str())
            .collect();
        for excluded in [
            "docs/blog/taxonomy.json",
            "docs/blog/role-map.md",
            "scripts/does-not-exist.sh",
            "docs/illustrative/input.json",
            "docs/absent/never.md",
        ] {
            assert!(
                !missing.contains(&excluded),
                "{excluded} must not be a promised path: {missing:?}"
            );
        }
        assert!(missing.contains(&"docs/absent/real.md"), "{missing:?}");
    }

    #[test]
    fn negative_existence_and_illustrative_suppression_is_clause_scoped() {
        let body = "## Definition of Done\n\
                    - [ ] writes `src/committed.rs`; never writes `docs/never-written.json`\n\
                    - [ ] Given a skill body naming `scripts/does-not-exist.sh`; Then the checker writes `docs/check-report.json`\n";
        let paths = dod_promised_paths(&dod_lines(body));
        assert!(paths.contains("src/committed.rs"), "{paths:?}");
        assert!(paths.contains("docs/check-report.json"), "{paths:?}");
        assert!(!paths.contains("docs/never-written.json"), "{paths:?}");
        assert!(!paths.contains("scripts/does-not-exist.sh"), "{paths:?}");
    }

    #[test]
    fn promised_paths_exclude_branches_symbols_and_templates() {
        let body = "Paths: `docs/plan.md`, `./src/lib.rs`, `.github/workflows/ci.yml`. \
                    Not paths: `issue/3114-governance`, \
                    `crates/a/src/lib.rs::some_test`, `crate::Mod:fn_name`, `issue/<n>-<slug>`, \
                    `fix/retry-on-502`, `/abs/path.md`, `~/home/a.md`.";
        let paths = promised_paths(body);
        assert_eq!(
            paths.into_iter().collect::<Vec<_>>(),
            vec![
                ".github/workflows/ci.yml".to_owned(),
                "docs/plan.md".to_owned(),
                "src/lib.rs".to_owned()
            ]
        );
    }

    #[test]
    fn snapshot_schema_mismatch_is_rejected() {
        let spec = ClosureAuditSpec {
            mode: None,
            snapshot: Some(ClosureSnapshot {
                schema: Some("wrong/1".to_owned()),
                ..ClosureSnapshot::default()
            }),
            baseline_job_id: None,
            snapshot_job_id: None,
            repo: None,
            max_issues: None,
            max_pulls: None,
            as_of: None,
        };
        assert!(validate_spec(&spec).is_err());
    }
}
