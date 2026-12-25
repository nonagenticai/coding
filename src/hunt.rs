//! The `hunt` job kind: deterministic bug-hunter detectors over a job's source tree.
//!
//! No Pod, network, model or process execution is involved. The worker materializes the job's
//! source (inline files, upload, workspace snapshot or allowlisted git clone), runs the fixed
//! line-based detectors for the selected profile(s), and returns normalized findings with a
//! location, rule id, severity, bounded evidence and a stable fingerprint. `recheck` mode
//! compares the current findings' fingerprints against a completed baseline hunt job's result
//! and reports new, fixed and unchanged findings. Only findings metadata is returned; no source
//! archive or source content is persisted by this module.

pub mod detectors;

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgPool;
use utoipa::ToSchema;

use crate::domain::{JobError, JobInput, JobKind, JobStatus, Source};
use crate::error::AppError;
use crate::github_app::GitHubApp;
use crate::intelligence::{MAX_INTELLIGENCE_BYTES, Scope, digest_value};
use crate::source_archive;
use crate::store::{self, JobClaim};
use crate::worker::{app_to_job, check_revision_pin, invalid_spec};
use crate::workspace::{Tree, TreeFile, sha256_hex, validate_path};
use crate::workspace_store;

/// Schema identifier of a hunt result document.
pub const HUNT_SCHEMA: &str = "coding.hunt/1";
/// The most raw findings collected before normalization.
const MAX_RAW_FINDINGS: usize = 20_000;
/// The most findings one hunt result lists.
pub const MAX_HUNT_FINDINGS: usize = 5_000;

/// The closed input of a `hunt` job.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct HuntSpec {
    /// `hunt` (default) or `recheck`; `recheck` requires `baseline_job_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// Toolchain or hunt profile to apply; omitted uses the detected default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Keep only paths matching these relative globs; empty means the whole tree.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    /// Skip paths matching these relative globs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    /// Completed baseline hunt job id for `recheck` mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_job_id: Option<String>,
}

/// One normalized bug-hunter finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Stable detector rule id, e.g. `rust.unwrap`.
    pub rule_id: String,
    /// `info`, `low`, `medium`, `high` or `critical`.
    pub severity: String,
    /// Finding category.
    pub category: String,
    /// Fixed human-readable message.
    pub message: String,
    /// Workspace-relative file path.
    pub file: String,
    /// 1-based line.
    pub line: u32,
    /// 1-based column.
    pub column: u32,
    /// Bounded trimmed source line (never a whole file).
    pub evidence: String,
    /// Stable content fingerprint independent of the line number.
    pub fingerprint: String,
}

/// Count summary for one hunt run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HuntSummary {
    /// Number of listed findings.
    pub total: u64,
    /// Findings by severity.
    pub by_severity: BTreeMap<String, u64>,
    /// Findings by rule id.
    pub by_rule: BTreeMap<String, u64>,
}

/// One fingerprint that is present in both the baseline and the current run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnchangedFinding {
    /// Stable fingerprint.
    pub fingerprint: String,
    /// Detector rule id.
    pub rule_id: String,
    /// Severity.
    pub severity: String,
    /// Workspace-relative file.
    pub file: String,
    /// Current 1-based line.
    pub line: u32,
}

/// Recheck comparison counts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecheckCounts {
    /// Current findings absent from the baseline.
    pub new: u64,
    /// Baseline findings absent from the current run.
    pub fixed: u64,
    /// Fingerprints present in both runs.
    pub unchanged: u64,
}

/// Recheck comparison against a completed baseline hunt job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecheckReport {
    /// Baseline job id compared against.
    pub baseline_job_id: String,
    /// Number of baseline findings.
    pub baseline_findings: usize,
    /// Number of current findings.
    pub current_findings: usize,
    /// Current findings whose fingerprint was not in the baseline.
    pub new: Vec<Finding>,
    /// Baseline findings whose fingerprint is absent from the current run.
    pub fixed: Vec<Finding>,
    /// Fingerprints present in both runs.
    pub unchanged: Vec<UnchangedFinding>,
    /// Counts matching the arrays.
    pub counts: RecheckCounts,
}

/// One tree entry the hunt did not scan, with the reason why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotScanned {
    /// Workspace-relative path.
    pub path: String,
    /// `symlink`, `non_text`, `excluded_by_filter`, `unsupported_extension`,
    /// `profile_filtered`, `scope_cap` or `not_selected`.
    pub reason: String,
}

/// The most not-scanned entries a result lists.
pub const MAX_NOT_SCANNED: usize = 200;

/// The pure result of scanning one tree with one hunt spec.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HuntScan {
    /// Requested profile (`auto` when omitted).
    pub profile: String,
    /// Profiles whose detectors actually ran.
    pub profiles_applied: Vec<String>,
    /// Findings sorted by (file, line, column, rule id).
    pub findings: Vec<Finding>,
    /// Count summary over the listed findings.
    pub summary: HuntSummary,
    /// Files scanned by detectors.
    pub files_scanned: u64,
    /// Tree entries not scanned.
    pub files_skipped: u64,
    /// Bounded list of not-scanned entries with the reason each was skipped.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_scanned: Vec<NotScanned>,
    /// Whether the not-scanned list was capped at [`MAX_NOT_SCANNED`].
    #[serde(default)]
    pub not_scanned_truncated: bool,
    /// Whether a file, byte, raw-finding or output cap truncated the scan.
    pub truncated: bool,
    /// Digest over the normalized findings.
    pub digest: String,
}

/// The complete `hunt` job result document (without the worker `status` field).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HuntResult {
    /// Document schema id.
    pub schema: String,
    /// `hunt` or `recheck`.
    pub mode: String,
    /// Requested profile or `auto`.
    pub profile: String,
    /// Profiles whose detectors ran.
    pub profiles_applied: Vec<String>,
    /// Normalized findings from this run.
    pub findings: Vec<Finding>,
    /// Count summary.
    pub summary: HuntSummary,
    /// Files scanned.
    pub files_scanned: u64,
    /// Tree entries not scanned.
    pub files_skipped: u64,
    /// Bounded list of not-scanned entries with the reason each was skipped.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_scanned: Vec<NotScanned>,
    /// Whether the not-scanned list was capped at [`MAX_NOT_SCANNED`].
    #[serde(default)]
    pub not_scanned_truncated: bool,
    /// Whether any cap truncated this run.
    pub truncated: bool,
    /// Digest over `findings`.
    pub digest: String,
    /// Recheck comparison (recheck mode only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recheck: Option<RecheckReport>,
}

pub(crate) struct Materialized {
    pub(crate) tree: Tree,
    pub(crate) workspaces: Vec<Value>,
    pub(crate) commit: Option<String>,
}

/// Resolve the hunt mode from the spec and validate its required fields.
///
/// # Errors
///
/// A message for an unknown mode, a recheck without `baseline_job_id`, or a hunt carrying a
/// baseline id.
pub fn resolve_mode(spec: &HuntSpec) -> Result<String, String> {
    let mode = spec.mode.as_deref().unwrap_or_else(|| {
        if spec.baseline_job_id.is_some() {
            "recheck"
        } else {
            "hunt"
        }
    });
    match mode {
        "hunt" => {
            if spec.baseline_job_id.is_some() {
                return Err(
                    "mode hunt must not set baseline_job_id; use mode recheck to compare"
                        .to_owned(),
                );
            }
            Ok("hunt".to_owned())
        }
        "recheck" => {
            if spec
                .baseline_job_id
                .as_deref()
                .is_none_or(|value| value.trim().is_empty())
            {
                return Err("mode recheck requires baseline_job_id".to_owned());
            }
            Ok("recheck".to_owned())
        }
        other => Err(format!(
            "unknown hunt mode {other:?}; expected hunt or recheck"
        )),
    }
}

/// Validate a `hunt` spec at submit time without a source tree.
///
/// # Errors
///
/// A message for an unknown mode or profile, a recheck without `baseline_job_id`, a hunt
/// carrying a baseline id, or an invalid include/exclude glob.
pub fn validate_spec(spec: &HuntSpec) -> Result<(), String> {
    resolve_mode(spec)?;
    if let Some(profile) = spec.profile.as_deref() {
        detectors::parse_profile(profile)?;
    }
    crate::workspace::PathFilter::new(None, &spec.include, &spec.exclude)
        .map_err(|error| error.to_string())?;
    Ok(())
}

/// Scan `tree` with the deterministic detectors selected by `spec`.
///
/// # Errors
///
/// A message for an unknown profile or an invalid include/exclude glob.
#[allow(clippy::too_many_lines)] // reason: one bounded selection, detection and normalization pass.
pub fn scan_tree(tree: &Tree, spec: &HuntSpec) -> Result<HuntScan, String> {
    let explicit = match spec.profile.as_deref() {
        Some(name) => detectors::parse_profile(name)?,
        None => None,
    };
    let scope = Scope {
        path_prefix: None,
        include: spec.include.clone(),
        exclude: spec.exclude.clone(),
        languages: Vec::new(),
    };
    let filter = crate::workspace::PathFilter::new(None, &spec.include, &spec.exclude)
        .map_err(|error| error.to_string())?;
    let selected = scope.select(tree)?;
    let selected_bytes: usize = selected.values().map(|text| text.len()).sum();
    let mut raw: Vec<RawFinding> = Vec::new();
    let mut raw_truncated = false;
    let mut profiles_applied: BTreeSet<String> = BTreeSet::new();
    let mut files_scanned: usize = 0;
    let mut scanned_paths: BTreeSet<String> = BTreeSet::new();
    for (path, text) in &selected {
        let file_profile = match explicit {
            Some(profile) => {
                if detectors::profile_for_path(path) == Some(profile) {
                    Some(profile)
                } else {
                    None
                }
            }
            None => detectors::profile_for_path(path),
        };
        let Some(profile) = file_profile else {
            continue;
        };
        files_scanned += 1;
        scanned_paths.insert((*path).to_owned());
        profiles_applied.insert(profile.to_owned());
        let detected_all = detectors::detect(profile, path, text)
            .into_iter()
            .chain(detectors::detect_structural(profile, path, text));
        for detected in detected_all {
            if raw.len() < MAX_RAW_FINDINGS {
                raw.push(RawFinding {
                    rule_id: detected.rule_id,
                    severity: detected.severity,
                    category: detected.category,
                    message: detected.message,
                    file: (*path).to_owned(),
                    line: detected.line,
                    column: detected.column,
                    evidence: detected.evidence,
                });
            } else {
                raw_truncated = true;
            }
        }
    }
    let mut not_scanned = Vec::new();
    let mut not_scanned_truncated = false;
    let cap_reached = selected.len() >= crate::intelligence::MAX_INTELLIGENCE_FILES
        || selected_bytes >= usize::try_from(MAX_INTELLIGENCE_BYTES).unwrap_or(usize::MAX);
    for (path, file) in tree {
        if scanned_paths.contains(path) {
            continue;
        }
        let reason = if file.symlink {
            "symlink"
        } else if std::str::from_utf8(&file.data).is_err() || file.data.contains(&0) {
            "non_text"
        } else if !filter.matches(path) {
            "excluded_by_filter"
        } else if detectors::profile_for_path(path).is_none() {
            "unsupported_extension"
        } else if explicit.is_some_and(|wanted| detectors::profile_for_path(path) != Some(wanted)) {
            "profile_filtered"
        } else if cap_reached {
            "scope_cap"
        } else {
            "not_selected"
        };
        if not_scanned.len() < MAX_NOT_SCANNED {
            not_scanned.push(NotScanned {
                path: path.clone(),
                reason: reason.to_owned(),
            });
        } else {
            not_scanned_truncated = true;
        }
    }
    raw.sort_by(|a, b| {
        (
            a.file.as_str(),
            a.line,
            a.column,
            a.rule_id,
            a.evidence.as_str(),
        )
            .cmp(&(
                b.file.as_str(),
                b.line,
                b.column,
                b.rule_id,
                b.evidence.as_str(),
            ))
    });
    let total_raw = raw.len();
    let truncated = raw_truncated
        || total_raw > MAX_HUNT_FINDINGS
        || selected.len() >= crate::intelligence::MAX_INTELLIGENCE_FILES
        || selected_bytes >= usize::try_from(MAX_INTELLIGENCE_BYTES).unwrap_or(usize::MAX);
    let mut findings = Vec::new();
    let mut ordinals: BTreeMap<(String, String, String), u32> = BTreeMap::new();
    for item in raw.into_iter().take(MAX_HUNT_FINDINGS) {
        let key = (
            item.rule_id.to_owned(),
            item.file.clone(),
            item.evidence.clone(),
        );
        let ordinal = ordinals.entry(key).or_insert(0);
        *ordinal += 1;
        let fingerprint = sha256_hex(
            format!(
                "coding.hunt.fingerprint/v1\n{}\n{}\n{}\n{}",
                item.rule_id, item.file, item.evidence, ordinal
            )
            .as_bytes(),
        );
        findings.push(Finding {
            rule_id: item.rule_id.to_owned(),
            severity: item.severity.to_owned(),
            category: item.category.to_owned(),
            message: item.message.to_owned(),
            file: item.file,
            line: item.line,
            column: item.column,
            evidence: item.evidence,
            fingerprint,
        });
    }
    let summary = summarize(&findings);
    let digest = digest_value(&findings).unwrap_or_default();
    let files_skipped = tree.len().saturating_sub(files_scanned);
    Ok(HuntScan {
        profile: explicit.unwrap_or("auto").to_owned(),
        profiles_applied: profiles_applied.into_iter().collect(),
        findings,
        summary,
        files_scanned: u64::try_from(files_scanned).unwrap_or(u64::MAX),
        files_skipped: u64::try_from(files_skipped).unwrap_or(u64::MAX),
        not_scanned,
        not_scanned_truncated,
        truncated,
        digest,
    })
}

struct RawFinding {
    rule_id: &'static str,
    severity: &'static str,
    category: &'static str,
    message: &'static str,
    file: String,
    line: u32,
    column: u32,
    evidence: String,
}

fn summarize(findings: &[Finding]) -> HuntSummary {
    let mut by_severity: BTreeMap<String, u64> = BTreeMap::new();
    let mut by_rule: BTreeMap<String, u64> = BTreeMap::new();
    for finding in findings {
        *by_severity.entry(finding.severity.clone()).or_insert(0) += 1;
        *by_rule.entry(finding.rule_id.clone()).or_insert(0) += 1;
    }
    HuntSummary {
        total: u64::try_from(findings.len()).unwrap_or(u64::MAX),
        by_severity,
        by_rule,
    }
}

/// Compare `current` findings' fingerprints against `baseline` findings.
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
    new_findings.sort_by(|a, b| {
        (
            a.file.as_str(),
            a.line,
            a.rule_id.as_str(),
            a.fingerprint.as_str(),
        )
            .cmp(&(
                b.file.as_str(),
                b.line,
                b.rule_id.as_str(),
                b.fingerprint.as_str(),
            ))
    });
    fixed_findings.sort_by(|a, b| {
        (
            a.file.as_str(),
            a.line,
            a.rule_id.as_str(),
            a.fingerprint.as_str(),
        )
            .cmp(&(
                b.file.as_str(),
                b.line,
                b.rule_id.as_str(),
                b.fingerprint.as_str(),
            ))
    });
    let mut unchanged: Vec<UnchangedFinding> = current
        .iter()
        .filter(|finding| baseline_by_fp.contains_key(finding.fingerprint.as_str()))
        .map(|finding| UnchangedFinding {
            fingerprint: finding.fingerprint.clone(),
            rule_id: finding.rule_id.clone(),
            severity: finding.severity.clone(),
            file: finding.file.clone(),
            line: finding.line,
        })
        .collect();
    unchanged.sort_by(|a, b| {
        (
            a.file.as_str(),
            a.line,
            a.rule_id.as_str(),
            a.fingerprint.as_str(),
        )
            .cmp(&(
                b.file.as_str(),
                b.line,
                b.rule_id.as_str(),
                b.fingerprint.as_str(),
            ))
    });
    let counts = RecheckCounts {
        new: u64::try_from(new_findings.len()).unwrap_or(u64::MAX),
        fixed: u64::try_from(fixed_findings.len()).unwrap_or(u64::MAX),
        unchanged: u64::try_from(unchanged.len()).unwrap_or(u64::MAX),
    };
    RecheckReport {
        baseline_job_id: baseline_job_id.to_owned(),
        baseline_findings: baseline.len(),
        current_findings: current.len(),
        new: new_findings,
        fixed: fixed_findings,
        unchanged,
        counts,
    }
}

/// Execute one `hunt` claim in the worker process.
///
/// # Errors
///
/// `invalid_job_spec` for a malformed input, unknown profile/mode, invalid scope or missing
/// baseline; `revision_conflict` for a stale workspace pin; `source_repo_not_allowed` /
/// `workspace_git_*` for a refused/failed git source; `source_unavailable` for a missing
/// upload; and `baseline_not_found` when the recheck baseline job does not exist for the
/// tenant.
pub async fn execute(
    pool: &PgPool,
    github_app: Option<&GitHubApp>,
    claim: JobClaim,
) -> Result<Value, JobError> {
    if claim.kind != JobKind::Hunt {
        return Err(invalid_spec(format!(
            "{} is not the hunt job kind",
            claim.kind.as_str()
        )));
    }
    let input: JobInput = serde_json::from_value(claim.input.clone())
        .map_err(|error| invalid_spec(format!("the job input is not a valid JobInput: {error}")))?;
    let Some(spec) = input.hunt.clone() else {
        return Err(invalid_spec(
            "kind hunt requires input.hunt {mode?, profile?, include?, exclude?, baseline_job_id?}"
                .to_owned(),
        ));
    };
    let mode = resolve_mode(&spec).map_err(invalid_spec)?;
    let source = materialize(pool, github_app, &claim, &input).await?;
    let scan = scan_tree(&source.tree, &spec).map_err(invalid_spec)?;
    let recheck = if mode == "recheck" {
        let baseline_id = spec.baseline_job_id.clone().unwrap_or_default();
        let baseline = load_baseline(pool, &claim, &baseline_id).await?;
        Some(build_recheck(&baseline, &scan.findings, &baseline_id))
    } else {
        None
    };
    let result = HuntResult {
        schema: HUNT_SCHEMA.to_owned(),
        mode,
        profile: scan.profile,
        profiles_applied: scan.profiles_applied,
        findings: scan.findings,
        summary: scan.summary,
        files_scanned: scan.files_scanned,
        files_skipped: scan.files_skipped,
        not_scanned: scan.not_scanned,
        not_scanned_truncated: scan.not_scanned_truncated,
        truncated: scan.truncated,
        digest: scan.digest,
        recheck,
    };
    let mut value = serde_json::to_value(&result)
        .map_err(|error| invalid_spec(format!("hunt result could not be serialised: {error}")))?;
    let Value::Object(ref mut object) = value else {
        return Err(invalid_spec("hunt result is not a JSON object".to_owned()));
    };
    object.insert("status".to_owned(), Value::String("succeeded".to_owned()));
    if !source.workspaces.is_empty() {
        object.insert("workspaces".to_owned(), Value::Array(source.workspaces));
    }
    Ok(value)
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
    if job.kind != JobKind::Hunt {
        return Err(invalid_spec(format!(
            "baseline job {baseline_id} is kind {}; recheck needs a hunt job",
            job.kind.as_str()
        )));
    }
    if job.status != JobStatus::Succeeded {
        return Err(invalid_spec(format!(
            "baseline job {baseline_id} is {}; recheck needs a succeeded hunt job",
            job.status.as_str()
        )));
    }
    let Some(result) = job.result else {
        return Err(invalid_spec(format!(
            "baseline job {baseline_id} has no result"
        )));
    };
    if result.get("schema").and_then(Value::as_str) != Some(HUNT_SCHEMA) {
        return Err(invalid_spec(format!(
            "baseline job {baseline_id} result is not a {HUNT_SCHEMA} document"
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

pub(crate) async fn materialize(
    pool: &PgPool,
    github_app: Option<&GitHubApp>,
    claim: &JobClaim,
    input: &JobInput,
) -> Result<Materialized, JobError> {
    let Some(source) = input.source.as_ref() else {
        return Err(invalid_spec("kind hunt requires input.source".to_owned()));
    };
    match source {
        Source::Inline { files } => {
            let mut tree = Tree::new();
            for file in files {
                let path = file.path.as_str();
                validate_path(path).map_err(|error| {
                    invalid_spec(format!("inline source path {path:?}: {error}"))
                })?;
                tree.insert(
                    file.path.clone(),
                    TreeFile::regular(file.text.as_bytes().to_vec(), false),
                );
            }
            Ok(Materialized {
                tree,
                workspaces: Vec::new(),
                commit: None,
            })
        }
        Source::Upload { id, .. } => {
            let blob = store::source_archive_for_tenant(pool, &claim.tenant_id, id)
                .await
                .map_err(app_to_job)?
                .ok_or_else(|| JobError {
                    code: "source_unavailable".to_owned(),
                    message: format!(
                        "source {id} does not exist for this tenant (it may have been reaped)"
                    ),
                    details: None,
                    retryable: false,
                })?;
            let archive = source_archive::read_tree(&blob)
                .map_err(|error| invalid_spec(format!("source archive is invalid: {error}")))?;
            let mut tree = Tree::new();
            for entry in archive.files {
                let path = entry.path.as_str();
                validate_path(path)
                    .map_err(|error| invalid_spec(format!("source path {path:?}: {error}")))?;
                tree.insert(
                    entry.path,
                    TreeFile {
                        data: entry.data,
                        executable: entry.executable,
                        symlink: entry.symlink,
                    },
                );
            }
            Ok(Materialized {
                tree,
                workspaces: Vec::new(),
                commit: None,
            })
        }
        Source::Workspace { id, revision } => {
            let (meta, tree) = workspace_store::load_snapshot(pool, &claim.tenant_id, id)
                .await
                .map_err(app_to_job)?;
            check_revision_pin(id, meta.revision, *revision)?;
            Ok(Materialized {
                tree,
                workspaces: vec![serde_json::json!({"id": id, "revision": meta.revision})],
                commit: None,
            })
        }
        Source::Git { url, git_ref, .. } => {
            let Some(repo) = crate::github_app::github_repo_from_url(url) else {
                return Err(invalid_spec(format!(
                    "kind hunt runs worker-side with no Pod: a git source must be a github.com \
                     repository URL, not {url:?}"
                )));
            };
            let allowlist = crate::tenant_github::source_allowlist(pool, &claim.tenant_id)
                .await
                .map_err(app_to_job)?;
            let fetched = crate::workspace_git::fetch_tree(github_app, &allowlist, &repo, git_ref)
                .await
                .map_err(app_to_job)?;
            Ok(Materialized {
                tree: fetched.tree,
                workspaces: Vec::new(),
                commit: Some(fetched.commit),
            })
        }
    }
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

    #[test]
    fn scan_produces_normalized_sorted_findings_and_digest() {
        let tree = tree_of(&[
            ("src/b.rs", "pub fn b(x: Option<i32>) { x.unwrap(); }\n"),
            ("src/a.rs", "pub fn a() { panic!(\"x\"); }\n"),
            ("README.md", "TODO not scanned\n"),
        ]);
        let scan = scan_tree(&tree, &HuntSpec::default()).expect("scan");
        assert_eq!(scan.profile, "auto");
        assert_eq!(scan.profiles_applied, vec!["rust".to_owned()]);
        let rules: Vec<&str> = scan
            .findings
            .iter()
            .map(|finding| finding.rule_id.as_str())
            .collect();
        assert_eq!(rules, vec!["rust.panic_macro", "rust.unwrap"]);
        assert_eq!(scan.findings[0].file, "src/a.rs");
        assert_eq!(scan.findings[1].file, "src/b.rs");
        assert_eq!(scan.summary.total, 2);
        assert_eq!(scan.summary.by_rule.get("rust.unwrap"), Some(&1));
        assert_eq!(scan.summary.by_severity.get("medium"), Some(&2));
        assert_ne!(scan.digest, "");
        assert_eq!(scan.findings[0].fingerprint.len(), 64);
    }

    #[test]
    fn fingerprints_are_stable_across_line_moves_and_differ_by_rule() {
        let before = tree_of(&[("src/lib.rs", "pub fn a() { panic!(\"x\"); }\n")]);
        let after = tree_of(&[(
            "src/lib.rs",
            "// comment\n\npub fn a() { panic!(\"x\"); }\n",
        )]);
        let spec = HuntSpec {
            profile: Some("rust".to_owned()),
            ..HuntSpec::default()
        };
        let first = scan_tree(&before, &spec).expect("first");
        let second = scan_tree(&after, &spec).expect("second");
        assert_eq!(first.findings.len(), 1);
        assert_eq!(second.findings.len(), 1);
        assert_eq!(
            first.findings[0].fingerprint,
            second.findings[0].fingerprint
        );
        assert_eq!(first.findings[0].line, 1);
        assert_eq!(second.findings[0].line, 3);
    }

    #[test]
    fn include_and_exclude_globs_bound_the_scan() {
        let tree = tree_of(&[
            ("src/keep.rs", "pub fn f() { panic!(\"x\"); }\n"),
            ("vendor/drop.rs", "pub fn g() { panic!(\"y\"); }\n"),
        ]);
        let spec = HuntSpec {
            profile: Some("rust".to_owned()),
            include: vec!["src/**".to_owned()],
            exclude: vec!["vendor/**".to_owned()],
            ..HuntSpec::default()
        };
        let scan = scan_tree(&tree, &spec).expect("scan");
        assert_eq!(scan.findings.len(), 1);
        assert_eq!(scan.findings[0].file, "src/keep.rs");
    }

    #[test]
    fn unknown_profile_is_an_error() {
        let tree = tree_of(&[("src/lib.rs", "pub fn f() {}\n")]);
        let spec = HuntSpec {
            profile: Some("cobol".to_owned()),
            ..HuntSpec::default()
        };
        assert!(scan_tree(&tree, &spec).is_err());
    }

    #[test]
    fn recheck_reports_new_fixed_and_unchanged_by_fingerprint() {
        let baseline = tree_of(&[
            ("src/a.rs", "pub fn a() { panic!(\"x\"); }\n"),
            ("src/b.rs", "pub fn b(x: Option<i32>) { x.unwrap(); }\n"),
        ]);
        let current = tree_of(&[
            ("src/a.rs", "pub fn a() { panic!(\"x\"); }\n"),
            ("src/c.rs", "pub fn c() { unsafe { go(); } }\n"),
        ]);
        let baseline_scan = scan_tree(&baseline, &HuntSpec::default()).expect("baseline");
        let current_scan = scan_tree(&current, &HuntSpec::default()).expect("current");
        let report = build_recheck(&baseline_scan.findings, &current_scan.findings, "job-base");
        assert_eq!(report.baseline_job_id, "job-base");
        assert_eq!(report.counts.unchanged, 1);
        assert_eq!(report.counts.new, 1);
        assert_eq!(report.counts.fixed, 1);
        assert_eq!(report.new[0].rule_id, "rust.unsafe_block");
        assert_eq!(report.fixed[0].rule_id, "rust.unwrap");
        assert_eq!(report.unchanged[0].rule_id, "rust.panic_macro");
    }

    #[test]
    fn mode_validation_rejects_incomplete_recheck_and_baseline_on_hunt() {
        assert_eq!(resolve_mode(&HuntSpec::default()).expect("hunt"), "hunt");
        assert_eq!(
            resolve_mode(&HuntSpec {
                baseline_job_id: Some("id".to_owned()),
                ..HuntSpec::default()
            })
            .expect("recheck"),
            "recheck"
        );
        assert!(
            resolve_mode(&HuntSpec {
                mode: Some("recheck".to_owned()),
                ..HuntSpec::default()
            })
            .is_err()
        );
        assert!(
            resolve_mode(&HuntSpec {
                mode: Some("hunt".to_owned()),
                baseline_job_id: Some("id".to_owned()),
                ..HuntSpec::default()
            })
            .is_err()
        );
        assert!(
            resolve_mode(&HuntSpec {
                mode: Some("other".to_owned()),
                ..HuntSpec::default()
            })
            .is_err()
        );
    }
}
