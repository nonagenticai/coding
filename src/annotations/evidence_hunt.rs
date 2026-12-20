//! Bug-hunter evidence collector for `POST /api/evidence/bug_hunt`.
//!
//! Reads a succeeded hunt job's result (explicit job id or the latest succeeded hunt job for
//! the workspace), or falls back to the same deterministic detectors over the pinned workspace
//! revision when no hunt job exists. Findings are paired with bounded source slices and the
//! workspace commit log; line-level blame is reported as missing rather than invented. No fix
//! or patch is generated.

use std::collections::BTreeSet;

use serde_json::{Value, json};

use crate::AppState;
use crate::domain::{JobKind, validate_uuid};
use crate::error::AppError;
use crate::hunt::{self, HuntResult, HuntScan, HuntSpec};
use crate::routes::annotations::engine::bundle::{
    EvidenceContext, RawFinding, base_draft, filtered_text_tree, job_citation, load_revision_tree,
    scope_from_view, table_citation,
};
use crate::routes::annotations::engine::types::{EvidenceBugHuntRequest, EvidenceBundle};
use crate::routes::annotations::engine::validate::validate_evidence_query;
use crate::store;
use crate::symbols;
use crate::tenant::TenantId;
use crate::workspace::PathFilter;

const MAX_GIT_LOG_COMMITS: i64 = 20;
const MAX_COMMIT_MESSAGE_BYTES: usize = 1_000;

/// Request handler core for `POST /api/evidence/bug_hunt`.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid workspace id/revision/scope/job id/cap or a non-hunt
/// job, `workspace_not_found`/`revision_not_found`/`AppError::NotFound` (404), and
/// `AppError::Database`.
pub async fn bug_hunt(
    state: &AppState,
    tenant: &TenantId,
    req: &EvidenceBugHuntRequest,
) -> Result<EvidenceBundle, AppError> {
    let query = validate_evidence_query(
        &req.workspace_id,
        req.revision,
        req.path_prefix.as_deref(),
        &req.include,
        &req.exclude,
        &req.languages,
        req.max_items,
    )
    .map_err(AppError::BadRequest)?;
    if let Some(job_id) = req.job_id.as_deref() {
        validate_uuid(job_id, "job_id").map_err(|error| AppError::BadRequest(error.message))?;
    }
    let (_meta, revision, tree) = load_revision_tree(
        &state.pool,
        tenant.as_str(),
        &query.workspace_id,
        query.revision,
    )
    .await?;
    let scope = scope_from_view(&query.scope);
    let ctx = EvidenceContext {
        pool: &state.pool,
        tenant: tenant.as_str(),
        workspace_id: &query.workspace_id,
        revision,
        revision_requested: query.revision,
        scope_view: &query.scope,
        scope: &scope,
        tree: &tree,
        max_items: query.max_items,
    };
    collect_bug_hunt(&ctx, req.job_id.as_deref()).await
}

fn hunt_finding_to_raw(
    finding: &hunt::Finding,
    job_id: Option<&str>,
    filter: &PathFilter,
    languages: &BTreeSet<String>,
) -> Option<RawFinding> {
    if !filter.matches(&finding.file) {
        return None;
    }
    if !languages.is_empty() {
        let language = symbols::language_name(&finding.file).to_ascii_lowercase();
        if !languages.contains(&language) {
            return None;
        }
    }
    Some(
        RawFinding::new(
            "hunt",
            finding.rule_id.clone(),
            finding.category.clone(),
            &finding.severity,
            format!("Bug hunter rule {}", finding.rule_id),
            finding.message.clone(),
        )
        .at_path(finding.file.clone(), Some(finding.line), Some(finding.line))
        .with_evidence(finding.evidence.clone())
        .with_details(json!({
            "fingerprint": finding.fingerprint,
            "column": finding.column,
            "job_id": job_id,
        })),
    )
}

fn language_filter(
    scope_view: &crate::routes::annotations::engine::types::EvidenceScopeView,
) -> BTreeSet<String> {
    scope_view
        .languages
        .iter()
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| !value.is_empty())
        .collect()
}

fn summary_json(summary: &hunt::HuntSummary) -> Value {
    json!({
        "total": summary.total,
        "by_severity": summary.by_severity,
        "by_rule": summary.by_rule,
    })
}

fn job_hunt_metrics(job_id: &str, result: &HuntResult) -> Value {
    let recheck = result.recheck.as_ref().map(|report| {
        json!({
            "baseline_job_id": report.baseline_job_id,
            "baseline_findings": report.baseline_findings,
            "current_findings": report.current_findings,
            "counts": {
                "new": report.counts.new,
                "fixed": report.counts.fixed,
                "unchanged": report.counts.unchanged,
            },
            "new_returned": report.new.len(),
            "fixed_returned": report.fixed.len(),
            "unchanged_returned": report.unchanged.len(),
        })
    });
    json!({
        "source": "hunt_job",
        "job_id": job_id,
        "mode": result.mode,
        "profile": result.profile,
        "profiles_applied": result.profiles_applied,
        "files_scanned": result.files_scanned,
        "files_skipped": result.files_skipped,
        "not_scanned": result.not_scanned,
        "not_scanned_truncated": result.not_scanned_truncated,
        "truncated": result.truncated,
        "digest": result.digest,
        "summary": summary_json(&result.summary),
        "recheck": recheck,
        "generated_fix": false,
    })
}

fn scan_hunt_metrics(scan: &HuntScan) -> Value {
    json!({
        "source": "workspace_revision_scan",
        "mode": "hunt",
        "profile": scan.profile,
        "profiles_applied": scan.profiles_applied,
        "files_scanned": scan.files_scanned,
        "files_skipped": scan.files_skipped,
        "not_scanned": scan.not_scanned,
        "not_scanned_truncated": scan.not_scanned_truncated,
        "truncated": scan.truncated,
        "digest": scan.digest,
        "summary": summary_json(&scan.summary),
        "generated_fix": false,
    })
}

#[derive(Debug, sqlx::FromRow)]
struct CommitRow {
    commit_id: String,
    branch: String,
    revision: i64,
    message: String,
    author: Option<String>,
    created_at: String,
}

#[allow(clippy::too_many_lines)] // reason: one bounded bug-hunt signal assembly from jobs and hunts.
async fn collect_bug_hunt(
    ctx: &EvidenceContext<'_>,
    explicit_job_id: Option<&str>,
) -> Result<EvidenceBundle, AppError> {
    let filter = PathFilter::new(
        ctx.scope_view.path_prefix.as_deref(),
        &ctx.scope_view.include,
        &ctx.scope_view.exclude,
    )
    .map_err(|error| AppError::BadRequest(error.to_string()))?;
    let languages = language_filter(ctx.scope_view);
    let mut job_signal_available = false;
    let selected_job: Option<(String, Value)> = if let Some(job_id) = explicit_job_id {
        let job = store::get_job(ctx.pool, ctx.tenant, job_id).await?;
        if job.kind != JobKind::Hunt {
            return Err(AppError::BadRequest(format!(
                "job {job_id} is a {} job, not a hunt job",
                job.kind.as_str()
            )));
        }
        if let Some(job_workspace) = job.workspace_id.as_deref()
            && job_workspace != ctx.workspace_id
        {
            return Err(AppError::BadRequest(
                "job_id belongs to a different workspace".to_owned(),
            ));
        }
        job_signal_available = job.status.is_terminal();
        Some((job.id, job.result.unwrap_or(Value::Null)))
    } else {
        let latest: Option<(String, Value)> = sqlx::query_as(
            r"
            SELECT id::text AS id, result
            FROM jobs
            WHERE tenant_id = $1 AND workspace_id = $2::uuid
              AND kind = 'hunt' AND status = 'succeeded' AND result IS NOT NULL
            ORDER BY finished_at DESC NULLS LAST, queued_at DESC, id DESC
            LIMIT 1
            ",
        )
        .bind(ctx.tenant)
        .bind(ctx.workspace_id)
        .fetch_optional(ctx.pool)
        .await?;
        if latest.is_some() {
            job_signal_available = true;
        }
        latest
    };
    let mut draft = base_draft(
        "bug_hunt",
        None,
        ctx.workspace_id,
        ctx.revision,
        ctx.revision_requested,
        ctx.scope_view,
        ctx.max_items,
        "Deterministic bug-hunter findings with bounded source slices and workspace commit log \
         evidence. No generated fix, no patch, no prose and no model verdict are produced.",
    );
    let mut hunts_metrics: Vec<Value> = Vec::new();
    if let Some((job_id, result)) = selected_job {
        draft.add_citation(job_citation(
            ctx.workspace_id,
            ctx.revision,
            &job_id,
            "hunt job whose findings are reported",
        ));
        match serde_json::from_value::<HuntResult>(result) {
            Ok(parsed) => {
                for finding in &parsed.findings {
                    if let Some(raw) =
                        hunt_finding_to_raw(finding, Some(&job_id), &filter, &languages)
                    {
                        draft.add_finding(raw);
                    }
                }
                hunts_metrics.push(job_hunt_metrics(&job_id, &parsed));
                draft.add_signal(
                    "hunt_job",
                    "available",
                    None,
                    json!({
                        "job_id": job_id,
                        "mode": parsed.mode,
                        "profile": parsed.profile,
                        "findings_total": parsed.summary.total,
                        "truncated": parsed.truncated,
                    }),
                );
            }
            Err(error) => {
                draft.add_signal(
                    "hunt_job",
                    "degraded",
                    Some("hunt job result could not be parsed as coding.hunt/1"),
                    json!({"job_id": job_id, "error": error.to_string()}),
                );
            }
        }
        if !job_signal_available {
            draft.add_signal(
                "hunt_job_terminal",
                "degraded",
                Some("hunt job is not terminal; its result may be incomplete"),
                json!({"job_id": job_id}),
            );
        }
    } else {
        let filtered_tree = filtered_text_tree(ctx.tree, ctx.scope)?;
        let spec = HuntSpec::default();
        match hunt::scan_tree(&filtered_tree, &spec) {
            Ok(scan) => {
                for finding in &scan.findings {
                    if let Some(raw) = hunt_finding_to_raw(finding, None, &filter, &languages) {
                        draft.add_finding(raw);
                    }
                }
                hunts_metrics.push(scan_hunt_metrics(&scan));
                draft.add_signal(
                    "hunt_revision_scan",
                    if scan.truncated {
                        "degraded"
                    } else {
                        "available"
                    },
                    scan.truncated.then_some("hunt scan cap truncated findings"),
                    json!({
                        "profile": scan.profile,
                        "profiles_applied": scan.profiles_applied,
                        "files_scanned": scan.files_scanned,
                        "files_skipped": scan.files_skipped,
                        "findings_total": scan.summary.total,
                        "digest": scan.digest,
                    }),
                );
            }
            Err(error) => {
                draft.add_signal(
                    "hunt_revision_scan",
                    "degraded",
                    Some("deterministic hunt scan over the workspace revision failed"),
                    json!({"error": error}),
                );
            }
        }
        draft.add_signal(
            "hunt_job",
            "missing",
            Some(
                "no succeeded hunt job for this workspace; findings come from a deterministic \
                 scan over the pinned workspace revision",
            ),
            json!({}),
        );
    }
    let commits: Vec<CommitRow> = sqlx::query_as(
        r#"
        SELECT commit_id,
               branch,
               revision,
               message,
               author,
               to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at
        FROM workspace_git_commits
        WHERE tenant_id = $1 AND workspace_id = $2::uuid
        ORDER BY created_at DESC, commit_id DESC
        LIMIT $3
        "#,
    )
    .bind(ctx.tenant)
    .bind(ctx.workspace_id)
    .bind(MAX_GIT_LOG_COMMITS)
    .fetch_all(ctx.pool)
    .await?;
    let commit_values: Vec<Value> = commits
        .iter()
        .map(|commit| {
            draft.add_citation(table_citation(
                ctx.workspace_id,
                ctx.revision,
                "workspace_git_commits",
                &commit.commit_id,
                "workspace commit log entry",
            ));
            json!({
                "commit_id": commit.commit_id,
                "branch": commit.branch,
                "revision": commit.revision,
                "message": crate::intelligence::truncate(&commit.message, MAX_COMMIT_MESSAGE_BYTES),
                "author": commit.author,
                "created_at": commit.created_at,
            })
        })
        .collect();
    if commits.is_empty() {
        draft.add_signal(
            "git_log",
            "missing",
            Some("no workspace git commits recorded for this workspace"),
            json!({}),
        );
    } else {
        draft.add_signal(
            "git_log",
            "available",
            None,
            json!({"commits_returned": commits.len(), "limit": MAX_GIT_LOG_COMMITS}),
        );
    }
    draft.add_signal(
        "line_blame",
        "missing",
        Some(
            "line-level blame is not stored; workspace_git_commits provides the commit log and \
             commit-to-revision mapping only",
        ),
        json!({}),
    );
    draft.set_metrics(json!({
        "hunt": if hunts_metrics.is_empty() { Value::Null } else { hunts_metrics.remove(0) },
        "git_log": {
            "commits": commit_values,
            "commits_returned": commits.len(),
            "limit": MAX_GIT_LOG_COMMITS,
        },
        "generated_fix": false,
    }));
    Ok(draft.finish(ctx.tree))
}

/// Exposed for tests: apply the request scope filter to one hunt finding.
#[cfg(test)]
#[must_use]
pub(crate) fn filter_hunt_finding_for_test(
    finding: &hunt::Finding,
    prefix: Option<&str>,
    include: &[String],
    exclude: &[String],
) -> bool {
    PathFilter::new(prefix, include, exclude).is_ok_and(|filter| filter.matches(&finding.file))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(file: &str) -> hunt::Finding {
        hunt::Finding {
            rule_id: "rust.unwrap".to_owned(),
            severity: "high".to_owned(),
            category: "bug".to_owned(),
            message: "unwrap() may panic".to_owned(),
            file: file.to_owned(),
            line: 3,
            column: 5,
            evidence: "let x = y.unwrap();".to_owned(),
            fingerprint: "fp".to_owned(),
        }
    }

    #[test]
    fn hunt_findings_are_filtered_and_serialized() {
        let filter = PathFilter::new(Some("src"), &["**/*.rs".to_owned()], &[]).expect("filter");
        let languages: BTreeSet<String> = ["rust".to_owned()].into_iter().collect();
        let raw = hunt_finding_to_raw(&finding("src/lib.rs"), Some("job-1"), &filter, &languages)
            .expect("kept");
        assert_eq!(raw.rule_id, "rust.unwrap");
        assert_eq!(raw.path.as_deref(), Some("src/lib.rs"));
        assert_eq!(raw.evidence.as_deref(), Some("let x = y.unwrap();"));
        assert!(hunt_finding_to_raw(&finding("other/lib.rs"), None, &filter, &languages).is_none());
        let wrong_language: BTreeSet<String> = ["python".to_owned()].into_iter().collect();
        assert!(
            hunt_finding_to_raw(&finding("src/lib.rs"), None, &filter, &wrong_language).is_none()
        );
        assert!(filter_hunt_finding_for_test(
            &finding("src/a.rs"),
            Some("src"),
            &[],
            &[]
        ));
    }

    #[test]
    fn hunt_summary_and_flags_are_explicit() {
        let scan = HuntScan {
            profile: "auto".to_owned(),
            profiles_applied: vec!["rust".to_owned()],
            findings: vec![finding("src/a.rs")],
            summary: hunt::HuntSummary {
                total: 1,
                by_severity: [("high".to_owned(), 1_u64)].into_iter().collect(),
                by_rule: [("rust.unwrap".to_owned(), 1_u64)].into_iter().collect(),
            },
            files_scanned: 1,
            files_skipped: 0,
            not_scanned: Vec::new(),
            not_scanned_truncated: false,
            truncated: false,
            digest: "digest".to_owned(),
        };
        let value = scan_hunt_metrics(&scan);
        assert_eq!(value["generated_fix"], false);
        assert_eq!(value["summary"]["total"], 1);
        assert_eq!(value["source"], "workspace_revision_scan");
    }
}
