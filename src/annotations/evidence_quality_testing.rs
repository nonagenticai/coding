//! Quality and testing evidence collectors for `POST /api/evidence/insights` and the
//! `POST /api/evidence/test_failure` bundle.
//!
//! Quality reads persisted `quality_scores`, deterministic duplication facts and recorded test
//! history; it never recomputes or persists a score. Testing and test-failure bundles read
//! `test_runs`/`test_cases`, reuse the testing wave's flaky/metrics engine, compute the
//! workspace base-snapshot diff and deterministic impact candidates.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use crate::domain::{Job, validate_uuid};
use crate::error::AppError;
use crate::intelligence::{impact, truncate};
use crate::routes::annotations::engine::bundle::{
    EvidenceContext, RawFinding, base_draft, job_citation, load_revision_tree, run_citation,
    scope_from_view, select_scope, table_citation,
};
use crate::routes::annotations::engine::evidence_structural::compute_duplication;
#[cfg(test)]
use crate::routes::annotations::engine::types::MAX_EVIDENCE_ITEMS;
use crate::routes::annotations::engine::types::{EvidenceBundle, EvidenceTestFailureRequest};
use crate::routes::annotations::engine::validate::validate_evidence_query;
use crate::routes::testing::engine::history::{
    FlakyRequest, MetricsRequest, flaky, metrics as test_history_metrics,
};
use crate::store;
use crate::tenant::TenantId;
use crate::workspace;
#[cfg(test)]
use crate::workspace::Tree;
use crate::{AppState, workspace_store};

/// Largest diff text included in a test-failure bundle, in bytes.
const MAX_TEST_DIFF_BYTES: usize = 32 * 1024;
/// Most changed paths fed to the impact computation.
const MAX_IMPACT_CHANGED_PATHS: usize = 500;
/// Largest failure message kept in a test-failure finding.
const MAX_FAILURE_MESSAGE_BYTES: usize = 1_000;

#[derive(Debug, sqlx::FromRow)]
struct QualityScoreRow {
    id: String,
    score: Option<f64>,
    grade: String,
    signals: Value,
    missing_signals: Vec<String>,
    created_at: String,
}

#[derive(Debug, sqlx::FromRow)]
struct RunFactRow {
    id: String,
    job_id: Option<String>,
    source: String,
    label: Option<String>,
    status: String,
    total: i32,
    passed: i32,
    failed: i32,
    skipped: i32,
    duration_ms: Option<i64>,
    reported: bool,
    cases_complete: bool,
    coverage_percent: Option<f64>,
    build_scope: Option<Value>,
    created_at: String,
}

#[derive(Debug, sqlx::FromRow)]
struct FailedCaseRow {
    run_id: String,
    job_id: Option<String>,
    name: String,
    message: Option<String>,
    duration_ms: Option<i64>,
    run_status: String,
    created_at: String,
}

#[allow(clippy::too_many_lines)] // reason: one persisted-quality and duplication assembly with signals.
pub(crate) async fn collect_quality(ctx: &EvidenceContext<'_>) -> Result<EvidenceBundle, AppError> {
    let duplication = compute_duplication(ctx.tree, ctx.scope, ctx.max_items)?;
    let rows: Vec<QualityScoreRow> = sqlx::query_as(
        r#"
        SELECT id::text AS id,
               score,
               grade,
               signals,
               missing_signals,
               to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at
        FROM quality_scores
        WHERE tenant_id = $1 AND workspace_id = $2::uuid
        ORDER BY created_at DESC, id DESC
        LIMIT 5
        "#,
    )
    .bind(ctx.tenant)
    .bind(ctx.workspace_id)
    .fetch_all(ctx.pool)
    .await?;
    let test_metrics = test_history_metrics(
        ctx.pool,
        ctx.tenant,
        &MetricsRequest {
            workspace_id: Some(ctx.workspace_id.to_owned()),
            limit: Some(50),
        },
    )
    .await?;
    let test_metrics_value = serde_json::to_value(&test_metrics).unwrap_or(Value::Null);
    let mut draft = base_draft(
        "insights",
        Some("quality"),
        ctx.workspace_id,
        ctx.revision,
        ctx.revision_requested,
        ctx.scope_view,
        ctx.max_items,
        "Deterministic quality facts: persisted quality scores, bounded structural duplication \
         facts and recorded test history. Missing signals are never treated as perfect. This \
         bundle does not recompute or persist a quality score and contains no generated prose, \
         no model verdict and no generated fix.",
    );
    for (index, row) in rows.iter().enumerate() {
        draft.add_citation(table_citation(
            ctx.workspace_id,
            ctx.revision,
            "quality_scores",
            &row.id,
            "persisted quality score",
        ));
        if index == 0 {
            for signal in &row.missing_signals {
                draft.add_finding(
                    RawFinding::new(
                        "quality_score",
                        "quality.missing_signal",
                        "quality",
                        "info",
                        format!("Quality signal {signal} missing"),
                        format!(
                            "persisted quality score {} (grade {}) has no {signal} signal",
                            row.id, row.grade
                        ),
                    )
                    .with_details(json!({
                        "score_id": row.id,
                        "grade": row.grade,
                        "signal": signal,
                        "created_at": row.created_at,
                    })),
                );
            }
            if row.grade == "F" || row.grade == "D" {
                let severity = if row.grade == "F" { "high" } else { "medium" };
                draft.add_finding(
                    RawFinding::new(
                        "quality_score",
                        "quality.low_score",
                        "quality",
                        severity,
                        format!("Persisted quality grade {}", row.grade),
                        format!(
                            "persisted quality score {} has grade {} (score {})",
                            row.id,
                            row.grade,
                            row.score
                                .map_or_else(|| "null".to_owned(), |value| value.to_string())
                        ),
                    )
                    .with_details(json!({
                        "score_id": row.id,
                        "score": row.score,
                        "grade": row.grade,
                        "created_at": row.created_at,
                    })),
                );
            }
            if row.grade == "insufficient_data" {
                draft.add_finding(
                    RawFinding::new(
                        "quality_score",
                        "quality.insufficient_data",
                        "quality",
                        "info",
                        "Persisted quality score has insufficient data",
                        format!(
                            "persisted quality score {} has grade insufficient_data",
                            row.id
                        ),
                    )
                    .with_details(json!({
                        "score_id": row.id,
                        "missing_signals": row.missing_signals,
                        "created_at": row.created_at,
                    })),
                );
            }
        }
    }
    for finding in duplication.findings {
        draft.add_finding(finding);
    }
    for (path, start, end) in &duplication.slices {
        draft.add_slice(path.clone(), *start, (*end).max(*start));
    }
    let history_rows: Vec<Value> = rows
        .iter()
        .map(|row| {
            json!({
                "id": row.id,
                "score": row.score,
                "grade": row.grade,
                "signals": row.signals,
                "missing_signals": row.missing_signals,
                "created_at": row.created_at,
            })
        })
        .collect();
    let latest = history_rows.first().cloned().unwrap_or(Value::Null);
    let runs_recorded = test_metrics_value["runs"].as_u64().unwrap_or(0);
    draft.set_metrics(json!({
        "quality_scores": {
            "latest": latest,
            "history": history_rows,
            "count_returned": rows.len(),
            "window": 5,
        },
        "duplication": duplication.metrics,
        "test_metrics": test_metrics_value,
        "policy": {
            "missing_signals_are_never_perfect": true,
            "recomputes_score": false,
            "persists_score": false,
        },
    }));
    if rows.is_empty() {
        draft.add_signal(
            "persisted_quality_scores",
            "missing",
            Some("no persisted quality score; run POST /api/quality/check to record one"),
            json!({}),
        );
    } else {
        draft.add_signal(
            "persisted_quality_scores",
            "available",
            None,
            json!({"count_returned": rows.len(), "latest_id": rows[0].id, "latest_grade": rows[0].grade}),
        );
    }
    let dup_status = if !duplication.available {
        "missing"
    } else if duplication.truncated {
        "degraded"
    } else {
        "available"
    };
    let dup_reason = if !duplication.available {
        Some("no duplicate-analyzable source files in the requested scope")
    } else if duplication.truncated {
        Some("duplication cap or input cap reached; duplication facts may be incomplete")
    } else {
        None
    };
    draft.add_signal(
        "duplication_signal",
        dup_status,
        dup_reason,
        json!({
            "available": duplication.available,
            "truncated": duplication.truncated,
            "ratio_bp": duplication.metrics["ratio_bp"],
        }),
    );
    if runs_recorded == 0 {
        draft.add_signal(
            "test_history",
            "missing",
            Some("no test run history recorded for this workspace"),
            json!({}),
        );
    } else {
        draft.add_signal(
            "test_history",
            "available",
            None,
            json!({"runs": runs_recorded}),
        );
    }
    draft.add_signal(
        "quality_score_computation",
        "missing",
        Some(
            "quality scoring is the separate POST /api/quality/check route; this evidence bundle \
             only reads persisted scores and deterministic signals",
        ),
        json!({}),
    );
    Ok(draft.finish(ctx.tree))
}

#[allow(clippy::too_many_lines)] // reason: one run-history, failure and flaky-metric assembly.
pub(crate) async fn collect_testing(ctx: &EvidenceContext<'_>) -> Result<EvidenceBundle, AppError> {
    let test_metrics = test_history_metrics(
        ctx.pool,
        ctx.tenant,
        &MetricsRequest {
            workspace_id: Some(ctx.workspace_id.to_owned()),
            limit: Some(50),
        },
    )
    .await?;
    let test_metrics_value = serde_json::to_value(&test_metrics).unwrap_or(Value::Null);
    let flaky_limit = ctx.max_items.clamp(1, 100);
    let flaky_response = flaky(
        ctx.pool,
        ctx.tenant,
        &FlakyRequest {
            workspace_id: ctx.workspace_id.to_owned(),
            min_runs: None,
            limit: Some(flaky_limit),
        },
    )
    .await?;
    let flaky_value = serde_json::to_value(&flaky_response).unwrap_or(Value::Null);
    let limit = i64::from(ctx.max_items);
    let runs: Vec<RunFactRow> = sqlx::query_as(
        r#"
        SELECT id::text AS id,
               job_id::text AS job_id,
               source,
               label,
               status,
               total,
               passed,
               failed,
               skipped,
               duration_ms,
               reported,
               cases_complete,
               coverage_percent,
               build_scope,
               to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at
        FROM test_runs
        WHERE tenant_id = $1 AND workspace_id = $2::uuid
        ORDER BY created_at DESC, id DESC
        LIMIT $3
        "#,
    )
    .bind(ctx.tenant)
    .bind(ctx.workspace_id)
    .bind(limit)
    .fetch_all(ctx.pool)
    .await?;
    let failed_cases: Vec<FailedCaseRow> = sqlx::query_as(
        r#"
        SELECT c.run_id::text AS run_id,
               r.job_id::text AS job_id,
               c.name,
               c.message,
               c.duration_ms,
               r.status AS run_status,
               to_char(r.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at
        FROM test_cases c
        JOIN test_runs r ON r.id = c.run_id AND r.tenant_id = c.tenant_id
        WHERE c.tenant_id = $1 AND c.workspace_id = $2::uuid AND c.status = 'failed'
        ORDER BY r.created_at DESC, c.id DESC
        LIMIT $3
        "#,
    )
    .bind(ctx.tenant)
    .bind(ctx.workspace_id)
    .bind(limit)
    .fetch_all(ctx.pool)
    .await?;
    let mut draft = base_draft(
        "insights",
        Some("testing"),
        ctx.workspace_id,
        ctx.revision,
        ctx.revision_requested,
        ctx.scope_view,
        ctx.max_items,
        "Deterministic testing facts: recorded test-run history, failed case rows, flaky \
         statistics from the testing engine and aggregate test metrics. Contains no generated \
         prose, no model verdict and no generated fix.",
    );
    for case in &failed_cases {
        let message = case
            .message
            .as_deref()
            .filter(|text| !text.trim().is_empty())
            .map_or_else(
                || format!("test recorded as failed in run {}", case.run_id),
                |text| truncate(text, MAX_FAILURE_MESSAGE_BYTES),
            );
        draft.add_finding(
            RawFinding::new(
                "test_history",
                "testing.failed_case",
                "test_failure",
                "medium",
                format!("Failed test {}", case.name),
                message,
            )
            .with_details(json!({
                "run_id": case.run_id,
                "job_id": case.job_id,
                "run_status": case.run_status,
                "duration_ms": case.duration_ms,
                "created_at": case.created_at,
            })),
        );
    }
    for run in &runs {
        draft.add_citation(run_citation(
            ctx.workspace_id,
            ctx.revision,
            &run.id,
            "recorded test run",
        ));
    }
    let run_values: Vec<Value> = runs.iter().map(run_fact_json).collect();
    let failure_values: Vec<Value> = failed_cases
        .iter()
        .map(|case| {
            json!({
                "run_id": case.run_id,
                "job_id": case.job_id,
                "name": case.name,
                "message": case
                    .message
                    .as_deref()
                    .map(|text| truncate(text, MAX_FAILURE_MESSAGE_BYTES)),
                "duration_ms": case.duration_ms,
                "run_status": case.run_status,
                "created_at": case.created_at,
            })
        })
        .collect();
    draft.set_metrics(json!({
        "run_history": {
            "runs": run_values,
            "runs_returned": runs.len(),
            "limit": ctx.max_items,
        },
        "test_metrics": test_metrics_value,
        "flaky": flaky_value,
        "failed_cases": {
            "cases": failure_values,
            "cases_returned": failed_cases.len(),
        },
    }));
    if runs.is_empty() {
        draft.add_signal(
            "test_history",
            "missing",
            Some("no test run history recorded for this workspace"),
            json!({}),
        );
        draft.add_signal(
            "flaky_statistics",
            "missing",
            Some("no recorded runs to evaluate flakiness"),
            json!({}),
        );
    } else {
        draft.add_signal(
            "test_history",
            "available",
            None,
            json!({"runs_returned": runs.len()}),
        );
        draft.add_signal(
            "flaky_statistics",
            "available",
            None,
            json!({
                "min_runs": flaky_response.min_runs,
                "runs_considered": flaky_response.runs_considered,
                "candidates": flaky_response.tests.len(),
                "truncated": flaky_response.truncated,
            }),
        );
    }
    if failed_cases.is_empty() {
        draft.add_signal(
            "failed_cases",
            "available",
            None,
            json!({"cases_returned": 0}),
        );
    } else {
        draft.add_signal(
            "failed_cases",
            "available",
            None,
            json!({"cases_returned": failed_cases.len()}),
        );
    }
    Ok(draft.finish(ctx.tree))
}

fn run_fact_json(run: &RunFactRow) -> Value {
    json!({
        "id": run.id,
        "job_id": run.job_id,
        "source": run.source,
        "label": run.label,
        "status": run.status,
        "total": run.total,
        "passed": run.passed,
        "failed": run.failed,
        "skipped": run.skipped,
        "duration_ms": run.duration_ms,
        "reported": run.reported,
        "cases_complete": run.cases_complete,
        "coverage_percent": run.coverage_percent,
        "build_scope": run.build_scope,
        "created_at": run.created_at,
    })
}

/// Request handler core for `POST /api/evidence/test_failure`.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid workspace id/revision/scope/job id/cap,
/// `workspace_not_found`/`revision_not_found`/`AppError::NotFound` (404), and
/// `AppError::Database`.
pub async fn test_failure(
    state: &AppState,
    tenant: &TenantId,
    req: &EvidenceTestFailureRequest,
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
    collect_test_failure(&ctx, req.job_id.as_deref()).await
}

#[allow(clippy::too_many_lines)] // reason: one linear assembly of history, failures, diff and impact.
async fn collect_test_failure(
    ctx: &EvidenceContext<'_>,
    job_id: Option<&str>,
) -> Result<EvidenceBundle, AppError> {
    let limit = i64::from(ctx.max_items);
    let runs: Vec<RunFactRow> = sqlx::query_as(
        r#"
        SELECT id::text AS id,
               job_id::text AS job_id,
               source,
               label,
               status,
               total,
               passed,
               failed,
               skipped,
               duration_ms,
               reported,
               cases_complete,
               coverage_percent,
               build_scope,
               to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at
        FROM test_runs
        WHERE tenant_id = $1 AND workspace_id = $2::uuid
        ORDER BY created_at DESC, id DESC
        LIMIT $3
        "#,
    )
    .bind(ctx.tenant)
    .bind(ctx.workspace_id)
    .bind(limit)
    .fetch_all(ctx.pool)
    .await?;
    let failed_cases: Vec<FailedCaseRow> = sqlx::query_as(
        r#"
        SELECT c.run_id::text AS run_id,
               r.job_id::text AS job_id,
               c.name,
               c.message,
               c.duration_ms,
               r.status AS run_status,
               to_char(r.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at
        FROM test_cases c
        JOIN test_runs r ON r.id = c.run_id AND r.tenant_id = c.tenant_id
        WHERE c.tenant_id = $1 AND c.workspace_id = $2::uuid AND c.status = 'failed'
        ORDER BY r.created_at DESC, c.id DESC
        LIMIT $3
        "#,
    )
    .bind(ctx.tenant)
    .bind(ctx.workspace_id)
    .bind(limit)
    .fetch_all(ctx.pool)
    .await?;
    let test_metrics = test_history_metrics(
        ctx.pool,
        ctx.tenant,
        &MetricsRequest {
            workspace_id: Some(ctx.workspace_id.to_owned()),
            limit: Some(50),
        },
    )
    .await?;
    let test_metrics_value = serde_json::to_value(&test_metrics).unwrap_or(Value::Null);
    let flaky_limit = ctx.max_items.clamp(1, 100);
    let flaky_response = flaky(
        ctx.pool,
        ctx.tenant,
        &FlakyRequest {
            workspace_id: ctx.workspace_id.to_owned(),
            min_runs: None,
            limit: Some(flaky_limit),
        },
    )
    .await?;
    let flaky_value = serde_json::to_value(&flaky_response).unwrap_or(Value::Null);
    let mut draft = base_draft(
        "test_failure",
        None,
        ctx.workspace_id,
        ctx.revision,
        ctx.revision_requested,
        ctx.scope_view,
        ctx.max_items,
        "Deterministic test-failure evidence: parsed failure rows, bounded run history, workspace \
         base-snapshot diff, flaky statistics and graph impact candidates. Intended as input to \
         an external failure-analysis, recommendation or prediction caller. Contains no \
         generated prose, no model verdict and no generated fix.",
    );
    let mut parsed_failure_values: Vec<Value> = Vec::new();
    for case in &failed_cases {
        let message = case
            .message
            .as_deref()
            .filter(|text| !text.trim().is_empty())
            .map_or_else(
                || format!("test recorded as failed in run {}", case.run_id),
                |text| truncate(text, MAX_FAILURE_MESSAGE_BYTES),
            );
        draft.add_finding(
            RawFinding::new(
                "test_history",
                "testing.failed_case",
                "test_failure",
                "medium",
                format!("Failed test {}", case.name),
                message.clone(),
            )
            .with_details(json!({
                "run_id": case.run_id,
                "job_id": case.job_id,
                "run_status": case.run_status,
                "duration_ms": case.duration_ms,
                "created_at": case.created_at,
            })),
        );
        parsed_failure_values.push(json!({
            "source": "test_history",
            "run_id": case.run_id,
            "job_id": case.job_id,
            "name": case.name,
            "message": message,
            "duration_ms": case.duration_ms,
            "run_status": case.run_status,
            "created_at": case.created_at,
        }));
    }
    for run in &runs {
        draft.add_citation(run_citation(
            ctx.workspace_id,
            ctx.revision,
            &run.id,
            "recorded test run",
        ));
    }
    let job: Option<Job> = match job_id {
        Some(raw_id) => {
            validate_uuid(raw_id, "job_id").map_err(|error| AppError::BadRequest(error.message))?;
            let job = store::get_job(ctx.pool, ctx.tenant, raw_id).await?;
            if let Some(job_workspace) = job.workspace_id.as_deref()
                && job_workspace != ctx.workspace_id
            {
                return Err(AppError::BadRequest(
                    "job_id belongs to a different workspace".to_owned(),
                ));
            }
            draft.add_citation(job_citation(
                ctx.workspace_id,
                ctx.revision,
                &job.id,
                "test failure job",
            ));
            Some(job)
        }
        None => None,
    };
    let mut job_value = Value::Null;
    let mut job_signal: Option<(&'static str, Option<&'static str>)> = None;
    if let Some(job) = &job {
        let mut job_failures = 0usize;
        let mut parsed_tests = false;
        if let Some(result) = &job.result
            && let Some(tests) = result.get("tests").and_then(Value::as_array)
        {
            parsed_tests = true;
            for report in tests {
                let check = report
                    .get("check")
                    .and_then(Value::as_str)
                    .unwrap_or("test");
                let source = report.get("source").and_then(Value::as_str);
                let total = report.get("total").and_then(Value::as_u64).unwrap_or(0);
                let passed = report.get("passed").and_then(Value::as_u64).unwrap_or(0);
                let failed = report.get("failed").and_then(Value::as_u64).unwrap_or(0);
                let skipped = report.get("skipped").and_then(Value::as_u64).unwrap_or(0);
                let truncated = report
                    .get("truncated")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if let Some(failures) = report.get("failures").and_then(Value::as_array) {
                    for failure in failures {
                        let name = failure
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("unknown");
                        let message = failure.get("message").and_then(Value::as_str).map_or_else(
                            || format!("{check} reported a failure for {name}"),
                            |text| truncate(text, MAX_FAILURE_MESSAGE_BYTES),
                        );
                        let path = failure
                            .get("path")
                            .and_then(Value::as_str)
                            .map(str::to_owned);
                        let mut finding = RawFinding::new(
                            "job_result",
                            "testing.job_failed_test",
                            "test_failure",
                            "high",
                            format!("{check} failure {name}"),
                            message.clone(),
                        )
                        .with_details(json!({
                            "job_id": job.id,
                            "check": check,
                            "source": source,
                            "total": total,
                            "passed": passed,
                            "failed": failed,
                            "skipped": skipped,
                            "failures_truncated": truncated,
                        }));
                        if let Some(path) = path.clone() {
                            finding = finding.at_path(path.clone(), None, None);
                        }
                        draft.add_finding(finding);
                        parsed_failure_values.push(json!({
                            "source": "job_result",
                            "job_id": job.id,
                            "check": check,
                            "source_name": source,
                            "name": name,
                            "path": path,
                            "message": message,
                        }));
                        job_failures += 1;
                    }
                }
            }
        }
        job_value = json!({
            "id": job.id,
            "kind": job.kind.as_str(),
            "status": job.status.as_str(),
            "workspace_id": job.workspace_id,
            "error": &job.error,
            "timings": &job.timings,
            "parsed_test_failures": job_failures,
            "result_has_tests": parsed_tests,
            "result_success": job.result.as_ref().and_then(|value| value.get("status")).and_then(Value::as_str),
        });
        if !job.status.is_terminal() {
            job_signal = Some((
                "degraded",
                Some("job is not terminal; its result may be incomplete"),
            ));
        } else if !parsed_tests {
            job_signal = Some((
                "degraded",
                Some("job result carries no structured tests array"),
            ));
        } else {
            job_signal = Some(("available", None));
        }
    }
    let DiffMetrics {
        value: diff_value,
        changed_paths: all_changed_paths,
        truncated: diff_truncated_flag,
    } = build_diff_metrics(ctx).await?;
    let changed_paths: Vec<String> = all_changed_paths
        .iter()
        .take(MAX_IMPACT_CHANGED_PATHS)
        .cloned()
        .collect();
    let impact_value = if changed_paths.is_empty() {
        Value::Null
    } else {
        let selected = select_scope(ctx.tree, ctx.scope)?;
        let graph = crate::intelligence::graph::build(ctx.tree, &selected);
        let report = impact::compute(&graph, &changed_paths);
        let cap = usize::try_from(ctx.max_items).unwrap_or(usize::MAX);
        json!({
            "computed": true,
            "schema": report.schema,
            "changed_paths": report.changed_paths.iter().take(cap).collect::<Vec<_>>(),
            "changed_paths_truncated": report.changed_paths.len() > cap,
            "counts": {
                "changed_paths": report.counts.changed_paths,
                "files": report.counts.files,
                "symbols": report.counts.symbols,
                "components": report.counts.components,
                "routes": report.counts.routes,
                "tests": report.counts.tests,
                "scenarios": report.counts.scenarios,
            },
            "affected": {
                "files": report.affected.files.iter().take(cap).collect::<Vec<_>>(),
                "symbols": report.affected.symbols.iter().take(cap).collect::<Vec<_>>(),
                "components": report.affected.components.iter().take(cap).collect::<Vec<_>>(),
                "routes": report.affected.routes.iter().take(cap).collect::<Vec<_>>(),
                "tests": report.affected.tests.iter().take(cap).collect::<Vec<_>>(),
                "scenarios": report.affected.scenarios.iter().take(cap).collect::<Vec<_>>(),
            },
            "truncated": report.truncated
                || report.changed_paths.len() > cap
                || report.affected.files.len() > cap
                || report.affected.symbols.len() > cap
                || report.affected.components.len() > cap
                || report.affected.routes.len() > cap
                || report.affected.tests.len() > cap
                || report.affected.scenarios.len() > cap
                || changed_paths.len() < all_changed_paths.len(),
            "digest": report.digest,
        })
    };
    let run_values: Vec<Value> = runs.iter().map(run_fact_json).collect();
    draft.set_metrics(json!({
        "run_history": {
            "runs": run_values,
            "runs_returned": runs.len(),
            "limit": ctx.max_items,
        },
        "test_metrics": test_metrics_value,
        "flaky": flaky_value,
        "parsed_failures": {
            "failures": parsed_failure_values,
            "failures_returned": parsed_failure_values.len(),
        },
        "diff": diff_value,
        "impact": impact_value,
        "job": job_value,
    }));
    if runs.is_empty() {
        draft.add_signal(
            "test_history",
            "missing",
            Some("no test run history recorded for this workspace"),
            json!({}),
        );
        draft.add_signal(
            "flaky_statistics",
            "missing",
            Some("no recorded runs to evaluate flakiness"),
            json!({}),
        );
    } else {
        draft.add_signal(
            "test_history",
            "available",
            None,
            json!({"runs_returned": runs.len()}),
        );
        draft.add_signal(
            "flaky_statistics",
            "available",
            None,
            json!({
                "min_runs": flaky_response.min_runs,
                "runs_considered": flaky_response.runs_considered,
                "candidates": flaky_response.tests.len(),
                "truncated": flaky_response.truncated,
            }),
        );
    }
    let diff_status = if diff_truncated_flag {
        "degraded"
    } else {
        "available"
    };
    draft.add_signal(
        "workspace_diff",
        diff_status,
        diff_truncated_flag.then_some("diff lists or diff text were capped"),
        json!({
            "base": "workspace_base_snapshot",
            "files_changed": all_changed_paths.len(),
        }),
    );
    if changed_paths.is_empty() {
        draft.add_signal(
            "impact_candidates",
            "missing",
            Some("no changed files between the workspace base snapshot and the pinned revision"),
            json!({}),
        );
    } else {
        draft.add_signal(
            "impact_candidates",
            "available",
            None,
            json!({
                "changed_paths": changed_paths.len(),
                "changed_paths_considered": changed_paths.len(),
            }),
        );
    }
    if let Some(job) = &job {
        let (status, reason) = job_signal.unwrap_or(("available", None));
        draft.add_signal(
            "job_result",
            status,
            reason,
            json!({"job_id": job.id, "kind": job.kind.as_str(), "status": job.status.as_str()}),
        );
    } else {
        draft.add_signal(
            "selected_job",
            "missing",
            Some("no job_id supplied; failures come from recorded test history only"),
            json!({}),
        );
    }
    Ok(draft.finish(ctx.tree))
}

struct DiffMetrics {
    value: Value,
    changed_paths: Vec<String>,
    truncated: bool,
}

async fn build_diff_metrics(ctx: &EvidenceContext<'_>) -> Result<DiffMetrics, AppError> {
    let base_meta =
        workspace_store::list_base_files(ctx.pool, ctx.tenant, ctx.workspace_id).await?;
    let shas: BTreeSet<String> = base_meta.iter().map(|file| file.sha256.clone()).collect();
    let blobs = workspace_store::load_blobs(ctx.pool, ctx.tenant, &shas).await?;
    let mut base_map: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for meta in &base_meta {
        let Some(data) = blobs.get(&meta.sha256) else {
            return Err(workspace_store::blob_missing(
                ctx.workspace_id,
                Some(&meta.sha256),
                &meta.path,
            ));
        };
        base_map.insert(meta.path.clone(), data.clone());
    }
    let current_map: BTreeMap<String, Vec<u8>> = ctx
        .tree
        .iter()
        .map(|(path, file)| (path.clone(), file.data.clone()))
        .collect();
    let summary = workspace::diff_trees(&base_map, &current_map, None);
    let cap = usize::try_from(ctx.max_items).unwrap_or(usize::MAX);
    let lists_truncated =
        summary.added.len() > cap || summary.modified.len() > cap || summary.removed.len() > cap;
    let (diff_text, diff_truncated) = bound_diff_text(&summary.diff);
    let mut changed: Vec<String> = Vec::new();
    changed.extend(summary.added.iter().cloned());
    changed.extend(summary.modified.iter().cloned());
    changed.extend(summary.removed.iter().cloned());
    changed.sort();
    changed.dedup();
    let value = json!({
        "base": "workspace_base_snapshot",
        "files_changed": summary.files_changed,
        "insertions": summary.insertions,
        "deletions": summary.deletions,
        "added": summary.added.iter().take(cap).collect::<Vec<_>>(),
        "modified": summary.modified.iter().take(cap).collect::<Vec<_>>(),
        "removed": summary.removed.iter().take(cap).collect::<Vec<_>>(),
        "added_total": summary.added.len(),
        "modified_total": summary.modified.len(),
        "removed_total": summary.removed.len(),
        "lists_truncated": lists_truncated,
        "diff": diff_text,
        "diff_bytes": diff_text.len(),
        "diff_truncated": diff_truncated,
        "truncated": summary.truncated || lists_truncated || diff_truncated,
    });
    Ok(DiffMetrics {
        value,
        changed_paths: changed,
        truncated: summary.truncated || lists_truncated || diff_truncated,
    })
}

/// Exposed for unit tests: bound a diff text to the bundle budget.
#[must_use]
pub(crate) fn bound_diff_text(text: &str) -> (String, bool) {
    if text.len() > MAX_TEST_DIFF_BYTES {
        (truncate(text, MAX_TEST_DIFF_BYTES), true)
    } else {
        (text.to_owned(), false)
    }
}

/// Exposed for unit tests: the maximum number of items a request can ask for.
#[cfg(test)]
#[must_use]
pub(crate) fn max_items_limit() -> u32 {
    MAX_EVIDENCE_ITEMS
}

/// Exposed for tests: a tree diff helper over in-memory trees.
#[cfg(test)]
#[must_use]
pub(crate) fn diff_trees_for_test(base: &Tree, current: &Tree) -> workspace::DiffSummary {
    let base_map: BTreeMap<String, Vec<u8>> = base
        .iter()
        .map(|(path, file)| (path.clone(), file.data.clone()))
        .collect();
    let current_map: BTreeMap<String, Vec<u8>> = current
        .iter()
        .map(|(path, file)| (path.clone(), file.data.clone()))
        .collect();
    workspace::diff_trees(&base_map, &current_map, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::TreeFile;

    #[test]
    fn diff_text_is_bounded() {
        let long = "a".repeat(MAX_TEST_DIFF_BYTES + 10);
        let (bounded, truncated) = bound_diff_text(&long);
        assert!(truncated);
        assert_eq!(bounded.len(), MAX_TEST_DIFF_BYTES);
        let (same, clean) = bound_diff_text("short");
        assert!(!clean);
        assert_eq!(same, "short");
        assert_eq!(max_items_limit(), MAX_EVIDENCE_ITEMS);
    }

    #[test]
    fn tree_diff_summarizes_changes() {
        let mut base = Tree::new();
        base.insert(
            "src/a.rs".to_owned(),
            TreeFile::regular(b"pub fn a() {}\n".to_vec(), false),
        );
        base.insert(
            "src/gone.rs".to_owned(),
            TreeFile::regular(b"pub fn gone() {}\n".to_vec(), false),
        );
        let mut current = Tree::new();
        current.insert(
            "src/a.rs".to_owned(),
            TreeFile::regular(b"pub fn a() -> i32 { 1 }\n".to_vec(), false),
        );
        current.insert(
            "src/new.rs".to_owned(),
            TreeFile::regular(b"pub fn new() {}\n".to_vec(), false),
        );
        let summary = diff_trees_for_test(&base, &current);
        assert_eq!(summary.added, vec!["src/new.rs".to_owned()]);
        assert_eq!(summary.modified, vec!["src/a.rs".to_owned()]);
        assert_eq!(summary.removed, vec!["src/gone.rs".to_owned()]);
        assert_ne!(summary.diff, "");
    }
}
