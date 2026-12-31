//! Quality score/check: combines lint, complexity, duplication and coverage signals with explicit
//! weights, never counting a missing or not-computed signal as perfect, and persists score
//! history for trends.
//!
//! Signal sources:
//!
//! * **lint** — an `analyze` job's `quality` family findings count, or a `lint` job's check
//!   verdicts (explicit job id or latest workspace job);
//! * **complexity** — computed statically from the workspace snapshot with the same
//!   `symbols::function_metrics` the `analyze complexity` family uses;
//! * **duplication** — computed statically from the workspace snapshot with the same
//!   `runner::duplication::detect` engine the `analyze duplication` family uses;
//! * **coverage** — a succeeded `test` job's `result.coverage` line percentage (explicit job id
//!   or latest workspace job).
//!
//! Missing signals are excluded from the weighted average by weight, reported in
//! `missing_signals` with a reason, and an evaluation with no available signal scores `null`
//! with grade `insufficient_data` — never 100.

use std::collections::{BTreeMap, BTreeSet};

use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgPool;
use utoipa::ToSchema;

use crate::AppState;
use crate::domain::{Job, JobKind};
use crate::error::AppError;
use crate::store;
use crate::tenant::TenantId;
use crate::workspace::Tree;
use crate::workspace_store::{self, FileMeta};
use crate::workspace_view::{self, NotText};

use super::history::job_build_scope;

/// Schema id of the quality check document.
const QUALITY_SCHEMA: &str = "coding.quality/1";
/// Default weights (relative integers, no required normalisation).
const DEFAULT_WEIGHT_LINT: i64 = 30;
const DEFAULT_WEIGHT_COMPLEXITY: i64 = 25;
const DEFAULT_WEIGHT_DUPLICATION: i64 = 25;
const DEFAULT_WEIGHT_COVERAGE: i64 = 20;
/// Largest weight accepted per signal.
const MAX_WEIGHT: i64 = 1_000;
/// Files read for the static complexity/duplication signals.
const MAX_QUALITY_FILES: usize = 1_000;
/// Largest file read for a static signal.
const MAX_QUALITY_FILE_BYTES: usize = 512 * 1024;
/// Total source bytes read for static signals.
const MAX_QUALITY_TOTAL_BYTES: usize = 32 * 1024 * 1024;
/// Most functions analyzed for the complexity signal.
const MAX_QUALITY_FUNCTIONS: usize = 2_000;
/// Complexity threshold above which a function contributes excess.
const COMPLEXITY_THRESHOLD: u32 = 10;
/// Default history/trend page size.
const DEFAULT_HISTORY_LIMIT: u32 = 50;
/// Largest history/trend page size.
const MAX_HISTORY_LIMIT: u32 = 200;

// ─────────────────────────────────────────────────────────────────────────────
// DTOs
// ─────────────────────────────────────────────────────────────────────────────

/// Relative integer weights for the four quality signals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct QualityWeights {
    pub lint: i64,
    pub complexity: i64,
    pub duplication: i64,
    pub coverage: i64,
}

impl Default for QualityWeights {
    fn default() -> Self {
        Self {
            lint: DEFAULT_WEIGHT_LINT,
            complexity: DEFAULT_WEIGHT_COMPLEXITY,
            duplication: DEFAULT_WEIGHT_DUPLICATION,
            coverage: DEFAULT_WEIGHT_COVERAGE,
        }
    }
}

/// Request body of `POST /api/quality/check`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct QualityCheckRequest {
    pub workspace_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weight_lint: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weight_complexity: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weight_duplication: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weight_coverage: Option<i64>,
    /// Pin the analyze job whose `quality` family supplies the lint signal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analyze_job_id: Option<String>,
    /// Pin the lint job whose checks supply the lint signal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lint_job_id: Option<String>,
    /// Pin the test job whose `result.coverage` supplies the coverage signal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage_job_id: Option<String>,
}

/// One quality signal evaluation.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct QualitySignal {
    /// `lint`, `complexity`, `duplication` or `coverage`.
    pub signal: String,
    /// Whether the signal was computed (missing signals are never treated as perfect).
    pub available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    /// Relative integer weight applied when available.
    pub weight: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// How the score was derived (formula, counts, job id).
    pub evidence: Value,
}

/// Trend summary over persisted scores.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct QualityTrend {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_score: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delta: Option<f64>,
    /// `improving`, `declining`, `stable` or `insufficient_history`.
    pub direction: String,
    /// Number of scored samples considered.
    pub samples: usize,
}

/// Response of `POST /api/quality/check`.
#[derive(Debug, Serialize, ToSchema)]
pub struct QualityCheckResponse {
    pub schema: String,
    pub id: String,
    pub workspace_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    /// `A`, `B`, `C`, `D`, `F` or `insufficient_data`.
    pub grade: String,
    pub weights: QualityWeights,
    pub available_weight: i64,
    pub signals: Vec<QualitySignal>,
    pub missing_signals: Vec<String>,
    pub created_at: String,
    pub trend: QualityTrend,
}

/// One persisted quality-score row.
#[derive(Debug, Serialize, ToSchema)]
pub struct QualityScoreRecord {
    pub id: String,
    pub workspace_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    pub grade: String,
    pub weights: QualityWeights,
    pub available_weight: i64,
    pub signals: Vec<QualitySignal>,
    pub missing_signals: Vec<String>,
    pub created_at: String,
}

/// Request body for history/trends.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct QualityHistoryRequest {
    pub workspace_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// Response of quality history.
#[derive(Debug, Serialize, ToSchema)]
pub struct QualityHistoryResponse {
    pub workspace_id: String,
    pub scores: Vec<QualityScoreRecord>,
}

/// One point in the quality trend series.
#[derive(Debug, Serialize, ToSchema)]
pub struct QualityTrendPoint {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    pub grade: String,
    pub created_at: String,
}

/// Response of quality trends.
#[derive(Debug, Serialize, ToSchema)]
pub struct QualityTrendsResponse {
    pub workspace_id: String,
    pub points: Vec<QualityTrendPoint>,
    pub trend: QualityTrend,
}

// ─────────────────────────────────────────────────────────────────────────────
// Pure scoring
// ─────────────────────────────────────────────────────────────────────────────

fn round2(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

fn grade_for(score: Option<f64>) -> &'static str {
    match score {
        None => "insufficient_data",
        Some(value) if value >= 90.0 => "A",
        Some(value) if value >= 80.0 => "B",
        Some(value) if value >= 70.0 => "C",
        Some(value) if value >= 60.0 => "D",
        Some(_) => "F",
    }
}

fn direction_for(previous: Option<f64>, current: Option<f64>) -> QualityTrend {
    match (previous, current) {
        (Some(previous), Some(current)) => {
            let delta = round2(current - previous);
            let direction = if delta >= 0.5 {
                "improving"
            } else if delta <= -0.5 {
                "declining"
            } else {
                "stable"
            };
            QualityTrend {
                previous_score: Some(previous),
                delta: Some(delta),
                direction: direction.to_owned(),
                samples: 2,
            }
        }
        _ => QualityTrend {
            previous_score: previous,
            delta: None,
            direction: "insufficient_history".to_owned(),
            samples: usize::from(current.is_some() || previous.is_some()),
        },
    }
}

fn validate_weights(weights: &QualityWeights) -> Result<(), AppError> {
    for (name, value) in [
        ("weight_lint", weights.lint),
        ("weight_complexity", weights.complexity),
        ("weight_duplication", weights.duplication),
        ("weight_coverage", weights.coverage),
    ] {
        if !(0..=MAX_WEIGHT).contains(&value) {
            return Err(AppError::BadRequest(format!(
                "{name} must be 0..={MAX_WEIGHT}"
            )));
        }
    }
    if weights.lint + weights.complexity + weights.duplication + weights.coverage <= 0 {
        return Err(AppError::BadRequest(
            "at least one quality weight must be positive".to_owned(),
        ));
    }
    Ok(())
}

fn weights_from_request(req: &QualityCheckRequest) -> Result<QualityWeights, AppError> {
    let defaults = QualityWeights::default();
    let weights = QualityWeights {
        lint: req.weight_lint.unwrap_or(defaults.lint),
        complexity: req.weight_complexity.unwrap_or(defaults.complexity),
        duplication: req.weight_duplication.unwrap_or(defaults.duplication),
        coverage: req.weight_coverage.unwrap_or(defaults.coverage),
    };
    validate_weights(&weights)?;
    Ok(weights)
}

/// Combine signals into `(score, grade, available_weight, missing_signals)`.
///
/// Signals with `available == false` are excluded; score is the weight-normalised average over
/// available signals with a positive weight. No available weight yields `None` and
/// `insufficient_data`.
pub(crate) fn score_quality(signals: &[QualitySignal]) -> (Option<f64>, String, i64, Vec<String>) {
    let mut weighted_sum = 0.0f64;
    let mut available_weight = 0i64;
    let mut missing = Vec::new();
    for signal in signals {
        if !signal.available {
            missing.push(signal.signal.clone());
            continue;
        }
        let Some(score) = signal.score else {
            missing.push(signal.signal.clone());
            continue;
        };
        if signal.weight <= 0 {
            continue;
        }
        weighted_sum +=
            score.clamp(0.0, 100.0) * f64::from(i32::try_from(signal.weight).unwrap_or(i32::MAX));
        available_weight += signal.weight;
    }
    if available_weight <= 0 {
        return (None, grade_for(None).to_owned(), 0, missing);
    }
    let score =
        round2(weighted_sum / f64::from(i32::try_from(available_weight).unwrap_or(i32::MAX)));
    let score = score.clamp(0.0, 100.0);
    (
        Some(score),
        grade_for(Some(score)).to_owned(),
        available_weight,
        missing,
    )
}

// ─────────────────────────────────────────────────────────────────────────────
// Signal sources
// ─────────────────────────────────────────────────────────────────────────────

fn signal(name: &str, weight: i64) -> QualitySignal {
    QualitySignal {
        signal: name.to_owned(),
        available: false,
        score: None,
        weight,
        reason: None,
        evidence: json!({}),
    }
}

fn unavailable(
    mut base: QualitySignal,
    reason: impl Into<String>,
    evidence: Value,
) -> QualitySignal {
    base.available = false;
    base.score = None;
    base.reason = Some(reason.into());
    base.evidence = evidence;
    base
}

fn available(mut base: QualitySignal, score: f64, evidence: Value) -> QualitySignal {
    base.available = true;
    base.score = Some(round2(score.clamp(0.0, 100.0)));
    base.reason = None;
    base.evidence = evidence;
    base
}

fn parse_analysis_quality(result: &Value, job_id: &str) -> Option<(String, Value)> {
    let reports = result.get("analysis")?.as_array()?;
    for report in reports {
        let Some(families) = report.get("families").and_then(Value::as_array) else {
            continue;
        };
        for family in families {
            if family.get("family").and_then(Value::as_str) != Some("quality") {
                continue;
            }
            let status = family
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_owned();
            let reason = family
                .get("reason")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let findings = family
                .get("findings")
                .and_then(|findings| findings.get("count"))
                .and_then(Value::as_u64);
            let truncated = family
                .get("findings")
                .and_then(|findings| findings.get("truncated"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            return Some((
                status.clone(),
                json!({
                    "job_id": job_id,
                    "source": "analyze quality family",
                    "status": status,
                    "reason": reason,
                    "findings_count": findings,
                    "findings_truncated": truncated,
                }),
            ));
        }
    }
    None
}

fn parse_lint_checks(result: &Value, job_id: &str) -> Option<Value> {
    let checks = result.get("checks")?.as_array()?;
    if checks.is_empty() {
        return None;
    }
    let mut passed = 0u64;
    let mut failed = 0u64;
    let mut unavailable_checks = 0u64;
    for check in checks {
        match check.get("status").and_then(Value::as_str) {
            Some("passed") => passed += 1,
            Some("failed") => failed += 1,
            _ => unavailable_checks += 1,
        }
    }
    Some(json!({
        "job_id": job_id,
        "source": "lint job checks",
        "checks_total": checks.len(),
        "checks_passed": passed,
        "checks_failed": failed,
        "checks_unavailable": unavailable_checks,
    }))
}

fn lint_signal_from_analysis(base: QualitySignal, result: &Value, job_id: &str) -> QualitySignal {
    let Some((status, evidence)) = parse_analysis_quality(result, job_id) else {
        return unavailable(
            base,
            "analyze job result carries no quality family",
            json!({"job_id": job_id}),
        );
    };
    if status != "ran" {
        let reason = evidence.get("reason").and_then(Value::as_str).map_or_else(
            || format!("analyze quality family status {status}"),
            |reason| format!("analyze quality family {status}: {reason}"),
        );
        return unavailable(base, reason, evidence);
    }
    let Some(count) = evidence.get("findings_count").and_then(Value::as_u64) else {
        return unavailable(
            base,
            "analyze quality family ran without a findings count",
            evidence,
        );
    };
    let score = 100.0 - (f64::from(u32::try_from(count).unwrap_or(u32::MAX).min(100)) * 5.0);
    let mut enriched = evidence;
    if let Some(object) = enriched.as_object_mut() {
        object.insert(
            "formula".to_owned(),
            Value::String("100 - min(100, 5 * findings_count)".to_owned()),
        );
    }
    available(base, score, enriched)
}

fn lint_signal_from_checks(base: QualitySignal, result: &Value, job_id: &str) -> QualitySignal {
    let Some(evidence) = parse_lint_checks(result, job_id) else {
        return unavailable(
            base,
            "lint job result carries no checks",
            json!({"job_id": job_id}),
        );
    };
    let Some(failed) = evidence.get("checks_failed").and_then(Value::as_u64) else {
        return unavailable(base, "lint job checks are unreadable", evidence);
    };
    let passed = evidence
        .get("checks_passed")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if passed == 0 && failed == 0 {
        return unavailable(base, "lint job had no runnable checks", evidence);
    }
    let score = 100.0 - (f64::from(u32::try_from(failed.min(4)).unwrap_or(0)) * 25.0);
    let mut enriched = evidence;
    if let Some(object) = enriched.as_object_mut() {
        object.insert(
            "formula".to_owned(),
            Value::String("100 - min(100, 25 * failed_checks)".to_owned()),
        );
    }
    available(base, score, enriched)
}

async fn fetch_job(pool: &PgPool, tenant: &str, job_id: &str) -> Result<Job, AppError> {
    crate::domain::validate_uuid(job_id, "job_id")
        .map_err(|error| AppError::BadRequest(error.message))?;
    store::get_job(pool, tenant, job_id).await
}

async fn latest_analyze_result(
    pool: &PgPool,
    tenant: &str,
    workspace_id: &str,
) -> Result<Option<(String, Value)>, AppError> {
    let row: Option<(String, Value)> = sqlx::query_as(
        r"
        SELECT id::text AS id, result
        FROM jobs
        WHERE tenant_id = $1 AND workspace_id = $2::uuid AND kind = 'analyze'
          AND status = 'succeeded' AND result IS NOT NULL
        ORDER BY finished_at DESC NULLS LAST, id DESC
        LIMIT 1
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

/// Name in the evidence what the job was limited to, so the score is not read as the whole tree's.
fn with_scope(mut signal: QualitySignal, result: &Value) -> QualitySignal {
    if let Some(scope) = job_build_scope(Some(result))
        && let Some(evidence) = signal.evidence.as_object_mut()
    {
        let partial = scope.get("partial").cloned().unwrap_or(json!(false));
        evidence.insert("partial".to_owned(), partial);
        evidence.insert("build_scope".to_owned(), scope.clone());
    }
    signal
}

/// The latest lint job of the workspace, leaving out jobs limited to packages and jobs that ended
/// before any check, such as a refused one.
async fn latest_lint_result(
    pool: &PgPool,
    tenant: &str,
    workspace_id: &str,
) -> Result<Option<(String, Value)>, AppError> {
    let row: Option<(String, Value)> = sqlx::query_as(
        r"
        SELECT id::text AS id, result
        FROM jobs
        WHERE tenant_id = $1 AND workspace_id = $2::uuid AND kind = 'lint'
          AND status IN ('succeeded', 'failed', 'timed_out', 'unsupported')
          AND result->'checks'->0 IS NOT NULL
          AND NOT coalesce(result->'build_scope' ?| ARRAY['packages', 'test_targets'], false)
        ORDER BY finished_at DESC NULLS LAST, id DESC
        LIMIT 1
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

/// The latest coverage of the workspace, leaving out jobs limited to packages or test targets.
async fn latest_coverage_result(
    pool: &PgPool,
    tenant: &str,
    workspace_id: &str,
) -> Result<Option<(String, Value)>, AppError> {
    let row: Option<(String, Value)> = sqlx::query_as(
        r"
        SELECT id::text AS id, result
        FROM jobs
        WHERE tenant_id = $1 AND workspace_id = $2::uuid AND kind = 'test'
          AND status = 'succeeded' AND result IS NOT NULL AND result ? 'coverage'
          AND NOT coalesce(result->'build_scope' ?| ARRAY['packages', 'test_targets'], false)
        ORDER BY finished_at DESC NULLS LAST, id DESC
        LIMIT 1
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

/// Say in the evidence that a newer job limited to a part of the tree was passed over for `used`.
async fn with_skipped_partial(
    pool: &PgPool,
    tenant: &str,
    workspace_id: &str,
    used: &str,
    mut signal: QualitySignal,
) -> Result<QualitySignal, AppError> {
    let skipped: Option<String> = sqlx::query_scalar(
        r"
        SELECT p.id::text
        FROM jobs used
        JOIN jobs p ON p.tenant_id = used.tenant_id AND p.kind = used.kind
                   AND p.finished_at > used.finished_at
        WHERE used.tenant_id = $1 AND used.id = $3::uuid AND p.workspace_id = $2::uuid
          AND p.result->'build_scope' ?| ARRAY['packages', 'test_targets']
          AND CASE p.kind
                  WHEN 'lint' THEN p.status IN ('succeeded', 'failed', 'timed_out', 'unsupported')
                                   AND p.result->'checks'->0 IS NOT NULL
                  ELSE p.status = 'succeeded' AND p.result ? 'coverage'
              END
        ORDER BY p.finished_at DESC, p.id DESC
        LIMIT 1
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(used)
    .fetch_optional(pool)
    .await?;
    if let Some(job_id) = skipped
        && let Some(evidence) = signal.evidence.as_object_mut()
    {
        evidence.insert(
            "skipped_partial".to_owned(),
            json!({
                "job_id": job_id,
                "reason": "newer, but limited to packages or test targets",
            }),
        );
    }
    Ok(signal)
}

/// Say in the evidence that a lint job newer than `used` ended before any check, so an older pass
/// is not read as the outcome of the latest run.
async fn with_skipped_unchecked(
    pool: &PgPool,
    tenant: &str,
    workspace_id: &str,
    used: &str,
    mut signal: QualitySignal,
) -> Result<QualitySignal, AppError> {
    let skipped: Option<(String, String)> = sqlx::query_as(
        r"
        SELECT p.id::text, p.status
        FROM jobs used
        JOIN jobs p ON p.tenant_id = used.tenant_id AND p.kind = used.kind
                   AND p.finished_at > used.finished_at
        WHERE used.tenant_id = $1 AND used.id = $3::uuid AND p.workspace_id = $2::uuid
          AND p.status IN ('succeeded', 'failed', 'timed_out', 'unsupported')
          AND p.result->'checks'->0 IS NULL
        ORDER BY p.finished_at DESC, p.id DESC
        LIMIT 1
        ",
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(used)
    .fetch_optional(pool)
    .await?;
    if let Some((job_id, status)) = skipped
        && let Some(evidence) = signal.evidence.as_object_mut()
    {
        evidence.insert(
            "skipped_unchecked".to_owned(),
            json!({
                "job_id": job_id,
                "status": status,
                "reason": "newer, but ended before any check ran",
            }),
        );
    }
    Ok(signal)
}

async fn resolve_lint_signal(
    pool: &PgPool,
    tenant: &str,
    workspace_id: &str,
    req: &QualityCheckRequest,
    weight: i64,
) -> Result<QualitySignal, AppError> {
    let base = signal("lint", weight);
    if let Some(job_id) = &req.lint_job_id {
        let job = fetch_job(pool, tenant, job_id).await?;
        let Some(result) = job.result.as_ref() else {
            return Ok(unavailable(
                base,
                format!("lint job {job_id} has no result yet"),
                json!({"job_id": job_id, "status": job.status.as_str()}),
            ));
        };
        if parse_analysis_quality(result, &job.id).is_some() {
            return Ok(lint_signal_from_analysis(base, result, &job.id));
        }
        return Ok(with_scope(
            lint_signal_from_checks(base, result, &job.id),
            result,
        ));
    }
    if let Some(job_id) = &req.analyze_job_id {
        let job = fetch_job(pool, tenant, job_id).await?;
        let Some(result) = job.result.as_ref() else {
            return Ok(unavailable(
                base,
                format!("analyze job {job_id} has no result yet"),
                json!({"job_id": job_id, "status": job.status.as_str()}),
            ));
        };
        return Ok(lint_signal_from_analysis(base, result, &job.id));
    }
    if let Some((job_id, result)) = latest_analyze_result(pool, tenant, workspace_id).await?
        && parse_analysis_quality(&result, &job_id).is_some()
    {
        return Ok(lint_signal_from_analysis(base, &result, &job_id));
    }
    if let Some((job_id, result)) = latest_lint_result(pool, tenant, workspace_id).await? {
        let signal = with_scope(lint_signal_from_checks(base, &result, &job_id), &result);
        let signal = with_skipped_partial(pool, tenant, workspace_id, &job_id, signal).await?;
        return with_skipped_unchecked(pool, tenant, workspace_id, &job_id, signal).await;
    }
    Ok(unavailable(
        base,
        "no analyze quality family or lint job result for this workspace (a lint job limited to \
         packages counts only when lint_job_id names it)",
        json!({"workspace_id": workspace_id}),
    ))
}

async fn resolve_coverage_signal(
    pool: &PgPool,
    tenant: &str,
    workspace_id: &str,
    req: &QualityCheckRequest,
    weight: i64,
) -> Result<QualitySignal, AppError> {
    let base = signal("coverage", weight);
    let found: Option<(String, Value)> = match &req.coverage_job_id {
        Some(job_id) => {
            let job = fetch_job(pool, tenant, job_id).await?;
            let Some(result) = job.result.as_ref() else {
                return Ok(unavailable(
                    base,
                    format!("coverage job {job_id} has no result yet"),
                    json!({"job_id": job_id, "status": job.status.as_str()}),
                ));
            };
            if !matches!(job.kind, JobKind::Test | JobKind::Check) {
                return Ok(unavailable(
                    base,
                    format!(
                        "job {job_id} is kind {}; only test/check jobs can carry coverage",
                        job.kind.as_str()
                    ),
                    json!({"job_id": job_id, "kind": job.kind.as_str()}),
                ));
            }
            Some((job.id.clone(), result.clone()))
        }
        None => latest_coverage_result(pool, tenant, workspace_id).await?,
    };
    let Some((job_id, result)) = found else {
        return Ok(unavailable(
            base,
            "no succeeded test job with a coverage result for this workspace (a job limited to \
             packages or test targets counts only when coverage_job_id names it)",
            json!({"workspace_id": workspace_id}),
        ));
    };
    let signal = with_scope(coverage_signal(base, &result, &job_id), &result);
    if req.coverage_job_id.is_some() {
        return Ok(signal);
    }
    with_skipped_partial(pool, tenant, workspace_id, &job_id, signal).await
}

fn coverage_signal(base: QualitySignal, result: &Value, job_id: &str) -> QualitySignal {
    let Some(coverage) = result.get("coverage") else {
        return unavailable(
            base,
            format!("job {job_id} result carries no coverage object"),
            json!({"job_id": job_id}),
        );
    };
    let computed = coverage
        .get("computed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !computed {
        let error = coverage
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("coverage report was not produced");
        return unavailable(
            base,
            format!("coverage not computed: {error}"),
            json!({"job_id": job_id, "computed": false, "error": error}),
        );
    }
    let lines = coverage
        .get("totals")
        .and_then(|totals| totals.get("lines"));
    let Some(percent) = lines
        .and_then(|line| line.get("percent"))
        .and_then(Value::as_f64)
    else {
        return unavailable(
            base,
            "coverage report carries no line percentage",
            json!({"job_id": job_id, "computed": true}),
        );
    };
    let evidence = json!({
        "job_id": job_id,
        "source": "test job result.coverage",
        "computed": true,
        "lines_percent": percent,
        "lines_covered": lines.and_then(|line| line.get("covered")).and_then(Value::as_u64),
        "lines_total": lines.and_then(|line| line.get("total")).and_then(Value::as_u64),
        "files_clipped": coverage.get("files_clipped").and_then(Value::as_bool).unwrap_or(false),
    });
    available(base, percent, evidence)
}

/// The paths whose contents one tree signal reads, decided from metadata in path order.
///
/// Mirrors the walk of [`compute_complexity_signal`] and [`compute_duplication_signal`]: only
/// text files count towards the file and byte caps, and the walk stops at either.
fn signal_reads(
    files: &[FileMeta],
    not_text: &NotText,
    supports: impl Fn(&str) -> bool,
) -> BTreeSet<String> {
    let mut reads = BTreeSet::new();
    let mut total_bytes = 0usize;
    for file in files {
        if file.is_symlink() || !supports(&file.path) {
            continue;
        }
        let size = usize::try_from(file.size).unwrap_or(0);
        if size > MAX_QUALITY_FILE_BYTES {
            continue;
        }
        if reads.len() >= MAX_QUALITY_FILES
            || total_bytes.saturating_add(size) > MAX_QUALITY_TOTAL_BYTES
        {
            break;
        }
        if file.binary || not_text.contains(&file.path) {
            continue;
        }
        total_bytes += size;
        reads.insert(file.path.clone());
    }
    reads
}

/// Stored sizes by path, so the signals weigh a file they did not read by its real size.
fn sizes(files: &[FileMeta]) -> BTreeMap<&str, usize> {
    files
        .iter()
        .map(|file| {
            (
                file.path.as_str(),
                usize::try_from(file.size).unwrap_or(usize::MAX),
            )
        })
        .collect()
}

#[allow(clippy::cast_precision_loss)] // reason: bounded function counts converted for a score.
fn compute_complexity_signal(
    tree: &Tree,
    sizes: &BTreeMap<&str, usize>,
    weight: i64,
) -> QualitySignal {
    let base = signal("complexity", weight);
    let mut files_read = 0usize;
    let mut total_bytes = 0usize;
    let mut skipped_large = 0usize;
    let mut truncated = false;
    let mut metrics = Vec::new();
    for (path, file) in tree {
        if file.symlink {
            continue;
        }
        if files_read >= MAX_QUALITY_FILES {
            truncated = true;
            break;
        }
        let bytes = sizes.get(path.as_str()).copied().unwrap_or(0);
        if bytes > MAX_QUALITY_FILE_BYTES {
            skipped_large += 1;
            continue;
        }
        if total_bytes.saturating_add(bytes) > MAX_QUALITY_TOTAL_BYTES {
            truncated = true;
            break;
        }
        let Ok(text) = std::str::from_utf8(&file.data) else {
            continue;
        };
        if text.as_bytes().contains(&0) {
            continue;
        }
        files_read += 1;
        total_bytes += bytes;
        let limit = MAX_QUALITY_FUNCTIONS.saturating_sub(metrics.len());
        if limit == 0 {
            truncated = true;
            break;
        }
        let found = crate::symbols::function_metrics(path, text, limit);
        if found.len() >= limit && metrics.len() + found.len() >= MAX_QUALITY_FUNCTIONS {
            truncated = true;
        }
        metrics.extend(found);
    }
    if metrics.is_empty() {
        return unavailable(
            base,
            "no analyzable functions in the workspace",
            json!({
                "files_read": files_read,
                "skipped_large": skipped_large,
                "truncated": truncated,
            }),
        );
    }
    let functions = metrics.len();
    let mut max_complexity = 0u32;
    let mut sum_complexity = 0u64;
    let mut high = 0usize;
    let mut excess = 0u64;
    for metric in &metrics {
        max_complexity = max_complexity.max(metric.complexity);
        sum_complexity += u64::from(metric.complexity);
        if metric.complexity > COMPLEXITY_THRESHOLD {
            high += 1;
            excess += u64::from(metric.complexity - COMPLEXITY_THRESHOLD);
        }
    }
    let penalty = (excess * 5).min(100);
    let score = 100.0 - penalty as f64;
    let evidence = json!({
        "source": "workspace tree (symbols::function_metrics)",
        "files_read": files_read,
        "functions": functions,
        "max_complexity": max_complexity,
        "mean_complexity": round2(sum_complexity as f64 / functions as f64),
        "high_complexity_functions": high,
        "threshold": COMPLEXITY_THRESHOLD,
        "excess": excess,
        "formula": "100 - min(100, 5 * sum(max(0, complexity - 10)))",
        "skipped_large": skipped_large,
        "truncated": truncated,
    });
    available(base, score, evidence)
}

fn compute_duplication_signal(
    tree: &Tree,
    sizes: &BTreeMap<&str, usize>,
    weight: i64,
) -> QualitySignal {
    let base = signal("duplication", weight);
    let mut inputs: Vec<crate::runner::duplication::InputFile> = Vec::new();
    let mut total_bytes = 0usize;
    let mut files_considered = 0usize;
    let mut truncated = false;
    for (path, file) in tree {
        if file.symlink {
            continue;
        }
        if !crate::runner::duplication::supports_path(path) {
            continue;
        }
        if files_considered >= MAX_QUALITY_FILES {
            truncated = true;
            break;
        }
        let bytes = sizes.get(path.as_str()).copied().unwrap_or(0);
        if bytes > MAX_QUALITY_FILE_BYTES {
            continue;
        }
        if total_bytes.saturating_add(bytes) > MAX_QUALITY_TOTAL_BYTES {
            truncated = true;
            break;
        }
        let Ok(text) = std::str::from_utf8(&file.data) else {
            continue;
        };
        if text.as_bytes().contains(&0) {
            continue;
        }
        files_considered += 1;
        total_bytes += bytes;
        inputs.push(crate::runner::duplication::InputFile {
            path: path.clone(),
            text: text.to_owned(),
        });
    }
    if inputs.is_empty() {
        return unavailable(
            base,
            "no duplicate-analyzable source files in the workspace",
            json!({"files_considered": files_considered, "truncated": truncated}),
        );
    }
    let report = crate::runner::duplication::detect(&inputs, truncated);
    let loc = report.units.loc_parsed;
    if loc == 0 {
        return unavailable(
            base,
            "duplication engine analyzed zero source lines",
            json!({"files_considered": files_considered, "truncated": truncated}),
        );
    }
    let ratio_percent = f64::from(report.ratio_bp) / 100.0;
    let score = (100.0 - ratio_percent).clamp(0.0, 100.0);
    let evidence = json!({
        "source": "workspace tree (runner::duplication::detect)",
        "files_analyzed": report.files,
        "loc_parsed": loc,
        "clusters": report.clusters,
        "duplicated_lines": report.duplicated_lines,
        "duplicated_ratio_percent": ratio_percent,
        "formula": "100 - duplicated_lines_ratio_percent",
        "truncated": report.truncated,
        "complete": report.complete,
        "walk_truncated": truncated,
    });
    available(base, score, evidence)
}

fn weights_equal(weights: &QualityWeights, signals: &[QualitySignal]) -> Vec<QualitySignal> {
    let mut out = signals.to_vec();
    for entry in &mut out {
        entry.weight = match entry.signal.as_str() {
            "lint" => weights.lint,
            "complexity" => weights.complexity,
            "duplication" => weights.duplication,
            "coverage" => weights.coverage,
            _ => entry.weight,
        };
    }
    out
}

// ─────────────────────────────────────────────────────────────────────────────
// Persistence
// ─────────────────────────────────────────────────────────────────────────────

#[derive(sqlx::FromRow)]
struct QualityRow {
    id: String,
    workspace_id: String,
    score: Option<f64>,
    grade: String,
    weight_lint: i64,
    weight_complexity: i64,
    weight_duplication: i64,
    weight_coverage: i64,
    available_weight: i64,
    signals: Value,
    missing_signals: Vec<String>,
    created_at: String,
}

fn row_to_record(row: QualityRow) -> Result<QualityScoreRecord, AppError> {
    let signals: Vec<QualitySignal> = serde_json::from_value(row.signals).map_err(|error| {
        AppError::Unavailable(format!("stored quality signals invalid: {error}"))
    })?;
    Ok(QualityScoreRecord {
        id: row.id,
        workspace_id: row.workspace_id,
        score: row.score,
        grade: row.grade,
        weights: QualityWeights {
            lint: row.weight_lint,
            complexity: row.weight_complexity,
            duplication: row.weight_duplication,
            coverage: row.weight_coverage,
        },
        available_weight: row.available_weight,
        signals,
        missing_signals: row.missing_signals,
        created_at: row.created_at,
    })
}

async fn load_scores(
    pool: &PgPool,
    tenant: &str,
    workspace_id: &str,
    limit: i64,
) -> Result<Vec<QualityScoreRecord>, AppError> {
    let rows: Vec<QualityRow> = sqlx::query_as(
        r#"
        SELECT id::text AS id, workspace_id::text AS workspace_id, score, grade,
               weight_lint, weight_complexity, weight_duplication, weight_coverage,
               available_weight, signals, missing_signals,
               to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at
        FROM quality_scores
        WHERE tenant_id = $1 AND workspace_id = $2::uuid
        ORDER BY created_at DESC, seq DESC
        LIMIT $3
        "#,
    )
    .bind(tenant)
    .bind(workspace_id)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    rows.into_iter().map(row_to_record).collect()
}

fn trend_from_records(
    current_id: Option<&str>,
    records_desc: &[QualityScoreRecord],
) -> QualityTrend {
    let scored: Vec<&QualityScoreRecord> = records_desc
        .iter()
        .filter(|record| record.score.is_some())
        .collect();
    if let Some(current_id) = current_id {
        let position = scored.iter().position(|record| record.id == current_id);
        match position {
            Some(index) => {
                let previous = scored.get(index + 1).and_then(|record| record.score);
                let current = scored.get(index).and_then(|record| record.score);
                let mut trend = direction_for(previous, current);
                trend.samples = scored.len();
                return trend;
            }
            None => {
                return QualityTrend {
                    previous_score: None,
                    delta: None,
                    direction: "insufficient_history".to_owned(),
                    samples: scored.len(),
                };
            }
        }
    }
    let current = scored.first().and_then(|record| record.score);
    let previous = scored.get(1).and_then(|record| record.score);
    let mut trend = direction_for(previous, current);
    trend.samples = scored.len();
    trend
}

fn trend_from_points(points: &[QualityTrendPoint]) -> QualityTrend {
    let scored: Vec<&QualityTrendPoint> = points
        .iter()
        .filter(|point| point.score.is_some())
        .collect();
    let current = scored.last().and_then(|point| point.score);
    let previous = scored
        .len()
        .checked_sub(2)
        .and_then(|index| scored.get(index))
        .and_then(|point| point.score);
    let mut trend = direction_for(previous, current);
    trend.samples = scored.len();
    trend
}

fn validate_history_limit(limit: Option<u32>) -> Result<i64, AppError> {
    let limit = limit.unwrap_or(DEFAULT_HISTORY_LIMIT);
    if limit == 0 || limit > MAX_HISTORY_LIMIT {
        return Err(AppError::BadRequest(format!(
            "limit must be 1..={MAX_HISTORY_LIMIT}"
        )));
    }
    Ok(i64::from(limit))
}

fn ensure_workspace_uuid(workspace_id: &str) -> Result<(), AppError> {
    crate::domain::validate_uuid(workspace_id, "workspace_id")
        .map_err(|error| AppError::BadRequest(error.message))
}

/// Evaluate all four quality signals, persist the score and return its trend.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid workspace/weight/job id, `workspace_not_found` (404),
/// `AppError::NotFound` for an explicit job id the tenant does not own and `AppError::Database`.
#[allow(clippy::too_many_lines)] // reason: one linear signal-resolution and persistence pass.
pub(crate) async fn check_quality(
    state: &AppState,
    tenant: &TenantId,
    req: &QualityCheckRequest,
) -> Result<QualityCheckResponse, AppError> {
    ensure_workspace_uuid(&req.workspace_id)?;
    let weights = weights_from_request(req)?;
    let view = workspace_view::load_view(
        &state.pool,
        tenant.as_str(),
        &req.workspace_id,
        |files, not_text| {
            let mut reads = signal_reads(files, not_text, |_| true);
            reads.extend(signal_reads(
                files,
                not_text,
                crate::runner::duplication::supports_path,
            ));
            reads
        },
    )
    .await?;
    let lint = resolve_lint_signal(
        &state.pool,
        tenant.as_str(),
        &req.workspace_id,
        req,
        weights.lint,
    )
    .await?;
    let sizes = sizes(&view.files);
    let complexity = compute_complexity_signal(&view.tree, &sizes, weights.complexity);
    let duplication = compute_duplication_signal(&view.tree, &sizes, weights.duplication);
    let coverage = resolve_coverage_signal(
        &state.pool,
        tenant.as_str(),
        &req.workspace_id,
        req,
        weights.coverage,
    )
    .await?;
    let signals = weights_equal(&weights, &[lint, complexity, duplication, coverage]);
    let (score, grade, available_weight, missing_signals) = score_quality(&signals);
    let signals_json = serde_json::to_value(&signals)
        .map_err(|error| AppError::Unavailable(format!("serialize quality signals: {error}")))?;
    let row: QualityRow = sqlx::query_as(
        r#"
        INSERT INTO quality_scores
            (tenant_id, workspace_id, score, grade, weight_lint, weight_complexity,
             weight_duplication, weight_coverage, available_weight, signals, missing_signals)
        VALUES ($1, $2::uuid, $3, $4, $5, $6, $7, $8, $9, $10, $11)
        RETURNING id::text AS id, workspace_id::text AS workspace_id, score, grade,
                  weight_lint, weight_complexity, weight_duplication, weight_coverage,
                  available_weight, signals, missing_signals,
                  to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS created_at
        "#,
    )
    .bind(tenant.as_str())
    .bind(&req.workspace_id)
    .bind(score)
    .bind(&grade)
    .bind(weights.lint)
    .bind(weights.complexity)
    .bind(weights.duplication)
    .bind(weights.coverage)
    .bind(available_weight)
    .bind(&signals_json)
    .bind(&missing_signals)
    .fetch_one(&state.pool)
    .await?;
    let record = row_to_record(row)?;
    let recent = load_scores(
        &state.pool,
        tenant.as_str(),
        &req.workspace_id,
        i64::from(DEFAULT_HISTORY_LIMIT),
    )
    .await?;
    let trend = trend_from_records(Some(&record.id), &recent);
    Ok(QualityCheckResponse {
        schema: QUALITY_SCHEMA.to_owned(),
        id: record.id,
        workspace_id: record.workspace_id,
        score: record.score,
        grade: record.grade,
        weights: record.weights,
        available_weight: record.available_weight,
        signals: record.signals,
        missing_signals: record.missing_signals,
        created_at: record.created_at,
        trend,
    })
}

/// List persisted quality scores newest first.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid workspace id/limit, `workspace_not_found` (404) and
/// `AppError::Database`.
pub(crate) async fn history(
    pool: &PgPool,
    tenant: &str,
    req: &QualityHistoryRequest,
) -> Result<QualityHistoryResponse, AppError> {
    ensure_workspace_uuid(&req.workspace_id)?;
    if !workspace_store::exists(pool, tenant, &req.workspace_id).await? {
        return Err(AppError::coded(
            StatusCode::NOT_FOUND,
            "workspace_not_found",
            format!("workspace {workspace}", workspace = req.workspace_id),
        ));
    }
    let limit = validate_history_limit(req.limit)?;
    let scores = load_scores(pool, tenant, &req.workspace_id, limit).await?;
    Ok(QualityHistoryResponse {
        workspace_id: req.workspace_id.clone(),
        scores,
    })
}

/// Return chronological quality trend points and the first-to-last direction.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid workspace id/limit, `workspace_not_found` (404) and
/// `AppError::Database`.
pub(crate) async fn trends(
    pool: &PgPool,
    tenant: &str,
    req: &QualityHistoryRequest,
) -> Result<QualityTrendsResponse, AppError> {
    ensure_workspace_uuid(&req.workspace_id)?;
    if !workspace_store::exists(pool, tenant, &req.workspace_id).await? {
        return Err(AppError::coded(
            StatusCode::NOT_FOUND,
            "workspace_not_found",
            format!("workspace {workspace}", workspace = req.workspace_id),
        ));
    }
    let limit = validate_history_limit(req.limit)?;
    let mut records = load_scores(pool, tenant, &req.workspace_id, limit).await?;
    records.reverse();
    let points: Vec<QualityTrendPoint> = records
        .into_iter()
        .map(|record| QualityTrendPoint {
            id: record.id,
            score: record.score,
            grade: record.grade,
            created_at: record.created_at,
        })
        .collect();
    let trend = trend_from_points(&points);
    Ok(QualityTrendsResponse {
        workspace_id: req.workspace_id.clone(),
        points,
        trend,
    })
}

/// Small helper for tests: allows building a signal vector without reaching private helpers.
#[cfg(test)]
fn collect_missing(signals: &[QualitySignal]) -> std::collections::BTreeSet<String> {
    signals
        .iter()
        .filter(|signal| !signal.available)
        .map(|signal| signal.signal.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sig(name: &str, available: bool, score: Option<f64>, weight: i64) -> QualitySignal {
        QualitySignal {
            signal: name.to_owned(),
            available,
            score,
            weight,
            reason: (!available).then(|| "not computed".to_owned()),
            evidence: json!({}),
        }
    }

    #[test]
    fn missing_signals_are_excluded_and_never_counted_as_perfect() {
        let signals = vec![
            sig("lint", true, Some(80.0), 30),
            sig("complexity", false, None, 25),
            sig("duplication", true, Some(60.0), 25),
            sig("coverage", false, None, 20),
        ];
        let (score, grade, available_weight, missing) = score_quality(&signals);
        assert_eq!(available_weight, 55);
        assert_eq!(
            missing,
            vec!["complexity".to_owned(), "coverage".to_owned()]
        );
        assert_eq!(score, Some(70.91));
        assert_eq!(grade, "C");
        assert_eq!(collect_missing(&signals).len(), 2);
    }

    #[test]
    fn no_available_signal_scores_null_and_insufficient_data() {
        let signals = vec![
            sig("lint", false, None, 30),
            sig("complexity", false, None, 25),
            sig("duplication", false, None, 25),
            sig("coverage", false, None, 20),
        ];
        let (score, grade, available_weight, missing) = score_quality(&signals);
        assert_eq!(score, None);
        assert_eq!(grade, "insufficient_data");
        assert_eq!(available_weight, 0);
        assert_eq!(missing.len(), 4);
    }

    #[test]
    fn grades_follow_explicit_thresholds() {
        assert_eq!(grade_for(Some(90.0)), "A");
        assert_eq!(grade_for(Some(89.99)), "B");
        assert_eq!(grade_for(Some(70.0)), "C");
        assert_eq!(grade_for(Some(60.0)), "D");
        assert_eq!(grade_for(Some(59.99)), "F");
        assert_eq!(grade_for(None), "insufficient_data");
    }

    #[test]
    fn trends_report_direction_and_insufficient_history() {
        let first = direction_for(None, Some(80.0));
        assert_eq!(first.direction, "insufficient_history");
        let up = direction_for(Some(70.0), Some(75.0));
        assert_eq!(up.direction, "improving");
        assert_eq!(up.delta, Some(5.0));
        let down = direction_for(Some(75.0), Some(70.0));
        assert_eq!(down.direction, "declining");
        let flat = direction_for(Some(70.0), Some(70.2));
        assert_eq!(flat.direction, "stable");
    }

    #[test]
    fn weights_are_validated() {
        let bad = QualityWeights {
            lint: -1,
            ..QualityWeights::default()
        };
        assert!(validate_weights(&bad).is_err());
        let zero = QualityWeights {
            lint: 0,
            complexity: 0,
            duplication: 0,
            coverage: 0,
        };
        assert!(validate_weights(&zero).is_err());
        assert!(validate_weights(&QualityWeights::default()).is_ok());
    }
}
