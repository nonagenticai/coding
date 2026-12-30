//! Security, dependency and supply-chain routes. Owned by the security/dependencies wave.
//!
//! Every route is a static-path `POST` with the tenant id in `X-Tenant-Id` (`TenantId`) and a
//! typed JSON body. Workspace-scoped routes reject a missing or foreign workspace with
//! `404 workspace_not_found`. Scans and dependency lookups report honestly: an engine that cannot
//! run in this environment is degraded/unavailable with a reason, never summarized as clean.

use std::collections::{BTreeMap, BTreeSet};

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgPool;
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::AppError;
use crate::tenant::{TenantHeader, TenantId};
use crate::workspace::{self, Tree, is_binary, validate_path};
use crate::workspace_store::{self, FileMeta};
use crate::workspace_view;

#[path = "../security/mod.rs"]
pub mod engine;

use self::engine::deps::{
    self, DependencyInventory, DependencyOutdated, DependencyReport, DependencyVulnerable,
};
use self::engine::rules::{self, ScanFinding, Severity};
use self::engine::sandbox::{self, SandboxConfig, SandboxRecommendation, SecurityLevel};
use self::engine::scan::{
    self, ScanCheck, ScanHotspot, ScanOptions, ScanRecommendation, ScanResult, ScanType,
};
use self::engine::store as security_store;

/// Schema for `POST /api/security/patterns`.
const PATTERNS_RESPONSE_SCHEMA: &str = "coding.security_patterns/1";
/// Schema for `POST /api/security/validate`.
const VALIDATION_SCHEMA: &str = "coding.security_validation/1";
/// Schema for scan route envelopes.
const SCAN_RESPONSE_SCHEMA: &str = "coding.security_scan_response/1";
/// Schema for async scan submission.
const ASYNC_SCAN_SCHEMA: &str = "coding.security_async_scan/1";
/// Schema for async scan polling.
const SCAN_TASK_SCHEMA: &str = "coding.security_scan_task/1";
/// Schema for a stored scan result.
const STORED_RESULT_SCHEMA: &str = "coding.security_stored_result/1";

fn parse_body<T: serde::de::DeserializeOwned>(
    payload: Result<Json<T>, JsonRejection>,
) -> Result<T, AppError> {
    match payload {
        Ok(Json(body)) => Ok(body),
        Err(rejection) => Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            rejection.body_text(),
        )),
    }
}

fn ws_error(error: &workspace::WorkspaceError) -> AppError {
    AppError::coded(error.status(), error.code(), error.to_string())
}

fn clean_workspace_id(id: &str) -> Result<String, AppError> {
    let trimmed = id.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || trimmed.chars().any(char::is_control) {
        return Err(AppError::BadRequest(
            "workspace_id must be 1..=128 bytes with no control characters".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Load the workspace with the contents `reads` names; every other file is listed but unread.
async fn load_workspace(
    pool: &PgPool,
    tenant: &str,
    workspace_id: &str,
    reads: impl Fn(&[FileMeta]) -> BTreeSet<String> + Send + Sync,
) -> Result<Tree, AppError> {
    let view =
        workspace_view::load_view(pool, tenant, workspace_id, |files, _| reads(files)).await?;
    Ok(view.tree)
}

/// Load the workspace with the dependency manifests and lockfiles the inventory parses.
async fn load_dependency_files(
    state: &AppState,
    tenant: &TenantId,
    workspace_id: &str,
) -> Result<Tree, AppError> {
    load_workspace(&state.pool, tenant.as_str(), workspace_id, |files| {
        workspace_view::paths_where(files, deps::may_read_dependency_file)
    })
    .await
}

async fn require_workspace_exists(
    pool: &PgPool,
    tenant: &str,
    workspace_id: &str,
) -> Result<(), AppError> {
    match workspace_store::state(pool, tenant, workspace_id).await? {
        Some(state) if state == "ready" => Ok(()),
        Some(state) => Err(workspace_store::workspace_not_ready(workspace_id, &state)),
        None => Err(AppError::coded(
            StatusCode::NOT_FOUND,
            "workspace_not_found",
            format!("workspace {workspace_id}"),
        )),
    }
}

fn validate_request_body<T: serde::Serialize>(value: &T) -> Result<Value, AppError> {
    serde_json::to_value(value)
        .map_err(|error| AppError::BadRequest(format!("request is not serializable: {error}")))
}

// ─────────────────────────────────────────────────────────────────────────────
// Request / response contracts
// ─────────────────────────────────────────────────────────────────────────────

/// Body for `POST /api/security/patterns` (the catalog is read-only and takes no fields).
#[derive(Debug, Default, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PatternsRequest {}

/// Body for `POST /api/security/validate`.
///
/// Send exactly one of `code` (uses `language`) or `workspace_id` (optionally restricted to one
/// `path`; otherwise the whole workspace tree is validated).
#[derive(Debug, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ValidateRequest {
    /// Code snippet to validate (bounded to 256 KiB).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// Language of `code` (canonical spelling or common aliases).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    /// Advisory sandbox isolation level echoed into the recommendation.
    #[serde(default)]
    pub security_level: SecurityLevel,
    /// Workspace to validate instead of a snippet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Workspace-relative file path; when omitted with `workspace_id`, validates the whole tree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Informational execution context (default `analysis`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_context: Option<String>,
}

/// Body for `POST /api/security/sandbox-config`.
#[derive(Debug, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SandboxConfigRequest {
    /// Language spelling to echo and normalize.
    pub language: String,
    /// Requested isolation level.
    #[serde(default)]
    pub security_level: SecurityLevel,
}

/// Body for `POST /api/security/scan` and `POST /api/security/scan/async`.
#[derive(Debug, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ScanRequest {
    /// Tenant workspace to scan.
    pub workspace_id: String,
    /// Scan shape; `quick` forces high/critical only and skips dependencies.
    #[serde(default)]
    pub scan_type: ScanType,
    /// Run the dependency check (default true; ignored/false for quick scans).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_dependencies: Option<bool>,
    /// Keep only these severities when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity_filter: Option<Vec<Severity>>,
    /// Keep low-confidence rules (default true; forced false for quick scans).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_low_confidence: Option<bool>,
    /// Maximum files examined, 1..=10000.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_files: Option<u32>,
    /// Restrict a targeted scan to these workspace-relative paths.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_paths: Option<Vec<String>>,
}

/// Body for `POST /api/security/scan/quick`.
#[derive(Debug, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct QuickScanRequest {
    /// Tenant workspace to scan.
    pub workspace_id: String,
    /// Maximum files examined, 1..=10000 (default 100).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_files: Option<u32>,
}

/// Body for `POST /api/security/scan/results` (poll an async scan task).
#[derive(Debug, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ScanResultsRequest {
    /// Task id returned by `POST /api/security/scan/async`.
    pub task_id: String,
}

/// Body for `POST /api/security/scan/stored` (read a stored synchronous result).
#[derive(Debug, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct StoredScanRequest {
    /// Result id returned by a sync scan, quick scan or report response.
    pub result_id: String,
}

/// Body for `POST /api/security/report`.
#[derive(Debug, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReportRequest {
    /// Tenant workspace to scan.
    pub workspace_id: String,
    /// Run the dependency check (default true).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_dependencies: Option<bool>,
    /// Maximum files examined, 1..=10000.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_files: Option<u32>,
}

/// Body shared by all `/api/dependencies/*` routes.
#[derive(Debug, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DependencyRequest {
    /// Tenant workspace to inspect.
    pub workspace_id: String,
}

/// One dependency ecosystem capability entry in the pattern catalog.
#[derive(Debug, Serialize, ToSchema)]
pub struct DependencyEcosystemCapability {
    /// Inventory parser availability (`in-process`).
    pub inventory_parser: String,
    /// Vulnerability scanner availability (`unavailable`).
    pub vulnerability_scanner: String,
    /// Why the vulnerability scanner is unavailable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// One external scanner's availability in the pattern catalog.
#[derive(Debug, Serialize, ToSchema)]
pub struct ExternalScanner {
    /// Scanner binary/pack name.
    pub name: String,
    /// `available` or `unavailable`.
    pub status: String,
    /// Why it is unavailable/not invoked.
    pub reason: String,
}

/// Response for `POST /api/security/patterns`.
#[derive(Debug, Serialize, ToSchema)]
pub struct PatternsResponse {
    /// Schema identifier.
    pub schema: String,
    /// `success`.
    pub status: String,
    /// Human summary.
    pub message: String,
    /// Total rules in the catalog.
    pub total_patterns: usize,
    /// The rules.
    pub patterns: Vec<rules::RuleInfo>,
    /// Vulnerability type/category names covered.
    pub vulnerability_types: Vec<String>,
    /// Severity values.
    pub severity_levels: Vec<String>,
    /// Confidence values.
    pub confidence_levels: Vec<String>,
    /// Languages the in-process rules understand.
    pub supported_languages: Vec<String>,
    /// Category values.
    pub pattern_categories: Vec<String>,
    /// Rule count per language (including `any`).
    pub pattern_distribution: BTreeMap<String, usize>,
    /// OWASP 2021 category to rule ids.
    pub owasp_mapping: BTreeMap<String, Vec<String>>,
    /// Language to engines that analyse it.
    pub language_engines: BTreeMap<String, Vec<String>>,
    /// Dependency ecosystems and the availability of each dependency scanner component.
    pub dependency_ecosystems: BTreeMap<String, DependencyEcosystemCapability>,
    /// External scanners and whether this service invoked them.
    pub external_scanners: Vec<ExternalScanner>,
    /// What the catalog does not prove.
    pub does_not_prove: Vec<String>,
}

/// Response for `POST /api/security/validate`.
#[derive(Debug, Serialize, ToSchema)]
#[allow(clippy::struct_excessive_bools)] // reason: independent validation flags are part of the wire contract.
pub struct ValidateResponse {
    /// Schema identifier.
    pub schema: String,
    /// `success` or `degraded`.
    pub status: String,
    /// Human summary.
    pub message: String,
    /// `snippet`, `workspace_file` or `workspace_tree`.
    pub source: String,
    /// Validated/detected language when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    /// Informational execution context.
    pub execution_context: String,
    /// Advisory sandbox level used.
    pub security_level: SecurityLevel,
    /// True only when no rule matched and analysis was complete; never proof of safety.
    pub is_safe: bool,
    /// Risk score 0..=100.
    pub risk_score: u32,
    /// `low`, `medium` or `high`.
    pub risk_level: String,
    /// Risk-score ceiling for the requested `security_level` (strict 20, standard 50, relaxed 80).
    pub risk_threshold: u32,
    /// Whether `risk_score` is within the `security_level` threshold.
    pub risk_within_threshold: bool,
    /// Reasons findings block at the requested security level (Python grading categories).
    #[serde(default)]
    pub blocking_reasons: Vec<String>,
    /// Findings dropped or downgraded by false-positive filters, by reason.
    #[serde(default)]
    pub suppressed: BTreeMap<String, u32>,
    /// Number of violations returned.
    pub violation_count: usize,
    /// Violations.
    pub violations: Vec<ScanFinding>,
    /// Files examined.
    pub files_scanned: u64,
    /// True when a cap cut validation short.
    pub truncated: bool,
    /// True when the validation is partial (degraded).
    pub analysis_degraded: bool,
    /// Degradation reasons.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub degraded_reasons: Vec<String>,
    /// Advisory sandbox recommendation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sandbox_config: Option<SandboxRecommendation>,
    /// What the validation does not prove.
    pub does_not_prove: Vec<String>,
}

/// Response for `POST /api/security/sandbox-config`.
#[derive(Debug, Serialize, ToSchema)]
pub struct SandboxConfigResponse {
    /// Schema identifier.
    pub schema: String,
    /// `success`.
    pub status: String,
    /// Human summary.
    pub message: String,
    /// Language spelling echoed.
    pub language: String,
    /// Canonical language when recognized.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub normalized_language: Option<String>,
    /// Whether the language was recognized.
    pub language_recognized: bool,
    /// Security level.
    pub security_level: SecurityLevel,
    /// Level description.
    pub description: String,
    /// Advisory settings.
    pub config: SandboxConfig,
    /// Language-specific advice.
    pub language_notes: Vec<String>,
    /// Always true: advisory only.
    pub recommendation_only: bool,
    /// Always false: never enforced by this service.
    pub enforced: bool,
    /// What the recommendation does not prove.
    pub does_not_prove: Vec<String>,
}

/// Response envelope for synchronous scan routes.
#[derive(Debug, Serialize, ToSchema)]
pub struct ScanResponse {
    /// Schema identifier.
    pub schema: String,
    /// `success` or `degraded`.
    pub status: String,
    /// Human summary.
    pub message: String,
    /// Stored result id when saved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_id: Option<String>,
    /// Stored result creation time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stored_at: Option<String>,
    /// The scan result.
    pub result: ScanResult,
}

/// Response for `POST /api/security/scan/async`.
#[derive(Debug, Serialize, ToSchema)]
pub struct AsyncScanResponse {
    /// Schema identifier.
    pub schema: String,
    /// Task id to poll at `POST /api/security/scan/results`.
    pub task_id: String,
    /// Workspace id.
    pub workspace_id: String,
    /// Always `queued`; a queued task is not a result.
    pub status: String,
    /// Creation time.
    pub created_at: String,
    /// Expiry time (24h TTL).
    pub expires_at: String,
    /// What to do next.
    pub message: String,
    /// What the acknowledgement does not prove.
    pub does_not_prove: Vec<String>,
}

/// Response for `POST /api/security/scan/results`.
#[derive(Debug, Serialize, ToSchema)]
pub struct ScanTaskStatusResponse {
    /// Schema identifier.
    pub schema: String,
    /// Task id polled.
    pub task_id: String,
    /// `pending`, `queued`, `running`, `completed`, `failed` or `expired`.
    pub status: String,
    /// True while the task is queued/running/unknown: no result yet.
    pub pending: bool,
    /// True when the task TTL elapsed.
    pub expired: bool,
    /// Workspace id when the task is visible to this tenant.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Creation time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    /// Start time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    /// Completion time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<String>,
    /// Expiry time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// Human summary.
    pub message: String,
    /// Scan result only when `status == "completed"` and not expired.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<ScanResult>,
    /// Failure message when `status == "failed"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Response for `POST /api/security/scan/stored`.
#[derive(Debug, Serialize, ToSchema)]
pub struct StoredScanResultResponse {
    /// Schema identifier.
    pub schema: String,
    /// Stored result id.
    pub result_id: String,
    /// Workspace id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Scan type.
    pub scan_type: String,
    /// Stored status.
    pub status: String,
    /// Creation time.
    pub created_at: String,
    /// Expiry time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// The scan result.
    pub result: ScanResult,
}

/// Response for `POST /api/security/report`.
#[derive(Debug, Serialize, ToSchema)]
pub struct ReportResponse {
    /// Schema identifier.
    pub schema: String,
    /// Workspace id.
    pub workspace_id: String,
    /// Generation timestamp.
    pub generated_at: String,
    /// Stored result id when saved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_id: Option<String>,
    /// Whether the result was stored.
    pub stored: bool,
    /// `success` or `degraded`.
    pub status: String,
    /// Human summary.
    pub message: String,
    /// Fail-closed security grade A-F.
    pub security_grade: String,
    /// Severity-only grade A-F.
    pub finding_grade: String,
    /// Risk score 0..=100.
    pub overall_risk_score: u32,
    /// Whether coverage was complete.
    pub coverage_complete: bool,
    /// True when degraded.
    pub scan_degraded: bool,
    /// Degradation reasons.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub degraded_reasons: Vec<String>,
    /// Top hotspots.
    pub hotspots: Vec<ScanHotspot>,
    /// Recommendations.
    pub recommendations: Vec<ScanRecommendation>,
    /// The underlying scan result.
    pub result: ScanResult,
    /// Checks performed.
    pub checks: Vec<ScanCheck>,
    /// What the report does not prove.
    pub does_not_prove: Vec<String>,
}

// ─────────────────────────────────────────────────────────────────────────────
// 1. Rule catalog, validation and sandbox recommendation
// ─────────────────────────────────────────────────────────────────────────────

#[allow(clippy::too_many_lines)] // reason: one catalog response assembly over every rule.
fn build_patterns_response() -> PatternsResponse {
    let patterns = rules::catalog();
    let total_patterns = patterns.len();
    let mut categories: Vec<String> = rules::Category::all()
        .into_iter()
        .map(|category| category.as_str().to_owned())
        .collect();
    categories.dedup();
    let mut pattern_distribution: BTreeMap<String, usize> = BTreeMap::new();
    let mut owasp_mapping: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for pattern in &patterns {
        for language in &pattern.supported_languages {
            *pattern_distribution.entry(language.clone()).or_insert(0) += 1;
        }
        if let Some(owasp) = &pattern.owasp {
            owasp_mapping
                .entry(owasp.clone())
                .or_default()
                .push(pattern.id.clone());
        }
    }
    let supported_languages: Vec<String> = rules::SUPPORTED_LANGUAGES
        .iter()
        .map(|language| (*language).to_owned())
        .collect();
    let language_engines: BTreeMap<String, Vec<String>> = supported_languages
        .iter()
        .map(|language| {
            let engines = if language == "python" {
                vec![
                    "in-process-regex".to_owned(),
                    "in-process-inline".to_owned(),
                ]
            } else {
                vec!["in-process-regex".to_owned()]
            };
            (language.clone(), engines)
        })
        .collect();
    let dependency_ecosystems: BTreeMap<String, DependencyEcosystemCapability> = [
        "cargo", "uv", "python", "npm", "go", "maven", "gradle", "nuget", "composer", "bundler",
    ]
    .into_iter()
    .map(|ecosystem| {
        (
            ecosystem.to_owned(),
            DependencyEcosystemCapability {
                inventory_parser: "in-process".to_owned(),
                vulnerability_scanner: "unavailable".to_owned(),
                reason: Some(deps::VULNERABLE_UNAVAILABLE_REASON.to_owned()),
            },
        )
    })
    .collect();
    let external_scanners = [
        (
            "betterleaks",
            "secret scan is not invoked; in-process regex secret rules run instead",
        ),
        (
            "cargo-audit",
            "dependency advisory scanner is not invoked in this service",
        ),
        (
            "pip-audit",
            "dependency advisory scanner is not invoked in this service",
        ),
        (
            "trivy",
            "trivy advisory/IaC scanner is not invoked in this service",
        ),
        (
            "semgrep",
            "semgrep is not invoked in this service; in-process regex rules run instead",
        ),
    ]
    .into_iter()
    .map(|(name, reason)| ExternalScanner {
        name: name.to_owned(),
        status: "unavailable".to_owned(),
        reason: reason.to_owned(),
    })
    .collect();
    PatternsResponse {
        schema: PATTERNS_RESPONSE_SCHEMA.to_owned(),
        status: "success".to_owned(),
        message: format!(
            "{total_patterns} deterministic in-process rules loaded; external scanners are not invoked in this environment"
        ),
        total_patterns,
        patterns,
        vulnerability_types: categories.clone(),
        severity_levels: vec![
            "info".to_owned(),
            "low".to_owned(),
            "medium".to_owned(),
            "high".to_owned(),
            "critical".to_owned(),
        ],
        confidence_levels: vec!["low".to_owned(), "medium".to_owned(), "high".to_owned()],
        supported_languages,
        pattern_categories: categories,
        pattern_distribution,
        owasp_mapping,
        language_engines,
        dependency_ecosystems,
        external_scanners,
        does_not_prove: vec![
            "The catalog lists the rules this build has loaded; it is not a coverage guarantee."
                .to_owned(),
            "Languages and rule categories listed here do not prove a scan detected all weaknesses."
                .to_owned(),
            "External scanners listed as unavailable were not run; their checks are not covered."
                .to_owned(),
        ],
    }
}

/// List the deterministic security rule catalog and scanner availability map.
///
/// # Errors
///
/// `400 invalid_request` for a malformed body.
#[utoipa::path(
    post,
    path = "/api/security/patterns",
    tag = "security",
    params(TenantHeader),
    request_body = PatternsRequest,
    responses(
        (status = 200, description = "Rule catalog and engine map", body = PatternsResponse),
        (status = 400, description = "Invalid request"),
        (status = 401, description = "Missing or invalid tenant")
    )
)]
pub async fn security_patterns(
    State(_state): State<AppState>,
    _tenant: TenantId,
    payload: Result<Json<PatternsRequest>, JsonRejection>,
) -> Result<Json<PatternsResponse>, AppError> {
    let _req = parse_body(payload)?;
    Ok(Json(build_patterns_response()))
}

fn language_not_covered(raw: &str) -> AppError {
    AppError::coded(
        StatusCode::BAD_REQUEST,
        "language_not_covered",
        format!(
            "language {raw:?} is not covered by the rule catalog; supported: {}",
            rules::SUPPORTED_LANGUAGES.join(", ")
        ),
    )
}

#[allow(clippy::too_many_arguments)] // reason: one response assembly shared by snippet and workspace validation.
fn build_validate_response(
    source: &str,
    language: Option<String>,
    security_level: SecurityLevel,
    execution_context: String,
    findings: Vec<ScanFinding>,
    files_scanned: u64,
    truncated: bool,
    mut degraded_reasons: Vec<String>,
    suppressed: BTreeMap<String, u32>,
    sandbox_config: Option<SandboxRecommendation>,
) -> ValidateResponse {
    if truncated && degraded_reasons.is_empty() {
        degraded_reasons
            .push("validation was truncated at the finding cap; analysis is partial".to_owned());
    }
    let analysis_degraded = truncated || !degraded_reasons.is_empty();
    let is_safe = findings.is_empty() && !analysis_degraded;
    let risk_score = scan::risk_score(&findings);
    let risk_level = scan::risk_level(risk_score).to_owned();
    let risk_threshold = rules::risk_threshold(security_level);
    let risk_within_threshold = risk_score <= risk_threshold;
    let blocking_reasons =
        rules::blocking_reasons(&findings, risk_score, security_level, analysis_degraded);
    let violation_count = findings.len();
    let message = if analysis_degraded {
        format!(
            "validation degraded: {}; is_safe is false because analysis is partial",
            degraded_reasons
                .first()
                .map_or("coverage incomplete", String::as_str)
        )
    } else if findings.is_empty() {
        "no rule matched; is_safe is a rule outcome, not proof of safety".to_owned()
    } else {
        format!("{violation_count} rule violation(s) found; is_safe is false")
    };
    ValidateResponse {
        schema: VALIDATION_SCHEMA.to_owned(),
        status: if analysis_degraded { "degraded" } else { "success" }.to_owned(),
        message,
        source: source.to_owned(),
        language,
        execution_context,
        security_level,
        is_safe,
        risk_score,
        risk_level,
        risk_threshold,
        risk_within_threshold,
        blocking_reasons,
        suppressed,
        violation_count,
        violations: findings,
        files_scanned,
        truncated,
        analysis_degraded,
        degraded_reasons,
        sandbox_config,
        does_not_prove: vec![
            "is_safe is the outcome of deterministic regex rules, not a proof that code is safe."
                .to_owned(),
            "The snippet or file is never executed and no data-flow or exploitability analysis runs."
                .to_owned(),
            "A degraded or truncated validation is never a safe result (is_safe is false)."
                .to_owned(),
            "sandbox_config is an advisory recommendation and is never enforced by this service."
                .to_owned(),
        ],
    }
}

fn validate_snippet(
    req: &ValidateRequest,
    code: &str,
    security_level: SecurityLevel,
    execution_context: String,
) -> Result<ValidateResponse, AppError> {
    if req.path.is_some() {
        return Err(AppError::BadRequest(
            "path is only valid with workspace_id".to_owned(),
        ));
    }
    if code.len() > rules::MAX_SNIPPET_BYTES {
        return Err(AppError::coded(
            StatusCode::PAYLOAD_TOO_LARGE,
            "snippet_too_large",
            format!(
                "code exceeds the {}-byte snippet cap",
                rules::MAX_SNIPPET_BYTES
            ),
        ));
    }
    let Some(raw_language) = req.language.as_deref() else {
        return Err(AppError::BadRequest(
            "language is required when code is supplied".to_owned(),
        ));
    };
    let Some(language) = rules::normalize_language(raw_language) else {
        return Err(language_not_covered(raw_language));
    };
    let scanned = rules::scan_text(
        "<snippet>",
        code,
        Some(language),
        rules::ALL_GROUPS,
        None,
        true,
        rules::MAX_FINDINGS,
    );
    let mut degraded_reasons = scanned.degraded_reasons;
    if scanned.truncated {
        degraded_reasons.push("snippet finding cap reached; validation is partial".to_owned());
    }
    let sandbox_config = Some(sandbox::recommend(language, security_level));
    Ok(build_validate_response(
        "snippet",
        Some(language.to_owned()),
        security_level,
        execution_context,
        scanned.findings,
        1,
        scanned.truncated,
        degraded_reasons,
        scanned.suppressed,
        sandbox_config,
    ))
}

#[allow(clippy::too_many_lines)] // reason: snippet/workspace validation branches share response assembly.
async fn validate_workspace(
    state: &AppState,
    tenant: &TenantId,
    req: &ValidateRequest,
    workspace_id: &str,
    security_level: SecurityLevel,
    execution_context: String,
) -> Result<ValidateResponse, AppError> {
    let normalized = req.language.as_deref().and_then(rules::normalize_language);
    let tree = load_workspace(
        &state.pool,
        tenant.as_str(),
        workspace_id,
        |files| match &req.path {
            Some(path) => BTreeSet::from([path.clone()]),
            None => scan::scan_reads(files, None, scan::DEFAULT_SCAN_MAX_FILES, normalized),
        },
    )
    .await?;
    let requested_language = match req.language.as_deref() {
        Some(raw) => Some(normalized.ok_or_else(|| language_not_covered(raw))?),
        None => None,
    };
    if let Some(path) = &req.path {
        validate_path(path).map_err(|error| ws_error(&error))?;
        let Some(file) = tree.get(path) else {
            return Err(AppError::coded(
                StatusCode::NOT_FOUND,
                "file_not_found",
                format!("{path} is not in workspace {workspace_id}"),
            ));
        };
        if file.symlink {
            return Err(AppError::coded(
                StatusCode::NOT_FOUND,
                "file_not_found",
                format!("{path} is a symlink, not a regular file"),
            ));
        }
        if is_binary(&file.data) {
            return Err(AppError::coded(
                StatusCode::BAD_REQUEST,
                "file_not_text",
                format!("{path} is binary or not valid UTF-8"),
            ));
        }
        let text = std::str::from_utf8(&file.data).map_err(|_| {
            AppError::coded(
                StatusCode::BAD_REQUEST,
                "file_not_text",
                format!("{path} is not valid UTF-8"),
            )
        })?;
        let language = requested_language.or_else(|| rules::language_for_path(path));
        let scanned = rules::scan_text(
            path,
            text,
            language,
            rules::ALL_GROUPS,
            None,
            true,
            rules::MAX_FINDINGS,
        );
        let mut degraded_reasons = scanned.degraded_reasons;
        if scanned.truncated {
            degraded_reasons
                .push("finding cap reached; validation of this file is partial".to_owned());
        }
        let sandbox_config = Some(sandbox::recommend(
            language.unwrap_or("generic"),
            security_level,
        ));
        return Ok(build_validate_response(
            "workspace_file",
            language.map(str::to_owned),
            security_level,
            execution_context,
            scanned.findings,
            1,
            scanned.truncated,
            degraded_reasons,
            scanned.suppressed,
            sandbox_config,
        ));
    }
    let outcome = scan::scan_rules(
        &tree,
        None,
        scan::DEFAULT_SCAN_MAX_FILES,
        None,
        true,
        requested_language,
    );
    let mut degraded_reasons = outcome.degraded_reasons.clone();
    if outcome.files_scanned == 0 {
        degraded_reasons.push("no matching text files were validated".to_owned());
    }
    let language = requested_language.map(str::to_owned).or_else(|| {
        let detected: Vec<&String> = outcome
            .language_counts
            .keys()
            .filter(|language| language.as_str() != "unknown")
            .collect();
        (detected.len() == 1).then(|| detected[0].clone())
    });
    let sandbox_config = Some(sandbox::recommend(
        language.as_deref().unwrap_or("generic"),
        security_level,
    ));
    Ok(build_validate_response(
        "workspace_tree",
        language,
        security_level,
        execution_context,
        outcome.findings,
        outcome.files_scanned,
        outcome.truncated,
        degraded_reasons,
        outcome.suppressed,
        sandbox_config,
    ))
}

/// Validate a code snippet or a workspace file/tree against the deterministic rule catalog.
///
/// # Errors
///
/// `400 invalid_request` for a malformed body or missing/conflicting selectors,
/// `404 workspace_not_found` / `file_not_found`, `413 snippet_too_large`, and
/// `400 language_not_covered` for an unsupported language.
#[utoipa::path(
    post,
    path = "/api/security/validate",
    tag = "security",
    params(TenantHeader),
    request_body = ValidateRequest,
    responses(
        (status = 200, description = "Validation result", body = ValidateResponse),
        (status = 400, description = "Invalid request or unsupported language"),
        (status = 404, description = "Workspace or file not found"),
        (status = 413, description = "Snippet too large")
    )
)]
pub async fn security_validate(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ValidateRequest>, JsonRejection>,
) -> Result<Json<ValidateResponse>, AppError> {
    let req = parse_body(payload)?;
    let execution_context = req
        .execution_context
        .clone()
        .unwrap_or_else(|| "analysis".to_owned());
    if execution_context.is_empty()
        || execution_context.len() > 64
        || execution_context.chars().any(char::is_control)
    {
        return Err(AppError::BadRequest(
            "execution_context must be 1..=64 bytes with no control characters".to_owned(),
        ));
    }
    let security_level = req.security_level;
    let response = match (req.code.as_deref(), req.workspace_id.as_deref()) {
        (Some(code), None) => validate_snippet(&req, code, security_level, execution_context)?,
        (None, Some(workspace_id)) => {
            let workspace_id = clean_workspace_id(workspace_id)?;
            validate_workspace(
                &state,
                &tenant,
                &req,
                &workspace_id,
                security_level,
                execution_context,
            )
            .await?
        }
        (Some(_), Some(_)) | (None, None) => {
            return Err(AppError::BadRequest(
                "send exactly one of code or workspace_id".to_owned(),
            ));
        }
    };
    Ok(Json(response))
}

/// Return an advisory sandbox-config recommendation for a language and security level.
///
/// # Errors
///
/// `400 invalid_request` when `language` is empty, over 64 bytes or contains control characters.
#[utoipa::path(
    post,
    path = "/api/security/sandbox-config",
    tag = "security",
    params(TenantHeader),
    request_body = SandboxConfigRequest,
    responses(
        (status = 200, description = "Advisory sandbox recommendation", body = SandboxConfigResponse),
        (status = 400, description = "Invalid request")
    )
)]
pub async fn security_sandbox_config(
    State(_state): State<AppState>,
    _tenant: TenantId,
    payload: Result<Json<SandboxConfigRequest>, JsonRejection>,
) -> Result<Json<SandboxConfigResponse>, AppError> {
    let req = parse_body(payload)?;
    let language = req.language.trim();
    if language.is_empty() || language.len() > 64 || language.chars().any(char::is_control) {
        return Err(AppError::BadRequest(
            "language must be 1..=64 bytes with no control characters".to_owned(),
        ));
    }
    let recommendation = sandbox::recommend(language, req.security_level);
    Ok(Json(SandboxConfigResponse {
        schema: sandbox::SANDBOX_SCHEMA.to_owned(),
        status: "success".to_owned(),
        message: format!(
            "advisory sandbox recommendation for {} ({}) — never enforced by this service",
            recommendation.language,
            recommendation.security_level.as_str()
        ),
        language: recommendation.language,
        normalized_language: recommendation.normalized_language,
        language_recognized: recommendation.language_recognized,
        security_level: recommendation.security_level,
        description: recommendation.description,
        config: recommendation.config,
        language_notes: recommendation.language_notes,
        recommendation_only: recommendation.recommendation_only,
        enforced: recommendation.enforced,
        does_not_prove: recommendation.does_not_prove,
    }))
}

// ─────────────────────────────────────────────────────────────────────────────
// 2. Workspace source scanning
// ─────────────────────────────────────────────────────────────────────────────

fn validate_max_files(max_files: Option<u32>, default: usize) -> Result<usize, AppError> {
    match max_files {
        None => Ok(default),
        Some(0) => Err(AppError::BadRequest(
            "max_files must be between 1 and 10000".to_owned(),
        )),
        Some(value) if value > scan::MAX_REQUEST_MAX_FILES => Err(AppError::BadRequest(
            "max_files must be between 1 and 10000".to_owned(),
        )),
        Some(value) => Ok(usize::try_from(value).unwrap_or(default)),
    }
}

fn validate_file_paths(file_paths: Option<&[String]>) -> Result<Option<Vec<String>>, AppError> {
    let Some(paths) = file_paths else {
        return Ok(None);
    };
    if paths.is_empty() {
        return Ok(None);
    }
    if paths.len() > 1_000 {
        return Err(AppError::BadRequest(
            "file_paths carries more than 1000 paths".to_owned(),
        ));
    }
    for path in paths {
        validate_path(path).map_err(|error| ws_error(&error))?;
    }
    Ok(Some(paths.to_vec()))
}

fn scan_options_from(req: &ScanRequest) -> Result<ScanOptions, AppError> {
    let quick = req.scan_type == ScanType::Quick;
    let default_max = if quick {
        scan::QUICK_SCAN_MAX_FILES
    } else {
        scan::DEFAULT_SCAN_MAX_FILES
    };
    let max_files = validate_max_files(req.max_files, default_max)?;
    let file_paths = validate_file_paths(req.file_paths.as_deref())?;
    if req.scan_type == ScanType::Targeted && file_paths.is_none() {
        return Err(AppError::BadRequest(
            "targeted scan requires a non-empty file_paths list".to_owned(),
        ));
    }
    let severity_filter = if quick {
        Some(vec![Severity::Critical, Severity::High])
    } else {
        req.severity_filter
            .as_ref()
            .filter(|filter| !filter.is_empty())
            .cloned()
    };
    Ok(ScanOptions {
        scan_type: req.scan_type,
        include_dependencies: if quick {
            false
        } else {
            req.include_dependencies.unwrap_or(true)
        },
        severity_filter,
        include_low_confidence: if quick {
            false
        } else {
            req.include_low_confidence.unwrap_or(true)
        },
        max_files,
        file_paths,
    })
}

fn quick_options_from(req: &QuickScanRequest) -> Result<ScanOptions, AppError> {
    let max_files = validate_max_files(req.max_files, scan::QUICK_SCAN_MAX_FILES)?;
    Ok(ScanOptions {
        scan_type: ScanType::Quick,
        include_dependencies: false,
        severity_filter: Some(vec![Severity::Critical, Severity::High]),
        include_low_confidence: false,
        max_files,
        file_paths: None,
    })
}

fn report_options_from(req: &ReportRequest) -> Result<ScanOptions, AppError> {
    let max_files = validate_max_files(req.max_files, scan::DEFAULT_SCAN_MAX_FILES)?;
    Ok(ScanOptions {
        scan_type: ScanType::Full,
        include_dependencies: req.include_dependencies.unwrap_or(true),
        severity_filter: None,
        include_low_confidence: true,
        max_files,
        file_paths: None,
    })
}

async fn run_and_store_scan(
    state: &AppState,
    tenant: &TenantId,
    workspace_id: &str,
    options: &ScanOptions,
    stored_scan_type: &str,
) -> Result<ScanResponse, AppError> {
    let tree = load_workspace(&state.pool, tenant.as_str(), workspace_id, |files| {
        scan::run_scan_reads(files, options)
    })
    .await?;
    let result = scan::run_scan(&tree, options, workspace_id);
    let stored = security_store::insert_result(
        &state.pool,
        tenant.as_str(),
        workspace_id,
        None,
        stored_scan_type,
        &result,
    )
    .await?;
    Ok(ScanResponse {
        schema: SCAN_RESPONSE_SCHEMA.to_owned(),
        status: result.status.clone(),
        message: result.message.clone(),
        result_id: Some(stored.id),
        stored_at: Some(stored.created_at),
        result,
    })
}

/// Run a synchronous bounded scan over a workspace tree and store the result.
///
/// # Errors
///
/// `404 workspace_not_found` for a missing or foreign workspace, `400 invalid_request` for a
/// malformed body/limit/path, and `AppError::Database` when loading or storing fails.
#[utoipa::path(
    post,
    path = "/api/security/scan",
    tag = "security",
    params(TenantHeader),
    request_body = ScanRequest,
    responses(
        (status = 200, description = "Scan result (status may be degraded)", body = ScanResponse),
        (status = 400, description = "Invalid request"),
        (status = 404, description = "Workspace not found")
    )
)]
pub async fn security_scan(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ScanRequest>, JsonRejection>,
) -> Result<Json<ScanResponse>, AppError> {
    let req = parse_body(payload)?;
    let workspace_id = clean_workspace_id(&req.workspace_id)?;
    let options = scan_options_from(&req)?;
    let scan_type = options.scan_type.as_str().to_owned();
    let response = run_and_store_scan(&state, &tenant, &workspace_id, &options, &scan_type).await?;
    Ok(Json(response))
}

/// Run a synchronous bounded quick scan: critical/high findings only, no dependency check.
///
/// # Errors
///
/// `404 workspace_not_found` for a missing or foreign workspace and `400 invalid_request` for a
/// malformed body or limit.
#[utoipa::path(
    post,
    path = "/api/security/scan/quick",
    tag = "security",
    params(TenantHeader),
    request_body = QuickScanRequest,
    responses(
        (status = 200, description = "Quick scan result", body = ScanResponse),
        (status = 400, description = "Invalid request"),
        (status = 404, description = "Workspace not found")
    )
)]
pub async fn security_scan_quick(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<QuickScanRequest>, JsonRejection>,
) -> Result<Json<ScanResponse>, AppError> {
    let req = parse_body(payload)?;
    let workspace_id = clean_workspace_id(&req.workspace_id)?;
    let options = quick_options_from(&req)?;
    let response = run_and_store_scan(&state, &tenant, &workspace_id, &options, "quick").await?;
    Ok(Json(response))
}

async fn execute_async_scan(
    pool: PgPool,
    tenant: String,
    workspace_id: String,
    task_id: String,
    options: ScanOptions,
) {
    match security_store::claim_task(&pool, &tenant, &task_id).await {
        Ok(true) => {}
        Ok(false) => return,
        Err(error) => {
            tracing::error!(task_id = %task_id, error = %error, "could not claim security scan task");
            return;
        }
    }
    let loaded = load_workspace(&pool, &tenant, &workspace_id, |files| {
        scan::run_scan_reads(files, &options)
    })
    .await;
    let outcome = match loaded {
        Ok(tree) => {
            let scan_workspace = workspace_id.clone();
            let scan_options = options.clone();
            match tokio::task::spawn_blocking(move || {
                scan::run_scan(&tree, &scan_options, &scan_workspace)
            })
            .await
            {
                Ok(result) => Ok(result),
                Err(error) => Err(format!("scan task failed to join: {error}")),
            }
        }
        Err(error) => Err(format!("workspace load failed: {error}")),
    };
    match outcome {
        Ok(result) => {
            if let Err(error) = security_store::complete_task(
                &pool,
                &tenant,
                &task_id,
                &workspace_id,
                result.scan_type.as_str(),
                &result,
            )
            .await
            {
                tracing::error!(task_id = %task_id, error = %error, "could not store security scan task result");
                let _ = security_store::fail_task(
                    &pool,
                    &tenant,
                    &task_id,
                    "scan completed but its result could not be stored",
                )
                .await;
            }
        }
        Err(error) => {
            if let Err(update_error) =
                security_store::fail_task(&pool, &tenant, &task_id, &error).await
            {
                tracing::error!(task_id = %task_id, error = %update_error, "could not mark security scan task failed");
            }
        }
    }
}

/// Enqueue a durable asynchronous scan over a workspace and return a task id.
///
/// # Errors
///
/// `404 workspace_not_found` for a missing or foreign workspace, `400 invalid_request` for a
/// malformed body/limit/path, and `AppError::Database` when the task cannot be stored.
#[utoipa::path(
    post,
    path = "/api/security/scan/async",
    tag = "security",
    params(TenantHeader),
    request_body = ScanRequest,
    responses(
        (status = 202, description = "Scan queued (not a result)", body = AsyncScanResponse),
        (status = 400, description = "Invalid request"),
        (status = 404, description = "Workspace not found")
    )
)]
pub async fn security_scan_async(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ScanRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<AsyncScanResponse>), AppError> {
    let req = parse_body(payload)?;
    let workspace_id = clean_workspace_id(&req.workspace_id)?;
    let options = scan_options_from(&req)?;
    require_workspace_exists(&state.pool, tenant.as_str(), &workspace_id).await?;
    let request_json = validate_request_body(&req)?;
    let task = security_store::insert_task(
        &state.pool,
        tenant.as_str(),
        &workspace_id,
        options.scan_type.as_str(),
        &request_json,
    )
    .await?;
    let pool = state.pool.clone();
    let tenant_id = tenant.as_str().to_owned();
    let scan_workspace = workspace_id.clone();
    let task_id = task.task_id.clone();
    tokio::spawn(async move {
        execute_async_scan(pool, tenant_id, scan_workspace, task_id, options).await;
    });
    Ok((
        StatusCode::ACCEPTED,
        Json(AsyncScanResponse {
            schema: ASYNC_SCAN_SCHEMA.to_owned(),
            task_id: task.task_id,
            workspace_id,
            status: "queued".to_owned(),
            created_at: task.created_at,
            expires_at: task.expires_at,
            message: "scan queued; a queued task is not a result — poll POST /api/security/scan/results with task_id".to_owned(),
            does_not_prove: vec![
                "A queued task proves only that the request was accepted; nothing has been scanned yet.".to_owned(),
                "Poll the task id for the terminal result and status; a degraded result is never clean.".to_owned(),
            ],
        }),
    ))
}

/// Poll an async scan task by id. Tenant-scoped in SQL: an unknown id and another tenant's task
/// both answer `404 task_not_found`, so the id is not an existence oracle.
///
/// # Errors
///
/// `400 invalid_request` for a malformed task id, `404 task_not_found` for a missing or foreign
/// task, and `AppError::Unavailable` when the stored result JSON is unreadable.
#[utoipa::path(
    post,
    path = "/api/security/scan/results",
    tag = "security",
    params(TenantHeader),
    request_body = ScanResultsRequest,
    responses(
        (status = 200, description = "Task status/result (pending/expired are not results)", body = ScanTaskStatusResponse),
        (status = 400, description = "Invalid task id"),
        (status = 404, description = "Task not found for this tenant")
    )
)]
#[allow(clippy::too_many_lines)] // reason: one linear poll-response mapping with explicit states.
pub async fn security_scan_results(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ScanResultsRequest>, JsonRejection>,
) -> Result<Json<ScanTaskStatusResponse>, AppError> {
    let req = parse_body(payload)?;
    let task_id = req.task_id.trim();
    if task_id.is_empty() || task_id.len() > 128 {
        return Err(AppError::BadRequest(
            "task_id must be 1..=128 bytes".to_owned(),
        ));
    }
    let response = match security_store::poll_task(&state.pool, tenant.as_str(), task_id).await? {
        security_store::TaskPoll::Unknown => return Err(security_store::task_not_found(task_id)),
        security_store::TaskPoll::Found(record) => {
            if record.expired {
                ScanTaskStatusResponse {
                    schema: SCAN_TASK_SCHEMA.to_owned(),
                    task_id: record.task_id,
                    status: "expired".to_owned(),
                    pending: false,
                    expired: true,
                    workspace_id: record.workspace_id,
                    created_at: Some(record.created_at),
                    started_at: record.started_at,
                    completed_at: record.completed_at,
                    expires_at: Some(record.expires_at),
                    message: "scan task expired (TTL elapsed); results are no longer available — resubmit the scan"
                        .to_owned(),
                    result: None,
                    error: None,
                }
            } else {
                match record.status.as_str() {
                    "completed" => {
                        let value = record.result.ok_or_else(|| {
                            AppError::Unavailable(
                                "completed scan task has no stored result".to_owned(),
                            )
                        })?;
                        let result = security_store::decode_result(value)?;
                        ScanTaskStatusResponse {
                            schema: SCAN_TASK_SCHEMA.to_owned(),
                            task_id: record.task_id,
                            status: "completed".to_owned(),
                            pending: false,
                            expired: false,
                            workspace_id: record.workspace_id,
                            created_at: Some(record.created_at),
                            started_at: record.started_at,
                            completed_at: record.completed_at,
                            expires_at: Some(record.expires_at),
                            message: "scan task completed; read result.status and result.scan_degraded — a completed task is an analysis, not a proof of safety"
                                .to_owned(),
                            result: Some(result),
                            error: None,
                        }
                    }
                    "failed" => ScanTaskStatusResponse {
                        schema: SCAN_TASK_SCHEMA.to_owned(),
                        task_id: record.task_id,
                        status: "failed".to_owned(),
                        pending: false,
                        expired: false,
                        workspace_id: record.workspace_id,
                        created_at: Some(record.created_at),
                        started_at: record.started_at,
                        completed_at: record.completed_at,
                        expires_at: Some(record.expires_at),
                        message: "scan task failed; a failed task is not a clean result".to_owned(),
                        result: None,
                        error: record.error,
                    },
                    state @ ("queued" | "running") => ScanTaskStatusResponse {
                        schema: SCAN_TASK_SCHEMA.to_owned(),
                        task_id: record.task_id,
                        status: state.to_owned(),
                        pending: true,
                        expired: false,
                        workspace_id: record.workspace_id,
                        created_at: Some(record.created_at),
                        started_at: record.started_at,
                        completed_at: record.completed_at,
                        expires_at: Some(record.expires_at),
                        message: format!(
                            "scan task is {state}; a queued/running task is not a result — poll again"
                        ),
                        result: None,
                        error: None,
                    },
                    other => {
                        return Err(AppError::Unavailable(format!(
                            "unknown scan task status {other:?}"
                        )));
                    }
                }
            }
        }
    };
    Ok(Json(response))
}

/// Read a stored synchronous scan result by id (tenant-scoped).
///
/// # Errors
///
/// `400 invalid_request` for a malformed result id, `404 result_not_found` for a missing/foreign
/// result, `404 result_expired` when the stored result TTL elapsed, and `AppError::Unavailable`
/// when the stored JSON is unreadable.
#[utoipa::path(
    post,
    path = "/api/security/scan/stored",
    tag = "security",
    params(TenantHeader),
    request_body = StoredScanRequest,
    responses(
        (status = 200, description = "Stored scan result", body = StoredScanResultResponse),
        (status = 400, description = "Invalid result id"),
        (status = 404, description = "Result not found or expired")
    )
)]
pub async fn security_scan_stored(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<StoredScanRequest>, JsonRejection>,
) -> Result<Json<StoredScanResultResponse>, AppError> {
    let req = parse_body(payload)?;
    let result_id = req.result_id.trim();
    if result_id.is_empty() || result_id.len() > 128 {
        return Err(AppError::BadRequest(
            "result_id must be 1..=128 bytes".to_owned(),
        ));
    }
    let Some(record) =
        security_store::get_stored_result(&state.pool, tenant.as_str(), result_id).await?
    else {
        return Err(security_store::result_not_found(result_id));
    };
    if record.expired {
        return Err(AppError::coded(
            StatusCode::NOT_FOUND,
            "result_expired",
            format!("stored scan result {result_id} expired"),
        ));
    }
    let result = security_store::decode_result(record.result)?;
    Ok(Json(StoredScanResultResponse {
        schema: STORED_RESULT_SCHEMA.to_owned(),
        result_id: record.id,
        workspace_id: record.workspace_id,
        scan_type: record.scan_type,
        status: record.status,
        created_at: record.created_at,
        expires_at: Some(record.expires_at),
        result,
    }))
}

/// Produce an aggregated security report (grade, hotspots, recommendations) for a workspace and
/// store the result.
///
/// # Errors
///
/// `404 workspace_not_found` for a missing or foreign workspace, `400 invalid_request` for a
/// malformed body/limit, and `AppError::Database` when loading or storing fails.
#[utoipa::path(
    post,
    path = "/api/security/report",
    tag = "security",
    params(TenantHeader),
    request_body = ReportRequest,
    responses(
        (status = 200, description = "Graded security report", body = ReportResponse),
        (status = 400, description = "Invalid request"),
        (status = 404, description = "Workspace not found")
    )
)]
pub async fn security_report(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<ReportRequest>, JsonRejection>,
) -> Result<Json<ReportResponse>, AppError> {
    let req = parse_body(payload)?;
    let workspace_id = clean_workspace_id(&req.workspace_id)?;
    let options = report_options_from(&req)?;
    let tree = load_workspace(&state.pool, tenant.as_str(), &workspace_id, |files| {
        scan::run_scan_reads(files, &options)
    })
    .await?;
    let result = scan::run_scan(&tree, &options, &workspace_id);
    let stored = security_store::insert_result(
        &state.pool,
        tenant.as_str(),
        &workspace_id,
        None,
        "report",
        &result,
    )
    .await?;
    let response = ReportResponse {
        schema: scan::REPORT_SCHEMA.to_owned(),
        workspace_id,
        generated_at: result.scan_timestamp.clone(),
        result_id: Some(stored.id),
        stored: true,
        status: result.status.clone(),
        message: result.message.clone(),
        security_grade: result.security_grade.clone(),
        finding_grade: result.finding_grade.clone(),
        overall_risk_score: result.overall_risk_score,
        coverage_complete: result.coverage_complete,
        scan_degraded: result.scan_degraded,
        degraded_reasons: result.degraded_reasons.clone(),
        hotspots: result.hotspots.clone(),
        recommendations: result.recommendations.clone(),
        checks: result.checks.clone(),
        result,
        does_not_prove: vec![
            "This report is a generation-time snapshot computed from deterministic rules; it is not a certificate or proof of security."
                .to_owned(),
            "A degraded or truncated report is partial coverage and must not be read as clean."
                .to_owned(),
        ],
    };
    Ok(Json(response))
}

// ─────────────────────────────────────────────────────────────────────────────
// 3. Dependency lifecycle
// ─────────────────────────────────────────────────────────────────────────────

/// List the workspace's dependency inventory (parsed in-process from manifests/lockfiles).
///
/// # Errors
///
/// `404 workspace_not_found` for a missing or foreign workspace and `400 invalid_request` for a
/// malformed workspace id.
#[utoipa::path(
    post,
    path = "/api/dependencies/inventory",
    tag = "security",
    params(TenantHeader),
    request_body = DependencyRequest,
    responses(
        (status = 200, description = "Dependency inventory (status may be degraded)", body = DependencyInventory),
        (status = 400, description = "Invalid request"),
        (status = 404, description = "Workspace not found")
    )
)]
pub async fn dependencies_inventory(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<DependencyRequest>, JsonRejection>,
) -> Result<Json<DependencyInventory>, AppError> {
    let req = parse_body(payload)?;
    let workspace_id = clean_workspace_id(&req.workspace_id)?;
    let tree = load_dependency_files(&state, &tenant, &workspace_id).await?;
    let generated_at = scan::now_rfc3339();
    Ok(Json(deps::inventory(&tree, &workspace_id, &generated_at)))
}

/// List outdated packages for a workspace. The lookup is degraded/unavailable in this offline
/// environment and is reported as such rather than as "up to date".
///
/// # Errors
///
/// `404 workspace_not_found` for a missing or foreign workspace and `400 invalid_request` for a
/// malformed workspace id.
#[utoipa::path(
    post,
    path = "/api/dependencies/outdated",
    tag = "security",
    params(TenantHeader),
    request_body = DependencyRequest,
    responses(
        (status = 200, description = "Outdated lookup result (status may be degraded)", body = DependencyOutdated),
        (status = 400, description = "Invalid request"),
        (status = 404, description = "Workspace not found")
    )
)]
pub async fn dependencies_outdated(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<DependencyRequest>, JsonRejection>,
) -> Result<Json<DependencyOutdated>, AppError> {
    let req = parse_body(payload)?;
    let workspace_id = clean_workspace_id(&req.workspace_id)?;
    let tree = load_dependency_files(&state, &tenant, &workspace_id).await?;
    let generated_at = scan::now_rfc3339();
    let inventory = deps::inventory(&tree, &workspace_id, &generated_at);
    Ok(Json(deps::outdated(
        &inventory,
        &workspace_id,
        &generated_at,
    )))
}

/// List vulnerable packages for a workspace. The advisory lookup is degraded/unavailable in this
/// environment and is reported as such rather than as "no vulnerabilities".
///
/// # Errors
///
/// `404 workspace_not_found` for a missing or foreign workspace and `400 invalid_request` for a
/// malformed workspace id.
#[utoipa::path(
    post,
    path = "/api/dependencies/vulnerable",
    tag = "security",
    params(TenantHeader),
    request_body = DependencyRequest,
    responses(
        (status = 200, description = "Vulnerable lookup result (status may be degraded)", body = DependencyVulnerable),
        (status = 400, description = "Invalid request"),
        (status = 404, description = "Workspace not found")
    )
)]
pub async fn dependencies_vulnerable(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<DependencyRequest>, JsonRejection>,
) -> Result<Json<DependencyVulnerable>, AppError> {
    let req = parse_body(payload)?;
    let workspace_id = clean_workspace_id(&req.workspace_id)?;
    let tree = load_dependency_files(&state, &tenant, &workspace_id).await?;
    let generated_at = scan::now_rfc3339();
    let inventory = deps::inventory(&tree, &workspace_id, &generated_at);
    Ok(Json(deps::vulnerable(
        &inventory,
        &workspace_id,
        &generated_at,
    )))
}

/// Produce the combined dependency report with inventory, outdated/vulnerable sections and
/// scanner availability.
///
/// # Errors
///
/// `404 workspace_not_found` for a missing or foreign workspace and `400 invalid_request` for a
/// malformed workspace id.
#[utoipa::path(
    post,
    path = "/api/dependencies/report",
    tag = "security",
    params(TenantHeader),
    request_body = DependencyRequest,
    responses(
        (status = 200, description = "Dependency report (status may be degraded)", body = DependencyReport),
        (status = 400, description = "Invalid request"),
        (status = 404, description = "Workspace not found")
    )
)]
pub async fn dependencies_report(
    State(state): State<AppState>,
    tenant: TenantId,
    payload: Result<Json<DependencyRequest>, JsonRejection>,
) -> Result<Json<DependencyReport>, AppError> {
    let req = parse_body(payload)?;
    let workspace_id = clean_workspace_id(&req.workspace_id)?;
    let tree = load_dependency_files(&state, &tenant, &workspace_id).await?;
    let generated_at = scan::now_rfc3339();
    Ok(Json(deps::report(&tree, &workspace_id, &generated_at)))
}

/// Security and dependency routes.
#[must_use]
pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(security_patterns))
        .routes(routes!(security_validate))
        .routes(routes!(security_sandbox_config))
        .routes(routes!(security_scan))
        .routes(routes!(security_scan_async))
        .routes(routes!(security_scan_quick))
        .routes(routes!(security_scan_results))
        .routes(routes!(security_scan_stored))
        .routes(routes!(security_report))
        .routes(routes!(dependencies_inventory))
        .routes(routes!(dependencies_outdated))
        .routes(routes!(dependencies_vulnerable))
        .routes(routes!(dependencies_report))
}
