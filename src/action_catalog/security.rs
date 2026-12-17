//! Catalog entries for security scanning and dependency routes.
//!
//! The three scan-check entries submit `POST /api/jobs` with a `scan` kind. Every security,
//! validation, report and dependency HTTP route additionally has one `Route` entry whose fields
//! mirror the route's typed request struct and whose builder serializes that real struct.

use serde_json::{Map, Value, json};

use crate::action_catalog::build::{self, ActionError, ActionRequest};
use crate::action_catalog::{
    ActionBinding, ActionBuilder, ActionEntry, ActionGroup, Endpoint, ExecutionTarget,
    FieldDescriptor, FieldKind, ScanCheck,
};
use crate::domain::JobKind;
use crate::routes::security::engine::rules::{self, Severity};
use crate::routes::security::engine::sandbox::SecurityLevel;
use crate::routes::security::engine::scan::{MAX_REQUEST_MAX_FILES, ScanType};
use crate::routes::security::{
    DependencyRequest, PatternsRequest, QuickScanRequest, ReportRequest, SandboxConfigRequest,
    ScanRequest, ScanResultsRequest, StoredScanRequest, ValidateRequest,
};

const JOB_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/jobs",
};

const PATTERNS_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/security/patterns",
};
const VALIDATE_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/security/validate",
};
const SANDBOX_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/security/sandbox-config",
};
const SCAN_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/security/scan",
};
const SCAN_ASYNC_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/security/scan/async",
};
const SCAN_QUICK_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/security/scan/quick",
};
const SCAN_RESULTS_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/security/scan/results",
};
const SCAN_STORED_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/security/scan/stored",
};
const REPORT_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/security/report",
};
const DEPENDENCIES_INVENTORY_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/dependencies/inventory",
};
const DEPENDENCIES_OUTDATED_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/dependencies/outdated",
};
const DEPENDENCIES_VULNERABLE_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/dependencies/vulnerable",
};
const DEPENDENCIES_REPORT_ENDPOINT: Endpoint = Endpoint {
    method: "POST",
    path: "/api/dependencies/report",
};

const SEVERITIES: &[&str] = &["info", "low", "medium", "high", "critical"];
const SECURITY_LEVELS: &[&str] = &["strict", "standard", "relaxed"];
const SCAN_TYPES: &[&str] = &["full", "quick", "targeted"];

fn fields() -> Vec<FieldDescriptor> {
    vec![
        FieldDescriptor::source(
            "source",
            "Source",
            "Where the code comes from: a workspace, an uploaded archive, a git clone or inline files.",
        )
        .required(),
        FieldDescriptor::integer(
            "timeout_seconds",
            "Timeout (seconds)",
            "Job timeout in seconds, 1..=86400.",
            1,
            86_400,
        )
        .default_value(json!(900)),
        FieldDescriptor::string(
            "idempotency_key",
            "Idempotency key",
            "Replay with the same key returns the original job for this tenant.",
        ),
    ]
}

fn build_scan_job(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build::job_request(JobKind::Scan, values, |_| Ok(()))
}

fn entry(check: ScanCheck, title: &str, description: &str) -> ActionEntry {
    ActionEntry::new(
        format!("scan.{}", check.as_str()),
        ActionGroup::Security,
        title,
        description,
        ExecutionTarget::Job,
        ActionBinding::Scan(check),
        JOB_ENDPOINT,
        build_scan_job,
    )
    .fields(fields())
    .requires_source()
}

fn route_request(
    endpoint: Endpoint,
    body: &impl serde::Serialize,
) -> Result<ActionRequest, ActionError> {
    let body = serde_json::to_value(body)
        .map_err(|error| ActionError::new(format!("serialize request: {error}")))?;
    Ok(ActionRequest {
        method: endpoint.method,
        path: endpoint.path,
        body,
    })
}

fn route_entry(
    id: &str,
    title: &str,
    description: &str,
    binding_path: &'static str,
    endpoint: Endpoint,
    builder: ActionBuilder,
    fields: Vec<FieldDescriptor>,
) -> ActionEntry {
    ActionEntry::new(
        id,
        ActionGroup::Security,
        title,
        description,
        ExecutionTarget::Workspace,
        ActionBinding::Route {
            method: "POST",
            path: binding_path,
        },
        endpoint,
        builder,
    )
    .fields(fields)
}

fn parse_security_level(value: Option<String>) -> Result<SecurityLevel, ActionError> {
    match value {
        Some(raw) => SecurityLevel::parse(&raw).ok_or_else(|| {
            ActionError::field("security_level", "must be strict, standard or relaxed")
        }),
        None => Ok(SecurityLevel::Standard),
    }
}

fn parse_scan_type(value: Option<String>) -> Result<ScanType, ActionError> {
    match value {
        Some(raw) => serde_json::from_value(Value::String(raw))
            .map_err(|_| ActionError::field("scan_type", "must be full, quick or targeted")),
        None => Ok(ScanType::Full),
    }
}

fn parse_severity_list(
    values: &Map<String, Value>,
    key: &str,
) -> Result<Option<Vec<Severity>>, ActionError> {
    let raw = build::string_list(values, key);
    if raw.is_empty() {
        return Ok(None);
    }
    let mut parsed = Vec::new();
    for item in raw {
        let severity = Severity::parse(&item)
            .ok_or_else(|| ActionError::field(key, format!("unknown severity {item:?}")))?;
        parsed.push(severity);
    }
    Ok(Some(parsed))
}

fn parse_optional_string_list(values: &Map<String, Value>, key: &str) -> Option<Vec<String>> {
    let list = build::string_list(values, key);
    (!list.is_empty()).then_some(list)
}

fn workspace_required_field() -> FieldDescriptor {
    FieldDescriptor::string(
        "workspace_id",
        "Workspace",
        "Tenant workspace to read; a missing or foreign workspace answers 404 workspace_not_found.",
    )
    .required()
    .limits(build::string_limits(128))
}

fn max_files_field() -> FieldDescriptor {
    FieldDescriptor::integer(
        "max_files",
        "Max files",
        "Maximum text files examined, 1..=10000.",
        1,
        i64::from(MAX_REQUEST_MAX_FILES),
    )
}

// ── patterns ────────────────────────────────────────────────────────────────────────────────

fn build_patterns(_values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    route_request(PATTERNS_ENDPOINT, &PatternsRequest {})
}

// ── validate ────────────────────────────────────────────────────────────────────────────────

fn validate_fields() -> Vec<FieldDescriptor> {
    vec![
        FieldDescriptor::new(
            "code",
            "Code snippet",
            "Code snippet to validate; send exactly one of code or workspace_id.",
            FieldKind::Snippet,
        )
        .limits(build::string_limits(rules::MAX_SNIPPET_BYTES)),
        FieldDescriptor::choice(
            "language",
            "Language",
            "Language of the snippet, or an optional language filter for a workspace tree.",
            rules::SUPPORTED_LANGUAGES,
        ),
        FieldDescriptor::choice(
            "security_level",
            "Security level",
            "Advisory sandbox level echoed into the recommendation.",
            SECURITY_LEVELS,
        )
        .default_value(json!("standard")),
        FieldDescriptor::string(
            "workspace_id",
            "Workspace",
            "Tenant workspace to validate instead of a snippet.",
        )
        .limits(build::string_limits(128)),
        FieldDescriptor::path(
            "path",
            "Path",
            "Workspace-relative file; omitted with workspace_id validates the whole tree.",
        ),
        FieldDescriptor::string(
            "execution_context",
            "Execution context",
            "Informational context echoed in the response (default analysis).",
        )
        .limits(build::string_limits(64)),
    ]
}

fn build_validate(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let request = ValidateRequest {
        code: build::string(values, "code"),
        language: build::string(values, "language"),
        security_level: parse_security_level(build::string(values, "security_level"))?,
        workspace_id: build::string(values, "workspace_id"),
        path: build::string(values, "path"),
        execution_context: build::string(values, "execution_context"),
    };
    route_request(VALIDATE_ENDPOINT, &request)
}

// ── sandbox-config ──────────────────────────────────────────────────────────────────────────

fn sandbox_fields() -> Vec<FieldDescriptor> {
    vec![
        FieldDescriptor::string(
            "language",
            "Language",
            "Language spelling to normalize and recommend for.",
        )
        .required()
        .limits(build::string_limits(64)),
        FieldDescriptor::choice(
            "security_level",
            "Security level",
            "Isolation level: strict, standard or relaxed.",
            SECURITY_LEVELS,
        )
        .default_value(json!("standard")),
    ]
}

fn build_sandbox(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let request = SandboxConfigRequest {
        language: build::required_string(values, "language")?,
        security_level: parse_security_level(build::string(values, "security_level"))?,
    };
    route_request(SANDBOX_ENDPOINT, &request)
}

// ── scan request fields/builders ────────────────────────────────────────────────────────────

fn scan_fields() -> Vec<FieldDescriptor> {
    vec![
        workspace_required_field(),
        FieldDescriptor::choice(
            "scan_type",
            "Scan type",
            "full, quick (high/critical only, no dependencies) or targeted (requires file_paths).",
            SCAN_TYPES,
        )
        .default_value(json!("full")),
        FieldDescriptor::boolean(
            "include_dependencies",
            "Include dependencies",
            "Run the dependency check; forced false for quick scans.",
        )
        .default_value(json!(true)),
        FieldDescriptor::new(
            "severity_filter",
            "Severity filter",
            "Keep only these severities when present.",
            FieldKind::List,
        )
        .item_kind(FieldKind::Enum)
        .enum_values(SEVERITIES),
        FieldDescriptor::boolean(
            "include_low_confidence",
            "Include low confidence",
            "Keep low-confidence rules; forced false for quick scans.",
        )
        .default_value(json!(true)),
        max_files_field(),
        FieldDescriptor::new(
            "file_paths",
            "File paths",
            "Workspace-relative paths for a targeted scan.",
            FieldKind::List,
        )
        .item_kind(FieldKind::Path)
        .limits(crate::action_catalog::FieldLimits {
            max_items: Some(1_000),
            ..crate::action_catalog::FieldLimits::default()
        }),
    ]
}

fn build_scan_request(
    values: &Map<String, Value>,
    endpoint: Endpoint,
) -> Result<ActionRequest, ActionError> {
    let request = ScanRequest {
        workspace_id: build::required_string(values, "workspace_id")?,
        scan_type: parse_scan_type(build::string(values, "scan_type"))?,
        include_dependencies: build::boolean(values, "include_dependencies").or(Some(true)),
        severity_filter: parse_severity_list(values, "severity_filter")?,
        include_low_confidence: build::boolean(values, "include_low_confidence").or(Some(true)),
        max_files: build::u32_field(values, "max_files")?,
        file_paths: parse_optional_string_list(values, "file_paths"),
    };
    route_request(endpoint, &request)
}

fn build_scan(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_scan_request(values, SCAN_ENDPOINT)
}

fn build_scan_async(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_scan_request(values, SCAN_ASYNC_ENDPOINT)
}

fn build_scan_quick(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let request = QuickScanRequest {
        workspace_id: build::required_string(values, "workspace_id")?,
        max_files: build::u32_field(values, "max_files")?,
    };
    route_request(SCAN_QUICK_ENDPOINT, &request)
}

fn build_scan_results(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let request = ScanResultsRequest {
        task_id: build::required_string(values, "task_id")?,
    };
    route_request(SCAN_RESULTS_ENDPOINT, &request)
}

fn build_scan_stored(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let request = StoredScanRequest {
        result_id: build::required_string(values, "result_id")?,
    };
    route_request(SCAN_STORED_ENDPOINT, &request)
}

fn report_fields() -> Vec<FieldDescriptor> {
    vec![
        workspace_required_field(),
        FieldDescriptor::boolean(
            "include_dependencies",
            "Include dependencies",
            "Run the dependency check as part of the report (default true).",
        )
        .default_value(json!(true)),
        max_files_field(),
    ]
}

fn build_report(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    let request = ReportRequest {
        workspace_id: build::required_string(values, "workspace_id")?,
        include_dependencies: build::boolean(values, "include_dependencies").or(Some(true)),
        max_files: build::u32_field(values, "max_files")?,
    };
    route_request(REPORT_ENDPOINT, &request)
}

fn dependency_fields() -> Vec<FieldDescriptor> {
    vec![workspace_required_field()]
}

fn build_dependency_route(
    endpoint: Endpoint,
    values: &Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    let request = DependencyRequest {
        workspace_id: build::required_string(values, "workspace_id")?,
    };
    route_request(endpoint, &request)
}

fn build_dependencies_inventory(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_dependency_route(DEPENDENCIES_INVENTORY_ENDPOINT, values)
}

fn build_dependencies_outdated(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_dependency_route(DEPENDENCIES_OUTDATED_ENDPOINT, values)
}

fn build_dependencies_vulnerable(
    values: &Map<String, Value>,
) -> Result<ActionRequest, ActionError> {
    build_dependency_route(DEPENDENCIES_VULNERABLE_ENDPOINT, values)
}

fn build_dependencies_report(values: &Map<String, Value>) -> Result<ActionRequest, ActionError> {
    build_dependency_route(DEPENDENCIES_REPORT_ENDPOINT, values)
}

fn scan_results_fields() -> Vec<FieldDescriptor> {
    vec![
        FieldDescriptor::string(
            "task_id",
            "Task id",
            "Task id returned by POST /api/security/scan/async.",
        )
        .required()
        .limits(build::string_limits(128)),
    ]
}

fn stored_result_fields() -> Vec<FieldDescriptor> {
    vec![
        FieldDescriptor::string(
            "result_id",
            "Result id",
            "Stored result id returned by a sync scan, quick scan or report response.",
        )
        .required()
        .limits(build::string_limits(128)),
    ]
}

fn quick_fields() -> Vec<FieldDescriptor> {
    vec![workspace_required_field(), max_files_field()]
}

/// One entry per published scan check, plus one `Route` entry per security/dependency HTTP route.
#[allow(clippy::too_many_lines)] // reason: one catalog entry per security/dependency route.
#[must_use]
pub fn entries() -> Vec<ActionEntry> {
    let mut entries = vec![
        entry(
            ScanCheck::Secret,
            "Secret scan",
            "Scans the tree for committed secrets with Betterleaks; matched secrets are redacted. \
             A scan job runs every check (secret, dependencies, iac) and reports degraded checks.",
        ),
        entry(
            ScanCheck::Dependencies,
            "Vulnerable dependencies scan",
            "Scans lockfiles and manifests for vulnerable dependencies with cargo-audit, \
             pip-audit or trivy fs. A scan job runs every check and reports degraded checks.",
        ),
        entry(
            ScanCheck::Iac,
            "Infrastructure-as-code scan",
            "Scans infrastructure-as-code files for misconfiguration with trivy config when \
             markers are present. A scan job runs every check and reports degraded checks.",
        ),
    ];
    entries.extend([
        route_entry(
            "security.patterns",
            "Security rule catalog",
            "List the deterministic in-process rule catalog, categories, language engines and \
             scanner availability map. A catalog is not a coverage guarantee.",
            PATTERNS_ENDPOINT.path,
            PATTERNS_ENDPOINT,
            build_patterns,
            Vec::new(),
        ),
        route_entry(
            "security.validate",
            "Validate code against security rules",
            "Validate a code snippet or a workspace file/tree against the deterministic rule \
             catalog. is_safe is a rule outcome, never proof of safety; degraded is_safe is false.",
            VALIDATE_ENDPOINT.path,
            VALIDATE_ENDPOINT,
            build_validate,
            validate_fields(),
        ),
        route_entry(
            "security.sandbox_config",
            "Sandbox config recommendation",
            "Return advisory sandbox settings for a language and security level. The \
             recommendation is never enforced by this service.",
            SANDBOX_ENDPOINT.path,
            SANDBOX_ENDPOINT,
            build_sandbox,
            sandbox_fields(),
        ),
        route_entry(
            "security.scan",
            "Workspace security scan",
            "Run a bounded deterministic scan over a tenant workspace and store the result. \
             Checks whose engine is unavailable are reported degraded, never clean.",
            SCAN_ENDPOINT.path,
            SCAN_ENDPOINT,
            build_scan,
            scan_fields(),
        ),
        route_entry(
            "security.scan_async",
            "Async workspace security scan",
            "Queue a durable workspace scan and return a task_id. A queued task is not a result; \
             poll POST /api/security/scan/results.",
            SCAN_ASYNC_ENDPOINT.path,
            SCAN_ASYNC_ENDPOINT,
            build_scan_async,
            scan_fields(),
        ),
        route_entry(
            "security.scan_quick",
            "Quick workspace security scan",
            "Run a bounded critical/high-only scan without dependency checks. A clean quick scan \
             does not cover medium/low issues or CVEs.",
            SCAN_QUICK_ENDPOINT.path,
            SCAN_QUICK_ENDPOINT,
            build_scan_quick,
            quick_fields(),
        ),
        route_entry(
            "security.scan_results",
            "Poll async security scan",
            "Poll an async scan task by task_id. Pending/queued/running/expired are not results; \
             another tenant's task is 404.",
            SCAN_RESULTS_ENDPOINT.path,
            SCAN_RESULTS_ENDPOINT,
            build_scan_results,
            scan_results_fields(),
        ),
        route_entry(
            "security.scan_stored",
            "Read stored security scan result",
            "Read a stored synchronous scan/quick/report result by result_id (tenant-scoped; \
             expired results are reported, not returned).",
            SCAN_STORED_ENDPOINT.path,
            SCAN_STORED_ENDPOINT,
            build_scan_stored,
            stored_result_fields(),
        ),
        route_entry(
            "security.report",
            "Workspace security report",
            "Run a full scan plus graded report (A-F, hotspots, recommendations) from real \
             findings and store it. A degraded report is never a certificate.",
            REPORT_ENDPOINT.path,
            REPORT_ENDPOINT,
            build_report,
            report_fields(),
        ),
        route_entry(
            "security.dependencies_inventory",
            "Dependency inventory",
            "Parse workspace lockfiles/manifests into a bounded dependency inventory. An \
             inventory does not prove packages are patched.",
            DEPENDENCIES_INVENTORY_ENDPOINT.path,
            DEPENDENCIES_INVENTORY_ENDPOINT,
            build_dependencies_inventory,
            dependency_fields(),
        ),
        route_entry(
            "security.dependencies_outdated",
            "Outdated dependencies",
            "List packages with newer versions available. The registry lookup is unavailable in \
             this environment and reported degraded, never as up to date.",
            DEPENDENCIES_OUTDATED_ENDPOINT.path,
            DEPENDENCIES_OUTDATED_ENDPOINT,
            build_dependencies_outdated,
            dependency_fields(),
        ),
        route_entry(
            "security.dependencies_vulnerable",
            "Vulnerable dependencies",
            "List vulnerable packages from advisory lookup. The lookup is unavailable in this \
             environment and reported degraded, never as clean.",
            DEPENDENCIES_VULNERABLE_ENDPOINT.path,
            DEPENDENCIES_VULNERABLE_ENDPOINT,
            build_dependencies_vulnerable,
            dependency_fields(),
        ),
        route_entry(
            "security.dependencies_report",
            "Dependency report",
            "Combined dependency report with inventory, outdated/vulnerable sections and scanner \
             availability. Degraded sections are never a CVE certification.",
            DEPENDENCIES_REPORT_ENDPOINT.path,
            DEPENDENCIES_REPORT_ENDPOINT,
            build_dependencies_report,
            dependency_fields(),
        ),
    ]);
    entries
}

/// Human-readable check list shared with UI descriptions.
#[must_use]
pub fn check_names() -> Vec<&'static str> {
    vec![
        ScanCheck::Secret.as_str(),
        ScanCheck::Dependencies.as_str(),
        ScanCheck::Iac.as_str(),
    ]
}

/// Field helper for check-name lists (future per-check selection).
#[must_use]
pub fn check_field(name: &'static str) -> FieldDescriptor {
    FieldDescriptor::new(name, "Checks", "Named scan checks.", FieldKind::List)
        .item_kind(FieldKind::Enum)
        .enum_values(&["secret", "dependencies", "iac"])
}
