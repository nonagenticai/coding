//! The `coding.contracts/1` report schema.
//!
//! Every `contract` job returns exactly one report with this shape. The report is explicit about
//! what it proved: `status` is `passed` only when the scan was complete, had no FAIL finding and
//! no parse error; a parse error or a truncated scan can never read as a clean pass.

use serde::Serialize;
use serde_json::{Value, json};
use utoipa::ToSchema;

/// Schema identifier carried on every contract report.
pub const CONTRACT_SCHEMA: &str = "coding.contracts/1";

/// The most items reported in one list (violations, warnings, routes, ...). The true count stays
/// in `summary` and `summary.truncated` marks the trim.
pub const MAX_CONTRACT_ITEMS: usize = 500;

/// One source location attached to a finding.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, ToSchema)]
#[schema(as = ContractLocation)]
pub struct Location {
    /// Repository-relative file path.
    pub file: String,
    /// 1-based line number, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    /// Enclosing function, handler or operation name, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    /// Declared route (`GET /api/items/{id}`), when the location is a route.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    /// Schema model name, when the location is a model.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
}

impl Location {
    /// A client call location.
    #[must_use]
    pub fn client(file: &str, line: u32, symbol: Option<&str>) -> Self {
        Self {
            file: file.to_owned(),
            line: Some(line),
            symbol: symbol.map(str::to_owned),
            route: None,
            model: None,
        }
    }

    /// A route handler location.
    #[must_use]
    pub fn route(file: &str, line: u32, route: String, symbol: Option<&str>) -> Self {
        Self {
            file: file.to_owned(),
            line: Some(line),
            symbol: symbol.map(str::to_owned),
            route: Some(route),
            model: None,
        }
    }

    /// A schema model location.
    #[must_use]
    pub fn model(file: &str, line: u32, model: &str) -> Self {
        Self {
            file: file.to_owned(),
            line: Some(line),
            symbol: None,
            route: None,
            model: Some(model.to_owned()),
        }
    }

    /// Human-readable `file:line` form.
    #[must_use]
    pub fn display(&self) -> String {
        match self.line {
            Some(line) => {
                let file = &self.file;
                format!("{file}:{line}")
            }
            None => self.file.clone(),
        }
    }
}

/// One violation or warning finding.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, ToSchema)]
#[schema(as = ContractViolation)]
pub struct Violation {
    /// `FAIL` or `WARN`.
    pub severity: String,
    /// Check family that produced the finding (`route_path`, `http_method`, `flow`, ...).
    pub kind: String,
    /// Root-cause label (see [`crate::contracts::paths::RootCause`]).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub root_cause: String,
    /// Human statement of the problem.
    pub message: String,
    /// HTTP method, when the finding is about an HTTP call.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// Normalized path (`/api/items/{param}`), when applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub normalized_path: Option<String>,
    /// Client (caller) location.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client: Option<Location>,
    /// Server (route or model) location.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<Location>,
    /// Closest declared route when the called route was not found.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub closest_route: Option<String>,
    /// Suggested fix.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub suggestion: String,
    /// Supporting evidence (call snippet, route declaration, model field).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub evidence: String,
}

impl Violation {
    /// Build a finding with the required fields.
    #[must_use]
    pub fn new(severity: &str, kind: &str, message: impl Into<String>) -> Self {
        Self {
            severity: severity.to_owned(),
            kind: kind.to_owned(),
            message: message.into(),
            ..Self::default()
        }
    }

    /// Set the root cause.
    #[must_use]
    pub fn root_cause(mut self, root_cause: &str) -> Self {
        root_cause.clone_into(&mut self.root_cause);
        self
    }

    /// Set method and normalized path.
    #[must_use]
    pub fn route_identity(mut self, method: &str, normalized_path: &str) -> Self {
        self.method = Some(method.to_uppercase());
        self.normalized_path = Some(normalized_path.to_owned());
        self
    }

    /// Set the client location.
    #[must_use]
    pub fn client(mut self, location: Location) -> Self {
        self.client = Some(location);
        self
    }

    /// Set the server location.
    #[must_use]
    pub fn server(mut self, location: Location) -> Self {
        self.server = Some(location);
        self
    }

    /// Set the closest declared route.
    #[must_use]
    pub fn closest(mut self, route: Option<String>) -> Self {
        self.closest_route = route;
        self
    }

    /// Set the fix suggestion.
    #[must_use]
    pub fn suggestion(mut self, suggestion: impl Into<String>) -> Self {
        self.suggestion = suggestion.into();
        self
    }

    /// Set the evidence string.
    #[must_use]
    pub fn evidence(mut self, evidence: impl Into<String>) -> Self {
        self.evidence = evidence.into();
        self
    }
}

/// One file that could not be parsed. A parse error is never a pass.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, ToSchema)]
#[schema(as = ContractParseError)]
pub struct ParseError {
    /// Repository-relative file path.
    pub file: String,
    /// 1-based line, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    /// Parser that failed (`python`, `typescript`, `json`, `graphql`, `flow_config`, ...).
    pub kind: String,
    /// What failed.
    pub message: String,
}

/// Counts for one contract report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, ToSchema)]
#[schema(as = ContractSummary)]
pub struct Summary {
    /// Source files read by the scan.
    pub files_scanned: usize,
    /// Source files skipped by caps or extension rules.
    pub files_skipped: usize,
    /// Client files parsed.
    pub client_files: usize,
    /// Client calls parsed.
    pub client_calls: usize,
    /// Route files parsed (Python route modules and `OpenAPI` specs).
    pub route_files: usize,
    /// Declared service routes discovered.
    pub service_routes: usize,
    /// Schema models discovered.
    pub schema_models: usize,
    /// Calls whose dynamic path or prefix is opaque (reported as WARN, never FAIL).
    pub opaque_calls: usize,
    /// FAIL findings (true count, even when `report.violations` was truncated).
    pub violations: usize,
    /// WARN findings (true count).
    pub warnings: usize,
    /// Parse errors (true count).
    pub parse_errors: usize,
    /// Declared routes (`dead_surface`).
    pub declared_routes: usize,
    /// Consumed routes (`dead_surface`).
    pub consumed: usize,
    /// Allowlisted routes (`dead_surface`).
    pub allowlisted: usize,
    /// Dead routes (`dead_surface`).
    pub dead: usize,
    /// Routes reached only through the generated supergraph (`dead_surface`).
    pub supergraph_only: usize,
    /// Consumer calls matching no declared route (`dead_surface`).
    pub orphan_consumers: usize,
    /// Declared flow contracts checked.
    pub flows: usize,
    /// Flow edges checked.
    pub edges: usize,
    /// GraphQL documents checked.
    pub gql_documents: usize,
    /// GraphQL schema types loaded.
    pub schema_types: usize,
    /// True when a cap or the report-line bound trimmed the report.
    pub truncated: bool,
}

/// One declared route outcome in a `dead_surface` report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[schema(as = ContractRouteOutcome)]
pub struct RouteOutcome {
    /// Declaring service.
    pub service: String,
    /// HTTP method.
    pub method: String,
    /// Original declared path.
    pub path: String,
    /// Normalized path (`{*}` placeholders).
    pub normalized: String,
    /// Handler/operation name, when declared.
    pub name: String,
    /// Route tags, when declared.
    pub tags: Vec<String>,
    /// Consumer call sites attached to this route.
    pub consumers: Vec<ConsumerRef>,
    /// Consumer axes (attributing and provenance).
    pub consumer_axes: Vec<String>,
    /// Axes that prove reachability.
    pub attributing_axes: Vec<String>,
    /// Reached only through the generated supergraph.
    pub supergraph_only: bool,
    /// Allowlist reason, when allowlisted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowlist_reason: Option<String>,
    /// `consumed`, `allowlisted` or `dead`.
    pub classification: String,
}

/// One consumer call site attached to a route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[schema(as = ContractConsumerRef)]
pub struct ConsumerRef {
    /// Axis: `python`, `frontend`, `graphql` or `supergraph`.
    pub axis: String,
    /// Caller symbol or GraphQL operation.
    pub caller: String,
    /// Caller file.
    pub file: String,
    /// Caller line.
    pub line: u32,
}

/// A consumer call that matched no declared route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[schema(as = ContractOrphanConsumer)]
pub struct OrphanConsumer {
    /// Axis.
    pub axis: String,
    /// Target service, when attributable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_service: Option<String>,
    /// HTTP method.
    pub method: String,
    /// Raw path.
    pub path: String,
    /// Normalized path.
    pub normalized: String,
    /// Caller symbol.
    pub caller: String,
    /// Caller file.
    pub file: String,
    /// Caller line.
    pub line: u32,
}

/// Allowlist hygiene report for `dead_surface`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, ToSchema)]
#[schema(as = ContractAllowlistReport)]
pub struct AllowlistReport {
    /// Allowlist file read, when one was present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// Valid curated entries applied.
    pub entries: usize,
    /// Entries rejected or flagged (missing reason, missing fields, duplicate).
    pub issues: Vec<String>,
    /// Whether the allowlist was valid and fully applied.
    pub valid: bool,
}

/// Ratchet diff for `dead_surface`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, ToSchema)]
#[schema(as = ContractRatchetReport)]
pub struct RatchetReport {
    /// Baseline file read, when one was present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// Whether a baseline was present and parsed.
    pub present: bool,
    /// Committed baseline total, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline_total_dead: Option<usize>,
    /// Current total dead count.
    pub current_total_dead: usize,
    /// `current - baseline` (positive means the dead count rose).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_delta: Option<i64>,
    /// True when the dead count fell below baseline.
    pub improved: bool,
    /// Per-service baseline and current dead counts.
    pub per_service: Vec<ServiceRatchetDiff>,
    /// Ratchet failures (a count rose, freshness mismatch, malformed baseline).
    pub failures: Vec<String>,
    /// Whether the ratchet gate passed.
    pub passed: bool,
}

/// One service's ratchet difference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[schema(as = ContractServiceRatchetDiff)]
pub struct ServiceRatchetDiff {
    /// Service name.
    pub service: String,
    /// Baseline count.
    pub baseline: usize,
    /// Current count.
    pub current: usize,
    /// `current - baseline`.
    pub delta: i64,
}

/// One flow contract outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[schema(as = ContractFlowOutcome)]
pub struct FlowOutcome {
    /// Declared flow name.
    pub name: String,
    /// Producer service or directory.
    pub producer: String,
    /// Consumer service or directory.
    pub consumer: String,
    /// Edges checked.
    pub edges: usize,
    /// Findings (FAIL and WARN) for this flow.
    pub findings: usize,
}

/// The complete `coding.contracts/1` report.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = ContractReport)]
pub struct Report {
    /// Schema identifier (`coding.contracts/1`).
    pub schema: String,
    /// Evaluated mode (`check`, `dead_surface`, `flow`, `graphql`).
    pub mode: String,
    /// `passed`, `failed` or `incomplete`.
    pub status: String,
    /// Whether the scan covered its scope without hitting a cap or parse error.
    pub complete: bool,
    /// Summary counts.
    pub summary: Summary,
    /// FAIL findings.
    pub violations: Vec<Violation>,
    /// WARN findings.
    pub warnings: Vec<Violation>,
    /// Parse errors. Any entry makes `status` `failed`.
    pub parse_errors: Vec<ParseError>,
    /// Mode-specific notes (discovery, caps, environment).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    /// Per-route outcomes (`dead_surface`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<RouteOutcome>,
    /// Allowlist report (`dead_surface`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowlist: Option<AllowlistReport>,
    /// Ratchet diff (`dead_surface`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ratchet: Option<RatchetReport>,
    /// Orphan consumer calls (`dead_surface`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub orphans: Vec<OrphanConsumer>,
    /// Per-flow outcomes (`flow`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub flows: Vec<FlowOutcome>,
}

impl Report {
    /// Start an empty report for one mode.
    #[must_use]
    pub fn new(mode: &str) -> Self {
        Self {
            schema: CONTRACT_SCHEMA.to_owned(),
            mode: mode.to_owned(),
            status: "incomplete".to_owned(),
            complete: true,
            summary: Summary::default(),
            violations: Vec::new(),
            warnings: Vec::new(),
            parse_errors: Vec::new(),
            notes: Vec::new(),
            routes: Vec::new(),
            allowlist: None,
            ratchet: None,
            orphans: Vec::new(),
            flows: Vec::new(),
        }
    }

    /// Add a FAIL finding (severity forced to `FAIL`).
    pub fn fail(&mut self, mut violation: Violation) {
        "FAIL".clone_into(&mut violation.severity);
        self.violations.push(violation);
    }

    /// Add a WARN finding (severity forced to `WARN`).
    pub fn warn(&mut self, mut violation: Violation) {
        "WARN".clone_into(&mut violation.severity);
        self.warnings.push(violation);
    }

    /// Record a parse error.
    pub fn parse_error(&mut self, kind: &str, file: &str, line: Option<u32>, message: &str) {
        self.parse_errors.push(ParseError {
            file: file.to_owned(),
            line,
            kind: kind.to_owned(),
            message: message.to_owned(),
        });
    }

    /// Record a mode note.
    pub fn note(&mut self, note: impl Into<String>) {
        self.notes.push(note.into());
    }

    /// Whether the report is a clean pass.
    #[must_use]
    pub fn is_passed(&self) -> bool {
        self.status == "passed"
    }

    /// Recompute the true counts, bound the report lists and derive `status`/`complete`.
    ///
    /// `complete` is a scan-coverage claim: callers may set it to `false` when a cap cut the
    /// input or a required declaration was missing. A non-empty parse-error list or a FAIL
    /// finding always makes `status` `failed`; a FAIL-also-when-incomplete rule keeps a partial
    /// scan from reading as green.
    pub fn finish(&mut self) {
        self.summary.violations = self.violations.len();
        self.summary.warnings = self.warnings.len();
        self.summary.parse_errors = self.parse_errors.len();
        if self.violations.len() > MAX_CONTRACT_ITEMS
            || self.warnings.len() > MAX_CONTRACT_ITEMS
            || self.routes.len() > MAX_CONTRACT_ITEMS
        {
            self.summary.truncated = true;
            self.complete = false;
            self.violations.truncate(MAX_CONTRACT_ITEMS);
            self.warnings.truncate(MAX_CONTRACT_ITEMS);
            self.routes.truncate(MAX_CONTRACT_ITEMS);
        }
        if !self.parse_errors.is_empty() || !self.violations.is_empty() {
            "failed".clone_into(&mut self.status);
        } else if !self.complete || self.summary.truncated {
            "incomplete".clone_into(&mut self.status);
        } else {
            "passed".clone_into(&mut self.status);
        }
        if self.ratchet.as_ref().is_some_and(|r| !r.passed)
            || self.allowlist.as_ref().is_some_and(|a| !a.valid)
        {
            "failed".clone_into(&mut self.status);
        }
        if self.status != "passed" {
            self.complete = false;
        }
    }

    /// Compact JSON form, trimmed to stay inside `max_bytes` for the runner result line.
    #[must_use]
    pub fn bounded_json(&self, max_bytes: usize) -> String {
        let report = self.clone().bounded(max_bytes);
        serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_owned())
    }

    /// Trim the detail lists until the compact JSON fits inside `max_bytes`, keeping the schema,
    /// mode, status, summary counts and the `summary.truncated` flag. Used to bound the typed
    /// report embedded in the runner result line.
    #[must_use]
    pub fn bounded(mut self, max_bytes: usize) -> Self {
        let mut line = serde_json::to_string(&self).unwrap_or_else(|_| "{}".to_owned());
        while line.len() > max_bytes {
            let mut trimmed = false;
            if !self.violations.is_empty() {
                self.violations.truncate(self.violations.len() / 2);
                trimmed = true;
            }
            if !self.warnings.is_empty() {
                self.warnings.truncate(self.warnings.len() / 2);
                trimmed = true;
            }
            if !self.routes.is_empty() {
                self.routes.truncate(self.routes.len() / 2);
                trimmed = true;
            }
            if !self.orphans.is_empty() {
                self.orphans.truncate(self.orphans.len() / 2);
                trimmed = true;
            }
            if self.notes.len() > 1 {
                self.notes.truncate(1);
                trimmed = true;
            }
            if self.schema != CONTRACT_SCHEMA || self.mode.is_empty() {
                trimmed = false;
            }
            if !trimmed {
                // Drop everything but the schema, status and summary as a last resort.
                self.drop_entries();
                break;
            }
            self.summary.truncated = true;
            line = serde_json::to_string(&self).unwrap_or_else(|_| "{}".to_owned());
            if line.len() <= max_bytes {
                break;
            }
        }
        self
    }

    /// Drop every per-item detail list, keeping the schema, mode, status, summary counts and
    /// truncation flags. Last-resort trim when a result line is over its byte budget.
    pub fn drop_entries(&mut self) {
        self.violations.clear();
        self.warnings.clear();
        self.routes.clear();
        self.orphans.clear();
        self.notes.clear();
        self.flows.clear();
        self.summary.truncated = true;
        self.complete = false;
    }
}

/// Transform a report into a single JSON object with the schema header first.
#[must_use]
pub fn report_value(report: &Report) -> Value {
    serde_json::to_value(report).unwrap_or_else(|_| json!({ "schema": CONTRACT_SCHEMA }))
}
