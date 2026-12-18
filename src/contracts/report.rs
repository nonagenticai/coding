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

/// The most items reported in one list (violations, warnings, parse errors, routes, issues,
/// failures, flows, orphans, notes, ...). The true count stays in `summary` and
/// `summary.truncated` marks the trim.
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
        self.summary.violations = self.violations.len().max(self.summary.violations);
        self.summary.warnings = self.warnings.len().max(self.summary.warnings);
        self.summary.parse_errors = self.parse_errors.len().max(self.summary.parse_errors);
        let over_cap = self.violations.len() > MAX_CONTRACT_ITEMS
            || self.warnings.len() > MAX_CONTRACT_ITEMS
            || self.parse_errors.len() > MAX_CONTRACT_ITEMS
            || self.routes.len() > MAX_CONTRACT_ITEMS
            || self.orphans.len() > MAX_CONTRACT_ITEMS
            || self.flows.len() > MAX_CONTRACT_ITEMS
            || self.notes.len() > MAX_CONTRACT_ITEMS
            || self
                .allowlist
                .as_ref()
                .is_some_and(|allowlist| allowlist.issues.len() > MAX_CONTRACT_ITEMS)
            || self.ratchet.as_ref().is_some_and(|ratchet| {
                ratchet.failures.len() > MAX_CONTRACT_ITEMS
                    || ratchet.per_service.len() > MAX_CONTRACT_ITEMS
            });
        if over_cap {
            self.summary.truncated = true;
            self.complete = false;
            self.violations.truncate(MAX_CONTRACT_ITEMS);
            self.warnings.truncate(MAX_CONTRACT_ITEMS);
            self.parse_errors.truncate(MAX_CONTRACT_ITEMS);
            self.routes.truncate(MAX_CONTRACT_ITEMS);
            self.orphans.truncate(MAX_CONTRACT_ITEMS);
            self.flows.truncate(MAX_CONTRACT_ITEMS);
            self.notes.truncate(MAX_CONTRACT_ITEMS);
            if let Some(allowlist) = self.allowlist.as_mut() {
                allowlist.issues.truncate(MAX_CONTRACT_ITEMS);
            }
            if let Some(ratchet) = self.ratchet.as_mut() {
                ratchet.failures.truncate(MAX_CONTRACT_ITEMS);
                ratchet.per_service.truncate(MAX_CONTRACT_ITEMS);
            }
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

    /// Mark the report as trimmed: a truncated report is never a clean pass.
    fn mark_truncated(&mut self) {
        self.summary.truncated = true;
        self.complete = false;
        if self.status == "passed" {
            "incomplete".clone_into(&mut self.status);
        }
    }

    /// Compact JSON form, trimmed to stay inside `max_bytes` for the runner result line.
    #[must_use]
    pub fn bounded_json(&self, max_bytes: usize) -> String {
        let report = self.clone().bounded(max_bytes);
        serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_owned())
    }

    /// Trim the detail lists until the compact JSON fits inside `max_bytes`, keeping the schema,
    /// mode, summary counts and the `summary.truncated` flag. Used to bound the typed report
    /// embedded in the runner result line. Any trim marks the report incomplete and downgrades a
    /// `passed` status to `incomplete` so a bounded pass can never read as a clean pass.
    #[must_use]
    pub fn bounded(mut self, max_bytes: usize) -> Self {
        let mut line = serialise_report(&self);
        while line.len() > max_bytes {
            let mut trimmed = halve(&mut self.violations);
            trimmed |= halve(&mut self.warnings);
            trimmed |= halve(&mut self.parse_errors);
            trimmed |= halve(&mut self.routes);
            trimmed |= halve(&mut self.orphans);
            trimmed |= halve(&mut self.flows);
            trimmed |= halve(&mut self.notes);
            if let Some(allowlist) = self.allowlist.as_mut() {
                trimmed |= halve(&mut allowlist.issues);
            }
            if let Some(ratchet) = self.ratchet.as_mut() {
                trimmed |= halve(&mut ratchet.failures);
                trimmed |= halve(&mut ratchet.per_service);
            }
            if !trimmed {
                // Drop every detail list as a last resort, then drop the optional allowlist and
                // ratchet documents if their file paths alone still overflow the budget.
                self.drop_entries();
                if serialise_report(&self).len() > max_bytes {
                    self.allowlist = None;
                    self.ratchet = None;
                }
                break;
            }
            self.mark_truncated();
            line = serialise_report(&self);
        }
        self
    }

    /// Drop every per-item detail list, keeping the schema, mode, status, summary counts and
    /// truncation flags. Last-resort trim when a result line is over its byte budget. Marks the
    /// report incomplete and never leaves a trimmed report reading as `passed`.
    pub fn drop_entries(&mut self) {
        self.violations.clear();
        self.warnings.clear();
        self.parse_errors.clear();
        self.routes.clear();
        self.orphans.clear();
        self.flows.clear();
        self.notes.clear();
        if let Some(allowlist) = self.allowlist.as_mut() {
            allowlist.issues.clear();
        }
        if let Some(ratchet) = self.ratchet.as_mut() {
            ratchet.failures.clear();
            ratchet.per_service.clear();
        }
        self.mark_truncated();
    }
}

fn serialise_report(report: &Report) -> String {
    serde_json::to_string(report).unwrap_or_else(|_| "{}".to_owned())
}

/// Halve a detail list, removing a single-item list entirely. Returns whether it changed.
fn halve<T>(list: &mut Vec<T>) -> bool {
    if list.is_empty() {
        return false;
    }
    list.truncate(list.len() / 2);
    true
}

/// Transform a report into a single JSON object with the schema header first.
#[must_use]
pub fn report_value(report: &Report) -> Value {
    serde_json::to_value(report).unwrap_or_else(|_| json!({ "schema": CONTRACT_SCHEMA }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_orphan(index: usize) -> OrphanConsumer {
        OrphanConsumer {
            axis: "python".to_owned(),
            target_service: None,
            method: "GET".to_owned(),
            path: format!("/api/orphan/{index}"),
            normalized: format!("/api/orphan/{index}"),
            caller: "caller".to_owned(),
            file: format!("client_{index}.py"),
            line: 1,
        }
    }

    fn sample_route(index: usize) -> RouteOutcome {
        RouteOutcome {
            service: "svc".to_owned(),
            method: "GET".to_owned(),
            path: format!("/api/route/{index}"),
            normalized: format!("/api/route/{index}"),
            name: "handler".to_owned(),
            tags: Vec::new(),
            consumers: Vec::new(),
            consumer_axes: Vec::new(),
            attributing_axes: Vec::new(),
            supergraph_only: false,
            allowlist_reason: None,
            classification: "dead".to_owned(),
        }
    }

    fn sample_flow(index: usize) -> FlowOutcome {
        FlowOutcome {
            name: format!("flow-{index}"),
            producer: "producer".to_owned(),
            consumer: "consumer".to_owned(),
            edges: 1,
            findings: 0,
        }
    }

    #[test]
    fn finish_caps_every_detail_list_and_keeps_the_true_counts() {
        let total = MAX_CONTRACT_ITEMS * 2;
        let mut report = Report::new("dead_surface");
        for index in 0..total {
            let file = format!("file_{index}.py");
            report.parse_error("python", &file, Some(1), "unparseable");
            report.warn(Violation::new("WARN", "warn", format!("warning {index}")));
            report.fail(Violation::new("FAIL", "fail", format!("failure {index}")));
            report.note(format!("note {index}"));
            report.routes.push(sample_route(index));
            report.orphans.push(sample_orphan(index));
            report.flows.push(sample_flow(index));
        }
        report.allowlist = Some(AllowlistReport {
            file: Some("contracts/dead_surface_allowlist.json".to_owned()),
            entries: 0,
            issues: (0..total).map(|index| format!("issue {index}")).collect(),
            valid: false,
        });
        report.ratchet = Some(RatchetReport {
            file: Some("contracts/dead_surface_baseline.json".to_owned()),
            present: true,
            baseline_total_dead: Some(0),
            current_total_dead: total,
            total_delta: Some(0),
            improved: false,
            per_service: (0..total)
                .map(|index| ServiceRatchetDiff {
                    service: format!("svc-{index}"),
                    baseline: 0,
                    current: 1,
                    delta: 1,
                })
                .collect(),
            failures: (0..total).map(|index| format!("failure {index}")).collect(),
            passed: false,
        });
        report.finish();

        assert_eq!(report.summary.violations, total);
        assert_eq!(report.summary.warnings, total);
        assert_eq!(report.summary.parse_errors, total);
        assert_eq!(report.violations.len(), MAX_CONTRACT_ITEMS);
        assert_eq!(report.warnings.len(), MAX_CONTRACT_ITEMS);
        assert_eq!(report.parse_errors.len(), MAX_CONTRACT_ITEMS);
        assert_eq!(report.routes.len(), MAX_CONTRACT_ITEMS);
        assert_eq!(report.orphans.len(), MAX_CONTRACT_ITEMS);
        assert_eq!(report.flows.len(), MAX_CONTRACT_ITEMS);
        assert_eq!(report.notes.len(), MAX_CONTRACT_ITEMS);
        assert_eq!(
            report
                .allowlist
                .as_ref()
                .map(|allowlist| allowlist.issues.len()),
            Some(MAX_CONTRACT_ITEMS)
        );
        let ratchet = report.ratchet.as_ref().expect("ratchet");
        assert_eq!(ratchet.failures.len(), MAX_CONTRACT_ITEMS);
        assert_eq!(ratchet.per_service.len(), MAX_CONTRACT_ITEMS);
        assert!(report.summary.truncated);
        assert!(!report.complete);
        assert_eq!(report.status, "failed");
        assert!(!report.is_passed());
    }

    #[test]
    fn bounded_keeps_huge_parse_errors_and_allowlists_inside_max_bytes() {
        let mut report = Report::new("dead_surface");
        for index in 0..800 {
            let file = format!("unparseable_{index:0>4}.py");
            report.parse_error(
                "python",
                &file,
                Some(1),
                &"syntax error detail ".repeat(120),
            );
            report.fail(
                Violation::new("FAIL", "parse_error", format!("could not parse {file}"))
                    .evidence("e".repeat(400)),
            );
        }
        report.allowlist = Some(AllowlistReport {
            file: Some("contracts/dead_surface_allowlist.json".to_owned()),
            entries: 0,
            issues: (0..800)
                .map(|index| format!("entry #{index} {}", "missing reason ".repeat(80)))
                .collect(),
            valid: false,
        });
        report.ratchet = Some(RatchetReport {
            file: Some("contracts/dead_surface_baseline.json".to_owned()),
            present: true,
            baseline_total_dead: Some(0),
            current_total_dead: 800,
            total_delta: Some(800),
            improved: false,
            per_service: (0..800)
                .map(|index| ServiceRatchetDiff {
                    service: format!("service-{index}"),
                    baseline: 0,
                    current: 1,
                    delta: 1,
                })
                .collect(),
            failures: (0..800)
                .map(|index| format!("service-{index}: dead surface ROSE {}", "x".repeat(300)))
                .collect(),
            passed: false,
        });
        report.finish();
        assert_eq!(report.summary.parse_errors, 800);
        assert!(report.summary.truncated);

        for max_bytes in [4 * 1024, 32 * 1024] {
            let bounded = report.clone().bounded(max_bytes);
            let serialized = serde_json::to_string(&bounded).expect("serializes");
            assert!(
                serialized.len() <= max_bytes,
                "bounded report is {} bytes, over {max_bytes}",
                serialized.len()
            );
            assert!(bounded.summary.truncated);
            assert!(!bounded.complete);
            assert!(!bounded.is_passed());
            assert_eq!(bounded.status, "failed");
            assert_eq!(bounded.summary.parse_errors, 800);
            assert_eq!(bounded.summary.violations, 800);
            assert!(bounded.parse_errors.len() <= MAX_CONTRACT_ITEMS);
            let json = report.bounded_json(max_bytes);
            assert!(
                json.len() <= max_bytes,
                "bounded_json is {} bytes, over {max_bytes}",
                json.len()
            );
        }
    }

    #[test]
    fn bounding_a_passed_report_downgrades_it_to_incomplete() {
        let mut report = Report::new("check");
        report.note("x".repeat(8 * 1024));
        report.finish();
        assert!(
            report.is_passed(),
            "precondition: the untrimmed report passes"
        );

        let bounded = report.clone().bounded(512);
        assert!(!bounded.is_passed());
        assert_eq!(bounded.status, "incomplete");
        assert!(!bounded.complete);
        assert!(bounded.summary.truncated);
        assert_eq!(bounded.notes.len(), 0);

        let mut dropped = report;
        dropped.drop_entries();
        assert!(!dropped.is_passed());
        assert_eq!(dropped.status, "incomplete");
        assert!(!dropped.complete);
        assert!(dropped.summary.truncated);
    }

    #[test]
    fn bounding_a_failed_report_never_promotes_it_to_passed() {
        let mut report = Report::new("check");
        report.fail(Violation::new("FAIL", "route_path", "no matching route"));
        report.note("x".repeat(8 * 1024));
        report.finish();
        assert_eq!(report.status, "failed");

        let bounded = report.bounded(512);
        assert!(!bounded.is_passed());
        assert_eq!(bounded.status, "failed");
        assert!(!bounded.complete);
        assert!(bounded.summary.truncated);
        assert_eq!(bounded.summary.violations, 1);
    }
}
