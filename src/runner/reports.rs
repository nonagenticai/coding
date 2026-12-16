//! The report kinds that answer without a command plan.
//!
//! `crate_map` and `dependency_upgrade` read what the tree declares (`uv.lock`,
//! `pyproject.toml`, `Cargo.lock`, `Cargo.toml`) and, for an outdated lookup, the crates.io
//! index. `sbom` catalogs the materialised tree with syft; `image_scan` scans a container image
//! reference and needs no tree at all. The tree kinds run inside the Pod after the sources
//! materialise and **before** the profile-marker gate: the ecosystem is detected from the tree,
//! not from `input.profile`, so a Python repository sent as `rust` is still mapped.
//!
//! Both scanners follow the same rule as the security module: **a report is only green when the
//! tool actually ran and its output parsed**. The tool's exit code and its JSON report decide
//! that; findings themselves are data, not a malfunction.

use std::path::Path;

use serde_json::Value;
use tokio::time::Instant;

use crate::domain::JobKind;
use crate::runner::crate_map;
use crate::runner::exec::{Cancellation, ChildCtx, Mode, Stop, run_child};
use crate::runner::result::{
    Check, CheckStatus, CrateMapReport, Finding, Findings, SbomComponent, SbomReport, Status,
};
use crate::runner::security::{
    IMAGE_SYFT, IMAGE_TRIVY, Tools, failed_check, first_line, report_check, with_tail,
};
use crate::runner::upgrade::{self, Ecosystem};

/// Where syft caches its catalog and trivy its vulnerability database inside the Pod's `/tmp`.
const SYFT_CACHE: &str = "/tmp/syft-cache";
const TRIVY_CACHE: &str = "/tmp/trivy-cache";
/// The metadata trivy writes for the database it fetched for this job. Read, never required, so a
/// result can say how old the data behind its verdict is.
const TRIVY_DB_METADATA: &str = "/tmp/trivy-cache/db/metadata.json";
/// Where `image_scan` runs: it has no tree, and `/tmp` always exists in the Pod.
const SCAN_DIR: &str = "/tmp";
/// The document format syft is asked for.
const SBOM_FORMAT: &str = "cyclonedx-json";

/// What running one report unit produced.
pub enum Outcome {
    /// The unit's report: its checks and/or structured reports, plus the verdict and summary it
    /// implies.
    Reports {
        /// The checks the unit ran (empty for a crate map).
        checks: Vec<Check>,
        /// The crate-map reports the unit produced (empty for anything else).
        crate_maps: Vec<CrateMapReport>,
        /// The SBOM reports the unit produced (empty for anything else).
        sboms: Vec<SbomReport>,
        /// One line a human can read without parsing.
        summary: String,
        /// The verdict this unit implies.
        status: Status,
    },
    /// Nothing here can be mapped, looked up or scanned; the job is `unsupported`, never green.
    Unsupported(String),
    /// The job deadline was reached.
    TimedOut(String),
    /// SIGTERM arrived (the Pod is being deleted).
    Cancelled(String),
}

/// Run one report kind for one materialised tree.
#[must_use]
pub async fn run_unit(
    tools: &Tools,
    kind: JobKind,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Outcome {
    match kind {
        JobKind::CrateMap => crate_map_outcome(dir, source),
        JobKind::DependencyUpgrade => {
            upgrade_outcome(tools, dir, source, target_dir, deadline, cancel).await
        }
        JobKind::Sbom => sbom_outcome(tools, dir, source, target_dir, deadline, cancel).await,
        _ => Outcome::Unsupported(format!("kind {} is not a report kind", kind.as_str())),
    }
}

/// `crate_map`: the compiled-in mapping applied to the tree's direct dependencies.
fn crate_map_outcome(dir: &Path, source: Option<&str>) -> Outcome {
    match crate_map::build(dir, source) {
        Ok(report) => {
            let summary = crate_map_summary(&report);
            Outcome::Reports {
                checks: Vec::new(),
                crate_maps: vec![report],
                sboms: Vec::new(),
                summary,
                status: Status::Succeeded,
            }
        }
        Err(reason) => Outcome::Unsupported(reason),
    }
}

/// `dependency_upgrade`: the outdated lookup for the tree's detected ecosystem.
async fn upgrade_outcome(
    tools: &Tools,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Outcome {
    let ecosystem = match Ecosystem::detect(dir) {
        Ok(ecosystem) => ecosystem,
        Err(reason) => {
            return Outcome::Unsupported(format!(
                "dependency_upgrade has no lookup for this tree: {reason} ({})",
                describe_tree(dir)
            ));
        }
    };
    match upgrade::outdated(tools, ecosystem, dir, source, target_dir, deadline, cancel).await {
        upgrade::Verdict::Checks(checks) => {
            let failed = checks
                .iter()
                .any(|check| check.status == CheckStatus::Failed);
            let findings: usize = checks
                .iter()
                .filter_map(|check| check.findings.as_ref())
                .map(|findings| findings.count)
                .sum();
            let status = if failed {
                Status::Failed
            } else {
                Status::Succeeded
            };
            let summary = match source {
                Some(name) if failed => {
                    format!("the outdated lookup did not complete in source {name:?}")
                }
                Some(name) => format!("{findings} outdated dependencies in source {name:?}"),
                None if failed => "the outdated lookup did not complete".to_owned(),
                None => format!("{findings} outdated dependencies"),
            };
            Outcome::Reports {
                checks,
                crate_maps: Vec::new(),
                sboms: Vec::new(),
                summary,
                status,
            }
        }
        upgrade::Verdict::TimedOut(summary) => Outcome::TimedOut(summary),
        upgrade::Verdict::Cancelled(summary) => Outcome::Cancelled(summary),
    }
}

/// `sbom`: a `CycloneDX` catalog of the materialised tree, produced by syft.
async fn sbom_outcome(
    tools: &Tools,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Outcome {
    let started = Instant::now();
    // Every writable path syft needs lives under the Pod's /tmp scratch; the update check would
    // reach the network for a version comparison the job does not need.
    let env = [
        ("HOME", "/tmp"),
        ("SYFT_CACHE_DIR", SYFT_CACHE),
        ("SYFT_CHECK_FOR_APP_UPDATE", "false"),
    ];
    let args = ["dir:.", "-o", SBOM_FORMAT, "--quiet"];
    let ctx = ChildCtx {
        dir,
        target_dir,
        env: env.as_slice(),
    };
    let outcome = match run_child(Mode::Report, tools.syft, &args, &ctx, deadline, cancel).await {
        Ok(outcome) => outcome,
        Err(error) => {
            return sbom_failure(
                source,
                format!("the sbom scanner could not start: {error}"),
                "",
                started,
            );
        }
    };
    match outcome.stop {
        Stop::TimedOut => {
            Outcome::TimedOut("the job deadline was reached during the sbom scan".to_owned())
        }
        Stop::Cancelled => {
            Outcome::Cancelled("the job was cancelled while the sbom scan ran".to_owned())
        }
        Stop::Exited(code) => {
            if code != Some(0) {
                return sbom_failure(
                    source,
                    format!(
                        "the sbom scanner exited {}: {}",
                        exit_text(code),
                        first_line(&outcome.tail)
                    ),
                    &outcome.tail,
                    started,
                );
            }
            match parse_syft(&outcome.stdout) {
                Ok(parsed) => {
                    let report = SbomReport::bounded(
                        source.map(str::to_owned),
                        SBOM_FORMAT.to_owned(),
                        parsed.spec_version,
                        parsed.tool,
                        parsed.components,
                    );
                    let reason = format!("{}, {} components", report.tool, report.count);
                    let check = report_check(
                        source,
                        "sbom",
                        CheckStatus::Passed,
                        Some(Findings::bounded(Vec::new())),
                        Some(reason),
                        started,
                    );
                    let summary = match source {
                        Some(name) => {
                            format!("{} components in source {name:?} sbom", report.count)
                        }
                        None => format!("{} components in the sbom", report.count),
                    };
                    Outcome::Reports {
                        checks: vec![check],
                        crate_maps: Vec::new(),
                        sboms: vec![report],
                        summary,
                        status: Status::Succeeded,
                    }
                }
                Err(reason) => sbom_failure(
                    source,
                    with_tail(reason, &outcome.tail),
                    &outcome.tail,
                    started,
                ),
            }
        }
    }
}

/// `image_scan`: trivy's vulnerability report for one container image reference. Called directly
/// by the executor, because the job carries no tree for the report loop to visit.
#[must_use]
pub async fn image_scan(
    tools: &Tools,
    image: &str,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Outcome {
    // A registry the runner cannot authenticate to would fail like a verdict about the image, so
    // refuse it up front. The allowlist is the set of public registries the image was built to
    // pull from; Docker Hub shorthand (no registry component) is always public.
    if let Some(host) = unauthenticated_registry(image) {
        return Outcome::Unsupported(format!(
            "the image references registry {host:?}, which this runner cannot authenticate to; \
             scan an image from a public registry"
        ));
    }
    let started = Instant::now();
    let dir = Path::new(SCAN_DIR);
    let env = [("HOME", "/tmp")];
    // No `--skip-db-update`: the database is fetched per job, so the scan never answers from a
    // stale database it inherited. The OS packages are the estate's exposure; language packages
    // are the repository's own dependency scanners' business.
    let args = [
        "image",
        image,
        "--format",
        "json",
        "--scanners",
        "vuln",
        "--pkg-types",
        "os",
        "--severity",
        "CRITICAL,HIGH,MEDIUM,LOW",
        "--skip-version-check",
        "--quiet",
        "--cache-dir",
        TRIVY_CACHE,
    ];
    let ctx = ChildCtx {
        dir,
        target_dir: dir,
        env: env.as_slice(),
    };
    let outcome = match run_child(Mode::Report, tools.trivy, &args, &ctx, deadline, cancel).await {
        Ok(outcome) => outcome,
        Err(error) => {
            return image_failure(
                format!("the image scanner could not start: {error}"),
                "",
                started,
            );
        }
    };
    match outcome.stop {
        Stop::TimedOut => {
            Outcome::TimedOut("the job deadline was reached during the image scan".to_owned())
        }
        Stop::Cancelled => {
            Outcome::Cancelled("the job was cancelled while the image scan ran".to_owned())
        }
        Stop::Exited(code) => {
            if code != Some(0) {
                return image_failure(
                    format!(
                        "the image scanner exited {}: {}",
                        exit_text(code),
                        first_line(&outcome.tail)
                    ),
                    &outcome.tail,
                    started,
                );
            }
            match parse_trivy(&outcome.stdout) {
                Ok(items) => {
                    let mut findings = Findings::bounded(items);
                    findings.truncated |= outcome.truncated;
                    let count = findings.count;
                    let check = report_check(
                        None,
                        "image",
                        CheckStatus::Passed,
                        Some(findings),
                        Some(image_reason(count)),
                        started,
                    );
                    Outcome::Reports {
                        checks: vec![check],
                        crate_maps: Vec::new(),
                        sboms: Vec::new(),
                        summary: format!("{count} vulnerabilities in image {image:?}"),
                        status: Status::Succeeded,
                    }
                }
                Err(reason) => {
                    image_failure(with_tail(reason, &outcome.tail), &outcome.tail, started)
                }
            }
        }
    }
}

/// The public registries this runner is allowed to pull from. A reference with no registry
/// component is Docker Hub shorthand and needs no entry.
const PUBLIC_REGISTRIES: &[&str] = &[
    "docker.io",
    "index.docker.io",
    "ghcr.io",
    "quay.io",
    "gcr.io",
    "registry.k8s.io",
    "mcr.microsoft.com",
    "public.ecr.aws",
];

/// The registry component of an image reference when it is not a public registry this runner
/// can pull from. `None` means the reference is public (Docker Hub shorthand or an allowlisted
/// registry).
fn unauthenticated_registry(image: &str) -> Option<&str> {
    let (first, _rest) = image.split_once('/')?;
    // `library/debian` is a Docker Hub namespace, not a registry: only a first component that
    // carries a dot or a port is one.
    if !(first.contains('.') || first.contains(':')) {
        return None;
    }
    let host = first.split(':').next().unwrap_or(first);
    if PUBLIC_REGISTRIES.contains(&host) {
        None
    } else {
        Some(first)
    }
}

/// The failed outcome of an sbom scan: one failed check, no report, and a verdict that says the
/// scan did not complete (never an empty success).
fn sbom_failure(source: Option<&str>, note: String, tail: &str, started: Instant) -> Outcome {
    let check = failed_check(source, "sbom", note, tail, started);
    Outcome::Reports {
        checks: vec![check],
        crate_maps: Vec::new(),
        sboms: Vec::new(),
        summary: match source {
            Some(name) => format!("the sbom scan did not produce a report in source {name:?}"),
            None => "the sbom scan did not produce a report".to_owned(),
        },
        status: Status::Failed,
    }
}

/// The failed outcome of an image scan: one failed check, no report, a failed verdict.
fn image_failure(note: String, tail: &str, started: Instant) -> Outcome {
    let note = match trivy_db_note() {
        Some(db) => format!("{note}; {db}"),
        None => note,
    };
    let check = failed_check(None, "image", note, tail, started);
    Outcome::Reports {
        checks: vec![check],
        crate_maps: Vec::new(),
        sboms: Vec::new(),
        summary: "the image scan did not produce a report".to_owned(),
        status: Status::Failed,
    }
}

/// The passed image check's reason: what scanned, what it found, and — when trivy left its
/// database metadata — how old the data behind the verdict is.
fn image_reason(count: usize) -> String {
    let mut reason = format!("{IMAGE_TRIVY}, {count} findings");
    if let Some(db) = trivy_db_note() {
        reason.push_str("; ");
        reason.push_str(&db);
    }
    reason
}

/// The vulnerability database's version and next-update stamp, when this job's trivy left them.
fn trivy_db_note() -> Option<String> {
    let raw = std::fs::read_to_string(TRIVY_DB_METADATA).ok()?;
    let value: Value = serde_json::from_str(&raw).ok()?;
    let version = value
        .get("Version")
        .map_or_else(|| "unknown".to_owned(), Value::to_string);
    let next = value
        .get("NextUpdate")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    Some(format!("vulnerability db {version}, next update {next}"))
}

/// One parsed `CycloneDX` document, before it becomes a bounded report.
struct ParsedSbom {
    spec_version: Option<String>,
    tool: String,
    components: Vec<SbomComponent>,
}

/// syft's `cyclonedx-json`: `{bomFormat, specVersion, metadata.tools.components[0].version,
/// components[].{type,name,version,purl,licenses}}`.
fn parse_syft(stdout: &str) -> Result<ParsedSbom, String> {
    let value: Value =
        serde_json::from_str(stdout).map_err(|e| format!("the sbom report is not JSON: {e}"))?;
    if value.get("bomFormat").and_then(Value::as_str) != Some("CycloneDX") {
        return Err("the sbom report is not CycloneDX".to_owned());
    }
    let spec_version = value
        .get("specVersion")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let tool = value
        .pointer("/metadata/tools/components/0/version")
        .and_then(Value::as_str)
        .map_or_else(|| IMAGE_SYFT.to_owned(), str::to_owned);
    let empty: Vec<Value> = Vec::new();
    let components = match value.get("components") {
        None | Some(Value::Null) => &empty,
        Some(Value::Array(components)) => components,
        Some(_) => return Err("the sbom components are not a list".to_owned()),
    };
    let mut parsed = Vec::with_capacity(components.len());
    for (index, component) in components.iter().enumerate() {
        let name = component
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("sbom component {} has no name", index + 1))?;
        parsed.push(SbomComponent {
            name: name.to_owned(),
            version: string_field(component, "version"),
            purl: string_field(component, "purl"),
            kind: string_field(component, "type"),
            licenses: component_licenses(component),
        });
    }
    Ok(ParsedSbom {
        spec_version,
        tool,
        components: parsed,
    })
}

/// A component's licences: `{license:{id}}` in the common case, `{license:{name}}` for a licence
/// no SPDX id covers, and `{expression}` for a compound expression.
fn component_licenses(component: &Value) -> Vec<String> {
    let mut licenses = Vec::new();
    for entry in component
        .get("licenses")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(license) = entry.get("license") {
            if let Some(id) = license.get("id").and_then(Value::as_str) {
                licenses.push(id.to_owned());
            } else if let Some(name) = license.get("name").and_then(Value::as_str) {
                licenses.push(name.to_owned());
            }
        } else if let Some(expression) = entry.get("expression").and_then(Value::as_str) {
            licenses.push(expression.to_owned());
        }
    }
    licenses
}

/// trivy's JSON: `Results[].Vulnerabilities[].{VulnerabilityID, Title, Severity, PkgName,
/// InstalledVersion, FixedVersion}`. A missing/null `Results` is a clean scan (an image with no
/// OS packages), not an unreadable report.
pub(crate) fn parse_trivy(stdout: &str) -> Result<Vec<Finding>, String> {
    let value: Value =
        serde_json::from_str(stdout).map_err(|e| format!("the image report is not JSON: {e}"))?;
    let empty: Vec<Value> = Vec::new();
    let results = match value.get("Results") {
        None | Some(Value::Null) => &empty,
        Some(Value::Array(results)) => results,
        Some(_) => return Err("the image report's Results is not a list".to_owned()),
    };
    let mut findings = Vec::new();
    for result in results {
        let target = result
            .get("Target")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let vulnerabilities = match result.get("Vulnerabilities") {
            None | Some(Value::Null) => continue,
            Some(Value::Array(vulnerabilities)) => vulnerabilities,
            Some(_) => return Err("the image report's Vulnerabilities is not a list".to_owned()),
        };
        for vulnerability in vulnerabilities {
            let id = string_field(vulnerability, "VulnerabilityID")
                .unwrap_or_else(|| "vulnerability".to_owned());
            findings.push(Finding {
                title: string_field(vulnerability, "Title").unwrap_or_else(|| id.clone()),
                severity: string_field(vulnerability, "Severity")
                    .map(|severity| severity.to_lowercase()),
                package: string_field(vulnerability, "PkgName"),
                version: string_field(vulnerability, "InstalledVersion"),
                fixed_version: string_field(vulnerability, "FixedVersion"),
                path: target.clone(),
                line: None,
                latest_version: None,
                id,
            });
        }
    }
    Ok(findings)
}

fn string_field(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(Value::as_str).map(str::to_owned)
}

/// An exit code as words: `Some(3)` is `3`, a signal death is `by signal`.
fn exit_text(code: Option<i32>) -> String {
    code.map_or_else(|| "by signal".to_owned(), |code| code.to_string())
}

/// The one-line summary of a crate-map report.
fn crate_map_summary(report: &CrateMapReport) -> String {
    let source = report
        .source
        .as_deref()
        .map_or_else(String::new, |name| format!(" for source {name:?}"));
    let truncated = if report.truncated {
        " (report truncated)"
    } else {
        ""
    };
    format!(
        "mapped {} of {} direct packages to crates with map {}{source}{truncated}",
        report.mapped.len(),
        report.count,
        report.map_version
    )
}

/// A human name for what a tree is, for an `unsupported` summary.
fn describe_tree(dir: &Path) -> &'static str {
    if dir.join("package.json").is_file() {
        "a TypeScript/JavaScript tree (no dependency-upgrade lookup for it)"
    } else if dir.join("index.html").is_file() || has_extension(dir, "html") {
        "a static/HTML tree (no dependency-upgrade lookup for it)"
    } else if has_extension(dir, "sh") {
        "a shell tree (no dependency-upgrade lookup for it)"
    } else {
        "a tree with no resolved uv.lock or Cargo.lock"
    }
}

fn has_extension(dir: &Path, extension: &str) -> bool {
    std::fs::read_dir(dir).is_ok_and(|entries| {
        entries.flatten().any(|entry| {
            entry
                .path()
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case(extension))
        })
    })
}
