//! The report kinds that answer without a command plan.
//!
//! `crate_map` and `dependency_upgrade` read what the tree declares (`uv.lock`,
//! `pyproject.toml`, `Cargo.lock`, `Cargo.toml`) and, for an outdated lookup, the crates.io
//! index. `sbom` catalogs the materialised tree with syft; `sbom_vulns` runs syft for a
//! `CycloneDX` SBOM and hands that file to grype for a bounded vulnerability report;
//! `image_scan` scans a container image reference (or, given a source tree, the FROM base images
//! of its Dockerfile) and needs no tree for the image form. The tree kinds run inside the Pod
//! after the sources materialise and **before** the profile-marker gate: the ecosystem is detected
//! from the tree, not from `input.profile`, so a Python repository sent as `rust` is still mapped.
//!
//! Both scanners follow the same rule as the security module: **a report is only green when the
//! tool actually ran and its output parsed**. The tool's exit code and its JSON report decide
//! that; findings themselves are data, not a malfunction.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde_json::Value;
use tokio::time::Instant;

use crate::domain::{JobKind, UpgradeEcosystem};
use crate::runner::crate_map;
use crate::runner::exec::{Cancellation, ChildCtx, Mode, Stop, run_child};
use crate::runner::result::{
    Check, CheckStatus, CrateMapReport, Finding, Findings, SbomComponent, SbomReport, Status,
};
use crate::runner::security::{
    IMAGE_SYFT, IMAGE_TRIVY, Tools, failed_check, first_line, report_check, tool_available,
    with_tail,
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
/// The vulnerability scanner that reads the SBOM for `sbom_vulns`. It is on the runner image's
/// `PATH` like trivy and syft.
const IMAGE_GRYPE: &str = "grype";
/// Where grype keeps its vulnerability database inside the Pod's `/tmp` scratch.
const GRYPE_CACHE: &str = "/tmp/grype-cache";
/// Bounds on the Dockerfile base-image scan: at most this many Dockerfiles are read, each at most
/// this many bytes, and at most this many distinct `FROM` base images are scanned.
const MAX_DOCKERFILE_FILES: usize = 16;
const MAX_DOCKERFILE_BYTES: usize = 256 * 1024;
const MAX_DOCKERFILE_IMAGES: usize = 8;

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

/// Run one report kind for one materialised tree. `requested` names the ecosystem a
/// `dependency_upgrade` lookup must answer for; the other kinds ignore it.
// reason: the unit's tree, limits and cancellation are separate inputs, as in the other runners.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub async fn run_unit(
    tools: &Tools,
    kind: JobKind,
    requested: Option<UpgradeEcosystem>,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Outcome {
    match kind {
        JobKind::CrateMap => crate_map_outcome(dir, source),
        JobKind::DependencyUpgrade => {
            upgrade_outcome(tools, requested, dir, source, target_dir, deadline, cancel).await
        }
        JobKind::Sbom => sbom_outcome(tools, dir, source, target_dir, deadline, cancel).await,
        JobKind::SbomVulns => {
            sbom_vulns_outcome(tools, dir, source, target_dir, deadline, cancel).await
        }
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

/// `dependency_upgrade`: the outdated lookup for the requested ecosystem, or the tree's detected
/// one.
async fn upgrade_outcome(
    tools: &Tools,
    requested: Option<UpgradeEcosystem>,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Outcome {
    let resolved = match requested {
        Some(target) => Ecosystem::requested(dir, target),
        None => Ecosystem::detect(dir).map_err(|reason| {
            format!(
                "dependency_upgrade has no lookup for this tree: {reason} ({})",
                describe_tree(dir)
            )
        }),
    };
    let ecosystem = match resolved {
        Ok(ecosystem) => ecosystem,
        Err(reason) => return Outcome::Unsupported(reason),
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
        no_cache: false,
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
        Stop::Exited { code, .. } => {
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

/// A scratch file removed when the guard drops, even on an early return.
struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// The grype binary for this job. Production carries `grype` on `PATH`; tests point the scanner
/// executables at fixture paths in one directory (`Tools` has no grype field yet), so a qualified
/// trivy path resolves grype beside it.
fn grype_program(tools: &Tools) -> String {
    let trivy = Path::new(tools.trivy);
    match trivy.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            parent.join(IMAGE_GRYPE).to_string_lossy().into_owned()
        }
        _ => IMAGE_GRYPE.to_owned(),
    }
}

/// `sbom_vulns`: syft's `CycloneDX` SBOM of the materialised tree, scanned for vulnerabilities by
/// grype. Both tools must exist and both reports must parse; findings are data, not a failure.
#[allow(clippy::too_many_lines)] // reason: one linear syft-then-grype flow; splitting hides the handoff.
async fn sbom_vulns_outcome(
    tools: &Tools,
    dir: &Path,
    source: Option<&str>,
    target_dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Outcome {
    let started = Instant::now();
    if !tool_available(tools.syft) {
        return Outcome::Unsupported(
            "the sbom vulnerability scan needs syft, which this runner image does not carry"
                .to_owned(),
        );
    }
    let grype = grype_program(tools);
    if !tool_available(&grype) {
        return Outcome::Unsupported(format!(
            "the sbom vulnerability scan needs grype, which this runner image does not carry \
             (looked for {grype:?})"
        ));
    }
    let syft_env = [
        ("HOME", "/tmp"),
        ("SYFT_CACHE_DIR", SYFT_CACHE),
        ("SYFT_CHECK_FOR_APP_UPDATE", "false"),
    ];
    let syft_args = ["dir:.", "-o", SBOM_FORMAT, "--quiet"];
    let syft_ctx = ChildCtx {
        dir,
        target_dir,
        env: syft_env.as_slice(),
        no_cache: false,
    };
    let syft = match run_child(
        Mode::Report,
        tools.syft,
        &syft_args,
        &syft_ctx,
        deadline,
        cancel,
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(error) => {
            return sbom_vulns_failure(
                source,
                format!("the sbom scanner could not start: {error}"),
                "",
                started,
            );
        }
    };
    match syft.stop {
        Stop::TimedOut => {
            return Outcome::TimedOut(
                "the job deadline was reached during the sbom vulnerability scan".to_owned(),
            );
        }
        Stop::Cancelled => {
            return Outcome::Cancelled(
                "the job was cancelled while the sbom vulnerability scan ran".to_owned(),
            );
        }
        Stop::Exited { code, .. } => {
            if code != Some(0) {
                return sbom_vulns_failure(
                    source,
                    format!(
                        "the sbom scanner exited {}: {}",
                        exit_text(code),
                        first_line(&syft.tail)
                    ),
                    &syft.tail,
                    started,
                );
            }
            if syft.stdout_truncated || syft.truncated {
                return sbom_vulns_failure(
                    source,
                    "the sbom report exceeded the runner capture cap".to_owned(),
                    &syft.tail,
                    started,
                );
            }
        }
    }
    let parsed = match parse_syft(&syft.stdout) {
        Ok(parsed) => parsed,
        Err(reason) => {
            return sbom_vulns_failure(source, with_tail(reason, &syft.tail), &syft.tail, started);
        }
    };
    let report = SbomReport::bounded(
        source.map(str::to_owned),
        SBOM_FORMAT.to_owned(),
        parsed.spec_version,
        parsed.tool,
        parsed.components,
    );
    let tag = source.unwrap_or("src");
    let sbom_path = target_dir.join(format!(".coding-sbom-vulns-{tag}.json"));
    if let Err(error) = std::fs::create_dir_all(target_dir) {
        return sbom_vulns_failure(
            source,
            format!("the sbom report directory could not be created for grype: {error}"),
            &syft.tail,
            started,
        );
    }
    if let Err(error) = std::fs::write(&sbom_path, &syft.stdout) {
        return sbom_vulns_failure(
            source,
            format!("the sbom report could not be written for grype: {error}"),
            &syft.tail,
            started,
        );
    }
    let _guard = TempFileGuard(sbom_path.clone());
    let grype_env = [
        ("HOME", "/tmp"),
        ("XDG_CACHE_HOME", "/tmp"),
        ("GRYPE_DB_CACHE_DIR", GRYPE_CACHE),
        ("GRYPE_CHECK_FOR_APP_UPDATE", "false"),
    ];
    let source_ref = format!("sbom:{}", sbom_path.display());
    let grype_args = ["sbom", source_ref.as_str(), "-o", "json", "--quiet"];
    let grype_ctx = ChildCtx {
        dir,
        target_dir,
        env: grype_env.as_slice(),
        no_cache: false,
    };
    let outcome = match run_child(
        Mode::Report,
        &grype,
        &grype_args,
        &grype_ctx,
        deadline,
        cancel,
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(error) => {
            return sbom_vulns_failure(
                source,
                format!("the vulnerability scanner could not start: {error}"),
                "",
                started,
            );
        }
    };
    match outcome.stop {
        Stop::TimedOut => Outcome::TimedOut(
            "the job deadline was reached during the sbom vulnerability scan".to_owned(),
        ),
        Stop::Cancelled => Outcome::Cancelled(
            "the job was cancelled while the sbom vulnerability scan ran".to_owned(),
        ),
        Stop::Exited { code, .. } => {
            if code != Some(0) {
                return sbom_vulns_failure(
                    source,
                    format!(
                        "the vulnerability scanner exited {}: {}",
                        exit_text(code),
                        first_line(&outcome.tail)
                    ),
                    &outcome.tail,
                    started,
                );
            }
            match parse_grype(&outcome.stdout) {
                Ok(items) => {
                    let mut findings = Findings::bounded(items);
                    findings.truncated |= outcome.truncated;
                    let count = findings.count;
                    let check = report_check(
                        source,
                        "sbom_vulnerabilities",
                        CheckStatus::Passed,
                        Some(findings),
                        Some(format!("{IMAGE_GRYPE}, {count} findings")),
                        started,
                    );
                    let summary = match source {
                        Some(name) => {
                            format!("{count} vulnerabilities in source {name:?} sbom")
                        }
                        None => format!("{count} vulnerabilities in the sbom"),
                    };
                    Outcome::Reports {
                        checks: vec![check],
                        crate_maps: Vec::new(),
                        sboms: vec![report],
                        summary,
                        status: Status::Succeeded,
                    }
                }
                Err(reason) => sbom_vulns_failure(
                    source,
                    with_tail(reason, &outcome.tail),
                    &outcome.tail,
                    started,
                ),
            }
        }
    }
}

/// The failed outcome of an sbom vulnerability scan: one failed check, no report, never green.
fn sbom_vulns_failure(source: Option<&str>, note: String, tail: &str, started: Instant) -> Outcome {
    let check = failed_check(source, "sbom_vulnerabilities", note, tail, started);
    Outcome::Reports {
        checks: vec![check],
        crate_maps: Vec::new(),
        sboms: Vec::new(),
        summary: match source {
            Some(name) => {
                format!("the sbom vulnerability scan did not produce a report in source {name:?}")
            }
            None => "the sbom vulnerability scan did not produce a report".to_owned(),
        },
        status: Status::Failed,
    }
}

/// grype's JSON: `matches[].{vulnerability.{id,title?,description,severity,fix.versions},
/// artifact.{name,version}}`. A missing/null `matches` is a clean scan, not an unreadable report.
fn parse_grype(stdout: &str) -> Result<Vec<Finding>, String> {
    let value: Value = serde_json::from_str(stdout)
        .map_err(|e| format!("the vulnerability report is not JSON: {e}"))?;
    let empty: Vec<Value> = Vec::new();
    let matches = match value.get("matches") {
        None | Some(Value::Null) => &empty,
        Some(Value::Array(matches)) => matches,
        Some(_) => return Err("the vulnerability report's matches is not a list".to_owned()),
    };
    let mut findings = Vec::with_capacity(matches.len());
    for entry in matches {
        let vulnerability = entry.get("vulnerability");
        let id = vulnerability
            .and_then(|v| string_field(v, "id"))
            .unwrap_or_else(|| "vulnerability".to_owned());
        let title = vulnerability
            .and_then(|v| string_field(v, "title").or_else(|| string_field(v, "description")))
            .unwrap_or_else(|| id.clone());
        let title: String = title.chars().take(300).collect();
        let severity = vulnerability
            .and_then(|v| string_field(v, "severity"))
            .map(|severity| severity.to_lowercase());
        let package = entry
            .pointer("/artifact/name")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let version = entry
            .pointer("/artifact/version")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let fixed_version = vulnerability
            .and_then(|v| v.pointer("/fix/versions"))
            .and_then(Value::as_array)
            .map(|versions| {
                versions
                    .iter()
                    .filter_map(Value::as_str)
                    .take(8)
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .filter(|joined| !joined.is_empty());
        findings.push(Finding {
            title,
            severity,
            package,
            version,
            fixed_version,
            path: None,
            line: None,
            latest_version: None,
            id,
        });
    }
    Ok(findings)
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
    match trivy_image_findings(tools, image, deadline, cancel).await {
        TrivyOutcome::TimedOut => {
            Outcome::TimedOut("the job deadline was reached during the image scan".to_owned())
        }
        TrivyOutcome::Cancelled => {
            Outcome::Cancelled("the job was cancelled while the image scan ran".to_owned())
        }
        TrivyOutcome::Failed { note, tail } => image_failure(note, &tail, started),
        TrivyOutcome::Findings {
            findings,
            truncated,
        } => {
            let mut findings = Findings::bounded(findings);
            findings.truncated |= truncated;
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
    }
}

/// What one trivy image scan produced.
enum TrivyOutcome {
    Findings {
        findings: Vec<Finding>,
        truncated: bool,
    },
    TimedOut,
    Cancelled,
    Failed {
        note: String,
        tail: String,
    },
}

/// Run trivy's image vulnerability scanner over one image reference. The database is fetched per
/// job; OS packages are the estate's exposure, while language packages belong to the repository's
/// dependency scanners.
async fn trivy_image_findings(
    tools: &Tools,
    image: &str,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> TrivyOutcome {
    let dir = Path::new(SCAN_DIR);
    let env = [("HOME", "/tmp")];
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
        no_cache: false,
    };
    let outcome = match run_child(Mode::Report, tools.trivy, &args, &ctx, deadline, cancel).await {
        Ok(outcome) => outcome,
        Err(error) => {
            return TrivyOutcome::Failed {
                note: format!("the image scanner could not start: {error}"),
                tail: String::new(),
            };
        }
    };
    match outcome.stop {
        Stop::TimedOut => TrivyOutcome::TimedOut,
        Stop::Cancelled => TrivyOutcome::Cancelled,
        Stop::Exited { code, .. } => {
            if code != Some(0) {
                return TrivyOutcome::Failed {
                    note: format!(
                        "the image scanner exited {}: {}",
                        exit_text(code),
                        first_line(&outcome.tail)
                    ),
                    tail: outcome.tail,
                };
            }
            match parse_trivy(&outcome.stdout) {
                Ok(findings) => TrivyOutcome::Findings {
                    findings,
                    truncated: outcome.truncated,
                },
                Err(reason) => TrivyOutcome::Failed {
                    note: with_tail(reason, &outcome.tail),
                    tail: outcome.tail,
                },
            }
        }
    }
}

/// `image_scan` over a source tree: parse the `FROM` base images of the tree's Dockerfile(s),
/// deduplicate them, and scan each (bounded) with the same trivy image scanner. Used instead of
/// the explicit `input.image` form when the job supplies a tree.
#[must_use]
#[allow(clippy::too_many_lines)] // reason: one bounded collect-parse-refuse-scan flow.
pub async fn image_scan_tree(
    tools: &Tools,
    dir: &Path,
    deadline: Instant,
    cancel: &mut Cancellation,
) -> Outcome {
    let started = Instant::now();
    let dockerfiles = dockerfiles_under(dir);
    if dockerfiles.is_empty() {
        return Outcome::Unsupported(
            "no Dockerfile found in the source tree: image_scan on a tree scans the FROM base \
             images of its Dockerfile(s)"
                .to_owned(),
        );
    }
    let mut images: Vec<String> = Vec::new();
    let mut truncated_refs = false;
    for relative in dockerfiles {
        let path = dir.join(&relative);
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) => {
                return Outcome::Unsupported(format!(
                    "Dockerfile {relative:?} could not be read: {error}"
                ));
            }
        };
        if bytes.len() > MAX_DOCKERFILE_BYTES {
            return Outcome::Unsupported(format!(
                "Dockerfile {relative:?} is {} bytes, over the {MAX_DOCKERFILE_BYTES}-byte cap",
                bytes.len()
            ));
        }
        let Ok(text) = std::str::from_utf8(&bytes) else {
            return Outcome::Unsupported(format!("Dockerfile {relative:?} is not UTF-8 text"));
        };
        let parsed = match dockerfile_base_images(text) {
            Ok(parsed) => parsed,
            Err(reason) => {
                return Outcome::Unsupported(format!("Dockerfile {relative:?}: {reason}"));
            }
        };
        truncated_refs |= parsed.truncated;
        for image in parsed.images {
            if images.contains(&image) {
                continue;
            }
            if images.len() >= MAX_DOCKERFILE_IMAGES {
                truncated_refs = true;
                continue;
            }
            images.push(image);
        }
    }
    if images.is_empty() {
        return Outcome::Unsupported(
            "the Dockerfile(s) declare no external base image to scan (only scratch, internal \
             stage aliases or unresolved ARG references)"
                .to_owned(),
        );
    }
    // Section the same registry rule as the explicit-image form before any scan runs: a private
    // registry would fail like a verdict about the image. No allowlisted registry credential
    // mechanism exists for runner Pods, so the refusal is explicit rather than a silent skip.
    for image in &images {
        if let Some(host) = unauthenticated_registry(image) {
            return Outcome::Unsupported(format!(
                "the Dockerfile base image {image:?} references registry {host:?}, which this \
                 runner cannot authenticate to; no allowlisted registry credential is configured: \
                 scan an image from a public registry"
            ));
        }
    }
    let mut all_findings: Vec<Finding> = Vec::new();
    let mut any_truncated = false;
    for image in &images {
        match trivy_image_findings(tools, image, deadline, cancel).await {
            TrivyOutcome::TimedOut => {
                return Outcome::TimedOut(
                    "the job deadline was reached during the image scan".to_owned(),
                );
            }
            TrivyOutcome::Cancelled => {
                return Outcome::Cancelled(
                    "the job was cancelled while the image scan ran".to_owned(),
                );
            }
            TrivyOutcome::Failed { note, tail } => {
                return image_failure(format!("base image {image:?}: {note}"), &tail, started);
            }
            TrivyOutcome::Findings {
                findings,
                truncated,
            } => {
                any_truncated |= truncated;
                all_findings.extend(findings);
            }
        }
    }
    let mut findings = Findings::bounded(all_findings);
    findings.truncated |= any_truncated;
    let count = findings.count;
    let list = images.join(", ");
    let bound = if truncated_refs {
        " (base image list truncated)"
    } else {
        ""
    };
    let mut reason = format!(
        "{IMAGE_TRIVY}, {count} findings across {} Dockerfile base image(s): {list}{bound}",
        images.len()
    );
    if let Some(db) = trivy_db_note() {
        reason.push_str("; ");
        reason.push_str(&db);
    }
    let check = report_check(
        None,
        "image",
        CheckStatus::Passed,
        Some(findings),
        Some(reason),
        started,
    );
    Outcome::Reports {
        checks: vec![check],
        crate_maps: Vec::new(),
        sboms: Vec::new(),
        summary: format!(
            "{count} vulnerabilities in {} Dockerfile base image(s)",
            images.len()
        ),
        status: Status::Succeeded,
    }
}

/// Dockerfiles under `dir`, relative and sorted, bounded by file count and walk depth.
fn dockerfiles_under(dir: &Path) -> Vec<String> {
    const MAX_DEPTH: usize = 6;
    fn is_dockerfile(name: &str) -> bool {
        let lower = name.to_ascii_lowercase();
        lower == "dockerfile"
            || lower.starts_with("dockerfile.")
            || lower.starts_with("dockerfile-")
            || lower.ends_with(".dockerfile")
    }
    fn walk(root: &Path, dir: &Path, depth: usize, out: &mut Vec<String>) {
        if depth > MAX_DEPTH || out.len() >= MAX_DOCKERFILE_FILES {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        let mut items: Vec<_> = entries.flatten().collect();
        items.sort_by_key(std::fs::DirEntry::file_name);
        for entry in items {
            if out.len() >= MAX_DOCKERFILE_FILES {
                return;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() {
                let lower = name.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    ".git" | ".worktrees" | "target" | "node_modules" | ".venv" | "venv" | "dist"
                ) {
                    continue;
                }
                walk(root, &entry.path(), depth + 1, out);
            } else if kind.is_file()
                && is_dockerfile(&name)
                && let Ok(relative) = entry.path().strip_prefix(root)
            {
                out.push(relative.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, dir, 0, &mut out);
    out.sort();
    out
}

/// The external base images a Dockerfile names, in first-seen order, deduplicated and bounded.
struct DockerfileImages {
    images: Vec<String>,
    truncated: bool,
}

/// Parse the external `FROM` base images: skip `scratch` and references to earlier stage aliases,
/// resolve simple `ARG` defaults (`$NAME`, `${NAME}`, `${NAME:-default}`), and ignore `--platform`
/// flags. An unresolved ARG reference is skipped (reported when no image resolves at all).
#[allow(clippy::too_many_lines)] // reason: one Dockerfile line-state parser; splitting scatters its state.
fn dockerfile_base_images(text: &str) -> Result<DockerfileImages, String> {
    let mut logical: Vec<String> = Vec::new();
    let mut current = String::new();
    for raw in text.lines() {
        let line = raw.trim_end_matches('\r');
        let trimmed_end = line.trim_end();
        if let Some(prefix) = trimmed_end.strip_suffix('\\') {
            current.push_str(prefix);
            current.push(' ');
            continue;
        }
        current.push_str(line);
        logical.push(std::mem::take(&mut current));
    }
    if !current.trim().is_empty() {
        logical.push(current);
    }
    let mut args: BTreeMap<String, String> = BTreeMap::new();
    let mut stages: BTreeSet<String> = BTreeSet::new();
    let mut images: Vec<String> = Vec::new();
    let mut truncated = false;
    for line in logical {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        let Some(first) = tokens.first() else {
            continue;
        };
        if first.eq_ignore_ascii_case("arg") {
            for token in tokens.iter().skip(1) {
                let (name, default) = match token.split_once('=') {
                    Some((name, value)) => (name, Some(value)),
                    None => (*token, None),
                };
                if !valid_arg_name(name) {
                    continue;
                }
                if let Some(value) = default {
                    args.insert(name.to_owned(), value.to_owned());
                } else {
                    args.remove(name);
                }
            }
            continue;
        }
        if !first.eq_ignore_ascii_case("from") {
            continue;
        }
        let mut index = 1;
        while index < tokens.len() && tokens[index].starts_with("--") {
            index += 1;
        }
        let Some(raw_ref) = tokens.get(index).copied() else {
            return Err("FROM has no image reference".to_owned());
        };
        let alias = if tokens
            .get(index + 1)
            .is_some_and(|token| token.eq_ignore_ascii_case("as"))
        {
            tokens.get(index + 2).copied().map(str::to_ascii_lowercase)
        } else {
            None
        };
        let Some(expanded) = expand_docker_args(raw_ref, &args) else {
            if let Some(alias) = alias {
                stages.insert(alias);
            }
            continue;
        };
        if stages.contains(&expanded.to_ascii_lowercase()) {
            if let Some(alias) = alias {
                stages.insert(alias);
            }
            continue;
        }
        if let Some(alias) = alias {
            stages.insert(alias);
        }
        if expanded.eq_ignore_ascii_case("scratch") {
            continue;
        }
        if !valid_image_token(&expanded) {
            return Err(format!(
                "FROM declares an invalid image reference {expanded:?}"
            ));
        }
        if images.contains(&expanded) {
            continue;
        }
        if images.len() >= MAX_DOCKERFILE_IMAGES {
            truncated = true;
            continue;
        }
        images.push(expanded);
    }
    Ok(DockerfileImages { images, truncated })
}

fn valid_arg_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let Some(first) = bytes.first() else {
        return false;
    };
    (*first == b'_' || first.is_ascii_alphabetic())
        && bytes
            .iter()
            .all(|byte| *byte == b'_' || byte.is_ascii_alphanumeric())
}

/// An image reference token: no flag-like leading dash, bounded, and only reference characters.
fn valid_image_token(image: &str) -> bool {
    let bytes = image.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 512
        && bytes[0].is_ascii_alphanumeric()
        && bytes[1..].iter().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'/' | b':' | b'@' | b'-')
        })
}

/// Expand `$NAME`, `${NAME}` and `${NAME:-default}` / `${NAME-default}` from build arguments.
/// `None` means a referenced argument has no known default.
fn expand_docker_args(raw: &str, args: &BTreeMap<String, String>) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] != b'$' {
            out.push(char::from(bytes[index]));
            index += 1;
            continue;
        }
        if bytes.get(index + 1) == Some(&b'{') {
            let rest = raw.get(index + 2..)?;
            let end = rest.find('}')?;
            let inner = &rest[..end];
            let (name, default) = if let Some((name, default)) = inner.split_once(":-") {
                (name, Some(default))
            } else if let Some((name, default)) = inner.split_once('-') {
                (name, Some(default))
            } else {
                (inner, None)
            };
            let value = args
                .get(name)
                .map(String::as_str)
                .or(default)
                .filter(|_| valid_arg_name(name))?;
            out.push_str(value);
            index += 2 + end + 1;
            continue;
        }
        let start = index + 1;
        let mut end = start;
        while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
            end += 1;
        }
        if end == start {
            out.push('$');
            index += 1;
            continue;
        }
        let name = &raw[start..end];
        let value = args.get(name)?;
        out.push_str(value);
        index = end;
    }
    Some(out)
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
        "a TypeScript/JavaScript tree"
    } else if dir.join("go.mod").is_file() {
        "a Go module tree"
    } else if dir.join("pom.xml").is_file()
        || dir.join("build.gradle").is_file()
        || dir.join("build.gradle.kts").is_file()
    {
        "a Java build tree"
    } else if dir.join("CMakeLists.txt").is_file() || dir.join("Makefile").is_file() {
        "a C/C++ build tree"
    } else if dir.join("index.html").is_file() || has_extension(dir, "html") {
        "a static/HTML tree"
    } else if has_extension(dir, "sh") {
        "a shell tree"
    } else {
        "a tree with no supported dependency manifest or lockfile"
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_grype_maps_matches_and_handles_clean_and_invalid_reports() {
        let report = r#"{
            "matches": [
                {
                    "vulnerability": {
                        "id": "CVE-2026-0001",
                        "description": "openssl overflow",
                        "severity": "High",
                        "fix": {"versions": ["3.3.1-r2", "3.3.2-r0"], "state": "fixed"}
                    },
                    "artifact": {"name": "openssl", "version": "3.3.1-r1", "type": "apk"}
                },
                {
                    "vulnerability": {
                        "id": "CVE-2026-0002",
                        "severity": "Low"
                    },
                    "artifact": {"name": "musl", "version": "1.2.5-r0"}
                }
            ]
        }"#;
        let findings = parse_grype(report).expect("grype json");
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].id, "CVE-2026-0001");
        assert_eq!(findings[0].title, "openssl overflow");
        assert_eq!(findings[0].severity.as_deref(), Some("high"));
        assert_eq!(findings[0].package.as_deref(), Some("openssl"));
        assert_eq!(findings[0].version.as_deref(), Some("3.3.1-r1"));
        assert_eq!(
            findings[0].fixed_version.as_deref(),
            Some("3.3.1-r2, 3.3.2-r0")
        );
        assert_eq!(findings[1].id, "CVE-2026-0002");
        assert_eq!(findings[1].title, "CVE-2026-0002");
        assert!(findings[1].fixed_version.is_none());

        // A missing/null matches list is a clean scan.
        assert_eq!(
            parse_grype(r#"{"matches":null}"#).unwrap(),
            Vec::<Finding>::new()
        );
        assert_eq!(parse_grype("{}").unwrap(), Vec::<Finding>::new());
        // Malformed reports are a parse error, never a clean scan.
        assert!(parse_grype("not json").is_err());
        assert!(parse_grype(r#"{"matches":{}}"#).is_err());
    }

    #[test]
    fn dockerfile_base_images_cover_stages_args_flags_scratch_and_dedup() {
        let dockerfile = r"
# syntax=docker/dockerfile:1
ARG BASE=alpine:3.20
ARG PY=python:3.12-slim
FROM --platform=$BUILDPLATFORM ${BASE} AS build
RUN make

FROM $PY AS runtime
COPY --from=build /app /app

FROM build AS test
RUN make test

FROM scratch AS export
COPY --from=runtime /app /out

FROM ghcr.io/nonagenticai/coding:1.2.3
";
        let parsed = dockerfile_base_images(dockerfile).expect("parse");
        assert_eq!(
            parsed.images,
            vec![
                "alpine:3.20".to_owned(),
                "python:3.12-slim".to_owned(),
                "ghcr.io/nonagenticai/coding:1.2.3".to_owned()
            ]
        );
        assert!(!parsed.truncated);
    }

    #[test]
    fn dockerfile_base_images_resolve_defaults_and_bound_the_list() {
        use std::fmt::Write as _;
        let parsed =
            dockerfile_base_images("FROM ${NODE:-node:22}\nFROM node:22 AS build\n").unwrap();
        assert_eq!(parsed.images, vec!["node:22".to_owned()]);

        // Unresolved ARG reference is skipped; invalid ref is an explicit error.
        let unresolved = dockerfile_base_images("FROM $MISSING\nFROM alpine:3.20\n").unwrap();
        assert_eq!(unresolved.images, vec!["alpine:3.20".to_owned()]);
        assert!(dockerfile_base_images("FROM -bad\n").is_err());

        let mut lines = String::new();
        for index in 0..(MAX_DOCKERFILE_IMAGES + 3) {
            writeln!(lines, "FROM image-{index}:1").expect("write");
        }
        let bounded = dockerfile_base_images(&lines).unwrap();
        assert_eq!(bounded.images.len(), MAX_DOCKERFILE_IMAGES);
        assert!(bounded.truncated);
    }

    #[test]
    fn grype_program_resolves_beside_a_fixture_trivy_and_on_path_otherwise() {
        let mut tools = Tools::default();
        assert_eq!(grype_program(&tools).as_str(), "grype");
        tools.trivy = "/tmp/fixture/.tools/trivy";
        assert_eq!(grype_program(&tools).as_str(), "/tmp/fixture/.tools/grype");
    }
}
