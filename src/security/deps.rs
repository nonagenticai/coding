//! Deterministic dependency inventory and dependency lifecycle responses over a workspace tree.
//!
//! The inventory parses lockfiles and manifests in-process (the same formats the runner's
//! `analyze` dependency family and `dependency_upgrade` report handle), bounded in size and
//! entries. Outdated-version and vulnerability lookups require registry/advisory data that this
//! service does not have offline; those routes return a **degraded** record with an explicit
//! reason instead of an empty list that could be misread as clean.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::workspace::{PathFilter, Tree};

/// Schema for the dependency inventory response.
pub const DEPENDENCY_INVENTORY_SCHEMA: &str = "coding.dependency_inventory/1";
/// Schema for the outdated-packages response.
pub const DEPENDENCY_OUTDATED_SCHEMA: &str = "coding.dependency_outdated/1";
/// Schema for the vulnerable-packages response.
pub const DEPENDENCY_VULNERABLE_SCHEMA: &str = "coding.dependency_vulnerable/1";
/// Schema for the combined dependency report.
pub const DEPENDENCY_REPORT_SCHEMA: &str = "coding.dependency_report/1";
/// Most packages returned by one inventory/report.
pub const MAX_DEPENDENCY_PACKAGES: usize = 200;
/// Most manifest files read by one inventory.
const MAX_MANIFESTS: usize = 512;
/// Largest single manifest accepted for in-process parsing.
const MAX_MANIFEST_BYTES: usize = 2 * 1024 * 1024;

/// Reason recorded when no latest-version lookup is available.
pub const OUTDATED_UNAVAILABLE_REASON: &str = "outdated-version lookup is unavailable in this \
environment: no registry lookup (uv tree --outdated or the crates.io sparse index) is configured; \
an empty packages list does not mean dependencies are current";

/// Reason recorded when no vulnerability advisory lookup is available.
pub const VULNERABLE_UNAVAILABLE_REASON: &str = "vulnerability advisory lookup is unavailable in \
this environment: no OSV/cargo-audit/pip-audit/trivy advisory database or scanner binary is \
configured; an empty packages list does not mean the workspace is free of known vulnerabilities";

/// One dependency entry declared by a manifest or resolved by a lockfile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DependencyPackage {
    /// Package name.
    pub name: String,
    /// Version or version constraint when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// `locked`, `direct`, `dev`, `build`, `optional`, `peer`, `requirement`, `indirect`, …
    pub kind: String,
    /// Ecosystem family (`cargo`, `uv`, `npm`, `go`, `maven`, …).
    pub ecosystem: String,
    /// Manifest or lockfile path relative to the workspace root.
    pub path: String,
}

/// Inventory response.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DependencyInventory {
    /// Schema identifier.
    pub schema: String,
    /// Tenant workspace id.
    pub workspace_id: String,
    /// RFC 3339 UTC timestamp.
    pub generated_at: String,
    /// `complete` or `degraded`.
    pub status: String,
    /// True when any manifest was unreadable or truncated.
    pub degraded: bool,
    /// Why the inventory is partial.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub degraded_reasons: Vec<String>,
    /// Total packages before the output cap.
    pub package_count: usize,
    /// True when `packages` was truncated at the cap.
    pub truncated: bool,
    /// Manifest/lockfile paths read.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
    /// Ecosystems detected.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ecosystems: Vec<String>,
    /// Bounded package list.
    pub packages: Vec<DependencyPackage>,
    /// Informational notes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    /// What the inventory does not prove.
    pub does_not_prove: Vec<String>,
}

/// One outdated package (empty when the lookup cannot run).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct OutdatedPackage {
    /// Package name.
    pub name: String,
    /// Current version.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Latest version reported by a registry lookup.
    pub latest_version: String,
    /// Ecosystem family.
    pub ecosystem: String,
    /// Manifest path.
    pub path: String,
}

/// Outdated-packages response.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DependencyOutdated {
    /// Schema identifier.
    pub schema: String,
    /// Tenant workspace id.
    pub workspace_id: String,
    /// RFC 3339 UTC timestamp.
    pub generated_at: String,
    /// `complete` or `degraded`.
    pub status: String,
    /// True when the lookup could not complete (always true in this offline build).
    pub degraded: bool,
    /// Why the result is degraded.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub degraded_reasons: Vec<String>,
    /// Whether a latest-version lookup ran.
    pub lookup_available: bool,
    /// Number of packages the inventory found before the lookup was attempted.
    pub inventory_package_count: usize,
    /// Packages with newer versions available (empty while the lookup is unavailable).
    pub packages: Vec<OutdatedPackage>,
    /// Human summary, never claiming everything is current when degraded.
    pub message: String,
    /// What this response does not prove.
    pub does_not_prove: Vec<String>,
}

/// One vulnerable package (empty when the advisory lookup cannot run).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct VulnerablePackage {
    /// Package name.
    pub name: String,
    /// Resolved version.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Ecosystem family.
    pub ecosystem: String,
    /// Manifest path.
    pub path: String,
    /// Advisory ids (OSV/CVE/GHSA).
    pub vulnerability_ids: Vec<String>,
    /// Highest known severity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    /// Versions that fix the advisories when known.
    pub fixed_versions: Vec<String>,
}

/// Vulnerable-packages response.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DependencyVulnerable {
    /// Schema identifier.
    pub schema: String,
    /// Tenant workspace id.
    pub workspace_id: String,
    /// RFC 3339 UTC timestamp.
    pub generated_at: String,
    /// `complete` or `degraded`.
    pub status: String,
    /// True when the advisory lookup could not complete (always true in this offline build).
    pub degraded: bool,
    /// Why the result is degraded.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub degraded_reasons: Vec<String>,
    /// Whether an advisory lookup ran.
    pub advisory_lookup_available: bool,
    /// Number of packages the inventory found.
    pub inventory_package_count: usize,
    /// Vulnerable packages (empty while the advisory lookup is unavailable).
    pub packages: Vec<VulnerablePackage>,
    /// Human summary, never claiming the workspace is clean when degraded.
    pub message: String,
    /// What this response does not prove.
    pub does_not_prove: Vec<String>,
}

/// Availability of one dependency scanner component.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ScannerStatus {
    /// Scanner/component name.
    pub name: String,
    /// `completed`, `degraded` or `unavailable`.
    pub status: String,
    /// Whether the component ran.
    pub available: bool,
    /// Reason when unavailable/degraded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Combined dependency report.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DependencyReport {
    /// Schema identifier.
    pub schema: String,
    /// Tenant workspace id.
    pub workspace_id: String,
    /// RFC 3339 UTC timestamp.
    pub generated_at: String,
    /// `complete` or `degraded`.
    pub status: String,
    /// True when any component was incomplete.
    pub degraded: bool,
    /// Combined degradation reasons.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub degraded_reasons: Vec<String>,
    /// Scanner component statuses.
    pub scanners: Vec<ScannerStatus>,
    /// Manifest/lockfile inventory.
    pub inventory: DependencyInventory,
    /// Outdated-package section.
    pub outdated: DependencyOutdated,
    /// Vulnerable-package section.
    pub vulnerable: DependencyVulnerable,
    /// What the report does not prove.
    pub does_not_prove: Vec<String>,
}

#[derive(Debug, Clone)]
struct ManifestFile {
    path: String,
    dir: String,
    name: String,
    text: String,
}

fn is_dependency_file(name: &str) -> bool {
    if name.starts_with("requirements") || name.starts_with("constraints") {
        return std::path::Path::new(name)
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("txt"));
    }
    matches!(
        name,
        "cargo.lock"
            | "cargo.toml"
            | "uv.lock"
            | "pyproject.toml"
            | "poetry.lock"
            | "pipfile.lock"
            | "environment.yml"
            | "environment.yaml"
            | "package-lock.json"
            | "package.json"
            | "bun.lock"
            | "bun.lockb"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "go.mod"
            | "go.sum"
            | "pom.xml"
            | "build.gradle"
            | "build.gradle.kts"
            | "packages.lock.json"
            | "packages.config"
            | "composer.lock"
            | "gemfile.lock"
            | "mix.lock"
            | "pubspec.lock"
    )
}

/// Whether the dependency inventory may read the file at `path`.
#[must_use]
pub fn may_read_dependency_file(path: &str) -> bool {
    is_dependency_file(&path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase())
}

fn collect_manifests(tree: &Tree) -> (Vec<ManifestFile>, Vec<String>) {
    let mut manifests = Vec::new();
    let mut degraded = Vec::new();
    let filter = PathFilter::new(None, &[], &[]);
    let filter_ok = filter.as_ref().ok();
    for (path, file) in tree {
        if manifests.len() >= MAX_MANIFESTS {
            degraded.push(format!(
                "manifest scan stopped at the {MAX_MANIFESTS}-manifest cap; inventory is partial"
            ));
            break;
        }
        if file.symlink {
            continue;
        }
        if let Some(filter) = filter_ok
            && !filter.matches(path)
        {
            continue;
        }
        let basename = path.rsplit('/').next().unwrap_or(path);
        let lower = basename.to_ascii_lowercase();
        if !is_dependency_file(&lower) {
            continue;
        }
        if file.data.len() > MAX_MANIFEST_BYTES {
            degraded.push(format!(
                "{path} is larger than the {MAX_MANIFEST_BYTES}-byte manifest cap and was not parsed"
            ));
            continue;
        }
        let Ok(text) = std::str::from_utf8(&file.data) else {
            degraded.push(format!("{path} is not valid UTF-8 and was not parsed"));
            continue;
        };
        if text.as_bytes().contains(&0) {
            continue;
        }
        let dir = path.rsplit_once('/').map_or("", |(dir, _)| dir);
        manifests.push(ManifestFile {
            path: path.clone(),
            dir: dir.to_owned(),
            name: lower,
            text: text.to_owned(),
        });
    }
    (manifests, degraded)
}

fn first_named<'a>(files: &'a [&'a ManifestFile], names: &[&str]) -> Option<&'a ManifestFile> {
    names
        .iter()
        .find_map(|wanted| files.iter().copied().find(|file| file.name == *wanted))
}

fn push_package(
    packages: &mut Vec<DependencyPackage>,
    name: impl Into<String>,
    version: Option<String>,
    kind: &str,
    ecosystem: &str,
    path: &str,
) {
    packages.push(DependencyPackage {
        name: name.into(),
        version,
        kind: kind.to_owned(),
        ecosystem: ecosystem.to_owned(),
        path: path.to_owned(),
    });
}

/// Build a bounded dependency inventory from the workspace tree.
#[must_use]
pub fn inventory(tree: &Tree, workspace_id: &str, generated_at: &str) -> DependencyInventory {
    let (manifests, mut degraded_reasons) = collect_manifests(tree);
    let mut by_dir: BTreeMap<&str, Vec<&ManifestFile>> = BTreeMap::new();
    for manifest in &manifests {
        by_dir
            .entry(manifest.dir.as_str())
            .or_default()
            .push(manifest);
    }
    let mut sources: BTreeSet<String> = BTreeSet::new();
    let mut notes: Vec<String> = Vec::new();
    let mut packages: Vec<DependencyPackage> = Vec::new();

    for entries in by_dir.values() {
        parse_dir(
            entries,
            &mut packages,
            &mut sources,
            &mut degraded_reasons,
            &mut notes,
        );
    }

    let count = packages.len();
    packages.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then_with(|| left.name.cmp(&right.name))
            .then_with(|| left.version.cmp(&right.version))
    });
    let truncated = count > MAX_DEPENDENCY_PACKAGES;
    packages.truncate(MAX_DEPENDENCY_PACKAGES);

    let mut ecosystems: Vec<String> = packages
        .iter()
        .map(|package| package.ecosystem.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if ecosystems.is_empty() {
        ecosystems = sources_ecosystems(&manifests).into_iter().collect();
    }
    if sources.is_empty() {
        notes.push("no dependency manifests or lockfiles detected in the workspace".to_owned());
    }
    let degraded = !degraded_reasons.is_empty() || truncated;
    if truncated {
        degraded_reasons.push(format!(
            "inventory truncated to the first {MAX_DEPENDENCY_PACKAGES} packages (total {count})"
        ));
    }
    let sources: Vec<String> = sources.into_iter().collect();
    DependencyInventory {
        schema: DEPENDENCY_INVENTORY_SCHEMA.to_owned(),
        workspace_id: workspace_id.to_owned(),
        generated_at: generated_at.to_owned(),
        status: if degraded { "degraded" } else { "complete" }.to_owned(),
        degraded,
        degraded_reasons,
        package_count: count,
        truncated,
        sources,
        ecosystems,
        packages,
        notes,
        does_not_prove: vec![
            "The inventory lists packages declared or locked in manifests; it does not prove they are installed, current or patched."
                .to_owned(),
            "It does not resolve transitive packages that are absent from a lockfile or unparsed manifest formats."
                .to_owned(),
        ],
    }
}

fn sources_ecosystems(manifests: &[ManifestFile]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for manifest in manifests {
        let ecosystem = match manifest.name.as_str() {
            "cargo.lock" | "cargo.toml" => "cargo",
            "uv.lock" => "uv",
            "poetry.lock" | "pyproject.toml" => "python",
            "pipfile.lock" => "pipfile",
            "environment.yml" | "environment.yaml" => "conda",
            "package-lock.json" | "package.json" => "npm",
            "bun.lock" | "bun.lockb" => "bun",
            "yarn.lock" => "yarn",
            "pnpm-lock.yaml" => "pnpm",
            "go.mod" | "go.sum" => "go",
            "pom.xml" => "maven",
            "build.gradle" | "build.gradle.kts" => "gradle",
            "packages.lock.json" | "packages.config" => "nuget",
            "composer.lock" => "composer",
            "gemfile.lock" => "bundler",
            "mix.lock" => "hex",
            "pubspec.lock" => "pub",
            name if name.starts_with("requirements") || name.starts_with("constraints") => {
                "requirements"
            }
            _ => continue,
        };
        out.insert(ecosystem.to_owned());
    }
    out
}

#[allow(clippy::too_many_lines)] // reason: one per-ecosystem parser dispatch for the inventory.
fn parse_dir(
    entries: &[&ManifestFile],
    packages: &mut Vec<DependencyPackage>,
    sources: &mut BTreeSet<String>,
    degraded_reasons: &mut Vec<String>,
    notes: &mut Vec<String>,
) {
    // Rust: a resolved Cargo.lock wins over Cargo.toml.
    if let Some(file) = first_named(entries, &["cargo.lock"]) {
        read_manifest(file, sources, degraded_reasons, packages, |text, path| {
            parse_cargo_lock(text, path)
        });
    } else if let Some(file) = first_named(entries, &["cargo.toml"]) {
        read_manifest(file, sources, degraded_reasons, packages, |text, path| {
            parse_cargo_manifest(text, path)
        });
    }

    // Python: one resolved/manifest source per directory.
    if let Some(file) = first_named(entries, &["uv.lock"]) {
        read_manifest(file, sources, degraded_reasons, packages, |text, path| {
            parse_uv_lock(text, path)
        });
    } else if let Some(file) = first_named(entries, &["poetry.lock"]) {
        read_manifest(file, sources, degraded_reasons, packages, |text, path| {
            parse_poetry_lock(text, path)
        });
    } else if let Some(file) = first_named(entries, &["pipfile.lock"]) {
        read_manifest(file, sources, degraded_reasons, packages, |text, path| {
            parse_pipfile_lock(text, path)
        });
    } else if let Some(file) = first_named(entries, &["environment.yml", "environment.yaml"]) {
        read_manifest(file, sources, degraded_reasons, packages, |text, path| {
            Ok(parse_conda_environment(text, path))
        });
    } else if let Some(file) = first_named(entries, &["pyproject.toml"]) {
        read_manifest(file, sources, degraded_reasons, packages, |text, path| {
            parse_pyproject(text, path)
        });
    } else if let Some(file) = entries
        .iter()
        .copied()
        .find(|file| file.name.starts_with("requirements") || file.name.starts_with("constraints"))
    {
        read_manifest(file, sources, degraded_reasons, packages, |text, path| {
            Ok(parse_requirements(text, path))
        });
    }

    // JavaScript/TypeScript.
    if let Some(file) = first_named(entries, &["package-lock.json"]) {
        read_manifest(file, sources, degraded_reasons, packages, |text, path| {
            parse_package_lock(text, path)
        });
    } else if let Some(file) = first_named(entries, &["bun.lock"]) {
        read_manifest(file, sources, degraded_reasons, packages, |text, path| {
            Ok(parse_bun_lock(text, path))
        });
    } else if let Some(file) = first_named(entries, &["bun.lockb"]) {
        sources.insert(file.path.clone());
        degraded_reasons.push(format!(
            "{}: binary Bun lockfile is not parsed by the in-process inventory",
            file.path
        ));
    } else if let Some(file) = first_named(entries, &["yarn.lock"]) {
        read_manifest(file, sources, degraded_reasons, packages, |text, path| {
            Ok(parse_yarn_lock(text, path))
        });
    } else if let Some(file) = first_named(entries, &["pnpm-lock.yaml"]) {
        read_manifest(file, sources, degraded_reasons, packages, |text, path| {
            Ok(parse_pnpm_lock(text, path))
        });
    } else if let Some(file) = first_named(entries, &["package.json"]) {
        read_manifest(file, sources, degraded_reasons, packages, |text, path| {
            parse_package_json(text, path)
        });
    }

    if let Some(file) = first_named(entries, &["go.mod"]) {
        read_manifest(file, sources, degraded_reasons, packages, |text, path| {
            Ok(parse_go_mod(text, path))
        });
    }
    if let Some(file) = first_named(entries, &["pom.xml"]) {
        read_manifest(file, sources, degraded_reasons, packages, |text, path| {
            Ok(parse_pom_xml(text, path))
        });
    } else if let Some(file) = first_named(entries, &["build.gradle", "build.gradle.kts"]) {
        read_manifest(file, sources, degraded_reasons, packages, |text, path| {
            Ok(parse_gradle(text, path))
        });
    }
    if let Some(file) = first_named(entries, &["packages.lock.json"]) {
        read_manifest(file, sources, degraded_reasons, packages, |text, path| {
            parse_dotnet_lock(text, path)
        });
    } else if let Some(file) = first_named(entries, &["packages.config"]) {
        read_manifest(file, sources, degraded_reasons, packages, |text, path| {
            Ok(parse_packages_config(text, path))
        });
    }
    if let Some(file) = first_named(entries, &["composer.lock"]) {
        read_manifest(file, sources, degraded_reasons, packages, |text, path| {
            parse_composer_lock(text, path)
        });
    }
    if let Some(file) = first_named(entries, &["gemfile.lock"]) {
        read_manifest(file, sources, degraded_reasons, packages, |text, path| {
            Ok(parse_gemfile_lock(text, path))
        });
    }
    for name in ["mix.lock", "pubspec.lock"] {
        if let Some(file) = first_named(entries, &[name]) {
            sources.insert(file.path.clone());
            degraded_reasons.push(format!(
                "{}: no in-process parser for {}; package inventory is incomplete",
                file.path, name
            ));
        }
    }
    if let Some(file) = first_named(entries, &["go.sum"]) {
        notes.push(format!(
            "{} present; modules are inventoried from go.mod",
            file.path
        ));
    }
}

fn read_manifest(
    file: &ManifestFile,
    sources: &mut BTreeSet<String>,
    degraded_reasons: &mut Vec<String>,
    packages: &mut Vec<DependencyPackage>,
    parse: impl FnOnce(&str, &str) -> Result<Vec<DependencyPackage>, String>,
) {
    sources.insert(file.path.clone());
    match parse(&file.text, &file.path) {
        Ok(mut parsed) => packages.append(&mut parsed),
        Err(reason) => degraded_reasons.push(format!("{}: {reason}", file.path)),
    }
}

// ── parsers ────────────────────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct CargoLock {
    #[serde(default)]
    package: Vec<CargoLockPackage>,
}

#[derive(Deserialize)]
struct CargoLockPackage {
    name: String,
    #[serde(default)]
    version: Option<String>,
}

fn parse_cargo_lock(text: &str, relative: &str) -> Result<Vec<DependencyPackage>, String> {
    let lock: CargoLock =
        toml::from_str(text).map_err(|error| format!("not valid TOML: {error}"))?;
    Ok(lock
        .package
        .into_iter()
        .map(|package| DependencyPackage {
            name: package.name,
            version: package.version,
            kind: "locked".to_owned(),
            ecosystem: "cargo".to_owned(),
            path: relative.to_owned(),
        })
        .collect())
}

fn toml_dependency_version(spec: &toml::Value) -> Option<String> {
    match spec {
        toml::Value::String(version) => Some(version.clone()),
        other => other
            .get("version")
            .and_then(toml::Value::as_str)
            .map(str::to_owned),
    }
}

fn parse_cargo_manifest(text: &str, relative: &str) -> Result<Vec<DependencyPackage>, String> {
    let value: toml::Value =
        toml::from_str(text).map_err(|error| format!("not valid TOML: {error}"))?;
    let mut packages = Vec::new();
    for (table, kind) in [
        ("dependencies", "direct"),
        ("dev-dependencies", "dev"),
        ("build-dependencies", "build"),
    ] {
        if let Some(dependencies) = value.get(table).and_then(toml::Value::as_table) {
            for (name, spec) in dependencies {
                push_package(
                    &mut packages,
                    name.clone(),
                    toml_dependency_version(spec),
                    kind,
                    "cargo",
                    relative,
                );
            }
        }
    }
    Ok(packages)
}

#[derive(Deserialize)]
struct UvLock {
    #[serde(default)]
    package: Vec<UvPackage>,
}

#[derive(Deserialize)]
struct UvPackage {
    name: String,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    source: Option<BTreeMap<String, toml::Value>>,
}

fn parse_uv_lock(text: &str, relative: &str) -> Result<Vec<DependencyPackage>, String> {
    let lock: UvLock = toml::from_str(text).map_err(|error| format!("not valid TOML: {error}"))?;
    Ok(lock
        .package
        .into_iter()
        .filter(|package| {
            !package.source.as_ref().is_some_and(|source| {
                source.contains_key("editable") || source.contains_key("virtual")
            })
        })
        .map(|package| DependencyPackage {
            name: package.name,
            version: package.version,
            kind: "locked".to_owned(),
            ecosystem: "uv".to_owned(),
            path: relative.to_owned(),
        })
        .collect())
}

#[derive(Deserialize)]
struct PoetryLock {
    #[serde(default)]
    package: Vec<PoetryPackage>,
}

#[derive(Deserialize)]
struct PoetryPackage {
    name: String,
    #[serde(default)]
    version: Option<String>,
}

fn parse_poetry_lock(text: &str, relative: &str) -> Result<Vec<DependencyPackage>, String> {
    let lock: PoetryLock =
        toml::from_str(text).map_err(|error| format!("not valid TOML: {error}"))?;
    Ok(lock
        .package
        .into_iter()
        .map(|package| DependencyPackage {
            name: package.name,
            version: package.version,
            kind: "locked".to_owned(),
            ecosystem: "poetry".to_owned(),
            path: relative.to_owned(),
        })
        .collect())
}

fn parse_pipfile_lock(text: &str, relative: &str) -> Result<Vec<DependencyPackage>, String> {
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|error| format!("not valid JSON: {error}"))?;
    let mut packages = Vec::new();
    for (section, kind) in [("default", "locked"), ("develop", "dev")] {
        let Some(entries) = value.get(section).and_then(serde_json::Value::as_object) else {
            continue;
        };
        for (name, spec) in entries {
            let version = spec
                .get("version")
                .and_then(serde_json::Value::as_str)
                .map(|version| version.trim_start_matches('=').trim().to_owned())
                .filter(|version| !version.is_empty() && version != "*");
            push_package(
                &mut packages,
                name.clone(),
                version,
                kind,
                "pipfile",
                relative,
            );
        }
    }
    Ok(packages)
}

fn parse_conda_spec(spec: &str) -> Option<(String, Option<String>)> {
    let spec = spec.trim().trim_matches(['\'', '"']);
    if spec.is_empty() || spec.starts_with('#') {
        return None;
    }
    let spec = spec.rsplit("::").next().unwrap_or(spec).trim();
    let end = spec.find(['=', '<', '>', '~', ' ']).unwrap_or(spec.len());
    let name = spec[..end].trim();
    if name.is_empty() {
        return None;
    }
    let rest = spec[end..].trim();
    let version = if rest.is_empty() {
        None
    } else {
        let cleaned = rest.trim_start_matches(['=', '>', '<', '~']).trim();
        let first = cleaned.split([',', ' ']).next().unwrap_or("").trim();
        (!first.is_empty() && first != "*").then(|| first.to_owned())
    };
    Some((name.to_owned(), version))
}

fn parse_conda_environment(text: &str, relative: &str) -> Vec<DependencyPackage> {
    let mut packages = Vec::new();
    let mut in_dependencies = false;
    let mut pip_indent: Option<usize> = None;
    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw.len() - raw.trim_start().len();
        if indent == 0 {
            in_dependencies = trimmed == "dependencies:";
            pip_indent = None;
            continue;
        }
        if !in_dependencies {
            continue;
        }
        if matches!(trimmed, "- pip:" | "- pip") {
            pip_indent = Some(indent);
            continue;
        }
        if let Some(pip) = pip_indent {
            if indent <= pip {
                pip_indent = None;
            } else if let Some(spec) = trimmed.strip_prefix("- ") {
                if let Some((name, version)) = parse_requirement(spec) {
                    push_package(&mut packages, name, version, "pip", "conda", relative);
                }
                continue;
            }
        }
        if let Some(spec) = trimmed.strip_prefix("- ")
            && let Some((name, version)) = parse_conda_spec(spec)
        {
            push_package(&mut packages, name, version, "direct", "conda", relative);
        }
    }
    packages
}

#[allow(clippy::too_many_lines)] // reason: PEP 621 and Poetry dependency tables in one parser.
fn parse_pyproject(text: &str, relative: &str) -> Result<Vec<DependencyPackage>, String> {
    let value: toml::Value =
        toml::from_str(text).map_err(|error| format!("not valid TOML: {error}"))?;
    let mut packages = Vec::new();
    if let Some(dependencies) = value
        .get("project")
        .and_then(|project| project.get("dependencies"))
        .and_then(toml::Value::as_array)
    {
        for dependency in dependencies {
            if let Some((name, version)) = dependency.as_str().and_then(parse_requirement) {
                push_package(&mut packages, name, version, "direct", "python", relative);
            }
        }
    }
    for (table_key, kind) in [
        ("optional-dependencies", "optional"),
        ("dependency-groups", "group"),
    ] {
        let groups = value
            .get("project")
            .and_then(|project| project.get(table_key))
            .or_else(|| value.get(table_key));
        if let Some(groups) = groups.and_then(toml::Value::as_table) {
            for group in groups.values().filter_map(toml::Value::as_array) {
                for dependency in group {
                    if let Some((name, version)) = dependency.as_str().and_then(parse_requirement) {
                        push_package(&mut packages, name, version, kind, "python", relative);
                    }
                }
            }
        }
    }
    if let Some(poetry) = value
        .get("tool")
        .and_then(|tool| tool.get("poetry"))
        .and_then(toml::Value::as_table)
    {
        for (table_key, kind) in [("dependencies", "direct"), ("dev-dependencies", "dev")] {
            if let Some(dependencies) = poetry.get(table_key).and_then(toml::Value::as_table) {
                for (name, spec) in dependencies {
                    if name == "python" {
                        continue;
                    }
                    push_package(
                        &mut packages,
                        name.clone(),
                        toml_dependency_version(spec),
                        kind,
                        "poetry",
                        relative,
                    );
                }
            }
        }
        if let Some(groups) = poetry.get("group").and_then(toml::Value::as_table) {
            for group in groups.values() {
                if let Some(dependencies) =
                    group.get("dependencies").and_then(toml::Value::as_table)
                {
                    for (name, spec) in dependencies {
                        push_package(
                            &mut packages,
                            name.clone(),
                            toml_dependency_version(spec),
                            "group",
                            "poetry",
                            relative,
                        );
                    }
                }
            }
        }
    }
    Ok(packages)
}

fn parse_requirements(text: &str, relative: &str) -> Vec<DependencyPackage> {
    text.lines()
        .filter_map(parse_requirement)
        .map(|(name, version)| DependencyPackage {
            name,
            version,
            kind: "requirement".to_owned(),
            ecosystem: "requirements".to_owned(),
            path: relative.to_owned(),
        })
        .collect()
}

fn parse_requirement(text: &str) -> Option<(String, Option<String>)> {
    let main = text
        .split('#')
        .next()
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim();
    if main.is_empty() || main.starts_with('-') {
        return None;
    }
    let mut end = main.len();
    for (index, character) in main.char_indices() {
        if matches!(character, '[' | '<' | '>' | '=' | '!' | '~' | ' ' | '\t') {
            end = index;
            break;
        }
    }
    let name = main[..end].trim();
    if name.is_empty() {
        return None;
    }
    let rest = main[end..].trim();
    let rest = if let Some(after_bracket) = rest.strip_prefix('[') {
        after_bracket
            .split_once(']')
            .map_or("", |(_, after)| after.trim())
    } else {
        rest
    };
    let version = if rest.is_empty() {
        None
    } else {
        let cleaned = rest.trim_start_matches(['=', '!', '>', '<', '~']).trim();
        let first = cleaned.split(',').next().unwrap_or(cleaned).trim();
        (!first.is_empty()).then(|| first.to_owned())
    };
    Some((name.to_owned(), version))
}

fn parse_package_lock(text: &str, relative: &str) -> Result<Vec<DependencyPackage>, String> {
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|error| format!("not valid JSON: {error}"))?;
    let mut packages = Vec::new();
    if let Some(entries) = value.get("packages").and_then(serde_json::Value::as_object) {
        for (path, package) in entries {
            if path.is_empty() {
                continue;
            }
            let name = package
                .get("name")
                .and_then(serde_json::Value::as_str)
                .map_or_else(|| package_name_from_lock_path(path), str::to_owned);
            if name.is_empty() {
                continue;
            }
            push_package(
                &mut packages,
                name,
                package
                    .get("version")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned),
                "locked",
                "npm",
                relative,
            );
        }
    } else if let Some(dependencies) = value
        .get("dependencies")
        .and_then(serde_json::Value::as_object)
    {
        for (name, package) in dependencies {
            push_package(
                &mut packages,
                name.clone(),
                package
                    .get("version")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned),
                "locked",
                "npm",
                relative,
            );
        }
    }
    Ok(packages)
}

fn parse_package_json(text: &str, relative: &str) -> Result<Vec<DependencyPackage>, String> {
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|error| format!("not valid JSON: {error}"))?;
    let mut packages = Vec::new();
    for (field, kind) in [
        ("dependencies", "direct"),
        ("devDependencies", "dev"),
        ("peerDependencies", "peer"),
        ("optionalDependencies", "optional"),
    ] {
        if let Some(dependencies) = value.get(field).and_then(serde_json::Value::as_object) {
            for (name, version) in dependencies {
                push_package(
                    &mut packages,
                    name.clone(),
                    version.as_str().map(str::to_owned),
                    kind,
                    "npm",
                    relative,
                );
            }
        }
    }
    Ok(packages)
}

fn package_name_from_lock_path(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    trimmed
        .rsplit_once("node_modules/")
        .map_or(trimmed, |(_, name)| name)
        .to_owned()
}

static BUN_LOCK_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#""(@?[^"\s]+?)@(\d[^"\s]*?)""#).ok());

fn parse_bun_lock(text: &str, relative: &str) -> Vec<DependencyPackage> {
    let Some(regex) = BUN_LOCK_RE.as_ref() else {
        return Vec::new();
    };
    let mut seen = BTreeSet::new();
    let mut packages = Vec::new();
    for captures in regex.captures_iter(text) {
        let (Some(name), Some(version)) = (captures.get(1), captures.get(2)) else {
            continue;
        };
        let key = (name.as_str().to_owned(), version.as_str().to_owned());
        if seen.insert(key) {
            push_package(
                &mut packages,
                name.as_str(),
                Some(version.as_str().to_owned()),
                "locked",
                "bun",
                relative,
            );
        }
    }
    packages
}

fn yarn_header_name(line: &str) -> Option<String> {
    let first = line
        .trim()
        .trim_end_matches(':')
        .split(',')
        .next()
        .unwrap_or("")
        .trim()
        .trim_matches('"');
    if first.is_empty() {
        return None;
    }
    let at = if let Some(rest) = first.strip_prefix('@') {
        rest.find('@').map(|index| index + 1)
    } else {
        first.find('@')
    }?;
    let name = first[..at].trim();
    (!name.is_empty()).then(|| name.to_owned())
}

fn parse_yarn_lock(text: &str, relative: &str) -> Vec<DependencyPackage> {
    let mut packages = Vec::new();
    let mut seen = BTreeSet::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            current = yarn_header_name(line);
            continue;
        }
        let trimmed = line.trim();
        let version = trimmed
            .strip_prefix("version ")
            .map(|rest| rest.trim().trim_matches('"'))
            .or_else(|| {
                trimmed
                    .strip_prefix("version:")
                    .map(|rest| rest.trim().trim_matches('"'))
            });
        if let Some(version) = version
            && let Some(name) = current.take()
            && seen.insert((name.clone(), version.to_owned()))
        {
            push_package(
                &mut packages,
                name,
                Some(version.to_owned()),
                "locked",
                "yarn",
                relative,
            );
        }
    }
    packages
}

fn parse_pnpm_lock(text: &str, relative: &str) -> Vec<DependencyPackage> {
    let mut packages = Vec::new();
    let mut seen = BTreeSet::new();
    let mut in_packages = false;
    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = raw.len() - raw.trim_start().len();
        if indent == 0 {
            in_packages = trimmed == "packages:";
            continue;
        }
        if !in_packages || indent != 2 {
            continue;
        }
        let Some(key) = trimmed.strip_suffix(':') else {
            continue;
        };
        let key = key.trim().trim_matches(['\'', '"']);
        let key = key.trim_start_matches('/');
        let key = key.split('(').next().unwrap_or(key);
        let Some((name, version)) = key.rsplit_once('@') else {
            continue;
        };
        if name.is_empty()
            || !version
                .chars()
                .next()
                .is_some_and(|character| character.is_ascii_digit())
        {
            continue;
        }
        if seen.insert((name.to_owned(), version.to_owned())) {
            push_package(
                &mut packages,
                name.to_owned(),
                Some(version.to_owned()),
                "locked",
                "pnpm",
                relative,
            );
        }
    }
    packages
}

fn parse_go_mod(text: &str, relative: &str) -> Vec<DependencyPackage> {
    let mut packages = Vec::new();
    let mut in_require = false;
    for raw in text.lines() {
        let indirect = raw.contains("// indirect");
        let line = raw.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("require") {
            let rest = rest.trim();
            if rest == "(" {
                in_require = true;
                continue;
            }
            if !rest.is_empty() {
                push_go_require(rest, indirect, relative, &mut packages);
            }
            continue;
        }
        if in_require {
            if line == ")" {
                in_require = false;
                continue;
            }
            push_go_require(line, indirect, relative, &mut packages);
        }
    }
    packages
}

fn push_go_require(
    line: &str,
    indirect: bool,
    relative: &str,
    packages: &mut Vec<DependencyPackage>,
) {
    let mut tokens = line.split_whitespace();
    let Some(name) = tokens.next() else {
        return;
    };
    let version = tokens.next().map(str::to_owned);
    push_package(
        packages,
        name.to_owned(),
        version,
        if indirect { "indirect" } else { "direct" },
        "go",
        relative,
    );
}

fn xml_tag(block: &str, tag: &str) -> Option<String> {
    let start_tag = format!("<{tag}>");
    let end_tag = format!("</{tag}>");
    let start = block.find(&start_tag)? + start_tag.len();
    let end = block[start..].find(&end_tag)? + start;
    let value = block[start..end].trim();
    (!value.is_empty()).then(|| value.to_owned())
}

static XML_ATTR_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b([A-Za-z_:][-A-Za-z0-9_:.]*)\s*=\s*["']([^"']+)["']"#).ok()
});

fn xml_attr(tag: &str, attr: &str) -> Option<String> {
    let regex = XML_ATTR_RE.as_ref()?;
    for captures in regex.captures_iter(tag) {
        let (Some(name), Some(value)) = (captures.get(1), captures.get(2)) else {
            continue;
        };
        if name.as_str().eq_ignore_ascii_case(attr) {
            return Some(value.as_str().to_owned());
        }
    }
    None
}

fn parse_pom_xml(text: &str, relative: &str) -> Vec<DependencyPackage> {
    let mut packages = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("<dependency>") {
        let after = &rest[start + "<dependency>".len()..];
        let Some(end) = after.find("</dependency>") else {
            break;
        };
        let block = &after[..end];
        let artifact = xml_tag(block, "artifactId");
        if let Some(artifact) = artifact {
            let name = match xml_tag(block, "groupId") {
                Some(group) => format!("{group}:{artifact}"),
                None => artifact,
            };
            push_package(
                &mut packages,
                name,
                xml_tag(block, "version"),
                "direct",
                "maven",
                relative,
            );
        }
        rest = &after[end + "</dependency>".len()..];
    }
    packages
}

static GRADLE_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"(?m)\b(?:implementation|api|compile|compileOnly|runtimeOnly|testImplementation|testRuntimeOnly)\s*\(?\s*["']([^"':\s]+):([^"':\s]+):([^"'\s]+)["']"#,
    )
    .ok()
});

fn parse_gradle(text: &str, relative: &str) -> Vec<DependencyPackage> {
    let Some(regex) = GRADLE_RE.as_ref() else {
        return Vec::new();
    };
    let mut packages = Vec::new();
    let mut seen = BTreeSet::new();
    for captures in regex.captures_iter(text) {
        let (Some(group), Some(artifact), Some(version)) =
            (captures.get(1), captures.get(2), captures.get(3))
        else {
            continue;
        };
        let name = format!("{}:{}", group.as_str(), artifact.as_str());
        let key = (name.clone(), version.as_str().to_owned());
        if seen.insert(key) {
            push_package(
                &mut packages,
                name,
                Some(version.as_str().to_owned()),
                "direct",
                "gradle",
                relative,
            );
        }
    }
    packages
}

fn parse_dotnet_lock(text: &str, relative: &str) -> Result<Vec<DependencyPackage>, String> {
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|error| format!("not valid JSON: {error}"))?;
    let mut packages = Vec::new();
    if let Some(frameworks) = value
        .get("dependencies")
        .and_then(serde_json::Value::as_object)
    {
        for framework in frameworks.values() {
            let Some(entries) = framework.as_object() else {
                continue;
            };
            for (name, package) in entries {
                let version = package
                    .get("resolved")
                    .or_else(|| package.get("version"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned);
                let kind = match package.get("type").and_then(serde_json::Value::as_str) {
                    Some("Project") => "project",
                    Some("Direct") => "direct",
                    _ => "locked",
                };
                push_package(
                    &mut packages,
                    name.clone(),
                    version,
                    kind,
                    "nuget",
                    relative,
                );
            }
        }
    }
    Ok(packages)
}

static PACKAGES_CONFIG_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)<package\b([^>]*)/?>").ok());

fn parse_packages_config(text: &str, relative: &str) -> Vec<DependencyPackage> {
    let Some(regex) = PACKAGES_CONFIG_RE.as_ref() else {
        return Vec::new();
    };
    let mut packages = Vec::new();
    for captures in regex.captures_iter(text) {
        let Some(tag) = captures.get(1) else {
            continue;
        };
        let tag = format!("<{}", tag.as_str());
        if let Some(id) = xml_attr(&tag, "id") {
            push_package(
                &mut packages,
                id,
                xml_attr(&tag, "version"),
                "direct",
                "nuget",
                relative,
            );
        }
    }
    packages
}

fn parse_composer_lock(text: &str, relative: &str) -> Result<Vec<DependencyPackage>, String> {
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|error| format!("not valid JSON: {error}"))?;
    let mut packages = Vec::new();
    for (section, kind) in [("packages", "locked"), ("packages-dev", "dev")] {
        let Some(entries) = value.get(section).and_then(serde_json::Value::as_array) else {
            continue;
        };
        for package in entries {
            let Some(name) = package.get("name").and_then(serde_json::Value::as_str) else {
                continue;
            };
            push_package(
                &mut packages,
                name.to_owned(),
                package
                    .get("version")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned),
                kind,
                "composer",
                relative,
            );
        }
    }
    Ok(packages)
}

fn parse_gemfile_lock(text: &str, relative: &str) -> Vec<DependencyPackage> {
    let mut packages = Vec::new();
    let mut in_specs = false;
    for line in text.lines() {
        if !line.starts_with(' ') && !line.starts_with('\t') {
            in_specs = line.trim() == "specs:";
            continue;
        }
        if !in_specs || !line.starts_with("    ") || line.starts_with("      ") {
            continue;
        }
        let trimmed = line.trim();
        let Some(open) = trimmed.find('(') else {
            continue;
        };
        let Some(close) = trimmed.find(')') else {
            continue;
        };
        let name = trimmed[..open].trim();
        let version = trimmed[open + 1..close].trim();
        if !name.is_empty() && !version.is_empty() {
            push_package(
                &mut packages,
                name.to_owned(),
                Some(version.to_owned()),
                "locked",
                "bundler",
                relative,
            );
        }
    }
    packages
}

/// Outdated-packages response. No registry lookup is configured in this service, so the result
/// is always degraded with an explicit reason and no fabricated package list.
#[must_use]
pub fn outdated(
    inventory: &DependencyInventory,
    workspace_id: &str,
    generated_at: &str,
) -> DependencyOutdated {
    let mut reasons = vec![OUTDATED_UNAVAILABLE_REASON.to_owned()];
    reasons.extend(inventory.degraded_reasons.iter().cloned());
    let package_count = inventory.package_count;
    DependencyOutdated {
        schema: DEPENDENCY_OUTDATED_SCHEMA.to_owned(),
        workspace_id: workspace_id.to_owned(),
        generated_at: generated_at.to_owned(),
        status: "degraded".to_owned(),
        degraded: true,
        degraded_reasons: reasons,
        lookup_available: false,
        inventory_package_count: package_count,
        packages: Vec::new(),
        message: format!(
            "outdated lookup unavailable; {package_count} inventoried package(s) were not checked \
             for newer versions (this is not 'up to date')"
        ),
        does_not_prove: vec![
            "An empty list with degraded status does not mean all dependencies are current."
                .to_owned(),
            "Outdated availability is not a vulnerability check and does not cover major-version compatibility."
                .to_owned(),
        ],
    }
}

/// Vulnerable-packages response. No advisory database or scanner binary is configured in this
/// service, so the result is always degraded and never reads as a clean bill of health.
#[must_use]
pub fn vulnerable(
    inventory: &DependencyInventory,
    workspace_id: &str,
    generated_at: &str,
) -> DependencyVulnerable {
    let mut reasons = vec![VULNERABLE_UNAVAILABLE_REASON.to_owned()];
    reasons.extend(inventory.degraded_reasons.iter().cloned());
    let package_count = inventory.package_count;
    DependencyVulnerable {
        schema: DEPENDENCY_VULNERABLE_SCHEMA.to_owned(),
        workspace_id: workspace_id.to_owned(),
        generated_at: generated_at.to_owned(),
        status: "degraded".to_owned(),
        degraded: true,
        degraded_reasons: reasons,
        advisory_lookup_available: false,
        inventory_package_count: package_count,
        packages: Vec::new(),
        message: format!(
            "vulnerability advisory lookup unavailable; {package_count} inventoried package(s) \
             were not checked against advisories (status is unknown, not clean)"
        ),
        does_not_prove: vec![
            "An empty list with degraded status does not mean the workspace is free of known vulnerabilities."
                .to_owned(),
            "A vulnerability lookup would cover only manifest packages, not OS image packages or exploitability."
                .to_owned(),
        ],
    }
}

/// Build the combined dependency report from one inventory.
#[must_use]
pub fn report(tree: &Tree, workspace_id: &str, generated_at: &str) -> DependencyReport {
    let inventory = inventory(tree, workspace_id, generated_at);
    let outdated = outdated(&inventory, workspace_id, generated_at);
    let vulnerable = vulnerable(&inventory, workspace_id, generated_at);
    let mut degraded_reasons: Vec<String> = Vec::new();
    let push_unique = |target: &mut Vec<String>, reason: &str| {
        if !target.iter().any(|existing| existing == reason) {
            target.push(reason.to_owned());
        }
    };
    for reason in inventory
        .degraded_reasons
        .iter()
        .chain(outdated.degraded_reasons.iter())
        .chain(vulnerable.degraded_reasons.iter())
    {
        push_unique(&mut degraded_reasons, reason);
    }
    let degraded = inventory.degraded || outdated.degraded || vulnerable.degraded;
    let scanners = vec![
        ScannerStatus {
            name: "manifest_inventory".to_owned(),
            status: if inventory.degraded {
                "degraded".to_owned()
            } else {
                "completed".to_owned()
            },
            available: true,
            reason: inventory.degraded_reasons.first().cloned(),
        },
        ScannerStatus {
            name: "outdated_lookup".to_owned(),
            status: "unavailable".to_owned(),
            available: false,
            reason: Some(OUTDATED_UNAVAILABLE_REASON.to_owned()),
        },
        ScannerStatus {
            name: "vulnerability_lookup".to_owned(),
            status: "unavailable".to_owned(),
            available: false,
            reason: Some(VULNERABLE_UNAVAILABLE_REASON.to_owned()),
        },
    ];
    DependencyReport {
        schema: DEPENDENCY_REPORT_SCHEMA.to_owned(),
        workspace_id: workspace_id.to_owned(),
        generated_at: generated_at.to_owned(),
        status: if degraded { "degraded" } else { "complete" }.to_owned(),
        degraded,
        degraded_reasons,
        scanners,
        inventory,
        outdated,
        vulnerable,
        does_not_prove: vec![
            "The report describes manifest/lockfile inventory plus explicit scanner availability; it is not a CVE certification."
                .to_owned(),
            "Outdated and vulnerability lookups are unavailable in this environment; a degraded report must not be read as clean."
                .to_owned(),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::TreeFile;

    fn tree(files: &[(&str, &str)]) -> Tree {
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
    fn parses_cargo_lock_and_manifest_inventory() {
        let tree = tree(&[
            (
                "Cargo.lock",
                "[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\n\n[[package]]\nname = \"tokio\"\nversion = \"1.38.0\"\n",
            ),
            (
                "Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\nserde = \"1\"\n",
            ),
        ]);
        let inv = inventory(&tree, "ws-1", "2026-01-01T00:00:00Z");
        assert_eq!(inv.status, "complete");
        assert_eq!(inv.sources, vec!["Cargo.lock"]);
        assert_eq!(inv.package_count, 2);
        assert!(
            inv.packages
                .iter()
                .any(|p| p.name == "serde" && p.ecosystem == "cargo")
        );
        assert!(!inv.degraded);
    }

    #[test]
    fn parses_package_json_requirements_and_go_mod() {
        let tree = tree(&[
            (
                "web/package.json",
                r#"{"dependencies":{"svelte":"^5.0.0"},"devDependencies":{"vite":"^6.0.0"}}"#,
            ),
            ("api/requirements.txt", "requests==2.32.3\nflask>=3\n"),
            (
                "svc/go.mod",
                "module x\n\nrequire (\n  github.com/gin-gonic/gin v1.10.0\n)\n",
            ),
        ]);
        let inv = inventory(&tree, "ws-2", "2026-01-01T00:00:00Z");
        assert_eq!(inv.package_count, 5, "{:?}", inv.packages);
        for ecosystem in ["npm", "requirements", "go"] {
            assert!(
                inv.ecosystems.contains(&ecosystem.to_owned()),
                "{ecosystem}"
            );
        }
    }

    #[test]
    fn malformed_manifest_degrades_instead_of_faking_clean() {
        let tree = tree(&[("Cargo.lock", "not = [valid toml")]);
        let inv = inventory(&tree, "ws-3", "2026-01-01T00:00:00Z");
        assert!(inv.degraded);
        assert_eq!(inv.status, "degraded");
        assert_ne!(inv.degraded_reasons.len(), 0);
        assert_eq!(inv.package_count, 0);
    }

    #[test]
    fn empty_tree_reports_no_manifests() {
        let tree = tree(&[("README.md", "hello\n")]);
        let inv = inventory(&tree, "ws-4", "2026-01-01T00:00:00Z");
        assert_eq!(inv.package_count, 0);
        assert!(!inv.degraded);
        assert!(inv.notes.iter().any(|note| note.contains("no dependency")));
    }

    #[test]
    fn outdated_and_vulnerable_are_always_degraded_without_scanner() {
        let tree = tree(&[("package.json", r#"{"dependencies":{"left-pad":"1.3.0"}}"#)]);
        let inv = inventory(&tree, "ws-5", "2026-01-01T00:00:00Z");
        let out = outdated(&inv, "ws-5", "2026-01-01T00:00:00Z");
        assert!(out.degraded);
        assert!(!out.lookup_available);
        assert_eq!(out.packages.len(), 0);
        assert!(out.message.contains("not 'up to date'"));
        let vuln = vulnerable(&inv, "ws-5", "2026-01-01T00:00:00Z");
        assert!(vuln.degraded);
        assert!(!vuln.advisory_lookup_available);
        assert!(vuln.message.contains("unknown, not clean"));
    }

    #[test]
    fn combined_report_lists_scanners_and_degrades() {
        let tree = tree(&[("go.mod", "module x\nrequire example.com/a v1.0.0\n")]);
        let report = report(&tree, "ws-6", "2026-01-01T00:00:00Z");
        assert!(report.degraded);
        assert_eq!(report.status, "degraded");
        assert_eq!(report.scanners.len(), 3);
        let scanner = report
            .scanners
            .iter()
            .find(|scanner| scanner.name == "vulnerability_lookup")
            .expect("scanner");
        assert!(!scanner.available);
        assert!(
            report
                .degraded_reasons
                .iter()
                .any(|r| r.contains("advisory"))
        );
    }
}
