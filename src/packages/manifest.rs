//! Workspace manifest and lockfile parsing, status inventory and deterministic manifest edits.
//!
//! Supported ecosystems are Rust (`Cargo.toml`/`Cargo.lock`), Python (`pyproject.toml`,
//! `requirements*.txt`, `uv.lock`, `poetry.lock`) and JavaScript/TypeScript (`package.json` and
//! its common lockfiles). Every parser is bounded and deterministic; no registry or network data
//! is consulted. Manifest rewrites validate the resulting TOML/JSON before returning it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

use crate::workspace::Tree;

/// Most manifest/lock files one workspace scan inspects.
pub const MAX_MANIFEST_FILES: usize = 100;
/// Maximum directory depth of a manifest relative to the workspace root.
pub const MAX_MANIFEST_DEPTH: usize = 4;
/// Most dependencies returned in a status response.
pub const MAX_STATUS_PACKAGES: usize = 500;
/// Most lockfile entries parsed from one lockfile.
pub const MAX_LOCK_PACKAGES: usize = 2_000;
/// Largest manifest file read for parsing (matches the workspace text read cap).
pub const MAX_MANIFEST_BYTES: usize = 2 * 1024 * 1024;

type ManifestUpdateResult = Result<(Option<String>, Vec<String>, Vec<String>), String>;

const SKIP_DIRS: &[&str] = &[
    "target",
    "node_modules",
    ".venv",
    ".git",
    "dist",
    "__pycache__",
    ".worktrees",
];

/// Whether a workspace tree path is inside a directory the scanner ignores.
#[must_use]
pub fn path_skipped(path: &str) -> bool {
    path.split('/')
        .any(|component| SKIP_DIRS.contains(&component))
}

/// Whether the workspace tree carries a lockfile named `name` that [`scan_workspace`] would
/// consider: outside skipped directories and within the manifest depth cap.
#[must_use]
pub fn has_lockfile(tree: &Tree, name: &str) -> bool {
    tree.keys().any(|path| {
        path.rsplit('/').next() == Some(name)
            && !path_skipped(path)
            && path.matches('/').count() <= MAX_MANIFEST_DEPTH
    })
}

/// Whether the workspace tree carries a `yarn.lock` outside skipped directories.
#[must_use]
pub fn has_yarn_lock(tree: &Tree) -> bool {
    has_lockfile(tree, "yarn.lock")
}

/// A dependency ecosystem recognized by package operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Ecosystem {
    /// Rust (`Cargo.toml` / `Cargo.lock`).
    Rust,
    /// Python (`pyproject.toml`, requirements, `uv.lock`, `poetry.lock`).
    Python,
    /// JavaScript/TypeScript (`package.json` and lockfiles).
    #[serde(rename = "javascript", alias = "java_script")]
    JavaScript,
}

impl Ecosystem {
    /// Stable wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::Python => "python",
            Self::JavaScript => "javascript",
        }
    }
}

/// A package manager relevant to one manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PackageManager {
    /// Cargo (Rust).
    Cargo,
    /// uv (Python).
    Uv,
    /// pip-style requirements install through `uv pip`.
    Pip,
    /// Poetry (recognized; status/edit supported, install command unavailable).
    Poetry,
    /// npm (JavaScript).
    Npm,
    /// pnpm (JavaScript).
    Pnpm,
    /// Yarn (recognized; not on the runner command allowlist).
    Yarn,
    /// Bun (JavaScript).
    Bun,
}

impl PackageManager {
    /// Stable wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cargo => "cargo",
            Self::Uv => "uv",
            Self::Pip => "pip",
            Self::Poetry => "poetry",
            Self::Npm => "npm",
            Self::Pnpm => "pnpm",
            Self::Yarn => "yarn",
            Self::Bun => "bun",
        }
    }
}

/// One dependency entry parsed from a manifest or lockfile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PackageEntry {
    /// Dependency name.
    pub name: String,
    /// Constraint/specifier as written, when the file carries one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub constraint: Option<String>,
    /// Resolution kind: `locked`, `direct`, `dev`, `build`, `optional`, `group`, `peer`,
    /// `workspace` or `requirement`.
    pub kind: String,
    /// File the entry came from.
    pub manifest: String,
    /// Ecosystem.
    pub ecosystem: Ecosystem,
    /// Resolved version when the entry came from a lockfile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked_version: Option<String>,
}

/// One recognized manifest/lockfile in a workspace.
#[derive(Debug, Clone)]
pub struct ScannedFile {
    /// Relative path.
    pub path: String,
    /// Ecosystem.
    pub ecosystem: Ecosystem,
    /// Manager implied by the sibling manifest/lockfiles.
    pub manager: PackageManager,
    /// `manifest`, `requirements` or `lockfile`.
    pub file_kind: String,
    /// Sibling lockfile path, when present.
    pub lockfile: Option<String>,
    /// Parsed entries (bounded).
    pub entries: Vec<PackageEntry>,
    /// Parse or truncation notes.
    pub notes: Vec<String>,
    /// Whether parsing stopped at a cap.
    pub truncated: bool,
}

/// Result of scanning one workspace tree for manifests and lockfiles.
#[derive(Debug, Clone, Default)]
pub struct WorkspaceScan {
    /// Recognized files in path order.
    pub files: Vec<ScannedFile>,
    /// Degraded/unavailable reasons discovered during scanning.
    pub reasons: Vec<String>,
    /// Whether a scan cap was hit.
    pub truncated: bool,
    /// Every path inspected (recognized files plus scanned source hints).
    pub inspected: Vec<String>,
}

/// Normalize a Python/package name for comparison (`_` and case insensitive in Python).
#[must_use]
pub fn normalized_name(name: &str) -> String {
    name.trim().to_ascii_lowercase().replace(['_', '.'], "-")
}

struct RequirementParts {
    name: String,
    extras: String,
    constraint: Option<String>,
    marker: String,
}

fn parse_requirement_parts(text: &str) -> Option<RequirementParts> {
    let raw = text.trim();
    if raw.is_empty() || raw.starts_with('-') || raw.starts_with('#') {
        return None;
    }
    let (main, marker) = match raw.split_once(';') {
        Some((main, marker)) => (main.trim(), format!(";{}", marker.trim_end())),
        None => (raw, String::new()),
    };
    let main = main.split('#').next().unwrap_or(main).trim();
    if main.is_empty() {
        return None;
    }
    let end = main
        .char_indices()
        .find(|(_, ch)| matches!(ch, '[' | '<' | '>' | '=' | '!' | '~' | ' ' | '\t'))
        .map_or(main.len(), |(index, _)| index);
    let name = main[..end].trim();
    if name.is_empty() {
        return None;
    }
    let rest = main[end..].trim_start();
    let (extras, rest) = if let Some(after) = rest.strip_prefix('[') {
        if let Some((inside, after)) = after.split_once(']') {
            (format!("[{inside}]"), after.trim_start())
        } else {
            return None;
        }
    } else {
        (String::new(), rest)
    };
    let constraint = if rest.is_empty() {
        None
    } else {
        Some(rest.to_owned())
    };
    Some(RequirementParts {
        name: name.to_owned(),
        extras,
        constraint,
        marker,
    })
}

fn rebuild_requirement(parts: &RequirementParts, constraint: &str) -> String {
    format!(
        "{}{}{}{}",
        parts.name, parts.extras, constraint, parts.marker
    )
}

/// The normalized dependency name of one requirement entry when it is a registry requirement
/// (not a direct URL or path reference).
#[must_use]
pub fn requirement_registry_name(text: &str) -> Option<String> {
    let parts = parse_requirement_parts(text)?;
    if parts
        .constraint
        .as_deref()
        .is_some_and(|constraint| constraint.starts_with('@') || constraint.contains("://"))
    {
        return None;
    }
    Some(normalized_name(&parts.name))
}

fn parse_requirement_entry(
    text: &str,
    kind: &str,
    manifest: &str,
    ecosystem: Ecosystem,
) -> Option<PackageEntry> {
    let parts = parse_requirement_parts(text)?;
    Some(PackageEntry {
        name: parts.name,
        constraint: parts.constraint,
        kind: kind.to_owned(),
        manifest: manifest.to_owned(),
        ecosystem,
        locked_version: None,
    })
}

fn parse_cargo_manifest(path: &str, text: &str) -> Result<(Vec<PackageEntry>, bool), String> {
    let value: toml::Value =
        toml::from_str(text).map_err(|error| format!("{path} is not valid TOML: {error}"))?;
    let mut entries = Vec::new();
    for (table_name, kind) in [
        ("dependencies", "direct"),
        ("dev-dependencies", "dev"),
        ("build-dependencies", "build"),
    ] {
        if let Some(table) = value.get(table_name).and_then(toml::Value::as_table) {
            push_cargo_table(&mut entries, path, table, kind);
        }
    }
    if let Some(workspace) = value.get("workspace").and_then(toml::Value::as_table)
        && let Some(deps) = workspace
            .get("dependencies")
            .and_then(toml::Value::as_table)
    {
        push_cargo_table(&mut entries, path, deps, "workspace");
    }
    let truncated = entries.len() > MAX_LOCK_PACKAGES;
    entries.truncate(MAX_LOCK_PACKAGES);
    Ok((entries, truncated))
}

fn push_cargo_table(
    entries: &mut Vec<PackageEntry>,
    path: &str,
    table: &toml::map::Map<String, toml::Value>,
    kind: &str,
) {
    for (name, spec) in table {
        let constraint = match spec {
            toml::Value::String(version) => Some(version.clone()),
            other => other
                .get("version")
                .and_then(toml::Value::as_str)
                .map(str::to_owned),
        };
        entries.push(PackageEntry {
            name: name.clone(),
            constraint,
            kind: kind.to_owned(),
            manifest: path.to_owned(),
            ecosystem: Ecosystem::Rust,
            locked_version: None,
        });
    }
}

fn parse_cargo_lock(path: &str, text: &str) -> Result<(Vec<PackageEntry>, bool), String> {
    let value: toml::Value =
        toml::from_str(text).map_err(|error| format!("{path} is not valid TOML: {error}"))?;
    let packages: &[toml::Value] = value
        .get("package")
        .and_then(toml::Value::as_array)
        .map_or(&[], Vec::as_slice);
    let total = packages.len();
    let mut entries = Vec::with_capacity(total.min(MAX_LOCK_PACKAGES));
    for package in packages.iter().take(MAX_LOCK_PACKAGES) {
        let Some(name) = package.get("name").and_then(toml::Value::as_str) else {
            continue;
        };
        let version = package
            .get("version")
            .and_then(toml::Value::as_str)
            .map(str::to_owned);
        entries.push(PackageEntry {
            name: name.to_owned(),
            constraint: None,
            kind: "locked".to_owned(),
            manifest: path.to_owned(),
            ecosystem: Ecosystem::Rust,
            locked_version: version,
        });
    }
    Ok((entries, total > MAX_LOCK_PACKAGES))
}

fn parse_pyproject(path: &str, text: &str) -> Result<(Vec<PackageEntry>, bool), String> {
    let value: toml::Value =
        toml::from_str(text).map_err(|error| format!("{path} is not valid TOML: {error}"))?;
    let mut entries = Vec::new();
    if let Some(project) = value.get("project").and_then(toml::Value::as_table) {
        for (key, kind) in [
            ("dependencies", "direct"),
            ("optional-dependencies", "optional"),
        ] {
            match project.get(key) {
                Some(toml::Value::Array(items)) => {
                    for item in items {
                        if let Some(text) = item.as_str()
                            && let Some(entry) =
                                parse_requirement_entry(text, kind, path, Ecosystem::Python)
                        {
                            entries.push(entry);
                        }
                    }
                }
                Some(toml::Value::Table(groups)) if key == "optional-dependencies" => {
                    for items in groups.values().filter_map(toml::Value::as_array) {
                        for item in items {
                            if let Some(text) = item.as_str()
                                && let Some(entry) = parse_requirement_entry(
                                    text,
                                    "optional",
                                    path,
                                    Ecosystem::Python,
                                )
                            {
                                entries.push(entry);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    if let Some(groups) = value
        .get("dependency-groups")
        .and_then(toml::Value::as_table)
    {
        for items in groups.values().filter_map(toml::Value::as_array) {
            for item in items {
                if let Some(text) = item.as_str()
                    && let Some(entry) =
                        parse_requirement_entry(text, "group", path, Ecosystem::Python)
                {
                    entries.push(entry);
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
            if let Some(table) = poetry.get(table_key).and_then(toml::Value::as_table) {
                push_python_table(&mut entries, path, table, kind);
            }
        }
        if let Some(groups) = poetry.get("group").and_then(toml::Value::as_table) {
            for group in groups.values() {
                if let Some(table) = group.get("dependencies").and_then(toml::Value::as_table) {
                    push_python_table(&mut entries, path, table, "group");
                }
            }
        }
    }
    let truncated = entries.len() > MAX_LOCK_PACKAGES;
    entries.truncate(MAX_LOCK_PACKAGES);
    Ok((entries, truncated))
}

fn push_python_table(
    entries: &mut Vec<PackageEntry>,
    path: &str,
    table: &toml::map::Map<String, toml::Value>,
    kind: &str,
) {
    for (name, spec) in table {
        if name.eq_ignore_ascii_case("python") {
            continue;
        }
        let constraint = match spec {
            toml::Value::String(version) => Some(version.clone()),
            other => other
                .get("version")
                .and_then(toml::Value::as_str)
                .map(str::to_owned),
        };
        entries.push(PackageEntry {
            name: name.clone(),
            constraint,
            kind: kind.to_owned(),
            manifest: path.to_owned(),
            ecosystem: Ecosystem::Python,
            locked_version: None,
        });
    }
}

fn parse_requirements(path: &str, text: &str) -> (Vec<PackageEntry>, bool) {
    let mut entries = Vec::new();
    let mut lines = 0usize;
    for line in requirement_logical_lines(text) {
        let requirement = requirement_text(&line);
        if requirement.trim().is_empty() {
            continue;
        }
        lines += 1;
        if let Some(entry) =
            parse_requirement_entry(&requirement, "requirement", path, Ecosystem::Python)
        {
            entries.push(entry);
        }
        if entries.len() >= MAX_LOCK_PACKAGES {
            break;
        }
    }
    (entries, lines > MAX_LOCK_PACKAGES)
}

fn parse_uv_lock(path: &str, text: &str) -> Result<(Vec<PackageEntry>, bool), String> {
    let value: toml::Value =
        toml::from_str(text).map_err(|error| format!("{path} is not valid TOML: {error}"))?;
    let packages: &[toml::Value] = value
        .get("package")
        .and_then(toml::Value::as_array)
        .map_or(&[], Vec::as_slice);
    let total = packages.len();
    let mut entries = Vec::new();
    for package in packages.iter().take(MAX_LOCK_PACKAGES) {
        if package
            .get("source")
            .and_then(toml::Value::as_table)
            .is_some_and(|source| source.contains_key("editable") || source.contains_key("virtual"))
        {
            continue;
        }
        let Some(name) = package.get("name").and_then(toml::Value::as_str) else {
            continue;
        };
        entries.push(PackageEntry {
            name: name.to_owned(),
            constraint: None,
            kind: "locked".to_owned(),
            manifest: path.to_owned(),
            ecosystem: Ecosystem::Python,
            locked_version: package
                .get("version")
                .and_then(toml::Value::as_str)
                .map(str::to_owned),
        });
    }
    Ok((entries, total > MAX_LOCK_PACKAGES))
}

fn parse_package_json(path: &str, text: &str) -> Result<(Vec<PackageEntry>, bool), String> {
    let value: Value =
        serde_json::from_str(text).map_err(|error| format!("{path} is not valid JSON: {error}"))?;
    let mut entries = Vec::new();
    for (key, kind) in [
        ("dependencies", "direct"),
        ("devDependencies", "dev"),
        ("peerDependencies", "peer"),
        ("optionalDependencies", "optional"),
    ] {
        if let Some(map) = value.get(key).and_then(Value::as_object) {
            for (name, version) in map {
                entries.push(PackageEntry {
                    name: name.clone(),
                    constraint: version.as_str().map(str::to_owned),
                    kind: kind.to_owned(),
                    manifest: path.to_owned(),
                    ecosystem: Ecosystem::JavaScript,
                    locked_version: None,
                });
            }
        }
    }
    let truncated = entries.len() > MAX_LOCK_PACKAGES;
    entries.truncate(MAX_LOCK_PACKAGES);
    Ok((entries, truncated))
}

fn name_from_lock_path(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    let after = trimmed
        .rsplit_once("node_modules/")
        .map_or(trimmed, |(_, tail)| tail);
    after.to_owned()
}

fn parse_package_lock(path: &str, text: &str) -> Result<(Vec<PackageEntry>, bool), String> {
    let value: Value =
        serde_json::from_str(text).map_err(|error| format!("{path} is not valid JSON: {error}"))?;
    let mut entries = Vec::new();
    let mut total = 0usize;
    if let Some(packages) = value.get("packages").and_then(Value::as_object) {
        for (key, package) in packages {
            if key.is_empty() {
                continue;
            }
            total += 1;
            if entries.len() >= MAX_LOCK_PACKAGES {
                continue;
            }
            let name = package
                .get("name")
                .and_then(Value::as_str)
                .map_or_else(|| name_from_lock_path(key), str::to_owned);
            entries.push(PackageEntry {
                name,
                constraint: None,
                kind: "locked".to_owned(),
                manifest: path.to_owned(),
                ecosystem: Ecosystem::JavaScript,
                locked_version: package
                    .get("version")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            });
        }
    } else if let Some(dependencies) = value.get("dependencies").and_then(Value::as_object) {
        for (name, package) in dependencies {
            total += 1;
            if entries.len() >= MAX_LOCK_PACKAGES {
                continue;
            }
            entries.push(PackageEntry {
                name: name.clone(),
                constraint: None,
                kind: "locked".to_owned(),
                manifest: path.to_owned(),
                ecosystem: Ecosystem::JavaScript,
                locked_version: package
                    .get("version")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            });
        }
    }
    Ok((entries, total > MAX_LOCK_PACKAGES))
}

fn parse_poetry_lock(path: &str, text: &str) -> Result<(Vec<PackageEntry>, bool), String> {
    parse_uv_lock(path, text)
}

fn sibling(path: &str, name: &str) -> String {
    match path.rsplit_once('/') {
        Some((dir, _)) => format!("{dir}/{name}"),
        None => name.to_owned(),
    }
}

fn has_file(tree: &Tree, path: &str) -> bool {
    tree.contains_key(path)
}

fn python_manager(tree: &Tree, path: &str) -> PackageManager {
    if has_file(tree, &sibling(path, "uv.lock")) {
        return PackageManager::Uv;
    }
    if has_file(tree, &sibling(path, "poetry.lock")) {
        return PackageManager::Poetry;
    }
    if path.ends_with("pyproject.toml") {
        PackageManager::Uv
    } else {
        PackageManager::Pip
    }
}

fn js_manager(tree: &Tree, path: &str) -> PackageManager {
    if has_file(tree, &sibling(path, "pnpm-lock.yaml")) {
        PackageManager::Pnpm
    } else if has_file(tree, &sibling(path, "yarn.lock")) {
        PackageManager::Yarn
    } else if has_file(tree, &sibling(path, "bun.lock"))
        || has_file(tree, &sibling(path, "bun.lockb"))
    {
        PackageManager::Bun
    } else {
        PackageManager::Npm
    }
}

fn js_lockfile_for(tree: &Tree, path: &str) -> Option<String> {
    [
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lock",
        "bun.lockb",
    ]
    .into_iter()
    .map(|name| sibling(path, name))
    .find(|candidate| has_file(tree, candidate))
}

fn classify_path(path: &str) -> Option<(&'static str, &'static str)> {
    let file = path.rsplit('/').next().unwrap_or(path);
    Some(match file {
        "Cargo.toml" => ("manifest", "rust"),
        "Cargo.lock" => ("lockfile", "rust"),
        "pyproject.toml" => ("manifest", "python"),
        "uv.lock" | "poetry.lock" => ("lockfile", "python"),
        "package.json" => ("manifest", "javascript"),
        "package-lock.json" | "pnpm-lock.yaml" | "yarn.lock" | "bun.lock" | "bun.lockb" => {
            ("lockfile", "javascript")
        }
        _ if file.starts_with("requirements")
            && std::path::Path::new(file)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("txt")) =>
        {
            ("requirements", "python")
        }
        _ => return None,
    })
}

/// Whether [`scan_workspace`] may read the file at `path`.
#[must_use]
pub fn may_read_manifest(path: &str) -> bool {
    !path_skipped(path)
        && path.matches('/').count() <= MAX_MANIFEST_DEPTH
        && classify_path(path).is_some()
}

fn unsupported_marker(path: &str) -> Option<&'static str> {
    let file = path.rsplit('/').next().unwrap_or(path);
    match file {
        "go.mod" => Some("go"),
        "pom.xml" | "build.gradle" | "build.gradle.kts" => Some("java"),
        "packages.lock.json" | "packages.config" => Some("csharp"),
        "Pipfile" | "Pipfile.lock" => Some("pipenv"),
        "environment.yml" | "environment.yaml" => Some("conda"),
        "Gemfile" | "Gemfile.lock" => Some("ruby"),
        "composer.json" | "composer.lock" => Some("php"),
        _ => None,
    }
}

/// Scan a workspace tree for manifests and lockfiles, parsing them deterministically.
#[must_use]
pub fn scan_workspace(tree: &Tree) -> WorkspaceScan {
    let mut scan = WorkspaceScan::default();
    let mut candidates: Vec<&str> = tree.keys().map(String::as_str).collect();
    candidates.sort_unstable();
    let mut recognized = 0usize;
    for path in candidates {
        if path_skipped(path) {
            continue;
        }
        let depth = path.matches('/').count();
        if depth > MAX_MANIFEST_DEPTH {
            continue;
        }
        if let Some(ecosystem) = unsupported_marker(path) {
            scan.reasons.push(format!(
                "{path}: ecosystem {ecosystem} is not supported by package operations"
            ));
            continue;
        }
        let Some((kind, eco)) = classify_path(path) else {
            continue;
        };
        if recognized >= MAX_MANIFEST_FILES {
            scan.truncated = true;
            scan.reasons.push(format!(
                "more than {MAX_MANIFEST_FILES} manifest/lock files; scan stopped"
            ));
            break;
        }
        recognized += 1;
        scan.inspected.push(path.to_owned());
        let Some(file) = tree.get(path) else {
            continue;
        };
        if file.data.len() > MAX_MANIFEST_BYTES {
            scan.reasons.push(format!(
                "{path}: file is over the {MAX_MANIFEST_BYTES}-byte parse cap"
            ));
            continue;
        }
        let Ok(text) = std::str::from_utf8(&file.data) else {
            scan.reasons
                .push(format!("{path}: file is not valid UTF-8 text"));
            continue;
        };
        let ecosystem = match eco {
            "rust" => Ecosystem::Rust,
            "python" => Ecosystem::Python,
            _ => Ecosystem::JavaScript,
        };
        let parsed = match (ecosystem, kind, path.rsplit('/').next().unwrap_or(path)) {
            (Ecosystem::Rust, "manifest", _) => parse_cargo_manifest(path, text),
            (Ecosystem::Rust, _, _) => parse_cargo_lock(path, text),
            (Ecosystem::Python, "manifest", "pyproject.toml") => parse_pyproject(path, text),
            (Ecosystem::Python, "requirements", _) => Ok(parse_requirements(path, text)),
            (Ecosystem::Python, _, "poetry.lock") => parse_poetry_lock(path, text),
            (Ecosystem::Python, _, _) => parse_uv_lock(path, text),
            (Ecosystem::JavaScript, "manifest", _) => parse_package_json(path, text),
            (Ecosystem::JavaScript, _, _) => parse_package_lock(path, text),
        };
        match parsed {
            Ok((entries, truncated)) => {
                let manager = match ecosystem {
                    Ecosystem::Rust => PackageManager::Cargo,
                    Ecosystem::Python => python_manager(tree, path),
                    Ecosystem::JavaScript => js_manager(tree, path),
                };
                let lockfile = match ecosystem {
                    Ecosystem::Rust => has_file(tree, &sibling(path, "Cargo.lock"))
                        .then(|| sibling(path, "Cargo.lock")),
                    Ecosystem::Python => ["uv.lock", "poetry.lock"]
                        .into_iter()
                        .map(|name| sibling(path, name))
                        .find(|candidate| has_file(tree, candidate)),
                    Ecosystem::JavaScript => js_lockfile_for(tree, path),
                };
                if truncated {
                    scan.truncated = true;
                    scan.reasons.push(format!(
                        "{path}: dependency list truncated at {MAX_LOCK_PACKAGES} entries"
                    ));
                }
                scan.files.push(ScannedFile {
                    path: path.to_owned(),
                    ecosystem,
                    manager,
                    file_kind: kind.to_owned(),
                    lockfile,
                    entries,
                    notes: Vec::new(),
                    truncated,
                });
            }
            Err(reason) => scan.reasons.push(reason),
        }
    }
    scan
}

/// The normalized names of the registry requirements in a `requirements*.txt`, also when a
/// requirement spans backslash-continued lines.
#[must_use]
pub fn requirements_registry_names(content: &str) -> BTreeSet<String> {
    requirement_logical_lines(content)
        .iter()
        .filter_map(|line| requirement_registry_name(&requirement_text(line)))
        .collect()
}

/// Whether `name` is a structurally valid package name for manifest edits.
#[must_use]
pub fn valid_package_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && (bytes[0].is_ascii_alphanumeric() || bytes[0] == b'@')
        && bytes.iter().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'.' | b'_' | b'@' | b'/' | b'+' | b':' | b'-')
        })
        && !name.contains("..")
}

/// Whether a constraint/version string is safe to place in a manifest edit. A word that starts
/// with `-` is refused: in a requirements file it is an option such as `--index-url`. A lone `-`
/// is an npm range.
#[must_use]
pub fn valid_constraint(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 128
        && !trimmed
            .split_whitespace()
            .any(|word| word.len() > 1 && word.starts_with('-'))
        && !trimmed
            .chars()
            .any(|ch| ch.is_control() || matches!(ch, '`' | '$' | '\\' | '"' | '\'' | '\n' | '\r'))
}

fn validate_cargo_constraint(value: &str) -> Result<(), String> {
    if !valid_constraint(value) {
        return Err("constraint carries forbidden characters or is empty".to_owned());
    }
    if value.contains('"') || value.contains('\\') {
        return Err("constraint must not contain quotes or backslashes".to_owned());
    }
    Ok(())
}

fn replace_quoted_version(value: &str, new_constraint: &str) -> Option<String> {
    let quote = value.chars().next().filter(|ch| matches!(ch, '"' | '\''))?;
    let end = 1 + value[1..].find(quote)?;
    Some(format!("{quote}{new_constraint}{}", &value[end..]))
}

fn cargo_dependency_section(header: &str) -> bool {
    let header = header.trim().trim_start_matches('[').trim_end_matches(']');
    header == "dependencies"
        || header == "dev-dependencies"
        || header == "build-dependencies"
        || header == "workspace.dependencies"
        || header.ends_with(".dependencies")
        || header.ends_with(".dev-dependencies")
        || header.ends_with(".build-dependencies")
}

/// The dependency name of a `[dependencies.<name>]`, `[workspace.dependencies.<name>]` or
/// `[target.<cfg>.dependencies.<name>]` subtable header.
fn cargo_dependency_subtable(header: &str) -> Option<&str> {
    let direct = [
        "dependencies.",
        "dev-dependencies.",
        "build-dependencies.",
        "workspace.dependencies.",
    ]
    .into_iter()
    .find_map(|prefix| header.strip_prefix(prefix));
    if let Some(rest) = direct {
        return Some(rest);
    }
    if !header.starts_with("target.") {
        return None;
    }
    [
        ".dependencies.",
        ".dev-dependencies.",
        ".build-dependencies.",
    ]
    .into_iter()
    .find_map(|marker| {
        header
            .find(marker)
            .map(|index| &header[index + marker.len()..])
    })
}

/// Every dependency table of a `Cargo.toml`: the package's own, each `[target.<cfg>]`'s and
/// `[workspace.dependencies]`.
fn cargo_dependency_tables(value: &toml::Value) -> Vec<&toml::map::Map<String, toml::Value>> {
    let mut owners = vec![value];
    if let Some(targets) = value.get("target").and_then(toml::Value::as_table) {
        owners.extend(targets.values());
    }
    let mut tables: Vec<&toml::map::Map<String, toml::Value>> = Vec::new();
    for owner in owners {
        for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
            tables.extend(owner.get(section).and_then(toml::Value::as_table));
        }
    }
    tables.extend(
        value
            .get("workspace")
            .and_then(|workspace| workspace.get("dependencies"))
            .and_then(toml::Value::as_table),
    );
    tables
}

/// The version constraint a Cargo dependency declares, if any.
fn cargo_declared_version(spec: &toml::Value) -> Option<&str> {
    spec.as_str()
        .or_else(|| spec.get("version").and_then(toml::Value::as_str))
}

/// Update constraints for existing packages in a Cargo.toml, preserving the file layout.
///
/// # Errors
///
/// A parse/edit failure that would otherwise produce invalid TOML, or a declared constraint this
/// line-oriented rewrite could not change: a dependency is never reported as updated when it was not.
pub fn cargo_update_constraints(
    path: &str,
    content: &str,
    updates: &[(String, String)],
) -> ManifestUpdateResult {
    let value: toml::Value =
        toml::from_str(content).map_err(|error| format!("{path} is not valid TOML: {error}"))?;
    let existing: BTreeSet<&str> = cargo_dependency_tables(&value)
        .into_iter()
        .flat_map(|table| table.keys().map(String::as_str))
        .collect();
    let mut matched = Vec::new();
    let mut missing = Vec::new();
    let mut targets: BTreeMap<String, String> = BTreeMap::new();
    for (name, constraint) in updates {
        validate_cargo_constraint(constraint)?;
        if existing.contains(name.as_str()) {
            matched.push(name.clone());
            targets.insert(name.clone(), constraint.clone());
        } else {
            missing.push(name.clone());
        }
    }
    if targets.is_empty() {
        return Ok((None, matched, missing));
    }
    let mut section = String::new();
    let mut subtable: Option<String> = None;
    let mut lines: Vec<String> = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        // A table header may carry a trailing comment.
        let heading = trimmed.split('#').next().unwrap_or(trimmed).trim_end();
        let replacement = if heading.starts_with('[') && heading.ends_with(']') {
            let header = heading.trim_start_matches('[').trim_end_matches(']');
            subtable = cargo_dependency_subtable(header)
                .map(|rest| rest.trim_matches(['"', '\'']))
                .filter(|rest| targets.contains_key(*rest))
                .map(str::to_owned);
            header.clone_into(&mut section);
            None
        } else if cargo_dependency_section(&section) {
            let target = line_dependency_target(line, &targets);
            target
                .map(|(name, new_constraint)| replace_dependency_line(line, &name, &new_constraint))
        } else if let Some(name) = &subtable
            && trimmed.starts_with("version")
        {
            targets
                .get(name)
                .map(|new_constraint| replace_dependency_line(line, "version", new_constraint))
        } else {
            None
        };
        match replacement {
            Some(rendered) => lines.push(rendered),
            None => lines.push(line.to_owned()),
        }
    }
    let mut out = lines.join("\n");
    if content.ends_with('\n') {
        out.push('\n');
    }
    let rewritten: toml::Value = toml::from_str(&out)
        .map_err(|error| format!("{path}: rewritten manifest is not valid TOML: {error}"))?;
    for table in cargo_dependency_tables(&rewritten) {
        for (name, constraint) in &targets {
            let declared = table.get(name).and_then(cargo_declared_version);
            if declared.is_some_and(|version| version != constraint) {
                return Err(format!(
                    "{path}: the version constraint of `{name}` is written in a form this edit \
                     cannot rewrite; no manifest was changed"
                ));
            }
        }
    }
    Ok((Some(out), matched, missing))
}

fn line_dependency_target(
    line: &str,
    targets: &BTreeMap<String, String>,
) -> Option<(String, String)> {
    let trimmed = line.trim_start();
    if trimmed.starts_with('#') {
        return None;
    }
    let (key, _) = trimmed.split_once('=')?;
    let key = key.trim();
    // `name.version = "1"` is the dotted spelling of `name = { version = "1" }`.
    let key = key.strip_suffix(".version").unwrap_or(key);
    let key = key.trim_matches('"').trim_matches('\'');
    let new_constraint = targets.get(key)?;
    Some((key.to_owned(), new_constraint.clone()))
}

fn replace_dependency_line(line: &str, key: &str, new_constraint: &str) -> String {
    let Some((_leading, rest)) = line.split_once('=') else {
        return line.to_owned();
    };
    let value = rest.trim_start();
    let leading_spaces = &rest[..rest.len() - value.len()];
    let key_part = line.split_once('=').map_or("", |(left, _)| left);
    let updated = if value.starts_with('"') || value.starts_with('\'') {
        replace_quoted_version(value, new_constraint).unwrap_or_else(|| value.to_owned())
    } else if value.starts_with('{') {
        replace_inline_table_version(value, new_constraint).unwrap_or_else(|| value.to_owned())
    } else if key == "version" {
        replace_quoted_version(value, new_constraint).unwrap_or_else(|| value.to_owned())
    } else {
        value.to_owned()
    };
    format!("{key_part}={leading_spaces}{updated}")
}

fn replace_inline_table_version(value: &str, new_constraint: &str) -> Option<String> {
    let idx = value.find("version")?;
    let after_key = &value[idx + "version".len()..];
    let eq_idx = after_key.find('=')?;
    let after_eq = &after_key[eq_idx + 1..];
    let trimmed = after_eq.trim_start();
    let quote_start = trimmed.find(['"', '\''])?;
    let quote = trimmed.as_bytes()[quote_start];
    let content_start = quote_start + 1;
    let content_end = content_start + trimmed[content_start..].find(char::from(quote))?;
    let mut out = String::with_capacity(value.len());
    let value_prefix_end =
        idx + "version".len() + eq_idx + 1 + (after_eq.len() - trimmed.len()) + quote_start + 1;
    out.push_str(&value[..value_prefix_end]);
    out.push_str(new_constraint);
    out.push_str(&value[value_prefix_end + (content_end - content_start)..]);
    Some(out)
}

/// Update constraints for existing packages in a `pyproject.toml` (PEP 621 arrays and Poetry
/// dependency tables).
///
/// # Errors
///
/// A parse/edit failure that would produce invalid TOML.
pub fn pyproject_update_constraints(
    path: &str,
    content: &str,
    updates: &[(String, String)],
) -> ManifestUpdateResult {
    toml::from_str::<toml::Value>(content)
        .map_err(|error| format!("{path} is not valid TOML: {error}"))?;
    for (_, constraint) in updates {
        if !valid_constraint(constraint) {
            return Err(format!("invalid constraint {constraint:?}"));
        }
    }
    let targets: BTreeMap<String, String> = updates
        .iter()
        .map(|(name, constraint)| (normalized_name(name), constraint.clone()))
        .collect();
    let mut matched: BTreeMap<String, String> = BTreeMap::new();

    let blocks = pyproject_arrays(content)?;
    let mut replacements = Vec::new();
    for block in &blocks {
        let mut items = block.items.clone();
        let mut changed = false;
        for item in &mut items {
            let Some(parts) = parse_requirement_parts(item) else {
                continue;
            };
            let norm = normalized_name(&parts.name);
            if let Some(constraint) = targets.get(&norm) {
                *item = rebuild_requirement(&parts, constraint);
                matched.insert(norm, constraint.clone());
                changed = true;
            }
        }
        if changed {
            replacements.push((
                block.bracket_start,
                block.bracket_end + 1,
                render_array(&items, block.multiline, &block.indent),
            ));
        }
    }
    let mut out = apply_replacements(content, replacements);

    let mut section = String::new();
    let mut lines: Vec<String> = Vec::new();
    for line in out.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            trimmed.clone_into(&mut section);
            lines.push(line.to_owned());
            continue;
        }
        let is_poetry_dep = section == "[tool.poetry.dependencies]"
            || section == "[tool.poetry.dev-dependencies]"
            || (section.starts_with("[tool.poetry.group.") && section.ends_with(".dependencies]"));
        if is_poetry_dep
            && let Some((key, new_constraint)) = line_dependency_target_normalized(line, &targets)
        {
            matched.insert(normalized_name(&key), new_constraint.clone());
            lines.push(replace_dependency_line(line, &key, &new_constraint));
            continue;
        }
        lines.push(line.to_owned());
    }
    out = lines.join("\n");
    if content.ends_with('\n') {
        out.push('\n');
    }
    let matched_names: Vec<String> = updates
        .iter()
        .filter(|(name, _)| matched.contains_key(&normalized_name(name)))
        .map(|(name, _)| name.clone())
        .collect();
    let missing: Vec<String> = updates
        .iter()
        .filter(|(name, _)| !matched.contains_key(&normalized_name(name)))
        .map(|(name, _)| name.clone())
        .collect();
    if matched_names.is_empty() {
        return Ok((None, matched_names, missing));
    }
    toml::from_str::<toml::Value>(&out)
        .map_err(|error| format!("{path}: rewritten manifest is not valid TOML: {error}"))?;
    Ok((Some(out), matched_names, missing))
}

/// The logical lines of a requirements file: a physical line ending in a backslash continues on
/// the next one, and a comment line ends the continuation (pip's rules). Each logical line keeps
/// its original text, line breaks included.
fn requirement_logical_lines(content: &str) -> Vec<String> {
    let mut logical = Vec::new();
    let mut open: Option<String> = None;
    for raw in content.lines() {
        let line = match open.take() {
            Some(head) => format!("{head}\n{raw}"),
            None => raw.to_owned(),
        };
        if raw.ends_with('\\') && !raw.trim_start().starts_with('#') {
            open = Some(line);
        } else {
            logical.push(line);
        }
    }
    logical.extend(open);
    logical
}

/// Where the per-requirement options (`--hash`, `--config-settings`, ...) of a requirement start:
/// the first `-` after whitespace, or the end of `code`.
fn requirement_options_start(code: &str) -> usize {
    let mut after_space = false;
    for (index, ch) in code.char_indices() {
        if ch == '-' && after_space {
            return index;
        }
        after_space = ch.is_whitespace();
    }
    code.len()
}

/// The requirement at the start of a logical line, without its options, comment and trailing
/// continuation. Empty for a comment line.
fn requirement_head(raw: &str) -> &str {
    let code = &raw[..raw.find('#').unwrap_or(raw.len())];
    code[..requirement_options_start(code)]
        .trim_end_matches(|ch: char| ch.is_whitespace() || ch == '\\')
}

/// [`requirement_head`] as one line: continuations inside the requirement are joined.
fn requirement_text(raw: &str) -> String {
    let text = requirement_head(raw).replace("\\\n", "");
    if text.trim_start().starts_with('-') {
        // A file-level option (`-r other.txt`) is not a requirement.
        return String::new();
    }
    text
}

/// Whether a logical line pins its requirement with `--hash`.
fn requirement_is_hash_pinned(raw: &str) -> bool {
    let options = &raw[requirement_head(raw).len()..];
    options
        .split('#')
        .next()
        .is_some_and(|options| options.contains("--hash"))
}

/// Refuse to put `name` into a requirements file that pins hashes. One hash makes pip require a
/// hash for every requirement, and none can be generated here.
///
/// # Errors
///
/// `content` is a requirements file with `--require-hashes` or a `--hash` pin.
pub fn refuse_unhashed_requirement(
    ecosystem: Ecosystem,
    path: &str,
    content: &str,
    name: &str,
) -> Result<(), String> {
    let hashed = ecosystem == Ecosystem::Python
        && !path.ends_with("pyproject.toml")
        && requirement_logical_lines(content).iter().any(|line| {
            line.trim_start().starts_with("--require-hashes") || requirement_is_hash_pinned(line)
        });
    if hashed {
        return Err(format!(
            "{path} pins requirements with --hash: `{name}` would need a hash too and none can be \
             generated here, so no manifest was rewritten; regenerate {path} with its own tool"
        ));
    }
    Ok(())
}

enum RequirementRewrite {
    /// Not a registry requirement for a target package.
    Keep,
    /// A target package pinned with `--hash`; a new version needs hashes nobody has here.
    HashPinned(String),
    /// The rewritten logical line for this normalized name.
    Updated { name: String, line: String },
}

fn rewrite_requirement(raw: &str, targets: &BTreeMap<String, String>) -> RequirementRewrite {
    let head = requirement_head(raw);
    if head.contains("://") || head.contains('@') {
        // A direct-URL requirement (`name @ url`) is not a registry constraint to rewrite.
        return RequirementRewrite::Keep;
    }
    let Some(parts) = parse_requirement_parts(&requirement_text(raw)) else {
        return RequirementRewrite::Keep;
    };
    let name = normalized_name(&parts.name);
    let Some(constraint) = targets.get(&name) else {
        return RequirementRewrite::Keep;
    };
    if requirement_is_hash_pinned(raw) {
        return RequirementRewrite::HashPinned(name);
    }
    // Whitespace, continuations, options and the comment after the requirement stay as written.
    let rest = &raw[head.len()..];
    let leading = &raw[..raw.len() - raw.trim_start().len()];
    let line = format!("{leading}{}{rest}", rebuild_requirement(&parts, constraint));
    RequirementRewrite::Updated { name, line }
}

/// Update constraints for existing packages in a `requirements*.txt` file.
///
/// Each requirement keeps its name, extras, environment marker, per-requirement options and
/// trailing comment, also when it spans backslash-continued lines; options (`-r`, `-e`,
/// `--index-url`, ...), comments, blank lines and direct-URL requirements (`name @ url`) are left
/// untouched.
///
/// # Errors
///
/// An invalid replacement constraint, or a requirement to update that is pinned with `--hash`:
/// the old hashes cannot match a new version and this function has no source for new ones.
pub fn requirements_update_constraints(
    path: &str,
    content: &str,
    updates: &[(String, String)],
) -> ManifestUpdateResult {
    for (_, constraint) in updates {
        if !valid_constraint(constraint) {
            return Err(format!("invalid constraint {constraint:?}"));
        }
    }
    let targets: BTreeMap<String, String> = updates
        .iter()
        .map(|(name, constraint)| (normalized_name(name), constraint.clone()))
        .collect();
    let mut matched: BTreeSet<String> = BTreeSet::new();
    let mut hash_pinned: BTreeSet<String> = BTreeSet::new();
    let mut lines: Vec<String> = Vec::new();
    for raw in requirement_logical_lines(content) {
        match rewrite_requirement(&raw, &targets) {
            RequirementRewrite::Keep => lines.push(raw),
            RequirementRewrite::HashPinned(name) => {
                hash_pinned.insert(name);
            }
            RequirementRewrite::Updated { name, line } => {
                matched.insert(name);
                lines.push(line);
            }
        }
    }
    if !hash_pinned.is_empty() {
        const SHOWN: usize = 5;
        let mut names = hash_pinned
            .iter()
            .take(SHOWN)
            .map(|name| format!("`{name}`"))
            .collect::<Vec<_>>()
            .join(", ");
        if hash_pinned.len() > SHOWN {
            let _ = write!(names, " and {} more", hash_pinned.len() - SHOWN);
        }
        return Err(format!(
            "{path} pins {names} with --hash: the old hashes cannot match a new version and new \
             ones cannot be generated here, so no manifest was rewritten; select only packages \
             that are not hash-pinned, or regenerate {path} with its own tool"
        ));
    }
    let (matched_names, missing): (Vec<String>, Vec<String>) = updates
        .iter()
        .map(|(name, _)| name.clone())
        .partition(|name| matched.contains(&normalized_name(name)));
    if matched_names.is_empty() {
        return Ok((None, matched_names, missing));
    }
    let mut out = lines.join("\n");
    if content.ends_with('\n') {
        out.push('\n');
    }
    Ok((Some(out), matched_names, missing))
}

fn line_dependency_target_normalized(
    line: &str,
    targets: &BTreeMap<String, String>,
) -> Option<(String, String)> {
    let trimmed = line.trim_start();
    if trimmed.starts_with('#') {
        return None;
    }
    let (key, _) = trimmed.split_once('=')?;
    let key = key.trim().trim_matches('"').trim_matches('\'');
    targets
        .get(&normalized_name(key))
        .map(|constraint| (key.to_owned(), constraint.clone()))
}

struct PyArrayBlock {
    section: String,
    key: String,
    bracket_start: usize,
    bracket_end: usize,
    items: Vec<String>,
    multiline: bool,
    indent: String,
}

fn scan_bracket_end(content: &str, start: usize) -> Option<usize> {
    let bytes = content.as_bytes();
    let mut index = start;
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    while index < bytes.len() {
        let byte = bytes[index];
        if let Some(open) = quote {
            if byte == b'\\' {
                index += 2;
                continue;
            }
            if byte == open {
                quote = None;
            }
            index += 1;
            continue;
        }
        match byte {
            b'"' | b'\'' => quote = Some(byte),
            b'#' => {
                while index < bytes.len() && bytes[index] != b'\n' {
                    index += 1;
                }
                continue;
            }
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(index);
                }
            }
            _ => {}
        }
        index += 1;
    }
    None
}

fn pyproject_arrays(content: &str) -> Result<Vec<PyArrayBlock>, String> {
    let mut blocks = Vec::new();
    let mut section = String::new();
    let mut offset = 0usize;
    while offset < content.len() {
        let line_end = content[offset..]
            .find('\n')
            .map_or(content.len(), |relative| offset + relative);
        let line = &content[offset..line_end];
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            trimmed.clone_into(&mut section);
            offset = if line_end < content.len() {
                line_end + 1
            } else {
                content.len()
            };
            continue;
        }
        let array_section = section == "[project]"
            || section == "[project.optional-dependencies]"
            || section == "[dependency-groups]";
        if array_section && let Some(eq) = line.find('=') {
            let key = line[..eq].trim();
            let allowed = section != "[project]" || key == "dependencies";
            if allowed && !key.is_empty() && !key.chars().any(char::is_whitespace) {
                let rest = &line[eq + 1..];
                if let Some(relative) = rest.find('[')
                    && rest[..relative].trim().is_empty()
                {
                    let bracket_start = offset + eq + 1 + relative;
                    let Some(bracket_end) = scan_bracket_end(content, bracket_start) else {
                        return Err(format!(
                            "section {section} key {key}: unterminated array literal"
                        ));
                    };
                    let inner = &content[bracket_start + 1..bracket_end];
                    let mini = format!("value = [{inner}]");
                    let parsed: toml::Value = toml::from_str(&mini)
                        .map_err(|error| format!("section {section} key {key}: {error}"))?;
                    let items = parsed
                        .get("value")
                        .and_then(toml::Value::as_array)
                        .map_or_default(|items| {
                            items
                                .iter()
                                .filter_map(toml::Value::as_str)
                                .map(str::to_owned)
                                .collect()
                        });
                    let multiline = inner.contains('\n');
                    let indent = line[..line.len() - line.trim_start().len()].to_owned();
                    blocks.push(PyArrayBlock {
                        section: section.clone(),
                        key: key.to_owned(),
                        bracket_start,
                        bracket_end,
                        items,
                        multiline,
                        indent,
                    });
                    let after = content[bracket_end..]
                        .find('\n')
                        .map_or(content.len(), |relative| bracket_end + relative + 1);
                    offset = after;
                    continue;
                }
            }
        }
        offset = if line_end < content.len() {
            line_end + 1
        } else {
            content.len()
        };
    }
    Ok(blocks)
}

fn render_array(items: &[String], multiline: bool, indent: &str) -> String {
    if multiline {
        let mut out = String::from("[\n");
        for item in items {
            out.push_str(indent);
            out.push_str("    ");
            out.push_str(&toml::Value::String(item.clone()).to_string());
            out.push_str(",\n");
        }
        out.push_str(indent);
        out.push(']');
        out
    } else {
        let quoted: Vec<String> = items
            .iter()
            .map(|item| toml::Value::String(item.clone()).to_string())
            .collect();
        format!("[{}]", quoted.join(", "))
    }
}

fn apply_replacements(content: &str, mut replacements: Vec<(usize, usize, String)>) -> String {
    replacements.sort_by_key(|left| std::cmp::Reverse(left.0));
    let mut out = content.to_owned();
    for (start, end, replacement) in replacements {
        out.replace_range(start..end, &replacement);
    }
    out
}

/// Update existing constraints in a `package.json`.
///
/// # Errors
///
/// Invalid JSON input or a serialization failure.
pub fn package_json_update_constraints(
    path: &str,
    content: &str,
    updates: &[(String, String)],
) -> ManifestUpdateResult {
    let mut value: Value = serde_json::from_str(content)
        .map_err(|error| format!("{path} is not valid JSON: {error}"))?;
    let Some(root) = value.as_object_mut() else {
        return Err(format!("{path}: package.json root is not an object"));
    };
    let mut matched = Vec::new();
    let mut missing = Vec::new();
    for (name, constraint) in updates {
        if !valid_constraint(constraint) {
            return Err(format!("constraint for {name:?} is not valid"));
        }
        let mut found = false;
        for section in [
            "dependencies",
            "devDependencies",
            "peerDependencies",
            "optionalDependencies",
        ] {
            if let Some(map) = root.get_mut(section).and_then(Value::as_object_mut)
                && map.contains_key(name)
            {
                map.insert(name.clone(), Value::String(constraint.clone()));
                found = true;
            }
        }
        if found {
            matched.push(name.clone());
        } else {
            missing.push(name.clone());
        }
    }
    if matched.is_empty() {
        return Ok((None, matched, missing));
    }
    let mut text = serde_json::to_string_pretty(&value)
        .map_err(|error| format!("serialize package.json: {error}"))?;
    text.push('\n');
    Ok((Some(text), matched, missing))
}

/// Dispatch constraint updates to the manifest parser matching `ecosystem`.
///
/// # Errors
///
/// A parse/validation error from the ecosystem-specific rewriter.
pub fn update_manifest_constraints(
    ecosystem: Ecosystem,
    path: &str,
    content: &str,
    updates: &[(String, String)],
) -> ManifestUpdateResult {
    match ecosystem {
        Ecosystem::Rust => cargo_update_constraints(path, content, updates),
        Ecosystem::Python => pyproject_update_constraints(path, content, updates),
        Ecosystem::JavaScript => package_json_update_constraints(path, content, updates),
    }
}

/// Add one dependency to a manifest, validating the result before returning.
///
/// # Errors
///
/// A malformed name/constraint, an already-present dependency, or a rewriter failure.
pub fn add_manifest_dependency(
    ecosystem: Ecosystem,
    path: &str,
    content: &str,
    name: &str,
    constraint: Option<&str>,
    dev: bool,
) -> Result<String, String> {
    if !valid_package_name(name) {
        return Err(format!("invalid package name {name:?}"));
    }
    let constraint = constraint.unwrap_or("*");
    if !valid_constraint(constraint) {
        return Err(format!("invalid constraint {constraint:?}"));
    }
    match ecosystem {
        Ecosystem::Rust => cargo_add_dependency(path, content, name, constraint, dev),
        Ecosystem::Python => {
            if path.ends_with("pyproject.toml") {
                pyproject_add_dependency(path, content, name, constraint, dev)
            } else {
                refuse_unhashed_requirement(ecosystem, path, content, name)?;
                let mut out = content.to_owned();
                if !out.ends_with('\n') && !out.is_empty() {
                    out.push('\n');
                }
                let _ = writeln!(out, "{name}{constraint}");
                Ok(out)
            }
        }
        Ecosystem::JavaScript => package_json_add_dependency(path, content, name, constraint, dev),
    }
}

fn cargo_add_dependency(
    path: &str,
    content: &str,
    name: &str,
    constraint: &str,
    dev: bool,
) -> Result<String, String> {
    validate_cargo_constraint(constraint)?;
    if !name
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-'))
    {
        return Err(format!("Cargo package name {name:?} must be [A-Za-z0-9_-]"));
    }
    let value: toml::Value =
        toml::from_str(content).map_err(|error| format!("{path} is not valid TOML: {error}"))?;
    for table_name in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if value
            .get(table_name)
            .and_then(toml::Value::as_table)
            .is_some_and(|table| table.contains_key(name))
        {
            return Err(format!("{path} already contains dependency {name:?}"));
        }
    }
    if value
        .get("workspace")
        .and_then(|workspace| workspace.get("dependencies"))
        .and_then(toml::Value::as_table)
        .is_some_and(|table| table.contains_key(name))
    {
        return Err(format!(
            "{path} already contains workspace dependency {name:?}"
        ));
    }
    let target = if dev {
        "dev-dependencies"
    } else {
        "dependencies"
    };
    let line = format!("{name} = \"{constraint}\"");
    let mut out = content.to_owned();
    if !out.ends_with('\n') && !out.is_empty() {
        out.push('\n');
    }
    let header = format!("[{target}]");
    let mut lines: Vec<String> = out.lines().map(str::to_owned).collect();
    let mut inserted = false;
    if let Some(header_index) = lines.iter().position(|line| line.trim() == header) {
        let mut insert_at = lines.len();
        for (offset, line) in lines.iter().enumerate().skip(header_index + 1) {
            if line.trim().starts_with('[') {
                insert_at = offset;
                break;
            }
        }
        lines.insert(insert_at, line.clone());
        inserted = true;
    }
    if inserted {
        out = lines.join("\n");
        out.push('\n');
    } else {
        let _ = write!(out, "\n{header}\n{line}\n");
    }
    toml::from_str::<toml::Value>(&out)
        .map_err(|error| format!("{path}: adding {name} produced invalid TOML: {error}"))?;
    Ok(out)
}

fn cargo_remove_dependency(path: &str, content: &str, name: &str) -> Result<String, String> {
    let value: toml::Value =
        toml::from_str(content).map_err(|error| format!("{path} is not valid TOML: {error}"))?;
    let mut found = false;
    for table_name in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if value
            .get(table_name)
            .and_then(toml::Value::as_table)
            .is_some_and(|table| table.contains_key(name))
        {
            found = true;
        }
    }
    if !found {
        return Err(format!("{path} does not contain dependency {name:?}"));
    }
    let mut section = String::new();
    let mut skip_subtable = false;
    let mut lines = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let header = trimmed.trim_start_matches('[').trim_end_matches(']');
            skip_subtable = header == format!("dependencies.{name}")
                || header == format!("dev-dependencies.{name}")
                || header == format!("build-dependencies.{name}");
            header.clone_into(&mut section);
            if !skip_subtable {
                lines.push(line.to_owned());
            }
            continue;
        }
        if skip_subtable {
            continue;
        }
        if cargo_dependency_section(&section) {
            let key = trimmed
                .split_once('=')
                .map(|(key, _)| key.trim().trim_matches('"').trim_matches('\''));
            if key == Some(name) {
                continue;
            }
        }
        lines.push(line.to_owned());
    }
    let mut out = lines.join("\n");
    if content.ends_with('\n') {
        out.push('\n');
    }
    toml::from_str::<toml::Value>(&out)
        .map_err(|error| format!("{path}: removing {name} produced invalid TOML: {error}"))?;
    Ok(out)
}

fn pyproject_add_dependency(
    path: &str,
    content: &str,
    name: &str,
    constraint: &str,
    dev: bool,
) -> Result<String, String> {
    let value: toml::Value =
        toml::from_str(content).map_err(|error| format!("{path} is not valid TOML: {error}"))?;
    let mut existing = Vec::new();
    if let Some(project) = value.get("project").and_then(toml::Value::as_table) {
        if let Some(items) = project.get("dependencies").and_then(toml::Value::as_array) {
            existing.extend(
                items
                    .iter()
                    .filter_map(toml::Value::as_str)
                    .filter_map(parse_requirement_parts)
                    .map(|parts| normalized_name(&parts.name)),
            );
        }
        if let Some(groups) = project
            .get("optional-dependencies")
            .and_then(toml::Value::as_table)
        {
            for items in groups.values().filter_map(toml::Value::as_array) {
                existing.extend(
                    items
                        .iter()
                        .filter_map(toml::Value::as_str)
                        .filter_map(parse_requirement_parts)
                        .map(|parts| normalized_name(&parts.name)),
                );
            }
        }
    }
    if let Some(groups) = value
        .get("dependency-groups")
        .and_then(toml::Value::as_table)
    {
        for items in groups.values().filter_map(toml::Value::as_array) {
            existing.extend(
                items
                    .iter()
                    .filter_map(toml::Value::as_str)
                    .filter_map(parse_requirement_parts)
                    .map(|parts| normalized_name(&parts.name)),
            );
        }
    }
    if let Some(poetry) = value
        .get("tool")
        .and_then(|tool| tool.get("poetry"))
        .and_then(toml::Value::as_table)
    {
        for table_key in ["dependencies", "dev-dependencies"] {
            if let Some(table) = poetry.get(table_key).and_then(toml::Value::as_table) {
                existing.extend(table.keys().map(|key| normalized_name(key)));
            }
        }
    }
    if existing.contains(&normalized_name(name)) {
        return Err(format!("{path} already contains dependency {name:?}"));
    }
    let requirement = format!("{name}{constraint}");
    let section = if dev {
        "[dependency-groups]"
    } else {
        "[project]"
    };
    let key = if dev { "dev" } else { "dependencies" };
    let blocks = pyproject_arrays(content)?;
    if let Some(block) = blocks
        .iter()
        .find(|block| block.section == section && block.key == key)
    {
        let mut items = block.items.clone();
        items.push(requirement);
        let replacement = render_array(&items, block.multiline, &block.indent);
        let out = apply_replacements(
            content,
            vec![(block.bracket_start, block.bracket_end + 1, replacement)],
        );
        toml::from_str::<toml::Value>(&out)
            .map_err(|error| format!("{path}: adding {name} produced invalid TOML: {error}"))?;
        return Ok(out);
    }
    let array_line = format!("{key} = [{}]", toml::Value::String(requirement));
    let mut lines: Vec<String> = content.lines().map(str::to_owned).collect();
    if let Some(header_index) = lines.iter().position(|line| line.trim() == section) {
        lines.insert(header_index + 1, array_line);
        let mut out = lines.join("\n");
        out.push('\n');
        toml::from_str::<toml::Value>(&out)
            .map_err(|error| format!("{path}: adding {name} produced invalid TOML: {error}"))?;
        return Ok(out);
    }
    let mut out = content.to_owned();
    if !out.ends_with('\n') && !out.is_empty() {
        out.push('\n');
    }
    let _ = write!(out, "\n{section}\n{array_line}\n");
    toml::from_str::<toml::Value>(&out)
        .map_err(|error| format!("{path}: adding {name} produced invalid TOML: {error}"))?;
    Ok(out)
}

fn pyproject_remove_dependency(path: &str, content: &str, name: &str) -> Result<String, String> {
    let target = normalized_name(name);
    let blocks = pyproject_arrays(content)?;
    let mut replacements = Vec::new();
    let mut found = false;
    for block in &blocks {
        let mut items = block.items.clone();
        let before = items.len();
        items.retain(|item| {
            parse_requirement_parts(item).is_none_or(|parts| normalized_name(&parts.name) != target)
        });
        if items.len() != before {
            found = true;
            replacements.push((
                block.bracket_start,
                block.bracket_end + 1,
                render_array(&items, block.multiline, &block.indent),
            ));
        }
    }
    let out_arrays = apply_replacements(content, replacements);
    let mut section = String::new();
    let mut lines: Vec<String> = Vec::new();
    for line in out_arrays.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            trimmed.clone_into(&mut section);
            lines.push(line.to_owned());
            continue;
        }
        let is_poetry_dep = section == "[tool.poetry.dependencies]"
            || section == "[tool.poetry.dev-dependencies]"
            || (section.starts_with("[tool.poetry.group.") && section.ends_with(".dependencies]"));
        if is_poetry_dep
            && trimmed
                .split_once('=')
                .map(|(key, _)| normalized_name(key.trim().trim_matches('"').trim_matches('\'')))
                == Some(target.clone())
        {
            found = true;
            continue;
        }
        lines.push(line.to_owned());
    }
    if !found {
        return Err(format!("{path} does not contain dependency {name:?}"));
    }
    let mut out = lines.join("\n");
    if content.ends_with('\n') {
        out.push('\n');
    }
    toml::from_str::<toml::Value>(&out)
        .map_err(|error| format!("{path}: removing {name} produced invalid TOML: {error}"))?;
    Ok(out)
}

fn package_json_add_dependency(
    path: &str,
    content: &str,
    name: &str,
    constraint: &str,
    dev: bool,
) -> Result<String, String> {
    let mut value: Value = serde_json::from_str(content)
        .map_err(|error| format!("{path} is not valid JSON: {error}"))?;
    let Some(root) = value.as_object_mut() else {
        return Err(format!("{path}: package.json root is not an object"));
    };
    for section in [
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
    ] {
        if root
            .get(section)
            .and_then(Value::as_object)
            .is_some_and(|map| map.contains_key(name))
        {
            return Err(format!("{path} already contains dependency {name:?}"));
        }
    }
    let target = if dev {
        "devDependencies"
    } else {
        "dependencies"
    };
    let entry = root
        .entry(target.to_owned())
        .or_insert_with(|| Value::Object(serde_json::Map::new()));
    let Some(map) = entry.as_object_mut() else {
        return Err(format!("{path}: {target} is not an object"));
    };
    map.insert(name.to_owned(), Value::String(constraint.to_owned()));
    let mut text = serde_json::to_string_pretty(&value)
        .map_err(|error| format!("serialize package.json: {error}"))?;
    text.push('\n');
    serde_json::from_str::<Value>(&text)
        .map_err(|error| format!("{path}: rewritten package.json is invalid JSON: {error}"))?;
    Ok(text)
}

fn package_json_remove_dependency(path: &str, content: &str, name: &str) -> Result<String, String> {
    let mut value: Value = serde_json::from_str(content)
        .map_err(|error| format!("{path} is not valid JSON: {error}"))?;
    let Some(root) = value.as_object_mut() else {
        return Err(format!("{path}: package.json root is not an object"));
    };
    let mut removed = false;
    for section in [
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
    ] {
        if let Some(map) = root.get_mut(section).and_then(Value::as_object_mut)
            && map.remove(name).is_some()
        {
            removed = true;
        }
    }
    if !removed {
        return Err(format!("{path} does not contain dependency {name:?}"));
    }
    let mut text = serde_json::to_string_pretty(&value)
        .map_err(|error| format!("serialize package.json: {error}"))?;
    text.push('\n');
    Ok(text)
}

/// Remove a requirement with everything that belongs to it: its `--hash` and other options and any
/// further backslash-continued lines.
fn requirements_remove_dependency(path: &str, content: &str, name: &str) -> Result<String, String> {
    let target = normalized_name(name);
    let mut lines = requirement_logical_lines(content);
    let before = lines.len();
    lines.retain(|line| {
        parse_requirement_parts(&requirement_text(line))
            .is_none_or(|parts| normalized_name(&parts.name) != target)
    });
    if lines.len() == before {
        return Err(format!("{path} does not contain dependency {name:?}"));
    }
    let mut out = lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    Ok(out)
}

/// Remove one dependency from a manifest, validating the result before returning.
///
/// # Errors
///
/// A missing dependency or a rewriter failure.
pub fn remove_manifest_dependency(
    ecosystem: Ecosystem,
    path: &str,
    content: &str,
    name: &str,
) -> Result<String, String> {
    if !valid_package_name(name) {
        return Err(format!("invalid package name {name:?}"));
    }
    match ecosystem {
        Ecosystem::Rust => cargo_remove_dependency(path, content, name),
        Ecosystem::Python => {
            if path.ends_with("pyproject.toml") {
                pyproject_remove_dependency(path, content, name)
            } else {
                requirements_remove_dependency(path, content, name)
            }
        }
        Ecosystem::JavaScript => package_json_remove_dependency(path, content, name),
    }
}

/// Derive a deterministic manifest constraint from an explicit `target_version`.
#[must_use]
pub fn derive_constraint(ecosystem: Ecosystem, target_version: &str) -> String {
    match ecosystem {
        Ecosystem::Rust | Ecosystem::JavaScript => format!("^{target_version}"),
        Ecosystem::Python => format!(">={target_version}"),
    }
}

/// Read one manifest file's text from a tree.
#[must_use]
pub fn manifest_text<'a>(tree: &'a Tree, path: &str) -> Option<&'a str> {
    tree.get(path)
        .and_then(|file| std::str::from_utf8(&file.data).ok())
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
    fn scans_rust_python_and_js_manifests_and_locks() {
        let tree = tree(&[
            (
                "Cargo.toml",
                "[package]\nname = \"x\"\n[dependencies]\nserde = \"1\"\ntokio = { version = \"1\", features = [\"full\"] }\n[dev-dependencies]\ntempfile = \"3\"\n",
            ),
            (
                "Cargo.lock",
                "[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\n",
            ),
            (
                "pyproject.toml",
                "[project]\nname = \"app\"\ndependencies = [\"requests>=2.0\", \"lxml==5.0\"]\n",
            ),
            (
                "uv.lock",
                "[[package]]\nname = \"requests\"\nversion = \"2.32.0\"\n",
            ),
            (
                "web/package.json",
                "{\"dependencies\":{\"react\":\"^19.0.0\"},\"devDependencies\":{\"vite\":\"^7.0.0\"}}",
            ),
            (
                "web/package-lock.json",
                "{\"packages\":{\"\":{\"name\":\"web\"},\"node_modules/react\":{\"version\":\"19.0.0\"}}}",
            ),
            ("go.mod", "module x\n"),
        ]);
        let scan = scan_workspace(&tree);
        assert!(scan.reasons.iter().any(|r| r.contains("ecosystem go")));
        assert!(
            scan.files
                .iter()
                .any(|f| f.path == "Cargo.toml" && f.manager == PackageManager::Cargo)
        );
        assert!(
            scan.files
                .iter()
                .any(|f| f.path == "pyproject.toml" && f.manager == PackageManager::Uv)
        );
        assert!(
            scan.files
                .iter()
                .any(|f| f.path == "web/package.json" && f.manager == PackageManager::Npm)
        );
        let cargo = scan
            .files
            .iter()
            .find(|f| f.path == "Cargo.toml")
            .expect("cargo");
        assert_eq!(cargo.entries.len(), 3);
        assert!(
            cargo
                .entries
                .iter()
                .any(|e| e.name == "serde" && e.constraint.as_deref() == Some("1"))
        );
        assert!(
            cargo
                .entries
                .iter()
                .any(|e| e.name == "tokio" && e.constraint.as_deref() == Some("1"))
        );
        let pyp = scan
            .files
            .iter()
            .find(|f| f.path == "pyproject.toml")
            .expect("pyproject");
        assert_eq!(pyp.entries.len(), 2);
        assert_eq!(pyp.lockfile.as_deref(), Some("uv.lock"));
    }

    #[test]
    fn an_option_is_neither_a_package_name_nor_a_constraint() {
        for name in ["--latest", "-g", "-"] {
            assert!(!valid_package_name(name), "{name}");
        }
        for constraint in ["--latest", "-r", "==1.0 --index-url https://example.com"] {
            assert!(!valid_constraint(constraint), "{constraint}");
        }
        for constraint in ["1.0 - 2.0", ">=1.0, <2.0", "^1.0.0-rc.1", "*"] {
            assert!(valid_constraint(constraint), "{constraint}");
        }
        assert_eq!(normalized_name("Zope.Interface_x"), "zope-interface-x");
    }

    #[test]
    fn cargo_constraint_update_add_remove_validate_toml() {
        let content = "[package]\nname = \"x\"\n\n[dependencies]\nserde = \"1\"\ntokio = { version = \"1\", features = [\"full\"] }\n\n[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n\n[target.'cfg(unix)'.dependencies.clap]\nversion = \"4\"\n";
        let (updated, matched, missing) = cargo_update_constraints(
            "Cargo.toml",
            content,
            &[
                ("serde".to_owned(), "2".to_owned()),
                ("tokio".to_owned(), "1.40".to_owned()),
                ("libc".to_owned(), "0.3".to_owned()),
                ("clap".to_owned(), "4.5".to_owned()),
                ("nope".to_owned(), "1".to_owned()),
            ],
        )
        .expect("update");
        assert_eq!(
            matched,
            vec![
                "serde".to_owned(),
                "tokio".to_owned(),
                "libc".to_owned(),
                "clap".to_owned()
            ]
        );
        assert_eq!(missing, vec!["nope".to_owned()]);
        let updated = updated.expect("changed");
        assert!(updated.contains("serde = \"2\""));
        assert!(updated.contains("tokio = { version = \"1.40\", features = [\"full\"] }"));
        assert!(updated.contains("libc = \"0.3\""), "{updated}");
        assert!(updated.contains("version = \"4.5\""), "{updated}");
        let added = add_manifest_dependency(
            Ecosystem::Rust,
            "Cargo.toml",
            &updated,
            "anyhow",
            Some("1"),
            false,
        )
        .expect("add");
        assert!(added.contains("anyhow = \"1\""));
        assert!(toml::from_str::<toml::Value>(&added).is_ok());
        let removed = remove_manifest_dependency(Ecosystem::Rust, "Cargo.toml", &added, "anyhow")
            .expect("remove");
        assert!(!removed.contains("anyhow"));
        assert!(
            add_manifest_dependency(
                Ecosystem::Rust,
                "Cargo.toml",
                &added,
                "anyhow",
                Some("1"),
                false
            )
            .is_err()
        );
    }

    #[test]
    fn pyproject_constraint_update_add_remove_and_poetry() {
        let content =
            "[project]\nname = \"app\"\ndependencies = [\"requests>=2.0\", \"lxml==5.0\"]\n";
        let (updated, matched, missing) = pyproject_update_constraints(
            "pyproject.toml",
            content,
            &[
                ("requests".to_owned(), ">=3.0".to_owned()),
                ("absent".to_owned(), ">=1".to_owned()),
            ],
        )
        .expect("update");
        assert!(matched.contains(&"requests".to_owned()));
        assert!(missing.contains(&"absent".to_owned()));
        let updated = updated.expect("changed");
        assert!(updated.contains("requests>=3.0"));
        assert!(updated.contains("lxml==5.0"));
        let added = add_manifest_dependency(
            Ecosystem::Python,
            "pyproject.toml",
            &updated,
            "httpx",
            Some(">=0.27"),
            false,
        )
        .expect("add");
        assert!(added.contains("httpx>=0.27"));
        assert!(toml::from_str::<toml::Value>(&added).is_ok());
        let removed =
            remove_manifest_dependency(Ecosystem::Python, "pyproject.toml", &added, "httpx")
                .expect("remove");
        assert!(!removed.contains("httpx"));
        let poetry = "[tool.poetry.dependencies]\npython = \"^3.12\"\nrequests = \"^2.0\"\n";
        let (poetry_out, matched, _) = pyproject_update_constraints(
            "pyproject.toml",
            poetry,
            &[("requests".to_owned(), "^3.0".to_owned())],
        )
        .expect("poetry update");
        assert_eq!(matched, vec!["requests".to_owned()]);
        assert!(poetry_out.expect("changed").contains("requests = \"^3.0\""));
    }

    #[test]
    fn requirements_constraint_update_keeps_markers_comments_and_skips_direct_urls() {
        let content = concat!(
            "# pinned runtime deps\n",
            "-r other.txt\n",
            "fastapi==0.110.0  # web framework\n",
            "pytest[dev]>=8.0; python_version >= \"3.12\"\n",
            "gitdep @ git+https://example.invalid/repo.git\n",
            "requests_oauthlib>=1.0\n",
        );
        let (updated, matched, missing) = requirements_update_constraints(
            "requirements.txt",
            content,
            &[
                ("fastapi".to_owned(), ">=0.115.0".to_owned()),
                ("pytest".to_owned(), ">=8.3.0".to_owned()),
                ("requests-oauthlib".to_owned(), ">=2.0.0".to_owned()),
                ("absent".to_owned(), ">=1".to_owned()),
            ],
        )
        .expect("update");
        assert_eq!(
            matched,
            vec![
                "fastapi".to_owned(),
                "pytest".to_owned(),
                "requests-oauthlib".to_owned()
            ]
        );
        assert_eq!(missing, vec!["absent".to_owned()]);
        let updated = updated.expect("changed");
        assert!(updated.contains("# pinned runtime deps"), "{updated}");
        assert!(updated.contains("-r other.txt"), "{updated}");
        assert!(
            updated.contains("fastapi>=0.115.0  # web framework"),
            "{updated}"
        );
        assert!(
            updated.contains("pytest[dev]>=8.3.0; python_version >= \"3.12\""),
            "{updated}"
        );
        assert!(
            updated.contains("gitdep @ git+https://example.invalid/repo.git"),
            "direct-URL requirement is untouched: {updated}"
        );
        assert!(updated.contains("requests_oauthlib>=2.0.0"), "{updated}");
        assert!(updated.ends_with('\n'));
        assert!(
            requirements_update_constraints("requirements.txt", content, &[])
                .expect("empty")
                .0
                .is_none()
        );
    }

    #[test]
    fn cargo_constraint_update_covers_every_spelling_or_refuses() {
        let updates = [("foo".to_owned(), "2.0.0".to_owned())];
        for (content, expected) in [
            (
                "[dependencies] # runtime\nfoo = '1' # pinned \"why\"\n",
                "[dependencies] # runtime\nfoo = '2.0.0' # pinned \"why\"\n",
            ),
            (
                "[dependencies]\nfoo.version = \"1\"\nfoo.default-features = false\n",
                "[dependencies]\nfoo.version = \"2.0.0\"\nfoo.default-features = false\n",
            ),
            (
                "[target.'cfg(unix)'.dependencies.\"foo\"]\nversion = \"1\"\n",
                "[target.'cfg(unix)'.dependencies.\"foo\"]\nversion = \"2.0.0\"\n",
            ),
            (
                "[workspace.dependencies]\nfoo = { package = \"bar\", version = \"1\" }\n",
                "[workspace.dependencies]\nfoo = { package = \"bar\", version = \"2.0.0\" }\n",
            ),
        ] {
            let (rewritten, matched, _) =
                cargo_update_constraints("Cargo.toml", content, &updates).expect(content);
            assert_eq!(matched, vec!["foo".to_owned()], "{content}");
            assert_eq!(rewritten.as_deref(), Some(expected));
        }
        // The word "version" inside another value must not be edited in place of the constraint.
        let misleading = "[dependencies]\nfoo = { features = [\"version-x\"], package = \"bar\", version = \"1\" }\n";
        let error = cargo_update_constraints("Cargo.toml", misleading, &updates)
            .expect_err("an edit that misses the constraint is refused");
        assert!(error.contains("`foo`"), "{error}");
    }

    #[test]
    fn removing_a_requirement_takes_its_hashes_and_continuations_with_it() {
        let content = concat!(
            "# header\n",
            "bar==1.0 \\\n",
            "    --hash=sha256:cccc\n",
            "foo[extra]==1.0 ; python_version >= \"3.12\" \\\n",
            "    --hash=sha256:aaaa \\\n",
            "    --hash=sha256:bbbb\n",
            "baz==1.0 --hash=sha256:dddd\n",
        );
        for (name, expected) in [
            (
                "foo",
                "# header\nbar==1.0 \\\n    --hash=sha256:cccc\nbaz==1.0 --hash=sha256:dddd\n",
            ),
            (
                "Baz",
                "# header\nbar==1.0 \\\n    --hash=sha256:cccc\nfoo[extra]==1.0 ; python_version >= \"3.12\" \\\n    --hash=sha256:aaaa \\\n    --hash=sha256:bbbb\n",
            ),
        ] {
            let removed =
                remove_manifest_dependency(Ecosystem::Python, "requirements.txt", content, name)
                    .expect(name);
            assert_eq!(removed, expected);
        }
        // A constraint or URL on a continuation line goes too; the only requirement leaves nothing.
        for content in [
            "foo \\\n    ==1.0\n",
            "foo \\\n    @ https://example.invalid/foo.whl \\\n    --hash=sha256:aaaa\n",
        ] {
            let removed =
                remove_manifest_dependency(Ecosystem::Python, "requirements.txt", content, "foo")
                    .expect(content);
            assert_eq!(removed, "");
        }
        let error =
            remove_manifest_dependency(Ecosystem::Python, "requirements.txt", content, "absent")
                .expect_err("absent");
        assert!(error.contains("does not contain"), "{error}");
    }

    #[test]
    fn adding_an_unhashed_requirement_to_a_hash_pinned_file_is_refused() {
        for content in [
            "foo==1.0 \\\n    --hash=sha256:aaaa\n",
            "foo==1.0 --hash=sha256:aaaa\nbar==1.0\n",
            "--require-hashes\n",
        ] {
            let error = add_manifest_dependency(
                Ecosystem::Python,
                "requirements.txt",
                content,
                "new",
                Some("==1.0"),
                false,
            )
            .expect_err(content);
            assert!(
                error.contains("--hash") && error.contains("`new`"),
                "{error}"
            );
        }
        // A comment that mentions --hash pins nothing.
        let added = add_manifest_dependency(
            Ecosystem::Python,
            "requirements.txt",
            "# pip --hash is not used here\nfoo==1.0  # no --hash\n",
            "new",
            Some("==1.0"),
            false,
        )
        .expect("not hash-pinned");
        assert!(added.ends_with("new==1.0\n"), "{added}");
    }

    #[test]
    fn requirements_status_reads_continuations_without_hashes() {
        let content = concat!(
            "-r other.txt\n",
            "foo==1.0 \\\n",
            "    --hash=sha256:aaaa\n",
            "bar \\\n",
            "    >=2.0 --hash=sha256:bbbb  # note\n",
            "url \\\n",
            "    @ https://example.invalid/url.whl\n",
        );
        let (entries, truncated) = parse_requirements("requirements.txt", content);
        assert!(!truncated);
        let read: Vec<(&str, Option<&str>)> = entries
            .iter()
            .map(|entry| (entry.name.as_str(), entry.constraint.as_deref()))
            .collect();
        assert_eq!(
            read,
            vec![
                ("foo", Some("==1.0")),
                ("bar", Some(">=2.0")),
                ("url", Some("@ https://example.invalid/url.whl")),
            ]
        );
        assert_eq!(
            requirements_registry_names(content),
            BTreeSet::from(["bar".to_owned(), "foo".to_owned()])
        );
    }

    #[test]
    fn requirements_constraint_update_refuses_hash_pinned_targets() {
        let updates = [("foo".to_owned(), ">=2.0".to_owned())];
        for content in [
            "foo==1.0 \\\n    --hash=sha256:aaaa \\\n    --hash=sha256:bbbb\n    # via bar\n",
            "foo==1.0 --hash=sha256:aaaa\n",
            "foo==1.0 ; python_version >= \"3.12\" \\\n    --hash=sha256:aaaa\n",
            "foo \\\n    ==1.0 \\\r\n    --hash=sha256:aaaa\n",
            "foo==1.0 \\\n--hash=sha256:aaaa",
        ] {
            let error = requirements_update_constraints("requirements.txt", content, &updates)
                .expect_err(content);
            assert!(error.contains("requirements.txt"), "{error}");
            assert!(error.contains("`foo`"), "{error}");
            assert!(error.contains("--hash"), "{error}");
        }
    }

    #[test]
    fn requirements_constraint_update_leaves_other_hash_pins_byte_identical() {
        let content = concat!(
            "foo==1.0 \\\n",
            "    --hash=sha256:aaaa \\\n",
            "    --hash=sha256:bbbb\n",
            "bar==1.0\n",
        );
        let (updated, matched, missing) = requirements_update_constraints(
            "requirements.txt",
            content,
            &[("bar".to_owned(), ">=2.0".to_owned())],
        )
        .expect("update");
        assert_eq!(matched, vec!["bar".to_owned()]);
        assert_eq!(missing, Vec::<String>::new());
        assert_eq!(
            updated.expect("changed"),
            content.replace("bar==1.0", "bar>=2.0")
        );
    }

    #[test]
    fn requirements_constraint_update_handles_continuation_lines() {
        let updates = [("foo".to_owned(), ">=2.0".to_owned())];
        for (content, expected) in [
            // Options on continuation lines stay attached to the requirement.
            (
                "foo==1.0 \\\n    --config-settings=\"a=b\"\nbar==1.0\n",
                "foo>=2.0 \\\n    --config-settings=\"a=b\"\nbar==1.0\n",
            ),
            // A constraint or marker on a continuation line is replaced or kept, never orphaned.
            ("foo \\\n    ==1.0\nbar==1.0\n", "foo>=2.0\nbar==1.0\n"),
            (
                "foo==1.0 \\\n    ; python_version >= \"3.12\"\n",
                "foo>=2.0; python_version >= \"3.12\"\n",
            ),
            // A comment line ends the continuation; the next line is its own requirement.
            (
                "foo==1.0 \\\n    # note\nbar==1.0\n",
                "foo>=2.0 \\\n    # note\nbar==1.0\n",
            ),
            // A comment ending in a backslash does not swallow the next requirement.
            ("# note \\\nfoo==1.0\n", "# note \\\nfoo>=2.0\n"),
        ] {
            let (rewritten, matched, _) =
                requirements_update_constraints("requirements.txt", content, &updates)
                    .expect(content);
            assert_eq!(matched, vec!["foo".to_owned()], "{content}");
            assert_eq!(rewritten.as_deref(), Some(expected));
        }
        // A direct URL on a continuation line is still a direct-URL requirement.
        let direct = "foo \\\n    @ https://example.invalid/foo.whl \\\n    --hash=sha256:aaaa\n";
        let (rewritten, matched, missing) =
            requirements_update_constraints("requirements.txt", direct, &updates).expect("direct");
        assert_eq!(rewritten, None);
        assert_eq!(matched, Vec::<String>::new());
        assert_eq!(missing, vec!["foo".to_owned()]);
    }

    #[test]
    fn ecosystem_wire_spelling_is_javascript_and_accepts_legacy_alias() {
        assert_eq!(Ecosystem::JavaScript.as_str(), "javascript");
        assert_eq!(
            serde_json::to_value(Ecosystem::JavaScript).expect("serialize javascript"),
            serde_json::json!("javascript")
        );
        assert_eq!(
            serde_json::from_value::<Ecosystem>(serde_json::json!("javascript"))
                .expect("deserialize javascript"),
            Ecosystem::JavaScript
        );
        assert_eq!(
            serde_json::from_value::<Ecosystem>(serde_json::json!("java_script"))
                .expect("deserialize legacy java_script alias"),
            Ecosystem::JavaScript
        );
        assert_eq!(
            serde_json::to_value(Ecosystem::Rust).expect("serialize rust"),
            serde_json::json!("rust")
        );
        assert_eq!(
            serde_json::to_value(Ecosystem::Python).expect("serialize python"),
            serde_json::json!("python")
        );
    }

    #[test]
    fn package_json_constraint_add_remove() {
        let content = "{\n  \"dependencies\": {\n    \"react\": \"^19.0.0\"\n  }\n}\n";
        let (updated, matched, missing) = package_json_update_constraints(
            "package.json",
            content,
            &[
                ("react".to_owned(), "^19.1.0".to_owned()),
                ("missing".to_owned(), "^1".to_owned()),
            ],
        )
        .expect("update");
        assert_eq!(matched, vec!["react".to_owned()]);
        assert_eq!(missing, vec!["missing".to_owned()]);
        let updated = updated.expect("changed");
        assert!(updated.contains("\"react\": \"^19.1.0\""));
        let added = add_manifest_dependency(
            Ecosystem::JavaScript,
            "package.json",
            &updated,
            "vite",
            Some("^7"),
            true,
        )
        .expect("add");
        assert!(added.contains("\"devDependencies\""));
        let removed =
            remove_manifest_dependency(Ecosystem::JavaScript, "package.json", &added, "vite")
                .expect("remove");
        assert!(!removed.contains("vite"));
    }
}
