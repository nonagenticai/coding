//! The `crate_map` report: a Python tree's direct `PyPI` dependencies, mapped to the Rust crates
//! that replace them.
//!
//! The mapping table is compiled into the runner (`data/pypi_to_crates.toml`), so the report is
//! reproducible from the binary alone. Only the root package's **direct** dependencies are
//! mapped: a transitive package is not a rewrite decision, and a name the table does not know is
//! reported as `unmapped` — never guessed.
//!
//! A tree without `uv.lock` has no resolved dependency set, so it is `unsupported`: mapping a
//! `pyproject.toml`'s version ranges would name packages the resolver never chose.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Deserialize;

use crate::runner::result::{CrateMapReport, CrateMapping};

/// The compiled-in `PyPI`→crate table. Its `map_version` travels in every report.
const MAP_SOURCE: &str = include_str!("../../data/pypi_to_crates.toml");

/// The mapping table's shape.
#[derive(Debug, Deserialize)]
struct MapFile {
    /// The table's version, reported so a consumer can tell which map produced a report.
    map_version: String,
    /// `PEP 503`-normalised package name → mapping row.
    #[serde(default)]
    packages: BTreeMap<String, Entry>,
}

/// One mapping-table row.
#[derive(Debug, Deserialize)]
struct Entry {
    /// The crates that replace the package.
    #[serde(default)]
    crates: Vec<String>,
    /// Non-crate tools the package maps onto.
    #[serde(default)]
    tools: Vec<String>,
    /// A human caveat about the mapping.
    #[serde(default)]
    note: Option<String>,
}

/// The subset of `uv.lock` this report reads.
#[derive(Debug, Deserialize)]
struct UvLock {
    #[serde(default)]
    package: Vec<LockedPackage>,
}

/// One `[[package]]` entry of `uv.lock`.
#[derive(Debug, Deserialize)]
struct LockedPackage {
    name: String,
    #[serde(default)]
    version: Option<String>,
    /// The package's source table: `{ editable = "…" }` or `{ virtual = "." }` marks the root.
    #[serde(default)]
    source: Option<BTreeMap<String, toml::Value>>,
    /// The root's direct dependencies.
    #[serde(default)]
    dependencies: Vec<LockedDependency>,
    /// The root's dependency groups (`dev`, `test`, …), each a list of names.
    #[serde(default, rename = "dev-dependencies")]
    dev_dependencies: BTreeMap<String, Vec<LockedDependency>>,
}

/// One `{ name = "…" }` entry of a lock dependency list.
#[derive(Debug, Deserialize)]
struct LockedDependency {
    name: String,
}

/// Build the crate-map report for one materialised tree.
///
/// # Errors
///
/// A `String` naming why the report cannot be built: no `uv.lock`, an unreadable lock or map, or
/// a lock with no root package.
pub fn build(dir: &Path, source: Option<&str>) -> Result<CrateMapReport, String> {
    let lock_path = dir.join("uv.lock");
    let text = match std::fs::read_to_string(&lock_path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(
                "kind crate_map needs a uv.lock; a Python tree without a resolved lock is \
                        not mapped"
                    .to_owned(),
            );
        }
        Err(err) => return Err(format!("uv.lock could not be read: {err}")),
    };
    let lock: UvLock =
        toml::from_str(&text).map_err(|err| format!("uv.lock is not TOML: {err}"))?;
    let map: MapFile = toml::from_str(MAP_SOURCE)
        .map_err(|err| format!("the PyPI to crate map is not TOML: {err}"))?;
    let root = lock
        .package
        .iter()
        .find(|package| {
            package.source.as_ref().is_some_and(|source| {
                source.contains_key("editable") || source.contains_key("virtual")
            })
        })
        .ok_or_else(|| {
            "uv.lock has no root package (no `editable` or `virtual` source)".to_owned()
        })?;

    // Normalised name → dev flag. A package that is both a normal and a group dependency is a
    // normal one; only a group-only dependency is marked dev.
    let mut direct: BTreeMap<String, bool> = BTreeMap::new();
    for dependency in &root.dependencies {
        direct.insert(normalise(&dependency.name), false);
    }
    for group in root.dev_dependencies.values() {
        for dependency in group {
            direct.entry(normalise(&dependency.name)).or_insert(true);
        }
    }

    // The version the lock resolved for each package. A name locked at several versions keeps the
    // first entry: the root's direct dependency is the first one a resolver writes.
    let mut versions: BTreeMap<String, Option<String>> = BTreeMap::new();
    for package in &lock.package {
        versions
            .entry(normalise(&package.name))
            .or_insert_with(|| package.version.clone());
    }

    let mut mapped = Vec::new();
    let mut unmapped = Vec::new();
    for (name, dev) in direct {
        let version = versions.get(&name).cloned().flatten();
        if let Some(entry) = map.packages.get(&name) {
            mapped.push(CrateMapping {
                pypi: name,
                version,
                dev,
                crates: entry.crates.clone(),
                tools: entry.tools.clone(),
                note: entry.note.clone(),
            });
            continue;
        }
        unmapped.push(name);
    }
    Ok(CrateMapReport::bounded(
        source.map(str::to_owned),
        map.map_version,
        mapped,
        unmapped,
    ))
}

/// `PEP 503` normalisation: lowercase, and every run of `-`, `_` or `.` becomes one `-`.
fn normalise(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut separator = false;
    for character in name.chars() {
        if character == '-' || character == '_' || character == '.' {
            if !separator {
                out.push('-');
                separator = true;
            }
        } else {
            out.extend(character.to_lowercase());
            separator = false;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pep_503_normalisation_collapses_separators() {
        assert_eq!(normalise("Flask"), "flask");
        assert_eq!(normalise("python_dateutil"), "python-dateutil");
        assert_eq!(normalise("pytest.asyncio"), "pytest-asyncio");
        assert_eq!(normalise("py--_.test"), "py-test");
    }
}
