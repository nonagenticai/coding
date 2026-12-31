//! Whether the names in `input.options.packages` and `features` exist in the workspace.
//!
//! Cargo accepts the name of any dependency for `--package`: `serde` builds, and none of the
//! workspace's own code does. A selection must therefore name workspace members, and a feature
//! must belong to what is selected; anything else is refused before the plan runs.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

use crate::domain::JobOptions;

/// How many close matches a refusal proposes per name.
const MAX_CLOSE_MATCHES: usize = 5;

/// The part of `cargo metadata --no-deps` that is needed here. `packages` are the members.
#[derive(Debug, Deserialize)]
pub struct Metadata {
    packages: Vec<Member>,
    /// What cargo builds without `--package` in this directory. Absent before cargo 1.71.
    #[serde(default)]
    workspace_default_members: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct Member {
    id: String,
    name: String,
    #[serde(default)]
    features: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    dependencies: Vec<Dependency>,
}

#[derive(Debug, Deserialize)]
struct Dependency {
    name: String,
    #[serde(default)]
    rename: Option<String>,
    #[serde(default)]
    optional: bool,
}

impl Dependency {
    fn is_called(&self, name: &str) -> bool {
        self.rename.as_deref().unwrap_or(&self.name) == name
    }
}

impl Member {
    fn has_feature(&self, name: &str) -> bool {
        // Cargo accepts `default` for a package that does not define it. An optional dependency is
        // a feature of its own name.
        name == "default"
            || self.features.contains_key(name)
            || self
                .dependencies
                .iter()
                .any(|dependency| dependency.optional && dependency.is_called(name))
    }
}

/// The names in `known` that look like `name`: one contains the other, or few edits apart. The
/// closest first.
#[must_use]
pub fn close_matches<'a>(name: &str, known: impl IntoIterator<Item = &'a str>) -> Vec<&'a str> {
    let normal = |text: &str| text.to_ascii_lowercase().replace('_', "-");
    let wanted = normal(name);
    let mut found: Vec<(usize, &str)> = known
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter_map(|candidate| {
            let other = normal(candidate);
            let distance = edits(&wanted, &other);
            let near = distance <= (wanted.len() / 3).clamp(2, 3);
            let part = wanted.len() >= 3
                && other.len() >= 3
                && (other.contains(&wanted) || wanted.contains(&other));
            (near || part).then_some((distance, candidate))
        })
        .collect();
    found.sort_unstable();
    found.truncate(MAX_CLOSE_MATCHES);
    found.into_iter().map(|(_, candidate)| candidate).collect()
}

/// The number of single-byte edits between two names.
fn edits(left: &str, right: &str) -> usize {
    let mut row: Vec<usize> = (0..=right.len()).collect();
    for (i, a) in left.bytes().enumerate() {
        let mut diagonal = row[0];
        row[0] = i + 1;
        for (j, b) in right.bytes().enumerate() {
            let replaced = diagonal + usize::from(a != b);
            diagonal = row[j + 1];
            row[j + 1] = replaced.min(diagonal + 1).min(row[j] + 1);
        }
    }
    row[right.len()]
}

/// The names, each with what it may have meant.
#[must_use]
pub fn describe(names: &[&str], known: &[&str]) -> String {
    names
        .iter()
        .map(|name| {
            let close = close_matches(name, known.iter().copied());
            if close.is_empty() {
                format!("{name:?}")
            } else {
                format!("{name:?} (close matches: {})", close.join(", "))
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Check a selection against the workspace.
///
/// # Errors
///
/// What is wrong, naming every package that is no member or every feature that nothing selected
/// has, with close matches.
pub fn check(options: &JobOptions, metadata: &Metadata) -> Result<(), String> {
    let members: Vec<&str> = metadata
        .packages
        .iter()
        .map(|member| member.name.as_str())
        .collect();
    let unknown: Vec<&str> = options
        .packages
        .iter()
        .map(String::as_str)
        .filter(|name| !members.contains(name))
        .collect();
    if !unknown.is_empty() {
        return Err(format!(
            "input.options.packages must name packages of this workspace, not dependencies; \
             unknown: {}",
            describe(&unknown, &members)
        ));
    }

    let selected: Vec<&Member> = metadata
        .packages
        .iter()
        .filter(|member| {
            if options.packages.is_empty() {
                metadata.workspace_default_members.is_empty()
                    || metadata.workspace_default_members.contains(&member.id)
            } else {
                options.packages.contains(&member.name)
            }
        })
        .collect();
    let missing: Vec<&str> = options
        .features
        .iter()
        .map(String::as_str)
        .filter(|feature| !has_feature(feature, &selected, &metadata.packages))
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    let known: Vec<&str> = selected
        .iter()
        .flat_map(|member| member.features.keys())
        .map(String::as_str)
        .collect();
    Err(format!(
        "input.options.features must name features of the selected packages; unknown: {}",
        describe(&missing, &known)
    ))
}

/// Whether `name`, or `package/name`, is a feature cargo can enable for this selection.
fn has_feature(name: &str, selected: &[&Member], members: &[Member]) -> bool {
    let Some((package, feature)) = name.split_once('/') else {
        return selected.iter().any(|member| member.has_feature(name));
    };
    if let Some(member) = selected.iter().find(|member| member.name == package) {
        return member.has_feature(feature);
    }
    selected
        .iter()
        .flat_map(|member| &member.dependencies)
        .find(|dependency| dependency.is_called(package))
        .is_some_and(|dependency| {
            // The features of a dependency outside the workspace are not known here; cargo itself
            // refuses one that does not exist.
            members
                .iter()
                .find(|member| member.name == dependency.name)
                .is_none_or(|member| member.has_feature(feature))
        })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// `alpha` (feature `loud`, optional dependency `tracing`), `beta` that uses `alpha` and
    /// `serde`, and `alpha-util`. Without a selection cargo builds `beta` alone.
    fn workspace() -> Metadata {
        serde_json::from_value(json!({
            "packages": [
                {"id": "a", "name": "alpha", "features": {"loud": []},
                 "dependencies": [{"name": "tracing", "rename": null, "optional": true}]},
                {"id": "b", "name": "beta", "features": {},
                 "dependencies": [
                    {"name": "alpha", "rename": null, "optional": false},
                    {"name": "serde", "rename": "wire", "optional": false}]},
                {"id": "u", "name": "alpha-util", "features": {"slow": []}, "dependencies": []}
            ],
            "workspace_default_members": ["b"]
        }))
        .expect("metadata")
    }

    fn select(packages: &[&str], features: &[&str]) -> Result<(), String> {
        let own = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
        let options = JobOptions {
            packages: own(packages),
            features: own(features),
            ..JobOptions::default()
        };
        check(&options, &workspace())
    }

    #[test]
    fn ps2_a_dependency_is_not_a_package_to_select() {
        assert_eq!(select(&["alpha", "beta"], &[]), Ok(()));
        let error = select(&["alpha", "serde", "alpah"], &[]).expect_err("no members");
        assert!(error.contains("\"serde\""), "{error}");
        assert!(error.contains("\"alpah\" (close matches: alpha"), "{error}");
        assert!(!error.contains("\"alpha\""), "{error}");
    }

    #[test]
    fn ps2_a_feature_must_belong_to_the_selection() {
        for (packages, features) in [
            (&["alpha"][..], &["loud", "tracing", "default"][..]),
            (&["alpha", "beta"], &["loud", "alpha/loud"]),
            (&["beta"], &["alpha/loud", "wire/derive"]),
            (&[], &["alpha/loud"]),
        ] {
            assert_eq!(
                select(packages, features),
                Ok(()),
                "{packages:?} {features:?}"
            );
        }
        for (packages, feature) in [
            (&["beta"][..], "loud"),
            (&["alpha"], "lound"),
            (&["alpha"], "alpha/none"),
            (&["beta"], "alpha/none"),
            (&["beta"], "serde/derive"),
            (&["alpha"], "alpha-util/slow"),
            (&[], "loud"),
        ] {
            let error = select(packages, &[feature]).expect_err(feature);
            assert!(error.contains(feature), "{packages:?}: {error}");
        }
        let error = select(&["alpha"], &["lound"]).expect_err("a typo");
        assert!(error.contains("close matches: loud"), "{error}");
    }

    #[test]
    fn ps2_close_matches_are_few_and_the_closest_come_first() {
        let known = ["store", "store-pg", "stone", "actions", "web"];
        assert_eq!(close_matches("stor", known), ["store", "stone", "store-pg"]);
        assert_eq!(close_matches("store_pg", known)[0], "store-pg");
        assert_eq!(close_matches("zzz", known), [] as [&str; 0]);
    }
}
