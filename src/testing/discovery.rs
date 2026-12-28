//! Static toolchain, language and test-type discovery for a durable workspace.
//!
//! Discovery is deliberately static: it reads markers (`Cargo.toml`, `pyproject.toml`, ...) and
//! file-name conventions from a pinned workspace snapshot. It does not execute a toolchain, so
//! `primary_profile` is the precedence-based guess the worker uses, and every test type carries
//! the file paths that evidenced it.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::AppState;
use crate::domain::Profile;
use crate::error::AppError;
use crate::tenant::TenantId;
use crate::workspace::Tree;
use crate::workspace_view;

/// Schema id of the discovery document.
pub(crate) const DISCOVERY_SCHEMA: &str = "coding.testing.discovery/1";
/// Most language rows returned.
const MAX_LANGUAGES: usize = 32;
/// Most test file paths listed in the response.
const MAX_TEST_FILES: usize = 50;
/// Most evidence paths listed per test type.
const MAX_EVIDENCE: usize = 20;

/// Request body of `POST /api/testing/discover`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DiscoverRequest {
    /// Workspace whose snapshot is inspected.
    pub workspace_id: String,
    /// Optional relative directory prefix limiting language and test-file inspection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
}

/// One detected profile and the root markers that proved it.
#[derive(Debug, Serialize, ToSchema)]
pub struct DetectedProfile {
    /// Toolchain profile name (`rust`, `python`, `js`, `go`, `c`, `java`, `csharp`).
    pub profile: String,
    /// Root marker files found for this profile.
    pub markers: Vec<String>,
    /// Whether the profile's test plan can compute coverage.
    pub supports_coverage: bool,
    /// Whether the profile has a bounded test-name lister.
    pub supports_list_tests: bool,
}

/// Files and bytes for one detected language.
#[derive(Debug, Serialize, ToSchema)]
pub struct LanguageRow {
    /// Language name from the symbol outline.
    pub language: String,
    /// Number of regular files in this language.
    pub files: u64,
    /// Total bytes of those files.
    pub bytes: u64,
}

/// One statically detected test type and its evidence paths.
#[derive(Debug, Serialize, ToSchema)]
pub struct TestTypeRow {
    /// `unit`, `integration`, `e2e` or `bdd`.
    pub kind: String,
    /// Whether at least one matching file was found.
    pub detected: bool,
    /// Number of matching files (before the evidence cap).
    pub count: usize,
    /// Matching paths, bounded at 20.
    pub evidence: Vec<String>,
}

/// Discovery document for one workspace snapshot.
#[derive(Debug, Serialize, ToSchema)]
pub struct DiscoverResponse {
    /// Contract schema id.
    pub schema: String,
    /// Workspace inspected.
    pub workspace_id: String,
    /// Revision of the inspected snapshot.
    pub revision: i64,
    /// Precedence-based primary profile (defaults to `rust` when no marker matched).
    pub primary_profile: String,
    /// Whether a root marker actually proved the primary profile.
    pub primary_detected: bool,
    /// Every profile with a root marker, in worker precedence order.
    pub profiles: Vec<DetectedProfile>,
    /// Language file counts, sorted by files then language (bounded).
    pub languages: Vec<LanguageRow>,
    /// Detected test types with bounded evidence.
    pub test_types: Vec<TestTypeRow>,
    /// Sample test paths, bounded (sorted).
    pub test_files: Vec<String>,
    /// Total test-file count before the sample cap.
    pub test_files_total: usize,
    /// Whether any bounded list was truncated.
    pub truncated: bool,
    /// How detection was performed (never toolchain execution).
    pub method: String,
}

/// Detect toolchains, languages and test types from a workspace snapshot.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid path prefix, `workspace_not_found` (404) and
/// `AppError::Database`.
#[allow(clippy::too_many_lines)] // reason: one linear static discovery pass.
pub(crate) async fn discover(
    state: &AppState,
    tenant: &TenantId,
    req: &DiscoverRequest,
) -> Result<DiscoverResponse, AppError> {
    crate::domain::validate_uuid(&req.workspace_id, "workspace_id")
        .map_err(|error| AppError::BadRequest(error.message))?;
    let prefix = match req.path_prefix.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim().trim_end_matches('/');
            crate::workspace::validate_path(trimmed)
                .map_err(|error| AppError::BadRequest(format!("path_prefix: {error}")))?;
            Some(trimmed.to_owned())
        }
        None => None,
    };
    // Markers, languages and test conventions are all in the path list: no content is read.
    let view =
        workspace_view::load_view(&state.pool, tenant.as_str(), &req.workspace_id, |_, _| {
            BTreeSet::new()
        })
        .await?;

    let mut profiles = Vec::new();
    let mut primary_profile = "rust".to_owned();
    let mut primary_detected = false;
    for profile in [
        Profile::Rust,
        Profile::Python,
        Profile::Js,
        Profile::Go,
        Profile::C,
        Profile::Java,
        Profile::CSharp,
    ] {
        let markers = profile_markers(&view.tree, profile);
        if !markers.is_empty() {
            if !primary_detected {
                primary_detected = true;
                profile.as_str().clone_into(&mut primary_profile);
            }
            profiles.push(DetectedProfile {
                profile: profile.as_str().to_owned(),
                markers,
                supports_coverage: profile.supports_coverage(),
                supports_list_tests: profile.supports_list_tests(),
            });
        }
    }

    let mut language_counts: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut test_types: BTreeMap<&'static str, (usize, Vec<String>)> = BTreeMap::new();
    for kind in ["unit", "integration", "e2e", "bdd"] {
        test_types.insert(kind, (0, Vec::new()));
    }
    let mut test_files: Vec<String> = Vec::new();
    let mut test_files_total = 0usize;
    let mut truncated = false;

    for file in &view.files {
        let path = &file.path;
        if file.is_symlink() || !prefix_matches(path, prefix.as_deref()) {
            continue;
        }
        let language = crate::symbols::language_name(path);
        let entry = language_counts.entry(language).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(1);
        entry.1 = entry.1.saturating_add(workspace_view::file_size(file));
        for kind in classify_test_path(path) {
            if let Some((count, evidence)) = test_types.get_mut(kind) {
                *count = count.saturating_add(1);
                if evidence.len() < MAX_EVIDENCE {
                    evidence.push(path.clone());
                } else {
                    truncated = true;
                }
            }
            test_files_total = test_files_total.saturating_add(1);
            if test_files.len() < MAX_TEST_FILES {
                test_files.push(path.clone());
            } else {
                truncated = true;
            }
        }
    }

    let mut languages: Vec<LanguageRow> = language_counts
        .into_iter()
        .map(|(language, (files, bytes))| LanguageRow {
            language,
            files,
            bytes,
        })
        .collect();
    languages.sort_by(|left, right| {
        right
            .files
            .cmp(&left.files)
            .then_with(|| left.language.cmp(&right.language))
    });
    if languages.len() > MAX_LANGUAGES {
        languages.truncate(MAX_LANGUAGES);
        truncated = true;
    }
    let test_types = test_types
        .into_iter()
        .map(|(kind, (count, evidence))| TestTypeRow {
            kind: kind.to_owned(),
            detected: count > 0,
            count,
            evidence,
        })
        .collect();
    test_files.sort();
    test_files.dedup();
    Ok(DiscoverResponse {
        schema: DISCOVERY_SCHEMA.to_owned(),
        workspace_id: req.workspace_id.to_ascii_lowercase(),
        revision: view.revision,
        primary_profile,
        primary_detected,
        profiles,
        languages,
        test_types,
        test_files,
        test_files_total,
        truncated,
        method: "static_root_markers_and_file_conventions; no toolchain was executed".to_owned(),
    })
}

fn profile_markers(tree: &Tree, profile: Profile) -> Vec<String> {
    let mut found = Vec::new();
    for marker in profile.marker_files() {
        if let Some(extension) = marker.strip_prefix('.') {
            for path in tree.keys() {
                if path.contains('/') {
                    continue;
                }
                if path
                    .rsplit_once('.')
                    .is_some_and(|(_, found_ext)| found_ext.eq_ignore_ascii_case(extension))
                {
                    found.push(path.clone());
                }
            }
        } else if tree.contains_key(*marker) {
            found.push((*marker).to_owned());
        }
    }
    found.sort();
    found.dedup();
    found
}

fn prefix_matches(path: &str, prefix: Option<&str>) -> bool {
    match prefix {
        None => true,
        Some(prefix) => {
            path == prefix
                || (path.len() > prefix.len()
                    && path.starts_with(prefix)
                    && path.as_bytes().get(prefix.len()) == Some(&b'/'))
        }
    }
}

fn classify_test_path(path: &str) -> Vec<&'static str> {
    let lower = path.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);
    let mut kinds = Vec::new();
    if lower.ends_with(".feature") {
        kinds.push("bdd");
        return kinds;
    }
    if lower.starts_with("e2e/")
        || lower.contains("/e2e/")
        || lower.contains("playwright")
        || lower.contains("cypress")
    {
        kinds.push("e2e");
        return kinds;
    }
    let looks_like_test = base.starts_with("test_")
        || base.contains(".test.")
        || base.contains(".spec.")
        || base.contains("_test.")
        || base.contains("_spec.")
        || base.contains(".test-")
        || base.contains(".spec-");
    if !looks_like_test {
        return kinds;
    }
    let under_tests = lower.starts_with("tests/")
        || lower.contains("/tests/")
        || lower.contains("/integration/")
        || lower.starts_with("integration/")
        || lower.contains("integration_");
    if under_tests {
        kinds.push("integration");
    } else {
        kinds.push("unit");
    }
    kinds
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_conventions_classify_test_types() {
        assert_eq!(
            classify_test_path("tests/test_flow.rs"),
            vec!["integration"]
        );
        assert_eq!(classify_test_path("src/lib_test.rs"), vec!["unit"]);
        assert_eq!(classify_test_path("e2e/checkout.spec.ts"), vec!["e2e"]);
        assert_eq!(classify_test_path("specs/flow.feature"), vec!["bdd"]);
        assert_eq!(classify_test_path("src/lib.rs").len(), 0);
    }

    #[test]
    fn profile_markers_are_root_only() {
        let mut tree = Tree::new();
        tree.insert(
            "Cargo.toml".to_owned(),
            crate::workspace::TreeFile::regular(b"".to_vec(), false),
        );
        tree.insert(
            "App.csproj".to_owned(),
            crate::workspace::TreeFile::regular(b"".to_vec(), false),
        );
        tree.insert(
            "nested/pyproject.toml".to_owned(),
            crate::workspace::TreeFile::regular(b"".to_vec(), false),
        );
        assert_eq!(profile_markers(&tree, Profile::Rust), vec!["Cargo.toml"]);
        assert_eq!(profile_markers(&tree, Profile::CSharp), vec!["App.csproj"]);
        assert_eq!(profile_markers(&tree, Profile::Python).len(), 0);
    }
}
