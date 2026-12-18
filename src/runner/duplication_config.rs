//! Bounded, declarative `.jscpd.json` reader and exclusion rules for the `duplication` family.
//!
//! The file is read from the root of one materialized source tree only, capped at
//! [`MAX_JSCPD_CONFIG_BYTES`], parsed with `serde_json` and never executed. Only the supported
//! subset (`path`, `ignore`, `minTokens`, `minLines`, `threshold`) is interpreted; every other
//! key is recorded as ignored. Bad values for a recognized key fail the family with a clear
//! reason instead of being silently approximated.

use std::path::Path;

use globset::{GlobBuilder, GlobMatcher};
use serde_json::Value;

use crate::runner::result::{DuplicationConfigKey, DuplicationConfigReport, DuplicationExclusion};

/// The largest `.jscpd.json` file read, in bytes.
pub(crate) const MAX_JSCPD_CONFIG_BYTES: u64 = 64 * 1024;
/// The most config keys recorded in the report.
pub(crate) const MAX_CONFIG_KEYS: usize = 64;
/// The most exclusion entries recorded in the report.
pub(crate) const MAX_EXCLUSION_REPORTED: usize = 64;

/// Built-in duplication exclusions; `use_default_excludes: false` disables all of them.
pub(crate) const DEFAULT_EXCLUSION_PATTERNS: &[&str] = &[
    "**/generated/**",
    "**/__generated__/**",
    "**/snapshots/**",
    "**/__snapshots__/**",
    "**/locales/**",
    "**/locale/**",
    "**/i18n/**",
    "**/l10n/**",
    "**/*.min.*",
    "**/*.generated.*",
    "**/*.pb.go",
    "**/*_pb2.py",
    "**/*.d.ts",
    "**/*.g.dart",
];

/// Which recognized key a `.jscpd.json` entry named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ConfigKeyKind {
    Path,
    Ignore,
    MinTokens,
    MinLines,
    Threshold,
    Ignored,
}

/// How a config key is classified in the provenance report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConfigKeyStatus {
    /// Recognized key interpreted by the engine.
    Supported,
    /// Recognized but not implemented (reported as `ignored`); `$comment` fields land here.
    Ignored,
    /// Recognized but explicitly unsupported, with a reason (`gitignore`).
    Unsupported,
    /// Not a known `.jscpd.json` key.
    Unknown,
}

/// One `.jscpd.json` key as recorded by the loader (status resolved against the request later).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConfigRecord {
    pub key: String,
    pub kind: ConfigKeyKind,
    pub status: ConfigKeyStatus,
    pub detail: Option<String>,
}

/// The result of reading a source root's `.jscpd.json`.
#[derive(Debug, Clone)]
pub(crate) struct ConfigLoad {
    pub report: DuplicationConfigReport,
    pub records: Vec<ConfigRecord>,
    /// Expanded include patterns from `path`.
    pub path_patterns: Vec<String>,
    /// Original `ignore` entries (additive duplication exclusions).
    pub ignore_entries: Vec<String>,
    pub min_tokens: Option<u32>,
    pub min_lines: Option<u32>,
    pub threshold_bp: Option<u32>,
}

impl ConfigLoad {
    /// Intersect request `scope.include` with this config's `path` patterns.
    #[must_use]
    pub(crate) fn merge_include(&self, request_include: &[String]) -> ScopeIncludeMerge {
        merge_scope_include(request_include, &self.path_patterns)
    }
}

/// Read and parse the tree-root `.jscpd.json` when present.
///
/// # Errors
///
/// A reason string when the file is over the byte cap, not valid JSON, not an object, or a
/// recognized key carries a bad value (negative/non-integer threshold inputs, escaping path
/// entries, malformed globs).
#[allow(clippy::too_many_lines)] // reason: one linear key-by-key parser over the supported subset.
pub(crate) fn load_config(dir: &Path) -> Result<ConfigLoad, String> {
    load_config_for_root(dir, None)
}

/// Read the `.jscpd.json` for one workspace/unit root. `root_label` (the relative root inside
/// the source tree, when the unit runs in a sub-directory) is recorded in the report path so
/// each root carries its own config provenance (`<root>/.jscpd.json`).
///
/// # Errors
///
/// Same failures as [`load_config`].
pub(crate) fn load_config_for_root(
    dir: &Path,
    root_label: Option<&str>,
) -> Result<ConfigLoad, String> {
    let mut load = load_config_raw(dir)?;
    if let Some(label) = root_label {
        let trimmed = label.trim_matches('/');
        if !trimmed.is_empty() {
            load.report.path = format!("{trimmed}/.jscpd.json");
        }
    }
    Ok(load)
}

#[allow(clippy::too_many_lines)] // reason: one linear key-by-key parser over the supported subset.
fn load_config_raw(dir: &Path) -> Result<ConfigLoad, String> {
    let path = dir.join(".jscpd.json");
    let mut report = DuplicationConfigReport::default();
    if !path.exists() {
        return Ok(ConfigLoad {
            report,
            records: Vec::new(),
            path_patterns: Vec::new(),
            ignore_entries: Vec::new(),
            min_tokens: None,
            min_lines: None,
            threshold_bp: None,
        });
    }
    let metadata = std::fs::metadata(&path)
        .map_err(|error| format!(".jscpd.json metadata could not be read: {error}"))?;
    if metadata.len() > MAX_JSCPD_CONFIG_BYTES {
        return Err(format!(
            ".jscpd.json is {} bytes, over the {MAX_JSCPD_CONFIG_BYTES}-byte cap",
            metadata.len()
        ));
    }
    let bytes =
        std::fs::read(&path).map_err(|error| format!(".jscpd.json could not be read: {error}"))?;
    let read_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if read_len > MAX_JSCPD_CONFIG_BYTES {
        return Err(format!(
            ".jscpd.json is {} bytes, over the {MAX_JSCPD_CONFIG_BYTES}-byte cap",
            bytes.len()
        ));
    }
    report.present = true;
    report.sha256 = Some(crate::workspace::sha256_hex(&bytes));
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|error| format!(".jscpd.json is not valid JSON: {error}"))?;
    let Some(object) = value.as_object() else {
        return Err(".jscpd.json must be a JSON object".to_owned());
    };
    let mut load = ConfigLoad {
        report,
        records: Vec::new(),
        path_patterns: Vec::new(),
        ignore_entries: Vec::new(),
        min_tokens: None,
        min_lines: None,
        threshold_bp: None,
    };
    for (key, value) in object {
        let (kind, status, detail) = match key.as_str() {
            "$comment" => (
                ConfigKeyKind::Ignored,
                ConfigKeyStatus::Ignored,
                Some("comment field; ignored".to_owned()),
            ),
            "path" => {
                let entries = parse_string_list("path", value)?;
                let mut entries_validated = Vec::new();
                for entry in entries {
                    let normalised = normalise_entry("path", &entry)?;
                    entries_validated.push(normalised);
                }
                for entry in &entries_validated {
                    load.path_patterns.extend(expand_entry(entry));
                }
                (ConfigKeyKind::Path, ConfigKeyStatus::Supported, None)
            }
            "ignore" => {
                let entries = parse_string_list("ignore", value)?;
                let mut entries_validated = Vec::new();
                for entry in &entries {
                    let normalised = normalise_entry("ignore", entry)?;
                    entries_validated.push(normalised);
                }
                load.ignore_entries.extend(entries_validated);
                (ConfigKeyKind::Ignore, ConfigKeyStatus::Supported, None)
            }
            "minTokens" => {
                let tokens = parse_u32_bound("minTokens", value, 1, 100_000)?;
                load.min_tokens = Some(tokens);
                (ConfigKeyKind::MinTokens, ConfigKeyStatus::Supported, None)
            }
            "minLines" => {
                let lines = parse_u32_bound("minLines", value, 1, 10_000)?;
                load.min_lines = Some(lines);
                (ConfigKeyKind::MinLines, ConfigKeyStatus::Supported, None)
            }
            "threshold" => {
                let threshold = parse_threshold_bp(value)?;
                load.threshold_bp = Some(threshold);
                (ConfigKeyKind::Threshold, ConfigKeyStatus::Supported, None)
            }
            "reporters" | "absolute" => (
                ConfigKeyKind::Ignored,
                ConfigKeyStatus::Ignored,
                Some("recognized; not implemented".to_owned()),
            ),
            "gitignore" => (
                ConfigKeyKind::Ignored,
                ConfigKeyStatus::Unsupported,
                Some(
                    "gitignore filtering is not implemented; pass ignore entries in \
                     input.analyze.scope.exclude"
                        .to_owned(),
                ),
            ),
            other => (
                ConfigKeyKind::Ignored,
                ConfigKeyStatus::Unknown,
                Some(format!("unknown key {other:?}; ignored")),
            ),
        };
        if matches!(key.as_str(), "reporters" | "absolute" | "gitignore") {
            load.report.unimplemented.push(key.clone());
        }
        load.records.push(ConfigRecord {
            key: key.clone(),
            kind,
            status,
            detail,
        });
    }
    load.records.truncate(MAX_CONFIG_KEYS);
    Ok(load)
}

/// Resolve a record's status against whether the request overrode the field.
pub(crate) fn config_key(
    record: &ConfigRecord,
    applied: bool,
    superseded_by: Option<&str>,
) -> DuplicationConfigKey {
    let non_supported_status = match record.status {
        ConfigKeyStatus::Ignored => Some("ignored"),
        ConfigKeyStatus::Unsupported => Some("unsupported"),
        ConfigKeyStatus::Unknown => Some("unknown"),
        ConfigKeyStatus::Supported => None,
    };
    if let Some(status) = non_supported_status {
        return DuplicationConfigKey {
            key: record.key.clone(),
            status: status.to_owned(),
            detail: record.detail.clone(),
        };
    }
    if applied {
        DuplicationConfigKey {
            key: record.key.clone(),
            status: "applied".to_owned(),
            detail: None,
        }
    } else {
        DuplicationConfigKey {
            key: record.key.clone(),
            status: "superseded".to_owned(),
            detail: superseded_by.map(str::to_owned),
        }
    }
}

fn parse_string_list(key: &str, value: &Value) -> Result<Vec<String>, String> {
    match value {
        Value::String(single) => Ok(vec![single.clone()]),
        Value::Array(values) => {
            let mut out = Vec::with_capacity(values.len());
            for item in values {
                let Some(text) = item.as_str() else {
                    return Err(format!(".jscpd.json {key} entries must be strings"));
                };
                out.push(text.to_owned());
            }
            Ok(out)
        }
        _ => Err(format!(
            ".jscpd.json {key} must be a string or an array of strings"
        )),
    }
}

fn parse_u32_bound(key: &str, value: &Value, min: u32, max: u32) -> Result<u32, String> {
    let Some(number) = value.as_u64() else {
        return Err(format!(
            ".jscpd.json {key} must be an integer between {min} and {max}"
        ));
    };
    let number = u32::try_from(number)
        .map_err(|_| format!(".jscpd.json {key} is out of range ({min}..={max})"))?;
    if !(min..=max).contains(&number) {
        return Err(format!(".jscpd.json {key} is out of range ({min}..={max})"));
    }
    Ok(number)
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // reason: range-checked 0..=10000 float rounded to a small integer.
fn parse_threshold_bp(value: &Value) -> Result<u32, String> {
    let Some(threshold) = value.as_f64() else {
        return Err(".jscpd.json threshold must be a number between 0 and 100".to_owned());
    };
    if !threshold.is_finite() || !(0.0..=100.0).contains(&threshold) {
        return Err(".jscpd.json threshold must be a finite number between 0 and 100".to_owned());
    }
    let basis_points = (threshold * 100.0).round();
    let basis_points = if basis_points.is_nan() {
        0.0
    } else {
        basis_points
    };
    Ok((basis_points.clamp(0.0, 10_000.0)).round() as u32)
}

/// Normalise a `.jscpd.json` `path`/`ignore` entry the way jscpd callers spell it: strip
/// leading `./`, strip trailing `/`, and accept `.` as the tree root. Rejects absolute paths,
/// backslashes, `..` and malformed globs.
fn normalise_entry(key: &str, entry: &str) -> Result<String, String> {
    if entry.is_empty() || entry.len() > 256 {
        return Err(format!(".jscpd.json {key} entry must be 1..=256 bytes"));
    }
    if entry.starts_with('/') || entry.contains('\\') {
        return Err(format!(
            ".jscpd.json {key} entry {entry:?} is not a relative path"
        ));
    }
    let mut normalised = entry.trim_end_matches('/').to_owned();
    while let Some(stripped) = normalised.strip_prefix("./") {
        normalised = stripped.to_owned();
    }
    if normalised.is_empty() || normalised == "." {
        return Ok(".".to_owned());
    }
    for component in normalised.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return Err(format!(
                ".jscpd.json {key} entry {entry:?} escapes the source tree"
            ));
        }
    }
    if normalised
        .chars()
        .any(|c| matches!(c, '*' | '?' | '[' | ']' | '{' | '}'))
        && compile_glob(&normalised).is_err()
    {
        return Err(format!(
            ".jscpd.json {key} entry {entry:?} is a malformed glob"
        ));
    }
    Ok(normalised)
}

fn has_glob_meta(entry: &str) -> bool {
    entry
        .chars()
        .any(|c| matches!(c, '*' | '?' | '[' | ']' | '{' | '}'))
}

fn expand_entry(entry: &str) -> Vec<String> {
    if entry == "." {
        return vec!["**".to_owned()];
    }
    if has_glob_meta(entry) {
        vec![entry.to_owned()]
    } else {
        vec![entry.to_owned(), format!("{entry}/**")]
    }
}

fn compile_glob(pattern: &str) -> Result<GlobMatcher, String> {
    GlobBuilder::new(pattern)
        .literal_separator(true)
        .build()
        .map(|glob| glob.compile_matcher())
        .map_err(|error| format!("glob {pattern:?}: {error}"))
}

/// One compiled `ignore` entry from `.jscpd.json` or the request.
#[derive(Debug, Clone)]
struct IgnoreRule {
    label: String,
    matchers: Vec<GlobMatcher>,
}

/// The exclusions applied to the duplication family only (never structure or complexity):
/// the built-in default rules (unless disabled) plus additive `.jscpd.json` `ignore` entries.
#[derive(Debug, Clone)]
pub(crate) struct ExclusionRules {
    default_enabled: bool,
    ignore: Vec<IgnoreRule>,
}

impl ExclusionRules {
    /// Compile the rules from the default-exclusion switch and additive ignore entries.
    ///
    /// # Errors
    ///
    /// A reason string when an ignore entry is not a valid glob.
    pub(crate) fn build(default_enabled: bool, ignore_entries: &[String]) -> Result<Self, String> {
        let mut ignore = Vec::with_capacity(ignore_entries.len());
        for entry in ignore_entries {
            let mut matchers = Vec::new();
            for pattern in expand_entry(entry) {
                matchers.push(compile_glob(&pattern)?);
            }
            ignore.push(IgnoreRule {
                label: entry.clone(),
                matchers,
            });
        }
        Ok(Self {
            default_enabled,
            ignore,
        })
    }

    /// No exclusions at all (used by structure/complexity and by the legacy detector default
    /// when default rules are disabled).
    pub(crate) fn none() -> Self {
        Self {
            default_enabled: false,
            ignore: Vec::new(),
        }
    }

    /// Whether the path is excluded, and the label of the first matching rule.
    pub(crate) fn matched_label(&self, path: &str) -> Option<String> {
        if self.default_enabled
            && let Some(index) = default_excluded_index(path)
        {
            return DEFAULT_EXCLUSION_PATTERNS
                .get(index)
                .map(|rule| (*rule).to_owned());
        }
        for rule in &self.ignore {
            if rule.matchers.iter().any(|matcher| matcher.is_match(path)) {
                return Some(rule.label.clone());
            }
        }
        None
    }

    /// Whether the path is excluded by any rule.
    pub(crate) fn is_excluded(&self, path: &str) -> bool {
        self.matched_label(path).is_some()
    }

    /// The report descriptors: `(pattern, source)` for every active rule, bounded.
    pub(crate) fn descriptors(&self) -> Vec<(String, &'static str)> {
        let mut out = Vec::new();
        if self.default_enabled {
            for pattern in DEFAULT_EXCLUSION_PATTERNS {
                out.push(((*pattern).to_owned(), "default"));
            }
        }
        for rule in &self.ignore {
            out.push((rule.label.clone(), "repo_config"));
        }
        out.truncate(MAX_EXCLUSION_REPORTED);
        out
    }

    /// Build the bounded `exclusions` report entries with matched file counts.
    pub(crate) fn report(
        &self,
        matched: &std::collections::BTreeMap<String, u64>,
    ) -> Vec<DuplicationExclusion> {
        self.descriptors()
            .into_iter()
            .map(|(pattern, source)| DuplicationExclusion {
                matched_files: matched.get(&pattern).copied().unwrap_or(0),
                pattern,
                source: source.to_owned(),
            })
            .collect()
    }
}

/// Index of the first built-in default rule that excludes `path`, or `None`.
fn default_excluded_index(path: &str) -> Option<usize> {
    let normalised = path.replace('\\', "/").to_ascii_lowercase();
    let mut name = "";
    let mut segments: Vec<&str> = Vec::new();
    for segment in normalised.split('/') {
        segments.push(segment);
        name = segment;
    }
    if let Some(index) = segments.iter().position(|segment| {
        matches!(
            *segment,
            "generated"
                | "__generated__"
                | "snapshots"
                | "__snapshots__"
                | "locales"
                | "locale"
                | "i18n"
                | "l10n"
        )
    }) {
        let pattern = match segments[index] {
            "generated" => "**/generated/**",
            "__generated__" => "**/__generated__/**",
            "snapshots" => "**/snapshots/**",
            "__snapshots__" => "**/__snapshots__/**",
            "locales" => "**/locales/**",
            "locale" => "**/locale/**",
            "i18n" => "**/i18n/**",
            "l10n" => "**/l10n/**",
            _ => return None,
        };
        return DEFAULT_EXCLUSION_PATTERNS
            .iter()
            .position(|candidate| *candidate == pattern);
    }
    if name.contains(".min.") {
        return DEFAULT_EXCLUSION_PATTERNS
            .iter()
            .position(|pattern| *pattern == "**/*.min.*");
    }
    if name.contains(".generated.") {
        return DEFAULT_EXCLUSION_PATTERNS
            .iter()
            .position(|pattern| *pattern == "**/*.generated.*");
    }
    for (suffix, pattern) in [
        (".pb.go", "**/*.pb.go"),
        ("_pb2.py", "**/*_pb2.py"),
        (".d.ts", "**/*.d.ts"),
        (".g.dart", "**/*.g.dart"),
    ] {
        if name.ends_with(suffix) {
            return DEFAULT_EXCLUSION_PATTERNS
                .iter()
                .position(|candidate| *candidate == pattern);
        }
    }
    None
}

/// Whether the built-in default rules exclude `path`.
#[must_use]
pub(crate) fn default_excluded(path: &str) -> bool {
    default_excluded_index(path).is_some()
}

/// A pattern that matches no relative source path; used when request `include` and repo config
/// `path` are disjoint so an empty include list is never mistaken for "no filter".
pub(crate) const NO_MATCH_INCLUDE_PATTERN: &str = "/**";

/// Result of intersecting request `scope.include` patterns with repo config `path` patterns.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ScopeIncludeMerge {
    /// Effective include globs. When disjoint this is `[NO_MATCH_INCLUDE_PATTERN]`.
    pub patterns: Vec<String>,
    /// True when both sides were present and no path can satisfy both.
    pub disjoint: bool,
}

/// Intersect request `scope.include` with expanded `.jscpd.json` `path` patterns instead of
/// dropping the repo config when the request supplies an include.
///
/// Neither side present (`[]`) yields `[]` (unrestricted). When only one side is present it
/// applies unchanged. When both are present every pair is intersected where the glob structure
/// determines a sound intersection; an empty result is represented as a non-matching include
/// plus `disjoint = true`.
#[must_use]
pub(crate) fn merge_scope_include(
    request_include: &[String],
    path_patterns: &[String],
) -> ScopeIncludeMerge {
    if request_include.is_empty() {
        return ScopeIncludeMerge {
            patterns: path_patterns.to_vec(),
            disjoint: false,
        };
    }
    if path_patterns.is_empty() {
        return ScopeIncludeMerge {
            patterns: request_include.to_vec(),
            disjoint: false,
        };
    }
    let mut merged = std::collections::BTreeSet::new();
    for request in request_include {
        for config in path_patterns {
            if let Some(pattern) = intersect_globs(request, config) {
                merged.insert(pattern);
            }
        }
    }
    if merged.is_empty() {
        ScopeIncludeMerge {
            patterns: vec![NO_MATCH_INCLUDE_PATTERN.to_owned()],
            disjoint: true,
        }
    } else {
        ScopeIncludeMerge {
            patterns: merged.into_iter().collect(),
            disjoint: false,
        }
    }
}

fn static_glob_prefix(pattern: &str) -> &str {
    let end = pattern
        .find(|character| matches!(character, '*' | '?' | '[' | ']' | '{' | '}'))
        .unwrap_or(pattern.len());
    pattern[..end].trim_end_matches('/')
}

fn prefix_contains(parent: &str, child: &str) -> bool {
    if parent.is_empty() || has_glob_meta(parent) {
        return false;
    }
    child == parent
        || child
            .strip_prefix(parent)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn intersect_dir_with_pattern(dir: &str, pattern: &str) -> Option<String> {
    if !has_glob_meta(pattern) {
        return prefix_contains(dir, pattern).then(|| pattern.to_owned());
    }
    let static_prefix = static_glob_prefix(pattern);
    if !has_glob_meta(dir) {
        if prefix_contains(dir, static_prefix) {
            return Some(pattern.to_owned());
        }
        if static_prefix.is_empty() && pattern.starts_with("**/") {
            return Some(format!("{dir}/{pattern}"));
        }
        return None;
    }
    if dir.starts_with("**/") {
        let rest = dir.trim_start_matches("**/");
        if static_prefix.is_empty() {
            return Some(format!("**/{rest}/**"));
        }
        return Some(format!("{static_prefix}/**/{rest}/**"));
    }
    None
}

fn intersect_globs(left: &str, right: &str) -> Option<String> {
    if left == right {
        return Some(left.to_owned());
    }
    if left == "**" {
        return Some(right.to_owned());
    }
    if right == "**" {
        return Some(left.to_owned());
    }
    match (left.strip_suffix("/**"), right.strip_suffix("/**")) {
        (Some(left_dir), Some(right_dir)) => {
            if prefix_contains(right_dir, left_dir) {
                Some(format!("{left_dir}/**"))
            } else if prefix_contains(left_dir, right_dir) {
                Some(format!("{right_dir}/**"))
            } else if right_dir.starts_with("**/") && !has_glob_meta(left_dir) {
                Some(format!(
                    "{left_dir}/**/{}",
                    right_dir.trim_start_matches("**/")
                ))
            } else if left_dir.starts_with("**/") && !has_glob_meta(right_dir) {
                Some(format!(
                    "{right_dir}/**/{}",
                    left_dir.trim_start_matches("**/")
                ))
            } else {
                None
            }
        }
        (Some(dir), None) => intersect_dir_with_pattern(dir, right),
        (None, Some(dir)) => intersect_dir_with_pattern(dir, left),
        (None, None) => {
            if !has_glob_meta(left) && !has_glob_meta(right) {
                (left == right).then(|| left.to_owned())
            } else if prefix_contains(static_glob_prefix(right), left) {
                Some(left.to_owned())
            } else if prefix_contains(static_glob_prefix(left), right) {
                Some(right.to_owned())
            } else {
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "coding-jscpd-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("tree");
        dir
    }

    #[test]
    fn planningstool_config_is_parsed_with_provenance() {
        let dir = temp_dir("planningstool");
        std::fs::write(
            dir.join(".jscpd.json"),
            r#"{
              "$comment": "Copy-paste detection.",
              "path": ["app", "tests", "widget/src"],
              "ignore": ["**/__pycache__/**", "**/dist/**", "**/i18n/locales/**"],
              "minTokens": 50,
              "minLines": 6,
              "threshold": 1,
              "reporters": ["console"],
              "absolute": false,
              "gitignore": true
            }"#,
        )
        .expect("config");
        let load = load_config(&dir).expect("valid config");
        assert!(load.report.present);
        let sha = load.report.sha256.expect("sha256");
        assert_eq!(sha.len(), 64);
        assert_eq!(load.min_tokens, Some(50));
        assert_eq!(load.min_lines, Some(6));
        assert_eq!(load.threshold_bp, Some(100));
        assert_eq!(
            load.ignore_entries,
            vec![
                "**/__pycache__/**".to_owned(),
                "**/dist/**".to_owned(),
                "**/i18n/locales/**".to_owned()
            ]
        );
        assert!(load.path_patterns.contains(&"app".to_owned()));
        assert!(load.path_patterns.contains(&"app/**".to_owned()));
        assert!(load.path_patterns.contains(&"tests/**".to_owned()));
        assert!(load.path_patterns.contains(&"widget/src/**".to_owned()));
        let status = |key: &str| {
            load.records
                .iter()
                .find(|record| record.key == key)
                .expect(key)
                .kind
                .clone()
        };
        assert_eq!(status("$comment"), ConfigKeyKind::Ignored);
        assert_eq!(status("reporters"), ConfigKeyKind::Ignored);
        assert_eq!(status("absolute"), ConfigKeyKind::Ignored);
        assert_eq!(status("gitignore"), ConfigKeyKind::Ignored);
        assert_eq!(
            config_key(
                load.records
                    .iter()
                    .find(|record| record.key == "minTokens")
                    .expect("minTokens"),
                false,
                Some("input.analyze.duplication.min_tokens")
            )
            .status,
            "superseded"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn threshold_is_rounded_half_up_to_basis_points() {
        assert_eq!(parse_threshold_bp(&serde_json::json!(1)).unwrap(), 100);
        assert_eq!(parse_threshold_bp(&serde_json::json!(1.25)).unwrap(), 125);
        assert_eq!(parse_threshold_bp(&serde_json::json!(0.5)).unwrap(), 50);
        assert_eq!(parse_threshold_bp(&serde_json::json!(0)).unwrap(), 0);
        assert_eq!(parse_threshold_bp(&serde_json::json!(100)).unwrap(), 10_000);
        for bad in [
            serde_json::json!(-1),
            serde_json::json!(101),
            serde_json::json!("1"),
            serde_json::json!(null),
        ] {
            assert!(parse_threshold_bp(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn bad_known_values_and_escaping_entries_fail_the_family() {
        let dir = temp_dir("bad");
        for config in [
            r#"{"minTokens": -1}"#,
            r#"{"minTokens": "50"}"#,
            r#"{"minLines": 0}"#,
            r#"{"path": ["../outside"]}"#,
            r#"{"path": ["/abs"]}"#,
            r#"{"ignore": ["a/../b"]}"#,
            r#"{"ignore": ["["]}"#,
            r#"{"threshold": 101}"#,
            "[]",
        ] {
            std::fs::write(dir.join(".jscpd.json"), config).expect("config");
            assert!(load_config(&dir).is_err(), "{config} must fail");
        }
        std::fs::write(dir.join(".jscpd.json"), vec![b' '; 65 * 1024]).expect("oversize");
        assert!(load_config(&dir).is_err(), "over the 64 KiB cap must fail");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn absent_config_is_reported_without_error() {
        let dir = temp_dir("absent");
        let load = load_config(&dir).expect("absent is fine");
        assert!(!load.report.present);
        assert!(load.report.sha256.is_none());
        assert_eq!(load.records.len(), 0);
        assert!(load.min_tokens.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_and_ignore_exclusions_match_as_documented() {
        for (path, expected) in [
            ("src/generated/a.py", true),
            ("__generated__/b.py", true),
            ("__snapshots__/c.py", true),
            ("locales/d.py", true),
            ("src/app.min.js", true),
            ("src/app.generated.ts", true),
            ("proto/x.pb.go", true),
            ("x_pb2.py", true),
            ("types.d.ts", true),
            ("model.g.dart", true),
            ("src/ordinary.py", false),
        ] {
            assert_eq!(default_excluded(path), expected, "{path}");
        }
        let defaults = ExclusionRules::build(true, &[]).expect("rules");
        assert!(defaults.is_excluded("src/generated/a.py"));
        let disabled = ExclusionRules::build(false, &[]).expect("rules");
        assert!(!disabled.is_excluded("src/generated/a.py"));
        let with_ignore = ExclusionRules::build(true, &["ignored/**".to_owned()]).expect("rules");
        assert!(with_ignore.is_excluded("ignored/x.py"));
        assert_eq!(
            with_ignore.matched_label("ignored/x.py").as_deref(),
            Some("ignored/**")
        );
        let report = with_ignore.report(&std::collections::BTreeMap::from([(
            "ignored/**".to_owned(),
            2u64,
        )]));
        assert!(report.iter().any(|entry| {
            entry.pattern == "ignored/**"
                && entry.source == "repo_config"
                && entry.matched_files == 2
        }));
    }

    #[test]
    fn entries_normalise_jscpd_spellings_and_report_unimplemented_keys() {
        let dir = temp_dir("normalise");
        std::fs::write(
            dir.join(".jscpd.json"),
            r#"{
              "path": ["./app", "widget/src/", "."],
              "ignore": ["./dist/", "**/snapshots/**"],
              "gitignore": true,
              "absolute": false,
              "reporters": ["console"]
            }"#,
        )
        .expect("config");
        let load = load_config(&dir).expect("valid config");
        assert!(load.path_patterns.contains(&"app".to_owned()));
        assert!(load.path_patterns.contains(&"app/**".to_owned()));
        assert!(load.path_patterns.contains(&"widget/src/**".to_owned()));
        assert!(load.path_patterns.contains(&"**".to_owned()));
        assert_eq!(
            load.ignore_entries,
            vec!["dist".to_owned(), "**/snapshots/**".to_owned()]
        );
        let mut unimplemented = load.report.unimplemented.clone();
        unimplemented.sort();
        assert_eq!(
            unimplemented,
            vec![
                "absolute".to_owned(),
                "gitignore".to_owned(),
                "reporters".to_owned()
            ]
        );
        let rules = ExclusionRules::build(false, &load.ignore_entries).expect("rules");
        assert!(rules.is_excluded("dist/build.py"));
        assert!(rules.is_excluded("a/b/snapshots/x.py"));
        assert!(!rules.is_excluded("nested/dist/build.py"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unsupported_and_unknown_keys_are_classified_with_reasons() {
        let dir = temp_dir("classify");
        std::fs::write(
            dir.join(".jscpd.json"),
            r#"{"gitignore": true, "reporters": ["console"], "silent": true}"#,
        )
        .expect("config");
        let load = load_config(&dir).expect("valid config");
        let record = |key: &str| {
            load.records
                .iter()
                .find(|record| record.key == key)
                .expect(key)
                .clone()
        };
        assert_eq!(record("gitignore").status, ConfigKeyStatus::Unsupported);
        let gitignore = config_key(&record("gitignore"), false, None);
        assert_eq!(gitignore.status, "unsupported");
        assert!(
            gitignore
                .detail
                .as_deref()
                .is_some_and(|detail| detail.contains("not implemented")),
            "{gitignore:?}"
        );
        assert_eq!(record("reporters").status, ConfigKeyStatus::Ignored);
        assert_eq!(
            config_key(&record("reporters"), false, None).status,
            "ignored"
        );
        assert_eq!(record("silent").status, ConfigKeyStatus::Unknown);
        let unknown = config_key(&record("silent"), false, None);
        assert_eq!(unknown.status, "unknown");
        assert!(
            unknown
                .detail
                .as_deref()
                .is_some_and(|detail| detail.contains("unknown key")),
            "{unknown:?}"
        );
        assert!(load.report.unimplemented.contains(&"gitignore".to_owned()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn per_root_config_report_records_the_root_relative_path() {
        let dir = temp_dir("per-root");
        std::fs::write(dir.join(".jscpd.json"), r#"{"minTokens": 20}"#).expect("config");
        let root = load_config_for_root(&dir, Some("services/api")).expect("root config");
        assert!(root.report.present);
        assert_eq!(root.report.path, "services/api/.jscpd.json");
        let rootless = load_config(&dir).expect("root config");
        assert_eq!(rootless.report.path, ".jscpd.json");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn repo_config_path_intersects_request_include_instead_of_being_dropped() {
        let config_paths = expand_entries(&["app", "widget/src"]);
        let merged = merge_scope_include(&["app/**".to_owned()], &config_paths);
        assert!(!merged.disjoint, "{merged:?}");
        assert_eq!(merged.patterns, vec!["app".to_owned(), "app/**".to_owned()]);
        let narrower = merge_scope_include(&["app/src/**".to_owned()], &config_paths);
        assert_eq!(narrower.patterns, vec!["app/src/**".to_owned()]);
        let suffix = merge_scope_include(&["**/*.ts".to_owned()], &config_paths);
        assert_eq!(
            suffix.patterns,
            vec!["app/**/*.ts".to_owned(), "widget/src/**/*.ts".to_owned()]
        );
        let disjoint = merge_scope_include(&["other/**".to_owned()], &config_paths);
        assert!(disjoint.disjoint);
        assert_eq!(disjoint.patterns, vec![NO_MATCH_INCLUDE_PATTERN.to_owned()]);
        // Request include wins when no repo config path exists; no request include keeps config.
        assert_eq!(
            merge_scope_include(&["src/**".to_owned()], &[]).patterns,
            vec!["src/**".to_owned()]
        );
        assert_eq!(
            merge_scope_include(&[], &config_paths).patterns,
            config_paths
        );
        assert!(
            merge_scope_include(&[], &[]).patterns.is_empty(),
            "no include on either side stays unrestricted"
        );
    }

    fn expand_entries(entries: &[&str]) -> Vec<String> {
        let mut expanded = Vec::new();
        for entry in entries {
            expanded.extend(expand_entry(entry));
        }
        expanded
    }
}
