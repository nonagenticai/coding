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

/// One `.jscpd.json` key as recorded by the loader (status resolved against the request later).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConfigRecord {
    pub key: String,
    pub kind: ConfigKeyKind,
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

/// Read and parse the tree-root `.jscpd.json` when present.
///
/// # Errors
///
/// A reason string when the file is over the byte cap, not valid JSON, not an object, or a
/// recognized key carries a bad value (negative/non-integer threshold inputs, escaping path
/// entries, malformed globs).
#[allow(clippy::too_many_lines)] // reason: one linear key-by-key parser over the supported subset.
pub(crate) fn load_config(dir: &Path) -> Result<ConfigLoad, String> {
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
        let (kind, detail) = match key.as_str() {
            "$comment" => (
                ConfigKeyKind::Ignored,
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
                (ConfigKeyKind::Path, None)
            }
            "ignore" => {
                let entries = parse_string_list("ignore", value)?;
                let mut entries_validated = Vec::new();
                for entry in &entries {
                    let normalised = normalise_entry("ignore", entry)?;
                    entries_validated.push(normalised);
                }
                load.ignore_entries.extend(entries_validated);
                (ConfigKeyKind::Ignore, None)
            }
            "minTokens" => {
                let tokens = parse_u32_bound("minTokens", value, 1, 100_000)?;
                load.min_tokens = Some(tokens);
                (ConfigKeyKind::MinTokens, None)
            }
            "minLines" => {
                let lines = parse_u32_bound("minLines", value, 1, 10_000)?;
                load.min_lines = Some(lines);
                (ConfigKeyKind::MinLines, None)
            }
            "threshold" => {
                let threshold = parse_threshold_bp(value)?;
                load.threshold_bp = Some(threshold);
                (ConfigKeyKind::Threshold, None)
            }
            "reporters" | "absolute" => (
                ConfigKeyKind::Ignored,
                Some("recognized; not implemented".to_owned()),
            ),
            "gitignore" => (
                ConfigKeyKind::Ignored,
                Some("recognized; gitignore is not implemented".to_owned()),
            ),
            other => (
                ConfigKeyKind::Ignored,
                Some(format!("unknown key {other:?}; ignored")),
            ),
        };
        if matches!(key.as_str(), "reporters" | "absolute" | "gitignore") {
            load.report.unimplemented.push(key.clone());
        }
        load.records.push(ConfigRecord {
            key: key.clone(),
            kind,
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
    match record.kind {
        ConfigKeyKind::Ignored => DuplicationConfigKey {
            key: record.key.clone(),
            status: "ignored".to_owned(),
            detail: record.detail.clone(),
        },
        _ if applied => DuplicationConfigKey {
            key: record.key.clone(),
            status: "applied".to_owned(),
            detail: None,
        },
        _ => DuplicationConfigKey {
            key: record.key.clone(),
            status: "superseded".to_owned(),
            detail: superseded_by.map(str::to_owned),
        },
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
}
