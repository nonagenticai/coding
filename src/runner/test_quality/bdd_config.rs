//! Bounded, declarative `.coding-bdd.json` reader.
//!
//! An executor with a fixed step list has no step definitions to read, so the file says what its
//! steps do. It is read from the tree root only, capped at [`MAX_CONFIG_BYTES`], parsed with
//! `serde_json` and never executed:
//!
//! ```json
//! {
//!   "act": ["I open {string}", "I click {string}"],
//!   "check": ["I expect to see {string}"],
//!   "checkAbsence": ["I expect not to see {string}"],
//!   "checkStatus": ["the response status is {int}"]
//! }
//! ```
//!
//! Every key is optional and holds a list of patterns. A pattern is the whole step without its
//! keyword, in which `{string}` stands for a quoted text, `{int}` and `{float}` for a number,
//! `{word}` for text without spaces and any other `{name}` for any text. A pattern that starts
//! with `^` is a regular expression. `$comment` and `$schema` are ignored; any other key or a
//! bad value makes the file invalid instead of being approximated.

use std::path::Path;

use regex::{Regex, RegexBuilder};
use serde_json::Value;

use super::steps::StepChecks;

/// The name of the file, in the tree root.
pub(crate) const CONFIG_NAME: &str = ".coding-bdd.json";
/// The largest file read, in bytes.
const MAX_CONFIG_BYTES: u64 = 64 * 1024;
/// The most patterns over all lists.
const MAX_PATTERNS: usize = 1_000;
/// The longest pattern, in bytes.
const MAX_PATTERN_BYTES: usize = 512;
/// The largest compiled pattern, in bytes.
const MAX_COMPILED_BYTES: usize = 256 * 1024;

/// What the steps of an executor without step definitions do.
#[derive(Debug, Default)]
pub(crate) struct StepList {
    patterns: Vec<(Regex, StepChecks)>,
}

impl StepList {
    pub(crate) fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    pub(crate) fn len(&self) -> usize {
        self.patterns.len()
    }

    /// What each pattern that matches `step` says about it.
    pub(crate) fn matching(&self, step: &str) -> Vec<StepChecks> {
        self.patterns
            .iter()
            .filter(|(pattern, _)| pattern.is_match(step))
            .map(|(_, checks)| *checks)
            .collect()
    }
}

/// Read the file from a materialised tree; `None` when there is none.
///
/// # Errors
///
/// The reason the file cannot be used.
pub(crate) fn read(dir: &Path) -> Result<Option<StepList>, String> {
    let path = dir.join(CONFIG_NAME);
    let Ok(metadata) = std::fs::symlink_metadata(&path) else {
        return Ok(None);
    };
    if !metadata.is_file() {
        return Err(format!("{CONFIG_NAME} is not a regular file"));
    }
    if metadata.len() > MAX_CONFIG_BYTES {
        return Err(too_large(metadata.len()));
    }
    let bytes = std::fs::read(&path)
        .map_err(|error| format!("{CONFIG_NAME} could not be read: {error}"))?;
    parse(&bytes).map(Some)
}

/// Parse the contents of the file.
///
/// # Errors
///
/// The reason the file cannot be used.
pub(crate) fn parse(bytes: &[u8]) -> Result<StepList, String> {
    let length = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if length > MAX_CONFIG_BYTES {
        return Err(too_large(length));
    }
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|error| format!("{CONFIG_NAME} is not valid JSON: {error}"))?;
    let Some(object) = value.as_object() else {
        return Err(format!("{CONFIG_NAME} must be a JSON object"));
    };
    let mut list = StepList::default();
    for (key, value) in object {
        let checks = match key.as_str() {
            "$comment" | "$schema" => continue,
            "act" => StepChecks::default(),
            "check" => StepChecks {
                asserts: true,
                ..StepChecks::default()
            },
            "checkAbsence" => StepChecks {
                asserts: true,
                absence_only: true,
                checks_status: false,
            },
            "checkStatus" => StepChecks {
                asserts: true,
                absence_only: false,
                checks_status: true,
            },
            other => return Err(format!("{CONFIG_NAME} has an unknown key {other:?}")),
        };
        let not_strings = || format!("{CONFIG_NAME} {key} must be an array of strings");
        for entry in value.as_array().ok_or_else(not_strings)? {
            let pattern = entry.as_str().ok_or_else(not_strings)?;
            if list.patterns.len() >= MAX_PATTERNS {
                return Err(format!(
                    "{CONFIG_NAME} has more than {MAX_PATTERNS} patterns"
                ));
            }
            list.patterns.push((compile(key, pattern)?, checks));
        }
    }
    Ok(list)
}

fn too_large(length: u64) -> String {
    format!("{CONFIG_NAME} is {length} bytes, over the {MAX_CONFIG_BYTES}-byte cap")
}

fn compile(key: &str, pattern: &str) -> Result<Regex, String> {
    let pattern = pattern.trim();
    if pattern.is_empty() || pattern.len() > MAX_PATTERN_BYTES {
        return Err(format!(
            "{CONFIG_NAME} {key} patterns must be 1..={MAX_PATTERN_BYTES} bytes"
        ));
    }
    let source = if pattern.starts_with('^') {
        pattern.to_owned()
    } else {
        expression(pattern)
    };
    RegexBuilder::new(&source)
        .size_limit(MAX_COMPILED_BYTES)
        .build()
        .map_err(|_| format!("{CONFIG_NAME} {key} pattern {pattern:?} is not usable"))
}

/// The regular expression for a pattern with `{…}` placeholders.
fn expression(pattern: &str) -> String {
    let mut source = "^".to_owned();
    let mut rest = pattern;
    while let Some((before, after)) = rest.split_once('{') {
        let Some((name, tail)) = after.split_once('}') else {
            break;
        };
        source.push_str(&regex::escape(before));
        source.push_str(match name {
            "string" => r#"(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')"#,
            "int" => r"-?\d+",
            "float" => r"-?\d*\.?\d+",
            "word" => r"\S+",
            _ => ".+",
        });
        rest = tail;
    }
    source.push_str(&regex::escape(rest));
    source.push('$');
    source
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholders_match_the_whole_step() {
        let list = parse(
            br#"{"$comment": "x", "check": ["I see {string} within {int} ms", "^the (title|page) "],
                 "checkAbsence": ["no {thing} (yet)"]}"#,
        )
        .expect("valid file");
        let matches = |step: &str| list.matching(step).len();
        assert_eq!(matches(r#"I see "a \"b\"" within 20 ms"#), 1);
        assert_eq!(matches(r#"I see "a" within x ms"#), 0);
        assert_eq!(matches(r#"and I see "a" within 20 ms"#), 0);
        assert_eq!(matches("the title is right"), 1);
        let absence = list.matching("no red error (yet)");
        assert_eq!(absence.len(), 1);
        assert!(absence[0].absence_only);
    }

    #[test]
    fn an_unusable_file_is_refused_with_a_reason() {
        let long = format!(r#"{{"act": ["{}"]}}"#, "x".repeat(MAX_PATTERN_BYTES + 1));
        let many = serde_json::json!({ "act": vec!["x"; MAX_PATTERNS + 1] }).to_string();
        for (text, reason) in [
            ("{", "not valid JSON"),
            ("[]", "must be a JSON object"),
            (r#"{"checks": []}"#, "unknown key \"checks\""),
            (r#"{"check": "I see"}"#, "array of strings"),
            (r#"{"check": [1]}"#, "array of strings"),
            (r#"{"check": ["^("]}"#, "is not usable"),
            (r#"{"check": ["^(a{1000}){1000}"]}"#, "is not usable"),
            (r#"{"check": [" "]}"#, "bytes"),
            (long.as_str(), "bytes"),
            (many.as_str(), "more than"),
        ] {
            let error = parse(text.as_bytes()).expect_err("invalid file");
            assert!(error.contains(reason), "{error}");
        }
    }
}
