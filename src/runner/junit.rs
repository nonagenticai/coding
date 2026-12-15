//! Bounded `JUnit` XML parsing for structured test results.
//!
//! The runner writes `pytest`'s and `nextest`'s `JUnit` reports to files under the job scratch and
//! parses only the facts an agent needs: counts and failing test names/messages. The parser is
//! deliberately small and tolerant (attribute order, nested suites, CDATA, escaped entities); a
//! malformed report is an error string, never a panic and never a verdict change.

use std::collections::BTreeMap;

use crate::runner::result::{TestFailure, TestReport};

/// The largest `JUnit` report read into memory. A report larger than this is treated as unreadable.
pub const MAX_REPORT_BYTES: u64 = 16 * 1024 * 1024;
/// The most failures one report lists before truncating (counts still describe the whole run).
pub const MAX_FAILURES: usize = 50;
/// The longest failure message kept.
pub const MAX_MESSAGE_CHARS: usize = 2_000;

/// Read and parse a `JUnit` report file.
///
/// # Errors
///
/// A message when the file cannot be read, is over [`MAX_REPORT_BYTES`], or does not parse as a
/// testsuite document.
pub fn parse_file(
    path: &std::path::Path,
    source: Option<&str>,
    check: &str,
) -> Result<TestReport, String> {
    let meta = std::fs::metadata(path)
        .map_err(|error| format!("cannot stat {}: {error}", path.display()))?;
    if meta.len() > MAX_REPORT_BYTES {
        return Err(format!(
            "{} is {} bytes, over the {MAX_REPORT_BYTES}-byte report cap",
            path.display(),
            meta.len()
        ));
    }
    let bytes =
        std::fs::read(path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let text = String::from_utf8_lossy(&bytes);
    parse(&text, source, check)
}

/// Parse a `JUnit` XML document into a bounded [`TestReport`].
///
/// # Errors
///
/// A message when the document contains no `testsuite`/`testcase` and is not recognised.
#[allow(clippy::missing_panics_doc)] // reason: slice indices are maintained within the string.
pub fn parse(text: &str, source: Option<&str>, check: &str) -> Result<TestReport, String> {
    let mut total = 0usize;
    let mut failed = 0usize;
    let mut skipped = 0usize;
    let mut failures = Vec::new();
    let mut truncated_failures = false;
    let mut saw_testcase = false;
    let bytes = text.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        let Some(rel) = text[index..].find("<testcase") else {
            break;
        };
        let tag_start = index + rel;
        let after = tag_start + "<testcase".len();
        // `<testcase` must end the name (space, `>`, `/`).
        let boundary = bytes.get(after).copied();
        if !matches!(boundary, Some(b' ' | b'\t' | b'\n' | b'\r' | b'>' | b'/')) {
            index = after;
            continue;
        }
        saw_testcase = true;
        let Some(tag_end_rel) = find_tag_end(text, tag_start) else {
            return Err("unterminated <testcase> tag".to_owned());
        };
        let tag = &text[tag_start..tag_end_rel];
        let self_closing = tag.trim_end().ends_with("/>");
        let name = attr(tag, "name").ok_or_else(|| "a <testcase> has no name".to_owned())?;
        let classname = attr(tag, "classname");
        let full_name = match classname.as_deref() {
            Some(class) if !class.is_empty() => format!("{class}::{name}"),
            _ => name.clone(),
        };
        total += 1;
        let (body_end, body) = if self_closing {
            (tag_end_rel, "")
        } else {
            let Some((close_start, close_end)) = find_matching_close(text, tag_end_rel, "testcase")
            else {
                return Err("unterminated <testcase> element".to_owned());
            };
            (close_end, &text[tag_end_rel..close_start])
        };
        let failure = child_element(body, "failure");
        let error = child_element(body, "error");
        let skipped_el = child_element(body, "skipped");
        if failure.is_some() || error.is_some() {
            failed += 1;
            if failures.len() < MAX_FAILURES {
                let el = failure.or(error).expect("one present");
                let message = failure_message(el);
                failures.push(TestFailure {
                    name: full_name,
                    path: attr(tag, "file").or(classname.filter(|c| !c.is_empty())),
                    message: truncate_chars(&message, MAX_MESSAGE_CHARS),
                });
            } else {
                truncated_failures = true;
            }
        } else if skipped_el.is_some() {
            skipped += 1;
        }
        index = body_end;
    }
    if !saw_testcase && !text.contains("<testsuite") {
        return Err("the report is not JUnit XML: no <testsuite> or <testcase>".to_owned());
    }
    let passed = total.saturating_sub(failed).saturating_sub(skipped);
    Ok(TestReport {
        source: source.map(str::to_owned),
        check: check.to_owned(),
        total,
        passed,
        failed,
        skipped,
        failures,
        truncated: truncated_failures,
    })
}

/// Parse a `go test -json` event stream into a bounded [`TestReport`].
///
/// Each line is one JSON object. Terminal events carry `Action` `pass`, `fail` or `skip`, a
/// `Package`, and a `Test` name for a test (a package-level `fail` without `Test` marks a build
/// or package error). Output events are attributed to the test or package they name so a failure
/// keeps its message.
///
/// # Errors
///
/// A message when no line is a JSON object carrying an `Action`.
#[allow(clippy::too_many_lines)] // reason: one linear pass over the Go event stream.
pub fn parse_go_test_json(
    text: &str,
    source: Option<&str>,
    check: &str,
) -> Result<TestReport, String> {
    const MESSAGE_BUFFER: usize = 8_192;
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut skipped = 0usize;
    let mut failures: Vec<TestFailure> = Vec::new();
    let mut truncated = false;
    let mut saw_event = false;
    let mut outputs: BTreeMap<(String, String), String> = BTreeMap::new();
    let mut package_outputs: BTreeMap<String, String> = BTreeMap::new();
    let mut package_failures: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let Some(action) = value.get("Action").and_then(serde_json::Value::as_str) else {
            continue;
        };
        saw_event = true;
        let package = value
            .get("Package")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let case_name = value
            .get("Test")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let output = value
            .get("Output")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        match action {
            "output" | "build-output" => {
                let buffer = if case_name.is_empty() {
                    package_outputs.entry(package).or_default()
                } else {
                    outputs.entry((package, case_name)).or_default()
                };
                let remaining = MESSAGE_BUFFER.saturating_sub(buffer.len());
                if remaining > 0 {
                    let mut end = output.len().min(remaining);
                    while end > 0 && !output.is_char_boundary(end) {
                        end -= 1;
                    }
                    buffer.push_str(&output[..end]);
                }
            }
            "pass" if !case_name.is_empty() => passed += 1,
            "skip" if !case_name.is_empty() => skipped += 1,
            "fail" if !case_name.is_empty() => {
                failed += 1;
                if failures.len() < MAX_FAILURES {
                    let message = outputs
                        .get(&(package.clone(), case_name.clone()))
                        .map_or("", String::as_str)
                        .trim();
                    let message = if message.is_empty() {
                        "test failed".to_owned()
                    } else {
                        message.to_owned()
                    };
                    let name = if package.is_empty() {
                        case_name
                    } else {
                        format!("{package}::{case_name}")
                    };
                    failures.push(TestFailure {
                        name,
                        path: (!package.is_empty()).then_some(package),
                        message: truncate_chars(&message, MAX_MESSAGE_CHARS),
                    });
                } else {
                    truncated = true;
                }
            }
            "fail" | "build-fail" => {
                let message = package_outputs
                    .get(&package)
                    .cloned()
                    .unwrap_or_else(|| "package failed".to_owned());
                let name = if package.is_empty() {
                    "build".to_owned()
                } else {
                    package
                };
                package_failures.push((name, message));
            }
            _ => {}
        }
    }
    if !saw_event {
        return Err("the report is not go test JSON: no Action events".to_owned());
    }
    if passed + failed + skipped == 0
        && let Some((name, message)) = package_failures.into_iter().next()
    {
        failed = 1;
        let message = if message.trim().is_empty() {
            "package failed".to_owned()
        } else {
            message
        };
        failures.push(TestFailure {
            name,
            path: None,
            message: truncate_chars(message.trim(), MAX_MESSAGE_CHARS),
        });
    }
    let total = passed + failed + skipped;
    Ok(TestReport {
        source: source.map(str::to_owned),
        check: check.to_owned(),
        total,
        passed,
        failed,
        skipped,
        failures,
        truncated,
    })
}

/// Find the first `<tag ...>` or `<tag .../>` element inside `body`, including its body text
/// and closing tag when it is not self-closing.
fn child_element<'a>(body: &'a str, tag: &str) -> Option<&'a str> {
    let needle = format!("<{tag}");
    let start = body.find(&needle)?;
    let after = start + needle.len();
    if !matches!(
        body.as_bytes().get(after),
        Some(b' ' | b'\t' | b'\n' | b'\r' | b'>' | b'/')
    ) {
        return None;
    }
    let end = find_tag_end(body, start)?;
    if body[start..end].trim_end().ends_with("/>") {
        return Some(&body[start..end]);
    }
    let (_, close_end) = find_matching_close(body, end, tag)?;
    Some(&body[start..close_end])
}

fn find_tag_end(text: &str, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut quote: Option<u8> = None;
    let mut index = start;
    while index < bytes.len() {
        let byte = bytes[index];
        match quote {
            Some(q) if byte == q => quote = None,
            None if byte == b'"' || byte == b'\'' => quote = Some(byte),
            None if byte == b'>' => return Some(index + 1),
            _ => {}
        }
        index += 1;
    }
    None
}

/// First closing `</tag>` after `from`, returned as `(start_of_close, end_of_close)`.
fn find_matching_close(text: &str, from: usize, tag: &str) -> Option<(usize, usize)> {
    let close = format!("</{tag}>");
    let rel = text[from..].find(&close)?;
    let start = from + rel;
    Some((start, start + close.len()))
}

/// Read attribute `name` from an element's tag text (both quote styles).
fn attr(tag: &str, name: &str) -> Option<String> {
    let bytes = tag.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        let rel = tag[index..].find(name)?;
        let start = index + rel;
        let before = start.checked_sub(1).and_then(|i| bytes.get(i)).copied();
        let after_pos = start + name.len();
        let after = bytes.get(after_pos).copied();
        if matches!(before, Some(b' ' | b'\t' | b'\n' | b'\r'))
            && matches!(after, Some(b' ' | b'\t' | b'\n' | b'\r' | b'='))
        {
            let mut cursor = after_pos;
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            if bytes.get(cursor) == Some(&b'=') {
                cursor += 1;
                while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                    cursor += 1;
                }
                let quote = bytes.get(cursor).copied()?;
                if quote == b'"' || quote == b'\'' {
                    let value_start = cursor + 1;
                    let value_end = tag[value_start..].find(quote as char)? + value_start;
                    return Some(decode_entities(&tag[value_start..value_end]));
                }
            }
        }
        index = after_pos;
    }
    None
}

fn failure_message(element: &str) -> String {
    let attr_msg = attr(element, "message").unwrap_or_default();
    // The element text is the opening tag followed by the body and the closing tag.
    let body = match element.find('>') {
        Some(open_end) if open_end + 1 < element.len() => strip_close(&element[open_end + 1..]),
        _ => String::new(),
    };
    let body = decode_entities(body.trim());
    if body.is_empty() {
        attr_msg
    } else if attr_msg.is_empty() {
        body
    } else {
        format!("{attr_msg}\n{body}")
    }
}

fn strip_close(body: &str) -> String {
    let trimmed = body.trim_end();
    for tag in ["failure", "error"] {
        let close = format!("</{tag}>");
        if let Some(stripped) = trimmed.strip_suffix(&close) {
            return stripped.to_owned();
        }
    }
    trimmed.to_owned()
}

fn decode_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let after = &rest[pos..];
        let Some(semi) = after.find(';') else {
            out.push_str(after);
            return out;
        };
        let entity = &after[1..semi];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                u32::from_str_radix(&entity[2..], 16)
                    .ok()
                    .and_then(char::from_u32)
            }
            _ if entity.starts_with('#') => {
                entity[1..].parse::<u32>().ok().and_then(char::from_u32)
            }
            _ => None,
        };
        if let Some(ch) = decoded {
            out.push(ch);
        } else {
            out.push_str(&after[..=semi]);
        }
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    out
}

fn truncate_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let mut out: String = text.chars().take(max).collect();
    out.push_str("\n...[truncated]");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_pytest_report_with_failure_and_skip() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<testsuites><testsuite name="pytest" tests="3" failures="1" errors="0" skipped="1">
  <testcase classname="tests.test_api" name="test_ok" time="0.01"/>
  <testcase classname="tests.test_api" name="test_bad" time="0.02">
    <failure message="assert 1 == 2">assert 1 == 2 &amp; more</failure>
  </testcase>
  <testcase classname="tests.test_api" name="test_skip" time="0.00"><skipped/></testcase>
</testsuite></testsuites>"#;
        let report = parse(xml, Some("billing"), "pytest").expect("parses");
        assert_eq!(report.total, 3);
        assert_eq!(report.passed, 1);
        assert_eq!(report.failed, 1);
        assert_eq!(report.skipped, 1);
        assert_eq!(report.failures.len(), 1);
        assert_eq!(report.failures[0].name, "tests.test_api::test_bad");
        assert!(report.failures[0].message.contains("assert 1 == 2 & more"));
    }

    #[test]
    fn parses_a_nextest_report_with_nested_event() {
        let xml = r#"<testsuites><testsuite name="nextest" tests="2" failures="1">
<testcase name="adds" classname="sample::tests" time="0.1"><failure message="left == right" type="assertion"/>
</testcase>
<testcase name="ok" classname="sample::tests" time="0.0"/>
</testsuite></testsuites>"#;
        let report = parse(xml, None, "nextest").expect("parses");
        assert_eq!(report.total, 2);
        assert_eq!(report.failed, 1);
        assert_eq!(report.failures[0].name, "sample::tests::adds");
        assert!(report.failures[0].message.contains("left == right"));
    }

    #[test]
    fn rejects_non_junit_input() {
        assert!(parse("not xml at all", None, "pytest").is_err());
    }

    #[test]
    fn parses_go_test_json_counts_and_failures() {
        let stream = r#"{"Action":"run","Package":"example/p","Test":"TestOk"}
{"Action":"output","Package":"example/p","Test":"TestBad","Output":"boom\n"}
{"Action":"pass","Package":"example/p","Test":"TestOk"}
{"Action":"fail","Package":"example/p","Test":"TestBad"}
{"Action":"skip","Package":"example/p","Test":"TestSkip"}
{"Action":"fail","Package":"example/p"}
"#;
        let report = parse_go_test_json(stream, Some("svc"), "go test").expect("parses");
        assert_eq!(report.total, 3);
        assert_eq!(report.passed, 1);
        assert_eq!(report.failed, 1);
        assert_eq!(report.skipped, 1);
        assert_eq!(report.failures.len(), 1);
        assert_eq!(report.failures[0].name, "example/p::TestBad");
        assert!(report.failures[0].message.contains("boom"));
    }

    #[test]
    fn parses_a_go_package_build_failure_and_rejects_non_json() {
        let build = r#"{"Action":"build-output","Package":"example/p","Output":"undefined: x\n"}
{"Action":"build-fail","Package":"example/p"}
"#;
        let report = parse_go_test_json(build, None, "go test").expect("parses");
        assert_eq!(report.failed, 1);
        assert_eq!(report.failures[0].name, "example/p");
        assert!(report.failures[0].message.contains("undefined"));
        assert!(parse_go_test_json("not json at all", None, "go test").is_err());
    }
}
