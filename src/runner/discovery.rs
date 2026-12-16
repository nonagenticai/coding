//! Bounded test-name discovery for `input.options.list_tests`.
//!
//! `list_tests` asks a `test` job to return the repository's test names without running them,
//! usable with the existing `input.options.test_filter` (`cargo nextest -E`, pytest `-k`,
//! `go test -run`, `ctest -R`). Each lister is a compiled-in argv in [`crate::runner`]; its
//! stdout is parsed here. Parsers are pure functions over command output so unit tests feed
//! fixtures. Profiles with no bounded lister answer an explicit `unsupported` with the reason.

use serde::Serialize;

/// The most test names one `list_tests` result returns.
pub const MAX_TEST_NAMES: usize = 500;

/// The normalized `result.list_tests` object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TestListReport {
    /// Named source, for a multi-source job; absent for a single-source job.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// The lister that produced the names (or the attempted one when unavailable).
    pub check: String,
    /// Bounded, sorted, deduplicated test names.
    pub names: Vec<String>,
    /// The true name count before the [`MAX_TEST_NAMES`] cap.
    pub count: usize,
    /// Whether `names` was capped.
    pub truncated: bool,
    /// Why test discovery is unavailable, when it did not run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl TestListReport {
    /// Build a bounded report from every discovered name.
    #[must_use]
    pub fn bounded(
        source: Option<String>,
        check: impl Into<String>,
        mut names: Vec<String>,
    ) -> Self {
        names.sort();
        names.dedup();
        let count = names.len();
        names.truncate(MAX_TEST_NAMES);
        Self {
            source,
            check: check.into(),
            names,
            count,
            truncated: count > MAX_TEST_NAMES,
            reason: None,
        }
    }

    /// An explicit unavailable report; never an empty-looking pass.
    #[must_use]
    pub fn unavailable(
        source: Option<String>,
        check: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            source,
            check: check.into(),
            names: Vec::new(),
            count: 0,
            truncated: false,
            reason: Some(reason.into()),
        }
    }
}

/// Parse `pytest --collect-only -q`: one node id per line (`tests/test_x.py::test_name`).
#[must_use]
pub fn parse_pytest_collect(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .filter(|line| {
            line.contains("::")
                && !line.starts_with('=')
                && !line.starts_with("ERROR")
                && !line.starts_with("FAILED")
                && !line.starts_with("collected")
        })
        .map(str::to_owned)
        .collect()
}

/// Parse `cargo nextest list --message-format short` or `cargo test -- --list`
/// (`name: test` lines).
#[must_use]
pub fn parse_rust_test_list(stdout: &str) -> Vec<String> {
    let mut names = Vec::new();
    for raw in stdout.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("warning:")
            || line.starts_with("error:")
            || line.starts_with("info:")
            || line.starts_with("note:")
            || line.starts_with("Compiling")
            || line.starts_with("Finished")
            || line.starts_with("Running")
            || line.starts_with("Starting")
            || line.starts_with("running ")
        {
            continue;
        }
        if let Some(name) = line.strip_suffix(": test") {
            let name = name.trim();
            if !name.is_empty() {
                names.push(name.to_owned());
            }
        } else if line.contains("::") {
            names.push(line.to_owned());
        }
    }
    names
}

fn is_go_test_name(name: &str) -> bool {
    if !(name.starts_with("Test")
        || name.starts_with("Benchmark")
        || name.starts_with("Example")
        || name.starts_with("Fuzz"))
    {
        return false;
    }
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Parse `go test -list . ./...`: top-level Test/Benchmark/Example/Fuzz names per package.
#[must_use]
pub fn parse_go_test_list(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .filter(|line| {
            !line.starts_with("ok ")
                && !line.starts_with('?')
                && !line.starts_with("FAIL")
                && !line.starts_with("no test files")
                && !line.starts_with("---")
                && !line.starts_with("===")
                && !line.starts_with("PASS")
        })
        .filter(|line| is_go_test_name(line))
        .map(str::to_owned)
        .collect()
}

/// Parse `ctest -N`: lines `Test #1: name`.
#[must_use]
pub fn parse_ctest_list(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .map(str::trim)
        .filter_map(|line| {
            let rest = line.strip_prefix("Test")?.trim_start();
            let rest = rest.strip_prefix('#')?;
            let (_, name) = rest.split_once(':')?;
            let name = name.trim();
            (!name.is_empty()).then(|| name.to_owned())
        })
        .collect()
}

/// Parse `dotnet test --list-tests`: one fully qualified name per line after the
/// `The following Tests are available:` header.
///
/// Parameterized test names contain spaces (`Demo.Tests.Calc.Adds(x: 1)`), so whitespace is
/// never a rejection criterion: lines are trimmed, known banner/summary noise is skipped, and a
/// remaining line is kept when it looks like a qualified test name (it contains a dot and is not
/// a header ending in `:`).
#[must_use]
pub fn parse_dotnet_list_tests(stdout: &str) -> Vec<String> {
    let after_header = stdout
        .split_once("The following Tests are available:")
        .map_or(stdout, |(_, rest)| rest);
    after_header
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .filter(|line| {
            !line.starts_with("Test run for")
                && !line.starts_with("Microsoft")
                && !line.starts_with("Copyright")
                && !line.starts_with("A total of")
                && !line.starts_with("Passed!")
                && !line.starts_with("Failed!")
                && !line.starts_with("Skipped!")
                && !line.starts_with("Total tests")
                && !line.starts_with("Test Run")
                && !line.starts_with("Starting test execution")
                && !line.starts_with("Test Execution Command Line")
                && !line.starts_with("VSTest")
                && !line.starts_with("Build succeeded")
                && !line.starts_with("Build FAILED")
                && !line.starts_with("Determining")
                && !line.starts_with("Restored")
                && !line.starts_with("MSBuild")
                && !line.starts_with("The following Tests are available:")
        })
        .filter(|line| line.contains('.') && !line.ends_with(':'))
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pytest_collect_lists_node_ids_only() {
        let fixture = "tests/test_a.py::test_one\ntests/test_a.py::TestClass::test_two\n\
                       tests/test_b.py::test_param[x y]\n\n5 tests collected in 0.12s\n";
        let names = parse_pytest_collect(fixture);
        assert_eq!(
            names,
            vec![
                "tests/test_a.py::test_one",
                "tests/test_a.py::TestClass::test_two",
                "tests/test_b.py::test_param[x y]",
            ]
        );
    }

    #[test]
    fn rust_nextest_and_cargo_test_lists_parse() {
        let fixture = "warning: unused\nFinished `test` profile\nsample::tests::adds\n\
                       sample::tests::subs: test\nrunning 0 tests\n1 test, 0 benchmarks\n";
        let names = parse_rust_test_list(fixture);
        assert_eq!(names, vec!["sample::tests::adds", "sample::tests::subs"]);
    }

    #[test]
    fn go_test_list_keeps_top_level_test_names() {
        let fixture = "TestAdd\nTestSub\nBenchmarkAdd\nExampleAdd\nok  \texample.com/x\t0.002s\n\
                       ?   \texample.com/empty\t[no test files]\nFAIL\texample.com/y\t0.1s\n";
        let names = parse_go_test_list(fixture);
        assert_eq!(
            names,
            vec!["TestAdd", "TestSub", "BenchmarkAdd", "ExampleAdd"]
        );
    }

    #[test]
    fn ctest_and_dotnet_listers_parse() {
        let ctest = "Test project /tmp/build\n  Test  #1: adds\n  Test  #2: subtracts\n\
                     Total Tests: 2\n";
        assert_eq!(parse_ctest_list(ctest), vec!["adds", "subtracts"]);
        let dotnet = "Test run for /app/bin/Debug/Demo.dll (.NETCoreApp,Version=v8.0)\n\
                      Microsoft (R) Test Execution Command Line Tool Version 17.8.0\n\
                      The following Tests are available:\n  Demo.Tests.Calc.Adds\n\
                      Demo.Tests.Calc.Subs[1]\n\
                      Demo.Tests.Calc.Adds(x: 1, y: 2)\n\
                      A total of 3 tests were run\n";
        assert_eq!(
            parse_dotnet_list_tests(dotnet),
            vec![
                "Demo.Tests.Calc.Adds",
                "Demo.Tests.Calc.Subs[1]",
                "Demo.Tests.Calc.Adds(x: 1, y: 2)",
            ]
        );
    }

    #[test]
    fn report_is_bounded_sorted_and_deduplicated() {
        let mut names = vec!["b".to_owned(), "a".to_owned(), "a".to_owned()];
        for index in 0..(MAX_TEST_NAMES + 10) {
            names.push(format!("test_{index:04}"));
        }
        let report = TestListReport::bounded(None, "lister", names);
        assert_eq!(report.names.len(), MAX_TEST_NAMES);
        assert!(report.truncated);
        assert_eq!(report.count, MAX_TEST_NAMES + 12);
        assert_eq!(report.names[0], "a");
        assert_eq!(report.names[1], "b");
    }

    #[test]
    fn unavailable_report_carries_reason() {
        let report = TestListReport::unavailable(
            Some("web".to_owned()),
            "test discovery",
            "js test discovery is unavailable",
        );
        assert_eq!(report.names.len(), 0);
        assert_eq!(
            report.reason.as_deref(),
            Some("js test discovery is unavailable")
        );
        assert!(!report.truncated);
    }
}
