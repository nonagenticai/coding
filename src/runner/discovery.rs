//! Bounded test-name discovery for `input.options.list_tests`.
//!
//! `list_tests` asks a `test` job to return the repository's test names without running them,
//! usable with the existing `input.options.test_filter` (`cargo nextest -E`, pytest `-k`,
//! `go test -run`, `ctest -R`). Each command lister is a compiled-in argv in
//! [`crate::runner`]; its stdout is parsed here. JavaScript/TypeScript and Java have no
//! compiled-in lister: their test files are listed statically from Jest/Vitest and `JUnit`
//! conventions with the bounded source walk, without starting a test binary. Parsers are pure
//! functions over command output or fixture trees so unit tests feed fixtures directly. Profiles
//! with no lister answer an explicit `unsupported` with the reason.

use std::path::Path;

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

/// Parse `cargo nextest list --message-format oneline` (`<binary-id> <test-name>` lines) or
/// `cargo test -- --list` (`name: test` lines).
///
/// Nextest's oneline format writes one test per line as `<package>::<binary> <test-path>`; the
/// binary id is dropped so callers receive bare test names, matching `cargo test -- --list` and
/// the multi-source prefixing in the runner.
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
        } else if let Some((binary_id, name)) = line.split_once(' ') {
            let name = name.trim();
            if binary_id.contains("::") && !name.is_empty() {
                names.push(name.to_owned());
            }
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

/// The largest Java test source read while extracting statically visible method names.
const MAX_DISCOVERY_FILE_BYTES: u64 = 256 * 1024;

/// Whether `path` is a Jest/Vitest test file by convention: `*.test.*`, `*.spec.*`, or any
/// JavaScript/TypeScript file under a `__tests__/` directory. Declaration files are excluded.
fn is_js_test_path(path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').collect();
    let Some((file, dirs)) = parts.split_last() else {
        return false;
    };
    if file.ends_with(".d.ts") || file.ends_with(".d.mts") || file.ends_with(".d.cts") {
        return false;
    }
    if dirs.contains(&"__tests__") {
        return true;
    }
    let stem = file.rsplit_once('.').map_or(*file, |(stem, _)| stem);
    Path::new(stem).extension().is_some_and(|extension| {
        extension.eq_ignore_ascii_case("test") || extension.eq_ignore_ascii_case("spec")
    })
}

/// Statically list JavaScript/TypeScript test files under `root` following Jest/Vitest
/// conventions. No tool is started and no file is read; the bounded source walk caps the scan.
#[must_use]
pub fn discover_js_tests(root: &Path) -> Vec<String> {
    crate::runner::js_source_files(root)
        .into_iter()
        .filter(|path| is_js_test_path(path))
        .collect()
}

/// Whether `path` is a `JUnit` test source: a `.java` file below a test source root
/// (`src/test/java`, `src/integrationTest/java`, `src/integration-test/java` or `src/it/java`)
/// whose class name ends in `Test`, `Tests` or `IT` (Surefire and Failsafe conventions).
fn is_java_test_path(path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').collect();
    let has_test_root = parts.iter().enumerate().any(|(index, part)| {
        *part == "src"
            && matches!(
                parts.get(index + 1).copied(),
                Some("test" | "integrationTest" | "integration-test" | "it")
            )
            && parts.get(index + 2) == Some(&"java")
    });
    if !has_test_root {
        return false;
    }
    parts.last().is_some_and(|file| {
        file.strip_suffix(".java").is_some_and(|stem| {
            stem.ends_with("Test") || stem.ends_with("Tests") || stem.ends_with("IT")
        })
    })
}

/// Read a small source file; a file over the bound is treated as unreadable so discovery falls
/// back to the class name rather than loading unbounded input.
fn read_bounded(path: &Path) -> Option<String> {
    let metadata = std::fs::metadata(path).ok()?;
    if metadata.len() > MAX_DISCOVERY_FILE_BYTES {
        return None;
    }
    std::fs::read_to_string(path).ok()
}

/// The `package` declaration of a Java source, when statically visible.
fn java_package(source: &str) -> Option<String> {
    for raw in source.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("package ") {
            let name = rest.split(';').next().unwrap_or_default().trim();
            let valid = !name.is_empty()
                && name.split('.').all(|segment| {
                    !segment.is_empty()
                        && segment
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                });
            return if valid { Some(name.to_owned()) } else { None };
        }
    }
    None
}

/// Whether a line opens a `JUnit` test annotation (`@Test`, `@ParameterizedTest`, `@RepeatedTest`
/// or `@TestFactory`), qualified or not.
fn is_java_test_annotation(line: &str) -> bool {
    let Some(rest) = line.trim().strip_prefix('@') else {
        return false;
    };
    let name: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.'))
        .collect();
    let short = name.rsplit('.').next().unwrap_or(name.as_str());
    matches!(
        short,
        "Test" | "ParameterizedTest" | "RepeatedTest" | "TestFactory"
    )
}

/// The method name declared on a Java source line, when the line declares a `void` method.
fn java_method_name(line: &str) -> Option<String> {
    let open = line.find('(')?;
    let before = &line[..open];
    let candidate = before
        .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
        .next()?;
    if candidate.is_empty()
        || !before.split_whitespace().any(|token| token == "void")
        || matches!(
            candidate,
            "if" | "for" | "while" | "switch" | "catch" | "return" | "new"
        )
    {
        return None;
    }
    Some(candidate.to_owned())
}

/// Method names of `@Test`-annotated methods in a Java test source, when statically visible.
fn java_test_methods(source: &str) -> Vec<String> {
    let mut methods = Vec::new();
    let mut pending = false;
    for raw in source.lines() {
        let line = raw.trim();
        if line.is_empty()
            || line.starts_with("//")
            || line.starts_with('*')
            || line.starts_with("/*")
        {
            continue;
        }
        if line.starts_with('@') {
            if is_java_test_annotation(line) {
                pending = true;
                let after = line.trim_start_matches('@');
                let name_len = after
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.'))
                    .count();
                if let Some(rest) = after.get(name_len..)
                    && !rest.trim_start().starts_with('(')
                    && let Some(method) = java_method_name(rest.trim_start())
                {
                    methods.push(method);
                    pending = false;
                }
            }
            continue;
        }
        if pending && let Some(method) = java_method_name(line) {
            methods.push(method);
            pending = false;
        }
    }
    methods
}

/// Statically list Java tests under `root` following `JUnit` conventions: `*Test.java`,
/// `*Tests.java` and `*IT.java` below `src/test/java`, as `package.Class.method` when the
/// package and `@Test` methods are statically visible, otherwise `package.Class`. No tool runs.
#[must_use]
pub fn discover_java_tests(root: &Path) -> Vec<String> {
    let mut names = Vec::new();
    for path in crate::runner::java_source_files(root) {
        if !is_java_test_path(&path) {
            continue;
        }
        let Some(class) = path
            .rsplit('/')
            .next()
            .and_then(|file| file.strip_suffix(".java"))
        else {
            continue;
        };
        let source = read_bounded(&root.join(&path));
        let qualified_class = match source.as_deref().and_then(java_package) {
            Some(package) => format!("{package}.{class}"),
            None => class.to_owned(),
        };
        let methods = match source.as_deref() {
            Some(text) => java_test_methods(text),
            None => Vec::new(),
        };
        if methods.is_empty() {
            names.push(qualified_class);
        } else {
            for method in methods {
                names.push(format!("{qualified_class}.{method}"));
            }
        }
    }
    names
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
        let fixture = "warning: unused\nFinished `test` profile\n\
                       sample::sample sample::tests::adds\n\
                       sample::sample sample::tests::subs\n\
                       sample::sample adds\n\
                       sample::tests::legacy: test\n\
                       running 0 tests\n1 test, 0 benchmarks\n";
        let names = parse_rust_test_list(fixture);
        assert_eq!(
            names,
            vec![
                "sample::tests::adds",
                "sample::tests::subs",
                "adds",
                "sample::tests::legacy"
            ]
        );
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

    fn fixture(name: &str, files: &[(&str, &str)]) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("coding-discovery-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("fixture dir");
        for (path, text) in files {
            let full = dir.join(path);
            if let Some(parent) = full.parent() {
                std::fs::create_dir_all(parent).expect("parent dir");
            }
            std::fs::write(full, text).expect("fixture file");
        }
        dir
    }

    #[test]
    fn js_static_discovery_lists_jest_and_vitest_test_files() {
        let dir = fixture(
            "js-tree",
            &[
                ("package.json", "{}"),
                ("src/app.test.ts", "test('adds', () => {});"),
                ("src/util.spec.js", "it('works', () => {});"),
                ("src/__tests__/api.tsx", "export const x = 1;"),
                ("src/app.ts", "export const add = () => 1;"),
                ("src/types.d.ts", "declare const x: number;"),
                ("node_modules/pkg/bad.test.js", "test('ignored', () => {});"),
            ],
        );
        let names = discover_js_tests(&dir);
        assert_eq!(
            names,
            vec![
                "src/__tests__/api.tsx",
                "src/app.test.ts",
                "src/util.spec.js",
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn java_static_discovery_lists_package_class_and_method_names() {
        let dir = fixture(
            "java-tree",
            &[
                ("pom.xml", "<project/>"),
                (
                    "src/main/java/com/example/App.java",
                    "package com.example;\nclass App {}",
                ),
                (
                    "src/test/java/com/example/CalcTest.java",
                    "package com.example;\nimport org.junit.jupiter.api.Test;\n\
                     class CalcTest {\n    @Test\n    void adds() {\n    }\n\n    \
                     @Test\n    void subtracts() {}\n}\n",
                ),
                (
                    "src/test/java/com/example/OtherTests.java",
                    "package com.example;\n@org.junit.jupiter.api.Test\nvoid one() {}\n",
                ),
                (
                    "src/test/java/com/example/CalcIT.java",
                    "package com.example;\nclass CalcIT {}\n",
                ),
                (
                    "src/test/java/com/example/Helper.java",
                    "package com.example;\nclass Helper {}\n",
                ),
            ],
        );
        let names = discover_java_tests(&dir);
        assert_eq!(
            names,
            vec![
                "com.example.CalcIT",
                "com.example.CalcTest.adds",
                "com.example.CalcTest.subtracts",
                "com.example.OtherTests.one",
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn java_static_discovery_includes_integration_source_roots() {
        let dir = fixture(
            "java-integration-tree",
            &[
                ("pom.xml", "<project/>"),
                (
                    "src/main/java/com/example/App.java",
                    "package com.example;\nclass App {}\n",
                ),
                (
                    "src/integration-test/java/com/example/ApiIT.java",
                    "package com.example;\nclass ApiIT {}\n",
                ),
                (
                    "src/integrationTest/java/com/example/DbIntegrationTest.java",
                    "package com.example;\nclass DbIntegrationTest {}\n",
                ),
                (
                    "src/it/java/com/example/FlowIT.java",
                    "package com.example;\nclass FlowIT {}\n",
                ),
                (
                    "src/test/java/com/example/UnitTest.java",
                    "package com.example;\nclass UnitTest {}\n",
                ),
            ],
        );
        let names = discover_java_tests(&dir);
        assert_eq!(
            names,
            vec![
                "com.example.ApiIT",
                "com.example.DbIntegrationTest",
                "com.example.FlowIT",
                "com.example.UnitTest",
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn java_parser_reads_package_and_annotated_methods() {
        assert_eq!(
            java_package("/* license */\npackage com.acme.app;\nclass X {}\n"),
            Some("com.acme.app".to_owned())
        );
        assert_eq!(java_package("class X {}\n"), None);
        assert_eq!(
            java_test_methods(
                "@Test\n@DisplayName(\"adds\")\nvoid adds() {}\n\
                 @Test void sameLine() {}\n\
                 @Test(expected = RuntimeException.class)\n\
                 public void withArgs() {}\n"
            ),
            vec!["adds", "sameLine", "withArgs"]
        );
    }
}
