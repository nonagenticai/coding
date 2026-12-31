//! Tests that cannot fail, per language (#331): rules of the `tests` analysis family and the
//! `tests` type of composite code validation.
//!
//! Verify tags: VT-01 (assertion words in comments and strings), VT-02 (real assertions),
//! VT-03 (always-true assertions), VT-04 (own source), VT-05 (one file, no job), VT-06 (severity
//! before the inline bound), VT-07 (this repository), VT-08 (test forms), VT-09 (un-awaited
//! promises), VT-10 (silent returns).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use coding::domain::{AnalyzeFamily, AnalyzeSpec, InlineFile, JobInput, JobKind, Source};
use coding::intelligence::validation::validate_code;
use coding::runner::exec::{self, Cancellation};
use coding::runner::result::{FamilyFinding, TestsReport};
use coding::runner::spec::RunnerSpec;
use coding::workspace::{Tree, TreeFile};

/// Rules that say a test cannot fail, or may not.
const RULES: &[&str] = &[
    "assertion_free",
    "empty_test",
    "tautological_assertion",
    "self_referential_source",
    "unawaited_assertion",
    "silent_return",
];

async fn analyze(name: &str, source: Source) -> TestsReport {
    let work: PathBuf =
        std::env::temp_dir().join(format!("coding-test-quality-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    let spec = RunnerSpec {
        job_id: "job-test-quality".to_owned(),
        tenant_id: "tenant-test".to_owned(),
        kind: JobKind::Analyze,
        attempt: 1,
        workspace_id: None,
        deadline_seconds: 300,
        input: JobInput {
            source: Some(source),
            analyze: Some(AnalyzeSpec {
                families: vec![AnalyzeFamily::Tests],
                ..AnalyzeSpec::default()
            }),
            ..JobInput::default()
        },
        files_upload: None,
        artifact_upload: None,
        build_upload: None,
        dependency_cache: None,
    };
    let mut cancel = Cancellation::new().expect("signal handler");
    let result = exec::run_in(&spec, &mut cancel, &work).await;
    let _ = std::fs::remove_dir_all(&work);
    result.analysis[0].families[0]
        .tests
        .clone()
        .expect("tests report")
}

async fn analyze_files(name: &str, files: &[(&str, &str)]) -> TestsReport {
    let files = files
        .iter()
        .map(|(path, text)| InlineFile {
            path: (*path).to_owned(),
            text: (*text).to_owned(),
        })
        .collect();
    analyze(name, Source::Inline { files }).await
}

/// `path: rule severity line` of every finding about a test that cannot fail.
fn verdicts(report: &TestsReport) -> Vec<String> {
    let mut lines: Vec<String> = report
        .findings
        .iter()
        .filter(|finding| RULES.contains(&finding.rule.as_str()))
        .map(|finding: &FamilyFinding| {
            format!(
                "{}: {} {} {}",
                finding.path, finding.rule, finding.severity, finding.start_line
            )
        })
        .collect();
    lines.sort();
    lines
}

/// @verify=VT-01
#[tokio::test]
async fn assertion_words_in_comments_and_strings_are_not_assertions() {
    let files = [
        (
            "tests/test_app.py",
            "def test_total():\n    # should assert the total\n    total = add(1, 2)\n    print('assert total')\n",
        ),
        (
            "tests/app.test.ts",
            "test('total', () => {\n  // should expect(total)\n  const total = add(1, 2);\n  console.log('assert(total)');\n});\n",
        ),
        (
            "tests/bare.test.ts",
            "test('bare expect', () => {\n  expect(add(1, 2));\n});\n",
        ),
        (
            "tests/app.rs",
            "#[test]\nfn total() {\n    // assert!(total)\n    let total = add(1, 2);\n    println!(\"panic! {total}\");\n}\n",
        ),
        (
            "app_test.go",
            "package app\n\nfunc TestTotal(t *testing.T) {\n\t// t.Fatal would go here\n\tfmt.Println(\"t.Error\", Add(1, 2))\n}\n",
        ),
        (
            "src/AppTest.java",
            "class AppTest {\n    @Test\n    void total() {\n        // assertEquals(3, total)\n        log(\"should verify(\" + App.add(1, 2));\n    }\n}\n",
        ),
        (
            "tests/AppTests.cs",
            "class AppTests {\n    [Fact]\n    public void Total() {\n        // Assert.Equal(3, total)\n        Log(\"Should(\" + App.Add(1, 2));\n    }\n}\n",
        ),
        (
            "tests/app_test.cc",
            "TEST(App, Total) {\n  // EXPECT_EQ(3, total)\n  log(\"ASSERT_TRUE(x)\", add(1, 2));\n}\n",
        ),
    ];
    let report = analyze_files("comments", &files).await;
    assert_eq!(
        verdicts(&report),
        [
            "app_test.go: assertion_free warning 3",
            "src/AppTest.java: assertion_free warning 3",
            "tests/AppTests.cs: assertion_free warning 3",
            "tests/app.rs: assertion_free warning 2",
            "tests/app.test.ts: assertion_free warning 1",
            "tests/app_test.cc: assertion_free warning 1",
            "tests/bare.test.ts: assertion_free warning 1",
            "tests/test_app.py: assertion_free warning 1",
        ]
    );
    assert_eq!(report.metrics.assertion_free_tests, 8);
    assert_eq!(report.metrics.tests_found, 8);
}

const REAL_PYTHON: &str = r#"import pytest
import unittest
from unittest import mock
from helpers.checks import check_total

def assert_small(value):
    assert value < 10

def test_plain():
    assert add(1, 2) == 3

def test_raises():
    with pytest.raises(ValueError):
        add(None, 1)

def test_same_file_helper():
    assert_small(add(1, 2))

def test_imported_helper():
    check_total(add(1, 2))

def test_mock():
    client = mock.Mock()
    run(client)
    client.send.assert_called_once_with(3)

def test_determinism():
    assert add(1, 2) == add(1, 2)

def test_explicit_failure():
    for value in add(1, 2):
        if value > 3:
            raise AssertionError(value)

def test_not_equal_to_itself():
    value = float("nan")
    assert value != value

class CartTest(unittest.TestCase):
    def testTotal(self):
        self.assertEqual(add(1, 2), 3)

    def testMissing(self):
        with self.assertRaises(KeyError):
            add("x", 1)
"#;

const REAL_TYPESCRIPT: &str = r#"import assert from 'node:assert';
import { checkTotal } from './helpers/checks';

test('matcher', () => {
  expect(add(1, 2)).toBe(3);
});
test('awaited', async () => {
  await expect(load()).resolves.toBe(3);
});
test('returned', () => expect(load()).rejects.toThrow());
test('all awaited', async () => {
  await Promise.all([expect(load()).resolves.toBe(3)]);
});
test('counted', () => {
  expect.assertions(1);
  run();
});
test('node assert', () => {
  assert.strictEqual(add(1, 2), 3);
});
test('chai property', () => {
  expect(add(1, 2)).to.be.ok;
});
test('imported helper', () => {
  checkTotal(add(1, 2));
});
test('different objects', () => {
  expect({ a: 1 }).not.toBe({ a: 1 });
});
test('explicit failure', () => {
  if (add(1, 2) !== 3) throw new Error('wrong');
});
test('supertest', async () => {
  await request(app).get('/').expect(200);
});
test('cast callback', (async () => {
  expect(add(1, 2)).toBe(3);
}) as TestFunction);
"#;

const REAL_RUST: &str = r#"fn check_total(total: u32) {
    assert_eq!(total, 3);
}

#[test]
fn plain() {
    assert_eq!(add(1, 2), 3);
}

#[test]
#[should_panic(expected = "overflow")]
fn panics() {
    add(u32::MAX, 1);
}

#[test]
fn unwraps() {
    parse("3").unwrap();
}

#[test]
fn question_mark() -> Result<(), Error> {
    parse("3")?;
    Ok(())
}

#[test]
fn returned_result() -> Result<(), Error> {
    validate("3")
}

#[test]
fn same_file_helper() {
    check_total(add(1, 2));
}

#[tokio::test]
async fn match_arm() {
    match parse("3").await {
        Ok(3) => {}
        other => panic!("{other:?}"),
    }
}

#[test]
fn determinism() {
    assert_eq!(add(1, 2), add(1, 2));
}

#[test]
fn compile_time_bound() {
    fn assert_send<T: Send>() {}
    assert_send::<Client>();
}

#[test]
fn inside_another_macro() {
    with_client! { |client| { assert!(client.ready()); } }
}
"#;

const REAL_GO: &str = r#"package app

func TestError(tt *testing.T) {
	if Add(1, 2) != 3 {
		tt.Errorf("wrong")
	}
}

func TestSubtest(t *testing.T) {
	t.Run("total", func(t *testing.T) {
		require.Equal(t, 3, Add(1, 2))
	})
}

func TestHelper(t *testing.T) {
	checkTotal(t, Add(1, 2))
}

func (s *CartSuite) TestSuite() {
	s.Equal(3, Add(1, 2)) // testify suite
}
"#;

const REAL_JAVA: &str = r#"class RealTest {
    @Test
    void equal() {
        assertEquals(3, App.add(1, 2));
    }

    @Test(expected = IllegalStateException.class)
    public void expected() {
        App.add(null, 1);
    }

    @Test
    void fluent() {
        assertThat(App.add(1, 2)).as("total").isEqualTo(3);
    }

    @Test
    void mockito() {
        App.run(client);
        Mockito.verify(client).send(3);
    }

    @Test
    void helper() {
        checkTotal(App.add(1, 2));
    }

    private void checkTotal(int total) {
        assertEquals(3, total);
    }
}
"#;

const REAL_CSHARP: &str = r#"class RealTests {
    [Fact]
    public void Equal() => Assert.Equal(3, App.Add(1, 2));

    [TestMethod]
    [ExpectedException(typeof(ArgumentException))]
    public void Expected() {
        App.Add(null, 1);
    }

    [Test]
    public void Fluent() {
        App.Add(1, 2).Should().Be(3);
    }

    [TestCase(1, 2, ExpectedResult = 3)]
    public int Returned(int left, int right) {
        return App.Add(left, right);
    }

    [Fact]
    public void Helper() {
        CheckTotal(App.Add(1, 2));
    }

    private static void CheckTotal(int total) {
        Assert.Equal(3, total);
    }
}
"#;

const REAL_CPP: &str = r#"static void check_total(int total) {
  EXPECT_EQ(3, total);
}

TEST(App, Equal) {
  EXPECT_EQ(3, add(1, 2));
}

TEST(App, Helper) {
  check_total(add(1, 2));
}

TEST_CASE("total", "[app]") {
  REQUIRE(add(1, 2) == 3);
}

BOOST_AUTO_TEST_CASE(total) {
  BOOST_CHECK_EQUAL(add(1, 2), 3);
}
"#;

const REAL_CHECK_C: &str = r#"START_TEST(total)
{
  ck_assert_int_eq(add(1, 2), 3);
}
END_TEST
"#;

/// @verify=VT-02
#[tokio::test]
async fn real_assertions_are_not_flagged() {
    let files = [
        ("tests/test_real.py", REAL_PYTHON),
        (
            "tests/helpers/checks.py",
            "def check_total(total):\n    assert total == 3\n",
        ),
        ("tests/real.test.ts", REAL_TYPESCRIPT),
        (
            "tests/helpers/checks.ts",
            "export const checkTotal = (total: number) => {\n  expect(total).toBe(3);\n};\n",
        ),
        ("tests/real.rs", REAL_RUST),
        ("real_test.go", REAL_GO),
        ("src/RealTest.java", REAL_JAVA),
        ("tests/RealTests.cs", REAL_CSHARP),
        ("tests/real_test.cc", REAL_CPP),
        ("tests/check_real.c", REAL_CHECK_C),
    ];
    let report = analyze_files("real", &files).await;
    assert_eq!(verdicts(&report), [] as [String; 0]);
    // 10 Python, 12 TypeScript, 10 Rust, 4 Go, 5 Java, 5 C#, 4 C++ and 1 C test.
    assert_eq!(report.metrics.tests_found, 51);
}

/// @verify=VT-03
#[tokio::test]
async fn always_true_assertions_are_reported_at_their_line() {
    let files = [
        (
            "tests/test_true.py",
            "import unittest\n\ndef test_literal():\n    run()\n    assert True\n\ndef test_tuple():\n    assert (add(1, 2) == 4, 'message')\n\ndef test_same():\n    x = add(1, 2)\n    assert x == x\n\ndef test_real():\n    assert add(1, 2) == 3\n\nclass T(unittest.TestCase):\n    def testSame(self):\n        self.assertEqual(self.x, self.x)\n",
        ),
        (
            "tests/true.test.ts",
            "test('literal', () => {\n  run();\n  expect(true).toBe(true);\n});\ntest('cast', () => {\n  expect(value as string).toEqual(value!);\n});\ntest('real', () => {\n  expect(value).toEqual(other);\n});\n",
        ),
        (
            "tests/true.rs",
            "#[test]\nfn literal() {\n    run();\n    assert!(true, \"runs\");\n}\n\n#[test]\nfn same() {\n    assert_eq!(value.total, value.total);\n}\n\n#[test]\nfn real() {\n    assert!(ready(), \"true == true\");\n}\n",
        ),
        (
            "true_test.go",
            "package app\n\nfunc TestLiteral(t *testing.T) {\n\tassert.True(t, true)\n}\n\nfunc TestReal(t *testing.T) {\n\tassert.True(t, Ready())\n}\n",
        ),
        (
            "src/TrueTest.java",
            "class TrueTest {\n    @Test\n    void literal() {\n        assertTrue(true);\n    }\n\n    @Test\n    void fluent() {\n        assertThat(x).isEqualTo(x);\n    }\n\n    @Test\n    void real() {\n        assertTrue(ready());\n    }\n}\n",
        ),
        (
            "tests/TrueTests.cs",
            "class TrueTests {\n    [Fact]\n    public void Literal() {\n        Assert.True(true);\n    }\n\n    [Fact]\n    public void Real() {\n        Assert.True(Ready());\n    }\n}\n",
        ),
        (
            "tests/true_test.cc",
            "TEST(App, Literal) {\n  EXPECT_TRUE(true);\n}\n\nTEST(App, Same) {\n  EXPECT_EQ(x, x);\n}\n\nTEST(App, Real) {\n  EXPECT_TRUE(ready());\n}\n",
        ),
    ];
    let report = analyze_files("always-true", &files).await;
    assert_eq!(
        verdicts(&report),
        [
            "src/TrueTest.java: tautological_assertion warning 4",
            "src/TrueTest.java: tautological_assertion warning 9",
            "tests/TrueTests.cs: tautological_assertion warning 4",
            "tests/test_true.py: tautological_assertion warning 12",
            "tests/test_true.py: tautological_assertion warning 19",
            "tests/test_true.py: tautological_assertion warning 5",
            "tests/test_true.py: tautological_assertion warning 8",
            "tests/true.rs: tautological_assertion warning 4",
            "tests/true.rs: tautological_assertion warning 9",
            "tests/true.test.ts: tautological_assertion warning 3",
            "tests/true.test.ts: tautological_assertion warning 6",
            "tests/true_test.cc: tautological_assertion warning 2",
            "tests/true_test.cc: tautological_assertion warning 6",
            "true_test.go: tautological_assertion warning 4",
        ]
    );
    assert_eq!(report.metrics.tautological_tests, 14);
}

/// @verify=VT-03
#[tokio::test]
async fn an_always_true_assertion_beside_a_real_one_is_low() {
    let files = [(
        "tests/test_mixed.py",
        "def test_mixed():\n    assert True\n    assert add(1, 2) == 3\n",
    )];
    let report = analyze_files("mixed", &files).await;
    assert_eq!(
        verdicts(&report),
        ["tests/test_mixed.py: tautological_assertion low 2"]
    );
}

/// @verify=VT-04
#[tokio::test]
async fn searching_the_tests_own_source_is_reported() {
    let files = [
        (
            "tests/test_own.py",
            "from pathlib import Path\n\ndef test_own():\n    source = Path(__file__).read_text()\n    assert 'retry' in source\n\ndef test_open():\n    with open(__file__) as handle:\n        text = handle.read()\n    assert 'retry' in text\n\ndef test_other():\n    source = (Path(__file__).parent / 'app.py').read_text()\n    assert 'retry' in source\n\ndef test_absent():\n    source = Path(__file__).read_text()\n    assert 'password' not in source\n",
        ),
        (
            "tests/own.test.ts",
            "import own from './own.test.ts?raw';\nimport other from './app.ts?raw';\n\ntest('own', () => {\n  const source = readFileSync(fileURLToPath(import.meta.url), 'utf8');\n  expect(source).toContain('retry');\n});\ntest('raw import', () => {\n  expect(own).toMatch(/retry/);\n});\ntest('other', () => {\n  expect(other).toContain('retry');\n});\ntest('other url', () => {\n  const source = readFileSync(new URL('./app.ts', import.meta.url), 'utf8');\n  expect(source.includes('retry')).toBe(true);\n});\n",
        ),
        (
            "src/own.rs",
            "#[test]\nfn own() {\n    let source = include_str!(\"own.rs\");\n    assert!(source.contains(\"retry\"));\n}\n\n#[test]\nfn other() {\n    let source = include_str!(\"../tests/own.rs\");\n    assert!(source.contains(\"retry\"));\n}\n\n#[test]\nfn production_part() {\n    let source = include_str!(\"own.rs\").split(\"mod tests\").next().unwrap_or_default();\n    assert!(source.contains(\"retry\"));\n}\n\n#[test]\nfn absent() {\n    let source = include_str!(\"own.rs\");\n    assert!(!source.contains(\"password\"));\n}\n",
        ),
        (
            "app_test.go",
            "package app\n\nfunc TestReal(t *testing.T) {\n\tt.Fatal(Add(1, 2))\n}\n",
        ),
    ];
    let report = analyze_files("own-source", &files).await;
    assert_eq!(
        verdicts(&report),
        [
            "src/own.rs: self_referential_source warning 4",
            "tests/own.test.ts: self_referential_source warning 6",
            "tests/own.test.ts: self_referential_source warning 9",
            "tests/test_own.py: self_referential_source warning 10",
            "tests/test_own.py: self_referential_source warning 5",
        ]
    );
    let check = report
        .checks
        .iter()
        .find(|check| check.name == "self_referential_source")
        .expect("own-source check");
    assert_eq!(check.reason.as_deref(), Some("not checked for Go tests"));
}

fn tree_of(files: &[(&str, &str)]) -> Tree {
    files
        .iter()
        .map(|(path, text)| {
            (
                (*path).to_owned(),
                TreeFile::regular(text.as_bytes().to_vec(), false),
            )
        })
        .collect()
}

/// `validate_code` is what the `validation.code` route answers with; it takes a tree and has no
/// database or job handle, so it cannot create a job.
///
/// @verify=VT-05
#[test]
fn validation_code_judges_the_tests_of_one_file() {
    let tree = tree_of(&[
        ("tests/test_app.py", "def test_total():\n    pass\n"),
        ("tests/app.test.ts", "test('total', () => {});\n"),
        ("tests/app.rs", "#[test]\nfn total() {}\n"),
        ("tests/test_other.py", "def test_other():\n    pass\n"),
    ]);
    for (path, line) in [
        ("tests/test_app.py", 1),
        ("tests/app.test.ts", 1),
        ("tests/app.rs", 2),
    ] {
        let report = validate_code(&tree, "ws", path, "tests").expect("report");
        assert_eq!(report.status, "invalid", "{path}: {report:?}");
        let result = &report.results["tests"];
        assert_eq!(result.issues.len(), 1, "{path}: {result:?}");
        assert!(
            result.issues[0].starts_with("warning empty_test: Test `total` ")
                || result.issues[0].starts_with("warning empty_test: Test `test_total` "),
            "{result:?}"
        );
        assert!(
            result.issues[0].contains(&format!("(line {line})")),
            "{result:?}"
        );
        assert_eq!(result.note.as_deref(), Some("tests found: 1"));
    }
}

/// @verify=VT-05
#[test]
fn validation_code_follows_helpers_and_never_guesses() {
    let tree = tree_of(&[
        (
            "tests/test_app.py",
            "from helpers import check_total\n\ndef test_total():\n    check_total(add(1, 2))\n",
        ),
        (
            "tests/helpers.py",
            "def check_total(total):\n    assert total == 3\n",
        ),
        ("src/app.py", "def add(a, b):\n    return a + b\n"),
        ("tests/broken.rs", "#[test]\nfn broken( {\n"),
        ("schema.sql", "select 1;\n"),
    ]);
    let status = |path: &str| {
        let report = validate_code(&tree, "ws", path, "tests").expect("report");
        (
            report.status.clone(),
            report.results["tests"].note.clone().unwrap_or_default(),
        )
    };
    assert_eq!(
        status("tests/test_app.py"),
        ("valid".to_owned(), "tests found: 1".to_owned())
    );
    assert_eq!(
        status("src/app.py"),
        (
            "valid".to_owned(),
            "no tests were found in this file".to_owned()
        )
    );
    assert_eq!(status("tests/broken.rs").0, "not_computed");
    assert_eq!(status("schema.sql").0, "not_computed");
}

/// @verify=VT-06
#[tokio::test]
async fn skipped_tests_do_not_push_out_a_more_serious_finding() {
    let mut skipped = String::from("import pytest\n");
    for index in 0..120 {
        write!(
            skipped,
            "\n@pytest.mark.skip\ndef test_{index}():\n    assert run()\n"
        )
        .expect("write to a string");
    }
    let files = [
        ("tests/test_a_skipped.py", skipped.as_str()),
        ("tests/test_z_empty.py", "def test_empty():\n    pass\n"),
    ];
    let report = analyze_files("ranking", &files).await;
    assert_eq!(report.findings_total, 121);
    assert!(report.findings_truncated);
    assert_eq!(report.findings[0].rule, "empty_test");
    assert_eq!(report.metrics.skipped_tests, 120);
    assert_eq!(report.severity_counts["low"], 120);
}

fn copy_sources(from: &Path, to: &Path) {
    const EXTENSIONS: &[&str] = &["rs", "py", "ts", "js", "mjs", "tsx"];
    const SKIPPED: &[&str] = &["target", "node_modules", "build", "dist"];
    for entry in std::fs::read_dir(from).expect("read directory").flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') || SKIPPED.contains(&name.as_str()) || path.is_symlink() {
            continue;
        }
        if path.is_dir() {
            copy_sources(&path, &to.join(&name));
        } else if path
            .extension()
            .is_some_and(|extension| EXTENSIONS.iter().any(|known| extension == *known))
        {
            std::fs::create_dir_all(to).expect("create directory");
            std::fs::copy(&path, to.join(&name)).expect("copy source");
        }
    }
}

fn git(directory: &Path, args: &[&str]) {
    let status = Command::new("git")
        .arg("-C")
        .arg(directory)
        .args([
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
        ])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .status()
        .expect("run git");
    assert!(status.success(), "git {args:?}");
}

/// Tests in this repository that the rules report as `warning` and that are right as they are,
/// each with the reason.
const ACCEPTED: &[(&str, &str)] = &[];

/// @verify=VT-07
#[tokio::test]
async fn own_source_has_no_test_that_cannot_fail() {
    let copy = std::env::temp_dir().join(format!("coding-test-quality-{}-own", std::process::id()));
    let _ = std::fs::remove_dir_all(&copy);
    std::fs::create_dir_all(&copy).expect("create directory");
    copy_sources(Path::new(env!("CARGO_MANIFEST_DIR")), &copy);
    git(&copy, &["init", "-q", "-b", "main"]);
    git(&copy, &["add", "-A"]);
    git(&copy, &["commit", "-q", "-m", "sources"]);
    let report = analyze(
        "own-work",
        Source::Git {
            url: copy.to_string_lossy().into_owned(),
            git_ref: "main".to_owned(),
            depth: 1,
            token: None,
        },
    )
    .await;
    let _ = std::fs::remove_dir_all(&copy);
    assert!(report.metrics.tests_found > 1_000, "{:?}", report.metrics);
    let unexplained: Vec<String> = report
        .findings
        .iter()
        .filter(|finding| finding.severity != "low")
        .map(|finding| {
            format!(
                "{}:{} {}: {}",
                finding.path, finding.start_line, finding.rule, finding.message
            )
        })
        .filter(|line| ACCEPTED.iter().all(|(test, _reason)| !line.contains(*test)))
        .collect();
    assert!(
        unexplained.is_empty(),
        "{} of {} findings:\n{}",
        unexplained.len(),
        report.findings_total,
        unexplained.join("\n")
    );
}

/// @verify=VT-08
#[tokio::test]
async fn test_forms_that_were_missed_are_scanned() {
    let files = [
        (
            "tests/test_login.py",
            "import unittest\n\nclass LoginTest(unittest.TestCase):\n    def testLogin(self):\n        login('user')\n\n    @unittest.expectedFailure\n    def testBroken(self):\n        login(None)\n",
        ),
        (
            "tests/table.test.ts",
            "test.each([[1, 2]])('adds %i', (a, b) => {\n  add(a, b);\n});\ntest.each(rows.map((row) => row.id))('row %s', (id) => {\n  expect(add(id, 1)).toBe(3);\n});\n",
        ),
        (
            "tests/props.rs",
            "proptest! {\n    #[test]\n    fn adds(a in 0..10u32, b in 0..10u32) {\n        let _ = add(a, b);\n    }\n\n    #[test]\n    fn commutes(a in 0..10u32) {\n        prop_assert_eq!(add(a, 1), add(1, a));\n    }\n\n    #[test]\n    fn same(a in 0..10u32) {\n        let b = a;\n        prop_assert_eq!(b, b);\n    }\n}\n\n#[cfg_attr(miri, ignore)]\n#[test]\nfn slow() {\n    run();\n}\n",
        ),
    ];
    let report = analyze_files("forms", &files).await;
    assert_eq!(
        verdicts(&report),
        [
            "tests/props.rs: assertion_free warning 3",
            "tests/props.rs: tautological_assertion warning 15",
            "tests/table.test.ts: assertion_free warning 1",
            "tests/test_login.py: assertion_free warning 4",
        ]
    );
    assert_eq!(report.metrics.skipped_tests, 2);
}

/// @verify=VT-09
#[tokio::test]
async fn an_unawaited_promise_assertion_is_reported() {
    let files = [(
        "tests/promise.test.ts",
        "test('dropped', async () => {\n  expect(load()).resolves.toBe(3);\n});\ntest('awaited', async () => {\n  await expect(load()).resolves.toBe(3);\n});\n",
    )];
    let report = analyze_files("promise", &files).await;
    assert_eq!(
        verdicts(&report),
        ["tests/promise.test.ts: unawaited_assertion warning 2"]
    );
    assert!(report.findings[0].heuristic);
}

/// @verify=VT-10
#[tokio::test]
async fn a_test_that_can_return_before_asserting_is_reported() {
    let files = [(
        "tests/browser.rs",
        "#[test]\nfn renders() {\n    let Some(chrome) = find_chrome() else {\n        eprintln!(\"no browser\");\n        return;\n    };\n    assert!(chrome.render().contains(\"title\"));\n}\n\n#[test]\nfn returns_after_asserting() {\n    assert_eq!(add(1, 2), 3);\n    if done() {\n        return;\n    }\n    assert_eq!(add(2, 2), 4);\n}\n",
    )];
    let report = analyze_files("silent", &files).await;
    assert_eq!(verdicts(&report), ["tests/browser.rs: silent_return low 5"]);
}
