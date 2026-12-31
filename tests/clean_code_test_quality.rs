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
use coding::runner::result::{FamilyCheckStatus, FamilyFinding, TestsReport};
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

fn check_result(report: &TestsReport, name: &str) -> (FamilyCheckStatus, String) {
    let check = report.checks.iter().find(|check| check.name == name);
    let check = check.expect("the report lists the check");
    (check.status, check.reason.clone().unwrap_or_default())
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

const REAL_TYPESCRIPT: &str = r"import assert from 'node:assert';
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
";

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

const REAL_CSHARP: &str = r"class RealTests {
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
";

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

const REAL_CHECK_C: &str = r"START_TEST(total)
{
  ck_assert_int_eq(add(1, 2), 3);
}
END_TEST
";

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

/// A missing assertion is only a definite verdict when every function that may assert was read.
///
/// @verify=VT-05
#[test]
fn validation_code_does_not_judge_what_it_could_not_read() {
    let test = "from tests.harness import compare\n\ndef test_total():\n    compare(add(1, 2))\n";
    let empty = "\ndef test_empty():\n    pass\n";
    let status = |tree: &Tree, path: &str| {
        let report = validate_code(tree, "ws", path, "tests").expect("report");
        (report.status.clone(), report.results["tests"].clone())
    };

    let helper = "from src.totals import equals\n\ndef compare(total):\n    equals(total, 3)\n";
    let totals = "def equals(left, right):\n    assert left == right\n";
    let mut tree = tree_of(&[
        ("tests/test_app.py", test),
        ("tests/harness.py", helper),
        ("src/totals.py", totals),
    ]);
    // The helper of the helper is outside the support files, so it is not read.
    let (verdict, result) = status(&tree, "tests/test_app.py");
    assert_eq!(verdict, "not_computed", "{result:?}");
    assert!(result.reason.expect("reason").contains("line 3"));
    assert_eq!(result.issues, [] as [String; 0]);

    // An imported file is read wherever it is.
    let direct = "from src.totals import equals\n\ndef test_total():\n    equals(add(1, 2), 3)\n";
    tree.extend(tree_of(&[("tests/test_direct.py", direct)]));
    assert_eq!(status(&tree, "tests/test_direct.py").0, "valid");

    // A file whose content was not loaded.
    tree.insert(
        "tests/harness.py".to_owned(),
        TreeFile::regular(coding::workspace_view::UNLOADED.to_vec(), false),
    );
    assert_eq!(status(&tree, "tests/test_app.py").0, "not_computed");

    // More support files than are read.
    let mut large = tree_of(&[(
        "tests/test_app.py",
        "def test_total():\n    compare(add(1, 2))\n",
    )]);
    assert_eq!(status(&large, "tests/test_app.py").0, "invalid");
    for index in 0..250 {
        let path = format!("tests/helpers/part_{index}.py");
        large.extend(tree_of(&[(path.as_str(), "def other():\n    pass\n")]));
    }
    assert_eq!(status(&large, "tests/test_app.py").0, "not_computed");

    // A finding that needs no helper stays definite.
    large.extend(tree_of(&[("tests/test_app.py", empty)]));
    assert_eq!(status(&large, "tests/test_app.py").0, "invalid");

    let unknown = "def test_total():\n    ensure_total(add(1, 2))\n";
    let named = tree_of(&[("tests/test_app.py", unknown)]);
    assert_eq!(status(&named, "tests/test_app.py").0, "not_computed");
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
    // One generated fixture is too large to read; no test may be left undecided because of it.
    let (_, reason) = check_result(&report, "assertion_free");
    assert!(!reason.contains("the first is"), "{reason}");
    assert!(
        report.coverage.partition.files_skipped.total() <= 1,
        "{reason}"
    );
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
            "tests/props.rs: assertion_free warning 21",
            "tests/props.rs: assertion_free warning 3",
            "tests/props.rs: tautological_assertion warning 15",
            "tests/table.test.ts: assertion_free warning 1",
            "tests/test_login.py: assertion_free warning 4",
        ]
    );
    assert_eq!(report.metrics.skipped_tests, 2);
}

const IDIOMS_RUST: &str = r#"mod support;

struct Harness;

impl Harness {
    fn new() -> Self {
        Self
    }

    fn roundtrip(&self, value: u32) {
        assert_eq!(add(value, 0), value);
    }
}

#[test]
fn returned_error() -> Result<(), String> {
    if add(1, 2) != 3 {
        return Err("wrong".to_owned());
    }
    Ok(())
}

#[test]
fn both_errors_together() {
    returned_error().ok();
    compared();
}

#[test]
fn compared() {
    assert_eq!(add(1, 2), 3);
}

#[test]
fn ensured() -> anyhow::Result<()> {
    ensure!(add(1, 2) == 3, "wrong");
    Ok(())
}

#[test]
fn bailed() -> anyhow::Result<()> {
    if add(1, 2) != 3 {
        bail!("wrong");
    }
    Ok(())
}

#[test]
fn tail_match() -> Result<(), String> {
    match add(1, 2) {
        3 => Ok(()),
        other => Err(other.to_string()),
    }
}

#[test]
fn tail_if() -> Result<(), String> {
    if add(1, 2) == 3 {
        Ok(())
    } else {
        Err("wrong".to_owned())
    }
}

#[test]
fn method_of_this_file() {
    let harness = Harness::new();
    harness.roundtrip(3);
}

#[test]
fn method_of_an_imported_file() {
    let server = support::start();
    server.compare(3);
}
"#;

const IDIOMS_TYPESCRIPT: &str = r"import { screen, render } from '@testing-library/svelte';
import { Cart } from './cart';

test('browser mode', async () => {
  await expect.element(page.getByText('Total')).toBeVisible();
});
test('poll', async () => {
  await expect.poll(() => load()).toBe(3);
});
test('soft', () => {
  expect.soft(add(1, 2)).toBe(3);
});
test('sinon property', () => {
  expect(spy).to.have.been.calledTwice;
});
test('destructured query', () => {
  const { getByText } = render(App);
  getByText('Total');
});
test('query on the result', () => {
  const view = render(App);
  view.getByRole('button');
});
test('screen', () => {
  render(App);
  screen.getAllByText('Total');
});
test('method of an imported class', () => {
  new Cart().compare(3);
});
";

const IDIOMS_PYTHON: &str = r"import pytest
from pytest_check import check
from .harness import Harness

def test_soft():
    check.equal(add(1, 2), 3)

def test_soft_context():
    with check:
        assert add(1, 2) == 3

failures = []

def check_that(condition, message):
    if not condition:
        failures.append(message)

def test_recorded_failure():
    check_that(add(1, 2) == 3, 'total')

def test_method_of_an_imported_class():
    harness = Harness()
    harness.compare(3)
";

const IDIOMS_GO: &str = r"package app

func TestRequire(t *testing.T) {
	r := require.New(t)
	r.NoError(Run())
}

func TestAssert(t *testing.T) {
	check := assert.New(t)
	check.Equal(3, Add(1, 2))
}

func TestHandedOn(t *testing.T) {
	r := require.New(t)
	compare(r, Add(1, 2))
}

func TestSamePackage(t *testing.T) {
	total(t.Context(), Add(1, 2))
}
";

const IDIOMS_JAVA: &str = r#"class IdiomTest {
    @Test
    void mockMvc() throws Exception {
        mockMvc.perform(get("/total")).andExpect(status().isOk());
    }

    @Test
    void mockMvcAll() throws Exception {
        mockMvc.perform(get("/total")).andExpectAll(status().isOk(), content().string("3"));
    }

    @Test
    void webTestClient() {
        client.get().uri("/total").exchange().expectStatus().isOk();
    }

    @Test
    void restAssured() {
        given().when().get("/total").then().body("total", equalTo(3));
    }

    @Test
    void bdd() {
        then(App.add(1, 2)).isEqualTo(3);
    }
}
"#;

const IDIOMS_CSHARP: &str = r#"class IdiomTests {
    [Fact]
    public void ShouldlyThrow() {
        Should.Throw<ArgumentException>(() => App.Add(null, 1));
    }

    [Fact]
    public void ShouldlyValue() {
        App.Add(1, 2).ShouldBe(3);
    }

    [Fact]
    public void FakeItEasy() {
        App.Run(client);
        A.CallTo(() => client.Send(3)).MustHaveHappened();
    }

    [Fact]
    public void NSubstitute() {
        App.Run(client);
        client.DidNotReceiveWithAnyArgs().Send(3);
    }

    [Fact]
    public void Moq() {
        App.Run(client.Object);
        client.Verify(c => c.Send(3), Times.Once);
    }

    [Fact]
    public void Conditional() {
        App.Find(3)?.Should().Be(3);
    }

    [Fact]
    public async Task Status() {
        var response = await client.GetAsync("/total");
        response.EnsureSuccessStatusCode();
    }

    [Test]
    public void Constraint() {
        Assert.That(App.Add(1, 2), Is.EqualTo(3));
    }
}
"#;

const IDIOMS_CPP: &str = r#"class CartTest : public ::testing::Test {
 protected:
  void Compare(int total) {
    EXPECT_EQ(3, total);
  }
};

TEST_F(CartTest, FixtureMethod) {
  Compare(add(1, 2));
}

TEST_F(CartTest, UnknownCheck) {
  ExpectTotal(add(1, 2));
}

TEST_F(CartTest, PrintedFormat) {
  printf("%" PRIxPTR"(x\n", address);
  EXPECT_EQ(3, add(1, 2));
}
"#;

/// Normal tests that an independent review showed to be reported wrongly.
///
/// @verify=VT-02
#[tokio::test]
async fn idiomatic_tests_are_not_flagged() {
    let files = [
        ("tests/idioms.rs", IDIOMS_RUST),
        (
            "tests/support/mod.rs",
            "pub fn start() -> Server {\n    Server\n}\n\nimpl Server {\n    pub fn compare(&self, total: u32) {\n        assert_eq!(total, 3);\n    }\n}\n",
        ),
        ("tests/idioms.test.ts", IDIOMS_TYPESCRIPT),
        (
            "tests/cart.ts",
            "export class Cart {\n  compare(total: number) {\n    expect(total).toBe(3);\n  }\n}\n",
        ),
        ("tests/test_idioms.py", IDIOMS_PYTHON),
        (
            "tests/harness.py",
            "class Harness:\n    def compare(self, total):\n        assert total == 3\n",
        ),
        (
            // Not a test file: `test_files` is an ordinary function.
            "scripts/list.py",
            "RUNNER = 'pytest'\n\ndef test_files(tree):\n    return sorted(tree)\n",
        ),
        ("idioms_test.go", IDIOMS_GO),
        (
            "total_test.go",
            "package app\n\nfunc total(ctx context.Context, got int) {\n\tif got != 3 {\n\t\tpanic(got)\n\t}\n}\n",
        ),
        ("src/IdiomTest.java", IDIOMS_JAVA),
        ("tests/IdiomTests.cs", IDIOMS_CSHARP),
        ("tests/idioms_test.cc", IDIOMS_CPP),
    ];
    let report = analyze_files("idioms", &files).await;
    assert_eq!(verdicts(&report), [] as [String; 0]);
    // 9 Rust, 8 TypeScript, 4 Python, 4 Go, 5 Java, 8 C# and 3 C++ tests.
    assert_eq!(report.metrics.tests_found, 41);
}

/// A method is only taken for a helper when its definition can be the one that is called.
///
/// @verify=VT-01
#[tokio::test]
async fn a_function_of_the_same_name_elsewhere_is_not_an_assertion() {
    let files = [
        (
            "tests/fakes.ts",
            "export const cache = {\n  get: vi.fn(() => {\n    throw new Error('offline');\n  }),\n  put: () => {\n    throw new Error('offline');\n  },\n};\n",
        ),
        (
            "tests/other.ts",
            "export class Other {\n  load(total: number) {\n    expect(total).toBe(3);\n  }\n}\n",
        ),
        (
            "tests/cache.test.ts",
            "import { cache } from './fakes';\n\ntest('get', () => {\n  cache.get('total');\n});\ntest('put', () => {\n  cache.put('total', 3);\n});\ntest('load', () => {\n  client.load(3);\n});\n",
        ),
        (
            "src/app.py",
            "def add(left, right):\n    if left is None:\n        raise ValueError(left)\n    return left + right\n",
        ),
        (
            "tests/test_app.py",
            "from src.app import add\n\ndef test_add():\n    add(1, 2)\n",
        ),
    ];
    let report = analyze_files("same-name", &files).await;
    assert_eq!(
        verdicts(&report),
        [
            "tests/cache.test.ts: assertion_free warning 3",
            "tests/cache.test.ts: assertion_free warning 6",
            "tests/cache.test.ts: assertion_free warning 9",
            "tests/test_app.py: assertion_free warning 3",
        ]
    );
}

/// @verify=VT-08
#[tokio::test]
async fn a_conditional_skip_does_not_hide_a_test_that_cannot_fail() {
    let files = [
        (
            "tests/test_skips.py",
            "import pytest\n\n@pytest.mark.skipif(WINDOWS, reason='paths')\ndef test_marked():\n    run()\n\ndef test_inside():\n    if WINDOWS:\n        pytest.skip('paths')\n    run()\n\n@pytest.mark.skip\ndef test_always():\n    run()\n\ndef test_always_inside():\n    pytest.skip('later')\n    run()\n",
        ),
        (
            "tests/skips.test.ts",
            "test('conditional', () => {\n  test.skip(windows, 'paths');\n  run();\n});\ntest('always', () => {\n  test.skip();\n  run();\n});\ntest.skip('declared', () => {\n  run();\n});\n",
        ),
        (
            "skips_test.go",
            "package app\n\nfunc TestConditional(t *testing.T) {\n\tif testing.Short() {\n\t\tt.Skip()\n\t}\n\tRun()\n}\n\nfunc TestAlways(t *testing.T) {\n\tt.Skip()\n\tRun()\n}\n",
        ),
    ];
    let report = analyze_files("skips", &files).await;
    assert_eq!(
        verdicts(&report),
        [
            "skips_test.go: assertion_free warning 3",
            "tests/skips.test.ts: assertion_free warning 1",
            "tests/test_skips.py: assertion_free warning 4",
            "tests/test_skips.py: assertion_free warning 7",
        ]
    );
    assert_eq!(report.metrics.skipped_tests, 9);
}

/// Generated code can nest thousands of levels, and the check also runs inside the API process.
#[tokio::test]
async fn deeply_nested_code_does_not_overflow_the_stack() {
    const TERMS: usize = 5_000;
    let sum = format!("total{}", " + 1".repeat(TERMS));
    let nested = format!("{}total{}", "(".repeat(TERMS), ")".repeat(TERMS));
    let chained = format!("total{}", ".next".repeat(TERMS));
    let python = format!(
        "def test_sum():\n    assert {sum}\n\ndef test_not():\n    assert {}total\n\ndef test_empty():\n    pass\n",
        "not ".repeat(TERMS)
    );
    let typescript = format!(
        "test('sum', () => {{\n  expect({sum}).toBe({nested});\n}});\ntest('chain', () => {{\n  expect({chained}).toBe(true);\n}});\n"
    );
    let rust = format!(
        "#[test]\nfn sum() {{\n    let value = {nested};\n    assert_eq!({sum}, value);\n}}\n"
    );
    // A long flat file: a search from the root for each statement would take quadratic time.
    let flat = format!(
        "test('flat', () => {{\n{}}});\n",
        "  if (total() !== 3) { throw new Error('total'); }\n".repeat(2 * TERMS)
    );
    let java = format!(
        "class DeepTest {{\n    @Test\n    void nested() {{\n        assertTrue({nested});\n    }}\n}}\n"
    );
    let files = [
        ("tests/test_deep.py", python.as_str()),
        ("tests/deep.test.ts", typescript.as_str()),
        ("tests/deep.rs", rust.as_str()),
        ("src/DeepTest.java", java.as_str()),
        ("tests/flat.test.ts", flat.as_str()),
    ];
    let report = analyze_files("deep", &files).await;
    assert_eq!(
        verdicts(&report),
        ["tests/test_deep.py: empty_test warning 7"]
    );
    assert_eq!(report.metrics.tests_found, 8);
}

/// Past the file limit the tests are still read, and what depends on a file that was not read has
/// no definite verdict.
///
/// @verify=VT-01
#[tokio::test]
async fn a_tree_over_the_limit_is_reported_as_incomplete() {
    let names: Vec<String> = (0..5_000).map(|index| format!("src/f{index}.py")).collect();
    let mut files: Vec<(&str, &str)> = names
        .iter()
        .map(|name| (name.as_str(), "A = 1\n"))
        .collect();
    files.extend([
        (
            "src/shop/checks.py",
            "def equals(left, right):\n    assert left == right\n",
        ),
        (
            "tests/test_app.py",
            "from shop.checks import equals\n\ndef test_total():\n    equals(add(1, 2), 3)\n\ndef test_empty():\n    pass\n",
        ),
    ]);
    let report = analyze_files("over-the-limit", &files).await;
    assert_eq!(
        verdicts(&report),
        ["tests/test_app.py: empty_test warning 6"]
    );
    assert!(!report.coverage.complete);
    assert_eq!(report.coverage.partition.files_analyzed, 5_000);
    assert_eq!(report.coverage.partition.files_skipped.cap, 2);
    for name in ["assertion_free", "empty_test", "skipped_tests"] {
        let (status, reason) = check_result(&report, name);
        assert_eq!(status, FamilyCheckStatus::Unverified, "{name}");
        assert!(
            reason.contains("5000 of 5002 source files were read"),
            "{reason}"
        );
        let named = reason.contains("the first is tests/test_app.py:3");
        assert_eq!(named, name == "assertion_free", "{reason}");
    }
}

/// @verify=VT-01
#[tokio::test]
async fn a_helper_in_a_file_that_is_too_large_leaves_the_test_undecided() {
    let large = format!(
        "def equals(left, right):\n    assert left == right\n{}",
        "# padding\n".repeat(60_000)
    );
    let files = [
        ("tests/checks.py", large.as_str()),
        (
            "tests/test_app.py",
            "from .checks import equals\n\ndef test_total():\n    equals(add(1, 2), 3)\n",
        ),
    ];
    let report = analyze_files("too-large", &files).await;
    assert_eq!(verdicts(&report), [] as [String; 0]);
    let (status, reason) = check_result(&report, "assertion_free");
    assert_eq!(status, FamilyCheckStatus::Unverified);
    assert!(reason.contains("1 larger than 512 KiB"), "{reason}");
}

/// @verify=VT-09
#[tokio::test]
async fn an_unawaited_promise_assertion_is_reported() {
    let files = [(
        "tests/promise.test.ts",
        "test('element', async () => {\n  expect.element(total).toBeVisible();\n});\ntest('dropped', async () => {\n  expect(load()).resolves.toBe(3);\n});\ntest('awaited', async () => {\n  await expect(load()).resolves.toBe(3);\n});\n",
    )];
    let report = analyze_files("promise", &files).await;
    assert_eq!(
        verdicts(&report),
        [
            "tests/promise.test.ts: unawaited_assertion warning 2",
            "tests/promise.test.ts: unawaited_assertion warning 5",
        ]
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
