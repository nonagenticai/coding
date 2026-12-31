//! Clean-code `tests` analysis family tests (`coding.tests/1`).
//!
//! Verify tags: CC-U6-01 (tri-state gate, enforced only when set), CC-U6-02 (patch coverage),
//! CC-U6-03 (skipped tests and unmapped source), CC-U6-04 (parser totals unchanged),
//! CC-U6-05 (no coverage input is indeterminate), CC-U6-06 (truncated/line-less map is
//! indeterminate), CC-U6-07 (per-format line-hit capability), CC-U6-08 (flaky/untested need
//! inputs), CC-U23-01 (patch coverage executable lines and absent file), CC-U23-02 (gate
//! without thresholds never passes), CC-U23-03 (multi-language test-quality rules), CC-U23-04
//! (base revision, flaky location and coverage delta), CC-U23-05 (parser totals unchanged).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use coding::domain::{
    AnalyzeFamily, AnalyzeSpec, ChangedLineRange, ChangedSpec, CoverageFormat, CoverageInput,
    InlineFile, JobInput, JobKind, Source, TestsOptions, TestsThresholds,
};
use coding::runner::coverage::{
    CoverageMetric, LineHitCapability, MAX_LINE_HITS_PER_FILE, parse_cobertura_xml,
    parse_gcovr_xml, parse_go_coverprofile, parse_istanbul_json, parse_jacoco_xml, parse_lcov,
    parse_llvm_cov_json, parse_pytest_json,
};
use coding::runner::exec::{self, Cancellation};
use coding::runner::result::{
    CheckStatus, FamilyCheckStatus, FamilyStatus, RunnerResult, Status, TestsReport,
};
use coding::runner::spec::RunnerSpec;

const LCOV_GATE: &str = "TN:\nSF:src/app.py\nDA:1,1\nDA:2,0\nDA:3,0\nLF:3\nLH:1\nend_of_record\n";
const LCOV_PATCH: &str =
    "TN:\nSF:src/app.py\nDA:1,1\nDA:2,0\nDA:3,5\nDA:4,0\nLF:4\nLH:2\nend_of_record\n";

const PYTEST_JSON: &str = r#"{
    "meta": {"version": "7.6.0"},
    "files": {
        "src/app.py": {
            "executed_lines": [1, 2, 3, 4, 5, 6, 7, 8],
            "missing_lines": [9, 10],
            "summary": {
                "covered_lines": 8, "num_statements": 10,
                "covered_functions": 1, "num_functions": 2,
                "covered_branches": 1, "num_branches": 4
            }
        }
    },
    "totals": {
        "covered_lines": 8, "num_statements": 10,
        "covered_functions": 1, "num_functions": 2,
        "covered_branches": 1, "num_branches": 4
    }
}"#;

const LLVM_COV_JSON: &str = r#"{
    "type": "llvm.coverage.json.export",
    "version": "2.0.1",
    "data": [{
        "files": [{
            "filename": "src/lib.rs",
            "segments": [
                [1, 0, 1, true, true, false],
                [2, 0, 0, true, true, false],
                [3, 1, 5, true, true, false]
            ],
            "summary": {
                "lines": {"count": 10, "covered": 8},
                "functions": {"count": 3, "covered": 2},
                "branches": {"count": 4, "covered": 1}
            }
        }],
        "totals": {
            "lines": {"count": 10, "covered": 8},
            "functions": {"count": 3, "covered": 2},
            "branches": {"count": 4, "covered": 1}
        }
    }]
}"#;

const GO_COVERPROFILE: &str = "mode: set\n\
    example.com/pkg/a.go:1.1,2.10 2 1\n\
    example.com/pkg/a.go:3.1,4.2 3 0\n\
    example.com/pkg/b.go:1.1,1.9 1 1\n";

const ISTANBUL_FINAL: &str = r#"{
    "src/a.ts": {
        "s": {"0": 1, "1": 0},
        "f": {"0": 2},
        "b": {"0": [1, 0, 3]}
    }
}"#;

const ISTANBUL_SUMMARY: &str = r#"{
    "total": {
        "lines": {"total": 10, "covered": 5, "pct": 50},
        "functions": {"total": 2, "covered": 1, "pct": 50},
        "branches": {"total": 4, "covered": 0, "pct": 0}
    },
    "src/app.ts": {
        "lines": {"total": 10, "covered": 5, "pct": 50},
        "functions": {"total": 2, "covered": 1, "pct": 50},
        "branches": {"total": 4, "covered": 0, "pct": 0}
    }
}"#;

const JACOCO_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<report name="demo">
  <package name="com/example">
    <class name="com/example/Foo" sourcefilename="Foo.java">
      <method name="run" desc="()V">
        <counter type="METHOD" missed="0" covered="1"/>
      </method>
      <counter type="METHOD" missed="1" covered="2"/>
      <counter type="LINE" missed="1" covered="1"/>
    </class>
    <sourcefile name="Foo.java">
      <line nr="1" mi="0" ci="3" mb="0" cb="2"/>
      <line nr="2" mi="2" ci="0" mb="1" cb="0"/>
    </sourcefile>
  </package>
  <counter type="LINE" missed="1" covered="1"/>
  <counter type="METHOD" missed="1" covered="2"/>
  <counter type="BRANCH" missed="1" covered="2"/>
</report>"#;

const COBERTURA_XML: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<coverage line-rate="0.5" branch-rate="0.5" version="1.9">
  <packages>
    <package name="Demo" line-rate="0.5" branch-rate="0.5">
      <classes>
        <class name="Demo.Calc" filename="src/Calc.cs" line-rate="0.5" branch-rate="0.5">
          <methods/>
          <lines>
            <line number="1" hits="1" branch="false"/>
            <line number="2" hits="0" branch="true" condition-coverage="50% (1/2)"/>
          </lines>
        </class>
      </classes>
    </package>
  </packages>
</coverage>"#;

fn inline(files: &[(&str, &str)]) -> Source {
    Source::Inline {
        files: files
            .iter()
            .map(|(path, text)| InlineFile {
                path: (*path).to_owned(),
                text: (*text).to_owned(),
            })
            .collect(),
    }
}

fn analyze_spec(source: Source, options: TestsOptions, changed: Option<ChangedSpec>) -> RunnerSpec {
    RunnerSpec {
        job_id: "job-tests".to_owned(),
        tenant_id: "tenant-test".to_owned(),
        kind: JobKind::Analyze,
        attempt: 1,
        workspace_id: None,
        deadline_seconds: 120,
        input: JobInput {
            source: Some(source),
            analyze: Some(AnalyzeSpec {
                families: vec![AnalyzeFamily::Tests],
                changed,
                tests: options,
                ..AnalyzeSpec::default()
            }),
            ..JobInput::default()
        },
        files_upload: None,
        artifact_upload: None,
        build_upload: None,
        dependency_cache: None,
        no_cache: false,
    }
}

struct WorkDir(PathBuf);

impl WorkDir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("coding-tests-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        Self(path)
    }

    fn source(&self) -> &Path {
        &self.0
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn run_tests(
    name: &str,
    files: &[(&str, &str)],
    options: TestsOptions,
    changed: Option<ChangedSpec>,
) -> RunnerResult {
    let work = WorkDir::new(name);
    let spec = analyze_spec(inline(files), options, changed);
    let mut cancel = Cancellation::new().expect("signal handler");
    let result = exec::run_in(&spec, &mut cancel, work.source()).await;
    let _ = std::fs::remove_dir_all(work.source());
    result
}

fn tests_report(result: &RunnerResult) -> &TestsReport {
    result.analysis[0].families[0]
        .tests
        .as_ref()
        .expect("tests report")
}

#[allow(clippy::unnecessary_wraps)] // reason: helper mirrors the optional model field type at call sites.
fn coverage_input(format: CoverageFormat, report: &str) -> Option<CoverageInput> {
    Some(CoverageInput {
        format: Some(format),
        report: Some(report.to_owned()),
        ..CoverageInput::default()
    })
}

#[allow(clippy::unnecessary_wraps)] // reason: helper mirrors the optional model field type at call sites.
fn changed_lines(ranges: &[(&str, u32, u32)]) -> Option<ChangedSpec> {
    Some(ChangedSpec {
        base_revision: None,
        changed_lines: ranges
            .iter()
            .map(|(path, start_line, end_line)| ChangedLineRange {
                path: (*path).to_owned(),
                start_line: *start_line,
                end_line: *end_line,
            })
            .collect(),
    })
}

#[allow(clippy::unnecessary_wraps)] // reason: helper mirrors the optional model field type at call sites.
fn metric(covered: u64, total: u64) -> Option<CoverageMetric> {
    Some(CoverageMetric::new(covered, total))
}

fn result_check<'a>(result: &'a RunnerResult, name: &str) -> &'a coding::runner::result::Check {
    result
        .checks
        .iter()
        .find(|check| check.name == name)
        .unwrap_or_else(|| panic!("missing check {name}"))
}

fn family_check<'a>(
    report: &'a TestsReport,
    name: &str,
) -> &'a coding::runner::result::FamilyCheck {
    report
        .checks
        .iter()
        .find(|check| check.name == name)
        .unwrap_or_else(|| panic!("missing family check {name}"))
}

/// @verify=CC-U6-01
#[tokio::test]
async fn tests_coverage_gate_is_tri_state_and_enforced_only_when_set() {
    let files = [("src/app.py", "def answer() -> int:\n    return 42\n")];
    let options = TestsOptions {
        coverage: coverage_input(CoverageFormat::Lcov, LCOV_GATE),
        thresholds: TestsThresholds {
            lines_bp: Some(8_000),
            ..TestsThresholds::default()
        },
        ..TestsOptions::default()
    };
    let advisory = run_tests("gate-advisory", &files, options.clone(), None).await;
    assert_eq!(advisory.status, Status::Succeeded, "{advisory:?}");
    let report = tests_report(&advisory);
    let gate = report.gate.as_ref().expect("gate");
    assert_eq!(gate.verdict, "fail", "{gate:?}");
    assert!(!gate.enforced);
    assert_eq!(
        result_check(&advisory, "analysis:tests").status,
        CheckStatus::Passed,
        "an advisory gate verdict never fails the check"
    );
    assert!(
        result_check(&advisory, "analysis:tests")
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("advisory"))
    );

    let enforced_options = TestsOptions {
        enforced: true,
        ..options
    };
    let enforced = run_tests("gate-enforced", &files, enforced_options, None).await;
    let enforced_report = tests_report(&enforced);
    let enforced_gate = enforced_report.gate.as_ref().expect("gate");
    assert_eq!(enforced_gate.verdict, "fail", "{enforced_gate:?}");
    assert!(enforced_gate.enforced);
    assert_eq!(
        result_check(&enforced, "analysis:tests").status,
        CheckStatus::Failed,
        "an enforced failing gate fails the check"
    );

    let missing = run_tests("gate-missing", &files, TestsOptions::default(), None).await;
    let missing_report = tests_report(&missing);
    let missing_gate = missing_report.gate.as_ref().expect("gate");
    assert_eq!(missing_gate.verdict, "indeterminate", "{missing_gate:?}");
    assert!(
        missing_gate
            .reason
            .as_deref()
            .is_some_and(|reason| !reason.is_empty())
    );
}

/// @verify=CC-U6-05
#[tokio::test]
async fn tests_family_without_coverage_input_is_indeterminate() {
    let files = [("src/app.py", "def answer() -> int:\n    return 42\n")];
    let result = run_tests("no-coverage", &files, TestsOptions::default(), None).await;
    let family = &result.analysis[0].families[0];
    assert_eq!(family.family, "tests");
    assert_eq!(family.status, FamilyStatus::Degraded, "{family:?}");
    let report = tests_report(&result);
    assert_eq!(report.engine.contract, "coding.tests/1");
    let gate = report.gate.as_ref().expect("gate");
    assert_eq!(gate.verdict, "indeterminate");
    assert!(
        gate.reason
            .as_deref()
            .is_some_and(|reason| !reason.is_empty())
    );
    assert_eq!(report.patch_coverage.status, "not_computed");
    assert_eq!(report.coverage_delta.status, "not_computed");
    assert_eq!(
        family_check(report, "coverage_gate").status,
        FamilyCheckStatus::NotComputed
    );
    assert_ne!(
        result_check(&result, "analysis:tests").status,
        CheckStatus::Passed
    );
    assert_eq!(result.status, Status::Failed, "{result:?}");
}

/// @verify=CC-U6-02
#[tokio::test]
async fn tests_patch_coverage_flags_uncovered_changed_line() {
    let files = [("src/app.py", "def answer() -> int:\n    return 42\n")];
    let options = TestsOptions {
        coverage: coverage_input(CoverageFormat::Lcov, LCOV_PATCH),
        thresholds: TestsThresholds {
            lines_bp: Some(0),
            ..TestsThresholds::default()
        },
        ..TestsOptions::default()
    };
    let changed = changed_lines(&[("src/app.py", 2, 3)]);
    let result = run_tests("patch", &files, options, changed).await;
    assert_eq!(result.status, Status::Succeeded, "{result:?}");
    let report = tests_report(&result);
    assert_eq!(report.patch_coverage.status, "computed");
    assert_eq!(report.patch_coverage.covered_lines, 1);
    assert_eq!(report.patch_coverage.total_lines, 2);
    let finding = report
        .findings
        .iter()
        .find(|finding| finding.rule == "patch_coverage")
        .expect("patch_coverage finding");
    assert_eq!(finding.path, "src/app.py");
    assert_eq!(finding.start_line, 2, "{finding:?}");
    assert_ne!(finding.hint, "");
    assert!(
        finding.message.contains("src/app.py:2"),
        "{}",
        finding.message
    );
}

/// @verify=CC-U6-06
#[tokio::test]
async fn tests_patch_coverage_indeterminate_on_truncated_or_lineless_map() {
    let summary_files = [("src/app.ts", "export const answer = 42;\n")];
    let summary_options = TestsOptions {
        coverage: coverage_input(CoverageFormat::IstanbulJson, ISTANBUL_SUMMARY),
        ..TestsOptions::default()
    };
    let summary = run_tests(
        "patch-lineless",
        &summary_files,
        summary_options,
        changed_lines(&[("src/app.ts", 1, 2)]),
    )
    .await;
    let summary_report = tests_report(&summary);
    assert_eq!(summary_report.patch_coverage.status, "indeterminate");
    let lineless_reason = summary_report
        .patch_coverage
        .reason
        .as_deref()
        .expect("reason");
    assert!(
        lineless_reason.contains("istanbul_json"),
        "{lineless_reason}"
    );
    assert_eq!(
        summary.analysis[0].families[0].status,
        FamilyStatus::Degraded
    );
    assert_ne!(
        result_check(&summary, "analysis:tests").status,
        CheckStatus::Passed
    );

    let mut capped = String::from("SF:src/app.py\n");
    for line in 1..=u32::try_from(MAX_LINE_HITS_PER_FILE).expect("fits") + 1 {
        let _ = writeln!(capped, "DA:{line},1");
    }
    capped.push_str("end_of_record\n");
    let capped_files = [("src/app.py", "def answer() -> int:\n    return 42\n")];
    let capped_options = TestsOptions {
        coverage: coverage_input(CoverageFormat::Lcov, &capped),
        ..TestsOptions::default()
    };
    let truncated = run_tests(
        "patch-truncated",
        &capped_files,
        capped_options,
        changed_lines(&[("src/app.py", 1, 1)]),
    )
    .await;
    let truncated_report = tests_report(&truncated);
    assert_eq!(truncated_report.patch_coverage.status, "indeterminate");
    let truncation_reason = truncated_report
        .patch_coverage
        .reason
        .as_deref()
        .expect("reason");
    assert!(
        truncation_reason.contains("truncated"),
        "{truncation_reason}"
    );
    assert_eq!(
        truncated.analysis[0].families[0].status,
        FamilyStatus::Degraded
    );
    assert_ne!(
        result_check(&truncated, "analysis:tests").status,
        CheckStatus::Passed
    );
}

/// @verify=CC-U6-07
#[tokio::test]
async fn coverage_parser_line_hit_capability_per_format() {
    let lcov = parse_lcov(LCOV_GATE);
    assert!(lcov.computed);
    assert_eq!(lcov.line_hit_capability, LineHitCapability::Available);
    assert_eq!(lcov.line_hit_capability.as_str(), "available");
    let lcov_hits = lcov.files[0].line_hits.as_ref().expect("lcov line hits");
    assert_eq!(lcov_hits.covered, vec![1]);
    assert_eq!(lcov_hits.missing, vec![2, 3]);

    let pytest = parse_pytest_json(PYTEST_JSON);
    assert!(pytest.computed);
    assert_eq!(pytest.line_hit_capability, LineHitCapability::Available);
    let pytest_hits = pytest.files[0]
        .line_hits
        .as_ref()
        .expect("pytest line hits");
    assert_eq!(pytest_hits.covered, vec![1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(pytest_hits.missing, vec![9, 10]);

    let llvm = parse_llvm_cov_json(LLVM_COV_JSON);
    assert!(llvm.computed);
    assert_eq!(llvm.line_hit_capability, LineHitCapability::Derived);
    assert_eq!(llvm.line_hit_capability.as_str(), "derived");
    let llvm_hits = llvm.files[0].line_hits.as_ref().expect("llvm line hits");
    assert_eq!(llvm_hits.covered, vec![1, 3]);
    assert_eq!(llvm_hits.missing, vec![2]);

    let go = parse_go_coverprofile(GO_COVERPROFILE);
    assert!(go.computed);
    assert_eq!(go.line_hit_capability, LineHitCapability::Derived);
    let a_go = go
        .files
        .iter()
        .find(|file| file.path.ends_with("a.go"))
        .expect("a.go");
    let go_hits = a_go.line_hits.as_ref().expect("go line hits");
    assert_eq!(go_hits.covered, vec![1, 2]);
    assert_eq!(go_hits.missing, vec![3, 4]);

    let summary = parse_istanbul_json(ISTANBUL_SUMMARY);
    assert!(summary.computed);
    assert_eq!(summary.line_hit_capability, LineHitCapability::Unavailable);
    assert_eq!(summary.line_hit_capability.as_str(), "unavailable");
    assert!(summary.files[0].line_hits.is_none());

    let jacoco = parse_jacoco_xml(JACOCO_XML);
    assert!(jacoco.computed);
    assert_eq!(jacoco.line_hit_capability, LineHitCapability::Available);
    let jacoco_hits = jacoco.files[0]
        .line_hits
        .as_ref()
        .expect("jacoco line hits");
    assert_eq!(jacoco_hits.covered, vec![1]);
    assert_eq!(jacoco_hits.missing, vec![2]);

    let cobertura = parse_cobertura_xml(COBERTURA_XML);
    assert!(cobertura.computed);
    assert_eq!(cobertura.line_hit_capability, LineHitCapability::Available);
    let cobertura_hits = cobertura.files[0]
        .line_hits
        .as_ref()
        .expect("cobertura line hits");
    assert_eq!(cobertura_hits.covered, vec![1]);
    assert_eq!(cobertura_hits.missing, vec![2]);

    let gcovr = parse_gcovr_xml(COBERTURA_XML);
    assert!(gcovr.computed);
    assert_eq!(gcovr.line_hit_capability, LineHitCapability::Available);
    let gcovr_hits = gcovr.files[0].line_hits.as_ref().expect("gcovr line hits");
    assert_eq!(gcovr_hits.covered, vec![1]);
    assert_eq!(gcovr_hits.missing, vec![2]);
}

/// @verify=CC-U6-03
#[tokio::test]
async fn tests_quality_rules_report_skipped_and_unmapped_source() {
    let files = [
        ("src/app.py", "def answer() -> int:\n    return 42\n"),
        (
            "tests/test_other.py",
            "import pytest\n\n@pytest.mark.skip(reason=\"later\")\ndef test_skipped():\n    assert True\n",
        ),
    ];
    let result = run_tests(
        "quality-skipped",
        &files,
        TestsOptions::default(),
        changed_lines(&[("src/app.py", 1, 2)]),
    )
    .await;
    let report = tests_report(&result);
    let skipped = report
        .findings
        .iter()
        .find(|finding| finding.rule == "skipped_test")
        .expect("skipped_test finding");
    assert_eq!(skipped.path, "tests/test_other.py");
    assert_eq!(skipped.start_line, 3, "{skipped:?}");
    assert_ne!(skipped.hint, "");
    let untested = report
        .findings
        .iter()
        .find(|finding| finding.rule == "untested_change")
        .expect("untested_change finding");
    assert_eq!(untested.path, "src/app.py");
    assert_eq!(untested.start_line, 1, "{untested:?}");
    assert_ne!(untested.hint, "");
    assert_eq!(
        family_check(report, "untested_change").status,
        FamilyCheckStatus::Computed
    );
}

/// @verify=CC-U6-08
#[tokio::test]
async fn tests_flaky_and_untested_checks_need_inputs() {
    let files = [("src/app.py", "def answer() -> int:\n    return 42\n")];
    let without = run_tests("quality-missing", &files, TestsOptions::default(), None).await;
    let report = tests_report(&without);
    for name in ["flaky_tests", "untested_change"] {
        let entry = family_check(report, name);
        assert_eq!(entry.status, FamilyCheckStatus::NotComputed, "{entry:?}");
        assert!(
            entry
                .reason
                .as_deref()
                .is_some_and(|reason| !reason.is_empty()),
            "{entry:?}"
        );
    }

    let supplied_files = [
        ("src/app.py", "def answer() -> int:\n    return 42\n"),
        (
            "tests/test_flaky.py",
            "def test_flaky():\n    assert True\n",
        ),
    ];
    let options = TestsOptions {
        flaky_tests: vec!["tests/test_flaky.py::test_flaky".to_owned()],
        ..TestsOptions::default()
    };
    let supplied = run_tests(
        "quality-supplied",
        &supplied_files,
        options,
        changed_lines(&[("src/app.py", 1, 2)]),
    )
    .await;
    let supplied_report = tests_report(&supplied);
    assert_eq!(
        family_check(supplied_report, "flaky_tests").status,
        FamilyCheckStatus::Computed
    );
    assert_eq!(
        family_check(supplied_report, "untested_change").status,
        FamilyCheckStatus::Computed
    );
    let flaky = supplied_report
        .findings
        .iter()
        .find(|finding| finding.rule == "flaky_test")
        .expect("flaky_test finding");
    assert_eq!(flaky.path, "tests/test_flaky.py");
    assert_eq!(flaky.start_line, 1, "{flaky:?}");
    let untested = supplied_report
        .findings
        .iter()
        .find(|finding| finding.rule == "untested_change")
        .expect("untested_change finding");
    assert_eq!(untested.path, "src/app.py");
}

/// @verify=CC-U6-04
#[allow(clippy::too_many_lines)] // reason: one table pins every coverage format's metrics.
#[tokio::test]
async fn coverage_parser_totals_unchanged_with_line_hits() {
    let pytest = parse_pytest_json(PYTEST_JSON);
    assert!(pytest.computed);
    assert_eq!(pytest.files.len(), 1);
    assert_eq!(pytest.files[0].path, "src/app.py");
    assert_eq!(pytest.files[0].lines, metric(8, 10));
    assert_eq!(pytest.files[0].functions, metric(1, 2));
    assert_eq!(pytest.files[0].branches, metric(1, 4));
    assert_eq!(pytest.totals.lines, metric(8, 10));
    assert_eq!(pytest.totals.functions, metric(1, 2));
    assert_eq!(pytest.totals.branches, metric(1, 4));
    assert!(!pytest.files_clipped);

    let lcov = parse_lcov(LCOV_GATE);
    assert!(lcov.computed);
    assert_eq!(lcov.files.len(), 1);
    assert_eq!(lcov.files[0].path, "src/app.py");
    assert_eq!(lcov.files[0].lines, metric(1, 3));
    assert_eq!(lcov.files[0].functions, None);
    assert_eq!(lcov.files[0].branches, None);
    assert_eq!(lcov.totals.lines, metric(1, 3));

    let llvm = parse_llvm_cov_json(LLVM_COV_JSON);
    assert!(llvm.computed);
    assert_eq!(llvm.files.len(), 1);
    assert_eq!(llvm.files[0].lines, metric(8, 10));
    assert_eq!(llvm.files[0].functions, metric(2, 3));
    assert_eq!(llvm.files[0].branches, metric(1, 4));
    assert_eq!(llvm.totals.lines, metric(8, 10));
    assert_eq!(llvm.totals.functions, metric(2, 3));
    assert_eq!(llvm.totals.branches, metric(1, 4));

    let go = parse_go_coverprofile(GO_COVERPROFILE);
    assert!(go.computed);
    assert_eq!(go.files.len(), 2);
    let a_go = go
        .files
        .iter()
        .find(|file| file.path.ends_with("a.go"))
        .expect("a.go");
    assert_eq!(a_go.lines, metric(2, 5));
    assert_eq!(go.totals.lines, metric(3, 6));

    let istanbul_final = parse_istanbul_json(ISTANBUL_FINAL);
    assert!(istanbul_final.computed);
    assert_eq!(istanbul_final.files.len(), 1);
    assert_eq!(istanbul_final.files[0].lines, metric(1, 2));
    assert_eq!(istanbul_final.files[0].functions, metric(1, 1));
    assert_eq!(istanbul_final.files[0].branches, metric(2, 3));
    assert_eq!(istanbul_final.totals.lines, metric(1, 2));

    let istanbul_summary = parse_istanbul_json(ISTANBUL_SUMMARY);
    assert!(istanbul_summary.computed);
    assert_eq!(istanbul_summary.files.len(), 1);
    assert_eq!(istanbul_summary.totals.lines, metric(5, 10));
    assert_eq!(istanbul_summary.totals.functions, metric(1, 2));
    assert_eq!(istanbul_summary.totals.branches, metric(0, 4));

    let jacoco = parse_jacoco_xml(JACOCO_XML);
    assert!(jacoco.computed);
    assert_eq!(jacoco.files.len(), 1);
    assert_eq!(jacoco.files[0].path, "com/example/Foo.java");
    assert_eq!(jacoco.files[0].lines, metric(1, 2));
    assert_eq!(jacoco.files[0].functions, metric(2, 3));
    assert_eq!(jacoco.files[0].branches, metric(2, 3));
    assert_eq!(jacoco.totals.lines, metric(1, 2));
    assert_eq!(jacoco.totals.functions, metric(2, 3));
    assert_eq!(jacoco.totals.branches, metric(2, 3));

    for report in [
        parse_cobertura_xml(COBERTURA_XML),
        parse_gcovr_xml(COBERTURA_XML),
    ] {
        assert!(report.computed);
        assert_eq!(report.files.len(), 1);
        assert_eq!(report.files[0].path, "src/Calc.cs");
        assert_eq!(report.files[0].lines, metric(1, 2));
        assert_eq!(report.files[0].branches, metric(1, 2));
        assert_eq!(report.totals.lines, metric(1, 2));
    }

    let capped_total = u64::try_from(MAX_LINE_HITS_PER_FILE).expect("fits") + 1;
    let mut capped = String::from("SF:src/many.py\n");
    for line in 1..=capped_total {
        let _ = writeln!(capped, "DA:{line},1");
    }
    capped.push_str("end_of_record\n");
    let capped_report = parse_lcov(&capped);
    assert!(capped_report.computed);
    assert!(capped_report.line_hits_truncated);
    let map = capped_report.files[0]
        .line_hits
        .as_ref()
        .expect("line-hit map");
    assert!(map.truncated);
    assert_eq!(map.covered.len(), MAX_LINE_HITS_PER_FILE);
    assert_eq!(
        capped_report.totals.lines,
        metric(capped_total, capped_total)
    );
}

/// @verify=CC-U23-01
#[tokio::test]
async fn patch_coverage_executable_lines_and_absent_file() {
    let source = "# module comment\n\ndef answer() -> int:\n    return 42\n# trailing comment\n";
    let report = "TN:\nSF:src/app.py\nDA:1,0\nDA:2,0\nDA:3,1\nDA:4,0\nend_of_record\n";
    let files = [("src/app.py", source)];
    let options = TestsOptions {
        coverage: coverage_input(CoverageFormat::Lcov, report),
        thresholds: TestsThresholds {
            lines_bp: Some(0),
            ..TestsThresholds::default()
        },
        ..TestsOptions::default()
    };
    let result = run_tests(
        "patch-executable",
        &files,
        options.clone(),
        changed_lines(&[("src/app.py", 1, 5)]),
    )
    .await;
    let report = tests_report(&result);
    assert_eq!(
        report.patch_coverage.status, "computed",
        "{:?}",
        report.patch_coverage
    );
    assert_eq!(report.patch_coverage.covered_lines, 1);
    assert_eq!(report.patch_coverage.total_lines, 2);
    assert_eq!(report.patch_coverage.findings, 1);
    let patch_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|finding| finding.rule == "patch_coverage")
        .collect();
    assert_eq!(patch_findings.len(), 1);
    assert_eq!(patch_findings[0].path, "src/app.py");
    assert_eq!(patch_findings[0].start_line, 4, "{:?}", patch_findings[0]);

    let absent = run_tests(
        "patch-absent",
        &files,
        options,
        changed_lines(&[("src/app.py", 3, 4), ("src/absent.py", 1, 2)]),
    )
    .await;
    let absent_report = tests_report(&absent);
    assert_eq!(absent_report.patch_coverage.status, "indeterminate");
    let reason = absent_report
        .patch_coverage
        .reason
        .as_deref()
        .expect("reason");
    assert!(reason.contains("src/absent.py"), "{reason}");
    assert_eq!(
        absent.analysis[0].families[0].status,
        FamilyStatus::Degraded
    );
    assert_ne!(
        result_check(&absent, "analysis:tests").status,
        CheckStatus::Passed
    );
    assert_eq!(
        family_check(absent_report, "patch_coverage").status,
        FamilyCheckStatus::Unverified
    );
}

/// @verify=CC-U23-02
#[tokio::test]
async fn gate_without_thresholds_is_not_pass() {
    let files = [("src/app.py", "def answer() -> int:\n    return 42\n")];
    let no_thresholds = TestsOptions {
        coverage: coverage_input(CoverageFormat::Lcov, LCOV_GATE),
        ..TestsOptions::default()
    };
    let result = run_tests("gate-empty", &files, no_thresholds, None).await;
    let report = tests_report(&result);
    let gate = report.gate.as_ref().expect("gate");
    assert_ne!(gate.verdict, "pass", "{gate:?}");
    assert!(
        matches!(gate.verdict.as_str(), "indeterminate" | "not_applicable"),
        "{gate:?}"
    );
    assert!(
        gate.reason
            .as_deref()
            .is_some_and(|reason| !reason.is_empty()),
        "{gate:?}"
    );
    assert!(gate.metrics.is_empty(), "{gate:?}");
    assert_eq!(
        family_check(report, "coverage_gate").status,
        FamilyCheckStatus::NotComputed
    );
    assert_ne!(
        result_check(&result, "analysis:tests").status,
        CheckStatus::Passed
    );
    assert_eq!(
        result.analysis[0].families[0].status,
        FamilyStatus::Degraded
    );

    let failing = |enforced: bool| TestsOptions {
        coverage: coverage_input(CoverageFormat::Lcov, LCOV_GATE),
        thresholds: TestsThresholds {
            lines_bp: Some(8_000),
            ..TestsThresholds::default()
        },
        enforced,
        ..TestsOptions::default()
    };
    let advisory = run_tests("gate-advisory-mixed", &files, failing(false), None).await;
    let advisory_gate = tests_report(&advisory).gate.as_ref().expect("gate");
    assert_eq!(advisory_gate.verdict, "fail", "{advisory_gate:?}");
    assert!(!advisory_gate.enforced);
    assert_eq!(
        result_check(&advisory, "analysis:tests").status,
        CheckStatus::Passed
    );
    assert!(
        result_check(&advisory, "analysis:tests")
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("advisory"))
    );

    let enforced = run_tests("gate-enforced-mixed", &files, failing(true), None).await;
    let enforced_gate = tests_report(&enforced).gate.as_ref().expect("gate");
    assert_eq!(enforced_gate.verdict, "fail", "{enforced_gate:?}");
    assert!(enforced_gate.enforced);
    assert_eq!(
        result_check(&enforced, "analysis:tests").status,
        CheckStatus::Failed
    );

    let passing = run_tests(
        "gate-pass-mixed",
        &files,
        TestsOptions {
            coverage: coverage_input(CoverageFormat::Lcov, LCOV_GATE),
            thresholds: TestsThresholds {
                lines_bp: Some(3_000),
                ..TestsThresholds::default()
            },
            enforced: true,
            ..TestsOptions::default()
        },
        None,
    )
    .await;
    let passing_gate = tests_report(&passing).gate.as_ref().expect("gate");
    assert_eq!(passing_gate.verdict, "pass", "{passing_gate:?}");
    assert_eq!(
        result_check(&passing, "analysis:tests").status,
        CheckStatus::Passed
    );
}

/// @verify=CC-U23-03
#[tokio::test]
async fn test_quality_rules_for_multiple_languages() {
    let ts_fixture = "test('adds with assertion', () => {\n  expect(1 + 1).toBe(2);\n});\n\ntest('adds without assertion', () => {\n  const sum = 1 + 1;\n});\n\ntest.skip('skipped addition', () => {\n  expect(1 + 1).toBe(2);\n});\n";
    let java_fixture = "import org.junit.jupiter.api.Disabled;\nimport org.junit.jupiter.api.Test;\n\nclass FooTest {\n    @Test\n    void testWithoutAssertion() {\n        int value = 1 + 1;\n    }\n\n    @Disabled(\"later\")\n    @Test\n    void testSkipped() {\n        assertEquals(1, 1);\n    }\n}\n";
    let files = [
        ("tests/add.test.ts", ts_fixture),
        ("src/FooTest.java", java_fixture),
    ];
    let result = run_tests("quality-multilang", &files, TestsOptions::default(), None).await;
    let report = tests_report(&result);
    for (path, expected_free, expected_skipped) in [
        ("tests/add.test.ts", "adds without assertion", 9_u32),
        ("src/FooTest.java", "testWithoutAssertion", 10_u32),
    ] {
        let free: Vec<_> = report
            .findings
            .iter()
            .filter(|finding| finding.rule == "assertion_free" && finding.path == path)
            .collect();
        assert_eq!(free.len(), 1, "{path}: {free:?}");
        assert!(free[0].message.contains(expected_free), "{:?}", free[0]);
        let skipped: Vec<_> = report
            .findings
            .iter()
            .filter(|finding| finding.rule == "skipped_test" && finding.path == path)
            .collect();
        assert_eq!(skipped.len(), 1, "{path}: {skipped:?}");
        assert_eq!(skipped[0].start_line, expected_skipped, "{:?}", skipped[0]);
    }
    assert_eq!(report.metrics.assertion_free_tests, 2);
    assert_eq!(report.metrics.skipped_tests, 2);
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "coding-test")
        .env("GIT_AUTHOR_EMAIL", "coding-test@example.invalid")
        .env("GIT_COMMITTER_NAME", "coding-test")
        .env("GIT_COMMITTER_EMAIL", "coding-test@example.invalid")
        .env("HOME", dir)
        .output()
        .expect("run git");
    assert!(
        output.status.success(),
        "git {args:?} failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

fn write_repo_file(repo: &Path, relative: &str, text: &str) {
    let path = repo.join(relative);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create repo dir");
    }
    std::fs::write(path, text).expect("write repo file");
}

/// @verify=CC-U23-04
#[allow(clippy::too_many_lines)] // reason: one scenario sets up git history, patch, untested, flaky and delta.
#[tokio::test]
async fn base_revision_flaky_and_delta() {
    let repo = WorkDir::new("base-revision-repo");
    std::fs::create_dir_all(repo.source()).expect("repo dir");
    run_git(repo.source(), &["init", "-q", "-b", "main"]);
    write_repo_file(
        repo.source(),
        "src/app.py",
        "def answer() -> int:\n    return 1\n",
    );
    run_git(repo.source(), &["add", "-A"]);
    run_git(repo.source(), &["commit", "-q", "-m", "base"]);
    let base = run_git(repo.source(), &["rev-parse", "HEAD"]);
    write_repo_file(
        repo.source(),
        "src/app.py",
        "def answer() -> int:\n    value = 1\n    return value\n",
    );
    run_git(repo.source(), &["add", "-A"]);
    run_git(repo.source(), &["commit", "-q", "-m", "head"]);

    let current = "TN:\nSF:src/app.py\nDA:1,1\nDA:2,1\nDA:3,0\nend_of_record\n";
    let baseline = "TN:\nSF:src/app.py\nDA:1,1\nDA:2,0\nDA:3,0\nend_of_record\n";
    let options = TestsOptions {
        coverage: coverage_input(CoverageFormat::Lcov, current),
        base_coverage: coverage_input(CoverageFormat::Lcov, baseline),
        thresholds: TestsThresholds {
            lines_bp: Some(5_000),
            ..TestsThresholds::default()
        },
        flaky_tests: vec!["ghost_test".to_owned()],
        ..TestsOptions::default()
    };
    let source = Source::Git {
        url: repo.source().to_string_lossy().into_owned(),
        git_ref: "main".to_owned(),
        depth: 10,
        token: None,
    };
    let work = WorkDir::new("base-revision-work");
    let spec = analyze_spec(
        source.clone(),
        options,
        Some(ChangedSpec {
            base_revision: Some(base),
            changed_lines: Vec::new(),
        }),
    );
    let mut cancel = Cancellation::new().expect("signal handler");
    let result = exec::run_in(&spec, &mut cancel, work.source()).await;
    let _ = std::fs::remove_dir_all(work.source());
    assert_eq!(result.status, Status::Succeeded, "{result:?}");
    let report = tests_report(&result);
    assert_eq!(
        report.patch_coverage.status, "computed",
        "{:?}",
        report.patch_coverage
    );
    assert_eq!(report.patch_coverage.covered_lines, 1);
    assert_eq!(report.patch_coverage.total_lines, 2);
    assert_eq!(report.patch_coverage.findings, 1);
    let patch = report
        .findings
        .iter()
        .find(|finding| finding.rule == "patch_coverage")
        .expect("patch_coverage finding");
    assert_eq!(patch.path, "src/app.py");
    assert_eq!(patch.start_line, 3, "{patch:?}");
    assert_eq!(
        family_check(report, "untested_change").status,
        FamilyCheckStatus::Computed
    );
    let untested = report
        .findings
        .iter()
        .find(|finding| finding.rule == "untested_change")
        .expect("untested_change finding");
    assert_eq!(untested.path, "src/app.py");
    assert_eq!(untested.start_line, 2, "{untested:?}");
    let flaky = report
        .findings
        .iter()
        .find(|finding| finding.rule == "flaky_test")
        .expect("flaky_test finding");
    assert!(flaky.path.is_empty(), "{flaky:?}");
    assert_eq!(flaky.start_line, 0, "{flaky:?}");
    assert_eq!(flaky.end_line, 0, "{flaky:?}");
    assert_eq!(
        report.coverage_delta.status, "computed",
        "{:?}",
        report.coverage_delta
    );
    assert_eq!(report.coverage_delta.lines_delta_bp, Some(3_334));

    let missing_work = WorkDir::new("base-revision-missing");
    let missing_spec = analyze_spec(
        source,
        TestsOptions {
            coverage: coverage_input(CoverageFormat::Lcov, current),
            ..TestsOptions::default()
        },
        Some(ChangedSpec {
            base_revision: Some("no-such-ref".to_owned()),
            changed_lines: Vec::new(),
        }),
    );
    let mut missing_cancel = Cancellation::new().expect("signal handler");
    let missing = exec::run_in(&missing_spec, &mut missing_cancel, missing_work.source()).await;
    let _ = std::fs::remove_dir_all(missing_work.source());
    let missing_report = tests_report(&missing);
    assert_eq!(missing_report.patch_coverage.status, "indeterminate");
    assert!(
        missing_report
            .patch_coverage
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("no-such-ref")),
        "{:?}",
        missing_report.patch_coverage
    );
    let untested_check = family_check(missing_report, "untested_change");
    assert_eq!(untested_check.status, FamilyCheckStatus::NotComputed);
    assert!(
        untested_check
            .reason
            .as_deref()
            .is_some_and(|reason| !reason.is_empty()),
        "{untested_check:?}"
    );
}

/// @verify=CC-U23-05
#[test]
fn coverage_parser_totals_unchanged() {
    let pytest = parse_pytest_json(PYTEST_JSON);
    assert!(pytest.computed);
    assert_eq!(pytest.files.len(), 1);
    assert_eq!(pytest.files[0].path, "src/app.py");
    assert_eq!(pytest.files[0].lines, metric(8, 10));
    assert_eq!(pytest.files[0].functions, metric(1, 2));
    assert_eq!(pytest.files[0].branches, metric(1, 4));
    assert_eq!(pytest.totals.lines, metric(8, 10));
    assert_eq!(pytest.totals.functions, metric(1, 2));
    assert_eq!(pytest.totals.branches, metric(1, 4));

    let lcov = parse_lcov(LCOV_GATE);
    assert!(lcov.computed);
    assert_eq!(lcov.files[0].path, "src/app.py");
    assert_eq!(lcov.files[0].lines, metric(1, 3));
    assert_eq!(lcov.totals.lines, metric(1, 3));

    let llvm = parse_llvm_cov_json(LLVM_COV_JSON);
    assert!(llvm.computed);
    assert_eq!(llvm.files.len(), 1);
    assert_eq!(llvm.files[0].lines, metric(8, 10));
    assert_eq!(llvm.files[0].functions, metric(2, 3));
    assert_eq!(llvm.files[0].branches, metric(1, 4));
    assert_eq!(llvm.totals.lines, metric(8, 10));
    assert_eq!(llvm.totals.functions, metric(2, 3));
    assert_eq!(llvm.totals.branches, metric(1, 4));

    let go = parse_go_coverprofile(GO_COVERPROFILE);
    assert!(go.computed);
    assert_eq!(go.files.len(), 2);
    let a_go = go
        .files
        .iter()
        .find(|file| file.path.ends_with("a.go"))
        .expect("a.go");
    assert_eq!(a_go.lines, metric(2, 5));
    assert_eq!(go.totals.lines, metric(3, 6));

    let istanbul_final = parse_istanbul_json(ISTANBUL_FINAL);
    assert!(istanbul_final.computed);
    assert_eq!(istanbul_final.files.len(), 1);
    assert_eq!(istanbul_final.files[0].lines, metric(1, 2));
    assert_eq!(istanbul_final.files[0].functions, metric(1, 1));
    assert_eq!(istanbul_final.files[0].branches, metric(2, 3));
    assert_eq!(istanbul_final.totals.lines, metric(1, 2));

    let istanbul_summary = parse_istanbul_json(ISTANBUL_SUMMARY);
    assert!(istanbul_summary.computed);
    assert_eq!(istanbul_summary.files.len(), 1);
    assert_eq!(istanbul_summary.totals.lines, metric(5, 10));
    assert_eq!(istanbul_summary.totals.functions, metric(1, 2));
    assert_eq!(istanbul_summary.totals.branches, metric(0, 4));

    let jacoco = parse_jacoco_xml(JACOCO_XML);
    assert!(jacoco.computed);
    assert_eq!(jacoco.files[0].path, "com/example/Foo.java");
    assert_eq!(jacoco.files[0].lines, metric(1, 2));
    assert_eq!(jacoco.files[0].functions, metric(2, 3));
    assert_eq!(jacoco.files[0].branches, metric(2, 3));
    assert_eq!(jacoco.totals.lines, metric(1, 2));
    assert_eq!(jacoco.totals.functions, metric(2, 3));
    assert_eq!(jacoco.totals.branches, metric(2, 3));

    for report in [
        parse_cobertura_xml(COBERTURA_XML),
        parse_gcovr_xml(COBERTURA_XML),
    ] {
        assert!(report.computed);
        assert_eq!(report.files.len(), 1);
        assert_eq!(report.files[0].path, "src/Calc.cs");
        assert_eq!(report.files[0].lines, metric(1, 2));
        assert_eq!(report.files[0].branches, metric(1, 2));
        assert_eq!(report.totals.lines, metric(1, 2));
    }
}
