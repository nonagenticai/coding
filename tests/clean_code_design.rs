//! Clean-code `design` analysis family tests (`coding.design/1`).
//!
//! Verify tags: CC-U5-01 (structure/typing rules fire with path, line and hint), CC-U5-02
//! (architecture-rule violations folded in), CC-U5-03 (closed bounded options), CC-U5-04
//! (truncated graph is degraded and not clean).

use std::path::{Path, PathBuf};

use coding::domain::{
    AnalyzeFamily, AnalyzeSpec, DesignOptions, DesignRule, InlineFile, JobInput, JobKind,
    MAX_DESIGN_MAX_PARAMETERS, Source,
};
use coding::runner::exec::{self, Cancellation};
use coding::runner::result::{
    CheckStatus, DesignReport, FamilyCheckStatus, FamilyStatus, RunnerResult, Status,
};
use coding::runner::spec::RunnerSpec;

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

fn analyze_spec(source: Source, options: DesignOptions) -> RunnerSpec {
    RunnerSpec {
        job_id: "job-design".to_owned(),
        tenant_id: "tenant-test".to_owned(),
        kind: JobKind::Analyze,
        attempt: 1,
        workspace_id: None,
        deadline_seconds: 120,
        input: JobInput {
            source: Some(source),
            analyze: Some(AnalyzeSpec {
                families: vec![AnalyzeFamily::Design],
                design: options,
                ..AnalyzeSpec::default()
            }),
            ..JobInput::default()
        },
        files_upload: None,
        artifact_upload: None,
        build_upload: None,
    }
}

struct WorkDir(PathBuf);

impl WorkDir {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("coding-design-{}-{name}", std::process::id()));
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

async fn run_design(name: &str, files: &[(&str, &str)], options: DesignOptions) -> RunnerResult {
    let work = WorkDir::new(name);
    let spec = analyze_spec(inline(files), options);
    let mut cancel = Cancellation::new().expect("signal handler");
    let result = exec::run_in(&spec, &mut cancel, work.source()).await;
    let _ = std::fs::remove_dir_all(work.source());
    result
}

fn design(result: &RunnerResult) -> &DesignReport {
    result.analysis[0].families[0]
        .design
        .as_ref()
        .expect("design report")
}

/// @verify=CC-U5-01
#[tokio::test]
async fn design_rules_fire_on_fixtures() {
    let source = "from os.path import *\n\
                  from typing import Any\n\
                  \n\
                  def wide(a: int, b: int, c: int, d: int, e: int, f: int, g: int) -> int:\n\
                  \x20   return a + b + c + d + e + f + g\n\
                  \n\
                  def deep(x: int) -> int:\n\
                  \x20   if x > 0:\n\
                  \x20       if x > 1:\n\
                  \x20           if x > 2:\n\
                  \x20               if x > 3:\n\
                  \x20                   if x > 4:\n\
                  \x20                       return 1\n\
                  \x20   return 0\n\
                  \n\
                  def returns_any() -> Any:\n\
                  \x20   return 1\n";
    let result = run_design("rules", &[("app.py", source)], DesignOptions::default()).await;
    assert_eq!(result.status, Status::Succeeded, "{result:?}");
    let family = &result.analysis[0].families[0];
    assert_eq!(family.family, "design");
    assert_eq!(family.status, FamilyStatus::Ran, "{family:?}");
    let report = design(&result);
    assert_eq!(report.engine.contract, "coding.design/1");

    let wildcard = report
        .findings
        .iter()
        .find(|finding| finding.rule == "wildcard_import")
        .expect("wildcard_import finding");
    assert_eq!(wildcard.path, "app.py");
    assert_eq!(wildcard.start_line, 1, "{wildcard:?}");
    assert_ne!(wildcard.hint, "");

    let wide = report
        .findings
        .iter()
        .find(|finding| finding.rule == "parameter_count")
        .expect("parameter_count finding");
    assert_eq!(wide.path, "app.py");
    assert!(wide.message.contains("wide"), "{}", wide.message);
    assert!(wide.start_line > 0);
    assert_ne!(wide.hint, "");

    let deep = report
        .findings
        .iter()
        .find(|finding| finding.rule == "nesting_depth")
        .expect("nesting_depth finding");
    assert_eq!(deep.path, "app.py");
    assert!(deep.message.contains("deep"), "{}", deep.message);
    assert!(deep.start_line > 0);
    assert_ne!(deep.hint, "");

    let typing = report
        .findings
        .iter()
        .find(|finding| finding.rule == "typing_hygiene")
        .expect("typing_hygiene finding");
    assert_eq!(typing.path, "app.py");
    assert!(typing.start_line > 0);
    assert_ne!(typing.hint, "");

    let checks = &report.checks;
    assert_eq!(
        checks
            .iter()
            .find(|check| check.name == "structure_rules")
            .expect("structure_rules check")
            .status,
        FamilyCheckStatus::Computed
    );
    assert_eq!(
        checks
            .iter()
            .find(|check| check.name == "new_suppressions")
            .expect("new_suppressions check")
            .status,
        FamilyCheckStatus::NotComputed
    );
}

/// @verify=CC-U5-02
#[tokio::test]
async fn design_folds_architecture_rule_violations() {
    let files = [
        ("a/Cargo.toml", "[package]\nname = \"a\"\n"),
        ("a/src/lib.rs", "use b::b;\npub fn alpha() { b(); }\n"),
        ("b/Cargo.toml", "[package]\nname = \"b\"\n"),
        ("b/src/lib.rs", "use a::alpha;\npub fn b() { alpha(); }\n"),
        (
            ".coding/architecture.json",
            "{\"rules\":[{\"name\":\"no-b-to-a\",\"kind\":\"no_import\",\"from\":[\"b\"],\"forbid\":[\"a\"]}]}",
        ),
    ];
    let result = run_design("architecture", &files, DesignOptions::default()).await;
    assert_eq!(result.status, Status::Succeeded, "{result:?}");
    let report = design(&result);
    let violation = report
        .findings
        .iter()
        .find(|finding| finding.rule == "architecture_rule")
        .expect("architecture_rule finding");
    assert!(
        violation.message.contains("no-b-to-a"),
        "{}",
        violation.message
    );
    assert_eq!(violation.path, "b/src/lib.rs");
    assert_eq!(violation.start_line, 1, "{violation:?}");
    assert_ne!(violation.hint, "");
    let check = report
        .checks
        .iter()
        .find(|check| check.name == "architecture_rules")
        .expect("architecture_rules check");
    assert_eq!(check.status, FamilyCheckStatus::Computed);
}

/// @verify=CC-U5-03
#[tokio::test]
async fn design_options_are_closed_and_bounded() {
    let unknown = serde_json::from_value::<AnalyzeSpec>(serde_json::json!({
        "families": ["design"],
        "design": {"unknown_field": 1}
    }));
    let serde_error = unknown.expect_err("unknown design option field must be refused");
    assert!(
        serde_error.to_string().contains("unknown_field"),
        "{serde_error}"
    );

    let input = JobInput {
        analyze: Some(AnalyzeSpec {
            families: vec![AnalyzeFamily::Design],
            design: DesignOptions {
                max_parameters: Some(MAX_DESIGN_MAX_PARAMETERS + 1),
                ..DesignOptions::default()
            },
            ..AnalyzeSpec::default()
        }),
        ..JobInput::default()
    };
    let threshold_error = input
        .validate_analyze_options()
        .expect_err("threshold above maximum must be refused");
    assert!(
        threshold_error
            .message
            .contains("input.analyze.design.max_parameters"),
        "{}",
        threshold_error.message
    );

    let valid = JobInput {
        analyze: Some(AnalyzeSpec {
            families: vec![AnalyzeFamily::Design],
            design: DesignOptions {
                max_function_length: Some(40),
                max_parameters: Some(4),
                max_nesting_depth: Some(3),
                max_fan_out: Some(8),
                enabled_rules: vec![DesignRule::LongFunction, DesignRule::FanOut],
            },
            ..AnalyzeSpec::default()
        }),
        ..JobInput::default()
    };
    assert_eq!(valid.validate_analyze_options(), Ok(()));

    let wrong_family = JobInput {
        analyze: Some(AnalyzeSpec {
            families: vec![AnalyzeFamily::Structure],
            design: DesignOptions {
                max_parameters: Some(4),
                ..DesignOptions::default()
            },
            ..AnalyzeSpec::default()
        }),
        ..JobInput::default()
    };
    let family_error = wrong_family
        .validate_analyze_options()
        .expect_err("design options need the design family");
    assert!(
        family_error.message.contains("input.analyze.design"),
        "{}",
        family_error.message
    );

    // The bounded threshold is honoured at run time.
    let source = "def two(a: int, b: int, c: int) -> int:\n    return a + b + c\n";
    let result = run_design(
        "options-bounded",
        &[("app.py", source)],
        DesignOptions {
            max_parameters: Some(2),
            ..DesignOptions::default()
        },
    )
    .await;
    let report = design(&result);
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.rule == "parameter_count"),
        "{:?}",
        report.findings
    );
}

/// @verify=CC-U5-04
#[tokio::test]
async fn design_truncated_graph_is_degraded() {
    use std::fmt::Write as _;
    let mut files: Vec<(String, String)> = Vec::new();
    for file_index in 0..21 {
        let mut text = String::new();
        for function_index in 0..1_000 {
            let _ = writeln!(
                text,
                "def f_{file_index}_{function_index}(x: int) -> int:\n    return x"
            );
        }
        files.push((format!("src/mod_{file_index}.py"), text));
    }
    let borrowed: Vec<(&str, &str)> = files
        .iter()
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let result = run_design("truncated", &borrowed, DesignOptions::default()).await;
    let family = &result.analysis[0].families[0];
    assert_eq!(family.status, FamilyStatus::Degraded, "{family:?}");
    assert!(
        family
            .reason
            .as_deref()
            .is_some_and(|reason| !reason.is_empty()),
        "{family:?}"
    );
    let report = design(&result);
    assert!(!report.coverage.complete);
    assert!(report.metrics.graph_truncated);
    for check_name in [
        "circular_import",
        "dead_code",
        "architecture_rules",
        "fan_out",
    ] {
        let check = report
            .checks
            .iter()
            .find(|check| check.name == check_name)
            .unwrap_or_else(|| panic!("missing {check_name} check"));
        assert_eq!(check.status, FamilyCheckStatus::Unverified, "{check:?}");
        assert!(
            check
                .reason
                .as_deref()
                .is_some_and(|reason| reason.contains("truncated")),
            "{check:?}"
        );
    }
    let top = result
        .checks
        .iter()
        .find(|check| check.name == "analysis:design")
        .expect("analysis:design check");
    assert_ne!(top.status, CheckStatus::Passed, "{top:?}");
    assert_eq!(result.status, Status::Failed, "{result:?}");
}
