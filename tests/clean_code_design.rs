//! Clean-code `design` analysis family tests (`coding.design/1`).
//!
//! Verify tags: CC-U5-01 (structure/typing rules fire with path, line and hint), CC-U5-02
//! (architecture-rule violations folded in), CC-U5-03 (closed bounded options), CC-U5-04
//! (truncated graph is degraded and not clean).

use std::path::{Path, PathBuf};

use coding::domain::{
    AnalyzeFamily, AnalyzeScope, AnalyzeSpec, DesignOptions, DesignRule, InlineFile, JobInput,
    JobKind, MAX_DESIGN_MAX_PARAMETERS, Source,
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
        dependency_cache: None,
        no_cache: false,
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
    run_design_scoped(name, files, options, AnalyzeScope::default()).await
}

async fn run_design_scoped(
    name: &str,
    files: &[(&str, &str)],
    options: DesignOptions,
    scope: AnalyzeScope,
) -> RunnerResult {
    let work = WorkDir::new(name);
    let mut spec = analyze_spec(inline(files), options);
    if let Some(analyze) = spec.input.analyze.as_mut() {
        analyze.scope = scope;
    }
    let mut cancel = Cancellation::new().expect("signal handler");
    let result = exec::run_in(&spec, &mut cancel, work.source()).await;
    let _ = std::fs::remove_dir_all(work.source());
    result
}

fn line_of(source: &str, needle: &str) -> u32 {
    let index = source
        .lines()
        .position(|line| line.contains(needle))
        .unwrap_or_else(|| panic!("fixture line not found: {needle}"));
    u32::try_from(index + 1).expect("fixture line fits u32")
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

/// @verify=CC-U25-03
#[allow(clippy::too_many_lines)] // reason: one fixture matrix covering every rule and the false positives.
#[tokio::test]
async fn design_heuristics_are_ast_based() {
    let heuristics = concat!(
        "from os.path import *\n",
        "from typing import Any\n",
        "\n",
        "def wide(a: int, b: int, c: int) -> int:\n",
        "    return a + b + c\n",
        "\n",
        "def deep(x: int) -> int:\n",
        "    if x > 0:\n",
        "        if x > 1:\n",
        "            if x > 2:\n",
        "                return 1\n",
        "    return 0\n",
        "\n",
        "def flag_fn(flag: bool) -> int:\n",
        "    return 1\n",
        "\n",
        "def long_fn() -> int:\n",
        "    a = 1\n",
        "    b = 2\n",
        "    c = 3\n",
        "    return a + b + c\n",
        "\n",
        "def weak() -> Any:\n",
        "    return 1\n",
        "\n",
        "def configure(options={\"mode\": \"fast\"}) -> dict:\n",
        "    \"\"\"Configure.\"\"\"\n",
        "    return options\n",
        "\n",
        "def annotated(options: dict = {\"mode\": \"fast\"}) -> dict:\n",
        "    \"\"\"Annotated.\"\"\"\n",
        "    return options\n",
        "\n",
        "def clean_label() -> str:\n",
        "    \"\"\"Return a label.\"\"\"\n",
        "    message = \"Any value\"\n",
        "    # Any comment\n",
        "    return message\n",
        "\n",
        "def dict_nesting() -> dict:\n",
        "    \"\"\"Build.\"\"\"\n",
        "    return {\n",
        "        \"a\": {\n",
        "            \"b\": {\n",
        "                \"c\": {\n",
        "                    \"d\": 1,\n",
        "                },\n",
        "            },\n",
        "        },\n",
        "    }\n",
    );
    let cast_ts = concat!(
        "export function value(input: string): string {\n",
        "  // We could cast as any here, but we keep the type.\n",
        "  const message = \"as any\";\n",
        "  return input + message;\n",
        "}\n",
    );
    let weak_ts = concat!(
        "export function weak(input: unknown): number {\n",
        "  const value = input as any;\n",
        "  return Number(value);\n",
        "}\n",
    );
    let alpha_crate = concat!(
        "// Crate a.\n",
        "use b::b;\n",
        "\n",
        "pub fn alpha() -> i32 {\n",
        "    b()\n",
        "}\n",
        "\n",
        "fn dead_alpha() -> i32 {\n",
        "    0\n",
        "}\n",
    );
    let beta_crate = concat!(
        "// Crate b.\n",
        "use a::alpha;\n",
        "\n",
        "pub fn b() -> i32 {\n",
        "    alpha()\n",
        "}\n",
    );
    let gamma_crate = concat!(
        "// Crate c.\n",
        "use a::alpha;\n",
        "use b::b;\n",
        "\n",
        "pub fn c() -> i32 {\n",
        "    alpha() + b()\n",
        "}\n",
    );
    let files = [
        ("heuristics.py", heuristics),
        ("cast.ts", cast_ts),
        ("weak.ts", weak_ts),
        ("a/Cargo.toml", "[package]\nname = \"a\"\n"),
        ("a/src/lib.rs", alpha_crate),
        ("b/Cargo.toml", "[package]\nname = \"b\"\n"),
        ("b/src/lib.rs", beta_crate),
        ("c/Cargo.toml", "[package]\nname = \"c\"\n"),
        ("c/src/lib.rs", gamma_crate),
        (
            ".coding/architecture.json",
            "{\"rules\":[{\"name\":\"no-b-to-a\",\"kind\":\"no_import\",\"from\":[\"b\"],\"forbid\":[\"a\"]}]}",
        ),
    ];
    let options = DesignOptions {
        max_function_length: Some(4),
        max_parameters: Some(2),
        max_nesting_depth: Some(2),
        max_fan_out: Some(1),
        ..DesignOptions::default()
    };
    let result = run_design("ast-heuristics", &files, options).await;
    assert_eq!(result.status, Status::Succeeded, "{result:?}");
    let report = design(&result);

    // False positives: strings/comments are not scanned, dict defaults are not annotations,
    // and dict-literal indentation is not block nesting.
    assert!(
        report
            .findings
            .iter()
            .all(|finding| { !(finding.rule == "typing_hygiene" && finding.path == "cast.ts") }),
        "{:?}",
        report.findings
    );
    assert!(
        report.findings.iter().all(|finding| {
            !(finding.rule == "typing_hygiene"
                && finding.path == "heuristics.py"
                && finding.start_line == line_of(heuristics, "message = \"Any value\""))
        }),
        "{:?}",
        report.findings
    );
    assert!(
        report.findings.iter().all(|finding| {
            !(finding.rule == "nesting_depth" && finding.message.contains("dict_nesting"))
        }),
        "{:?}",
        report.findings
    );
    assert!(
        !report
            .metrics
            .suppressions
            .iter()
            .any(|row| row.path == "cast.ts"),
        "{:?}",
        report.metrics.suppressions
    );
    assert!(
        report
            .findings
            .iter()
            .all(|finding| { !(finding.rule == "new_suppression" && finding.path == "cast.ts") }),
        "{:?}",
        report.findings
    );

    // Each declared rule fires on its fixture with the real file and line.
    let wildcard = report
        .findings
        .iter()
        .find(|finding| finding.rule == "wildcard_import" && finding.path == "heuristics.py")
        .expect("wildcard_import finding");
    assert_eq!(
        wildcard.start_line,
        line_of(heuristics, "from os.path import *")
    );
    assert_ne!(wildcard.hint, "");

    let wide = report
        .findings
        .iter()
        .find(|finding| finding.rule == "parameter_count" && finding.path == "heuristics.py")
        .expect("parameter_count finding");
    assert_eq!(wide.start_line, line_of(heuristics, "def wide"));
    assert!(wide.message.contains("wide"), "{}", wide.message);
    assert_ne!(wide.hint, "");

    let deep = report
        .findings
        .iter()
        .find(|finding| finding.rule == "nesting_depth" && finding.path == "heuristics.py")
        .expect("nesting_depth finding");
    assert_eq!(deep.start_line, line_of(heuristics, "def deep"));
    assert!(deep.message.contains("deep"), "{}", deep.message);
    assert_ne!(deep.hint, "");

    let flag = report
        .findings
        .iter()
        .find(|finding| finding.rule == "boolean_flag_parameter" && finding.path == "heuristics.py")
        .expect("boolean_flag_parameter finding");
    assert_eq!(flag.start_line, line_of(heuristics, "def flag_fn"));
    assert_ne!(flag.hint, "");

    let long = report
        .findings
        .iter()
        .find(|finding| {
            finding.rule == "long_function"
                && finding.path == "heuristics.py"
                && finding.message.contains("long_fn")
        })
        .expect("long_function finding");
    assert_eq!(long.start_line, line_of(heuristics, "def long_fn"));
    assert_ne!(long.hint, "");

    let typing = report
        .findings
        .iter()
        .find(|finding| {
            finding.rule == "typing_hygiene"
                && finding.path == "heuristics.py"
                && finding.start_line == line_of(heuristics, "def weak")
        })
        .expect("typing_hygiene finding for Any");
    assert_ne!(typing.hint, "");

    let missing = report
        .findings
        .iter()
        .find(|finding| {
            finding.rule == "missing_annotation"
                && finding.path == "heuristics.py"
                && finding.start_line == line_of(heuristics, "def configure")
        })
        .expect("missing_annotation finding for the dict-default parameter");
    assert!(missing.message.contains("options"), "{}", missing.message);
    assert!(
        report.findings.iter().all(|finding| {
            !(finding.rule == "missing_annotation"
                && finding.start_line == line_of(heuristics, "def annotated"))
        }),
        "{:?}",
        report.findings
    );

    // Weak typing and a suppression in real code are still reported.
    assert!(
        report.findings.iter().any(|finding| {
            finding.rule == "typing_hygiene"
                && finding.path == "weak.ts"
                && finding.start_line == line_of(weak_ts, "as any")
        }),
        "{:?}",
        report.findings
    );
    assert_eq!(
        report
            .metrics
            .suppressions_by_rule
            .get("as_any")
            .copied()
            .unwrap_or(0),
        1,
        "{:?}",
        report.metrics.suppressions_by_rule
    );

    // Graph-derived facts carry real line numbers too.
    let cycle = report
        .findings
        .iter()
        .find(|finding| finding.rule == "circular_import")
        .expect("circular_import finding");
    assert_eq!(cycle.path, "a/src/lib.rs");
    assert_eq!(cycle.start_line, line_of(alpha_crate, "use b::b;"));

    let architecture = report
        .findings
        .iter()
        .find(|finding| finding.rule == "architecture_rule")
        .expect("architecture_rule finding");
    assert!(
        architecture.message.contains("no-b-to-a"),
        "{}",
        architecture.message
    );
    assert_eq!(architecture.path, "b/src/lib.rs");
    assert_eq!(
        architecture.start_line,
        line_of(beta_crate, "use a::alpha;")
    );

    let fan_out = report
        .findings
        .iter()
        .find(|finding| finding.rule == "high_fan_out")
        .expect("high_fan_out finding");
    assert_eq!(fan_out.path, "c/src/lib.rs");
    assert_eq!(fan_out.start_line, line_of(gamma_crate, "use a::alpha;"));

    let dead = report
        .findings
        .iter()
        .find(|finding| finding.rule == "dead_code" && finding.path == "a/src/lib.rs")
        .expect("dead_code finding");
    assert_eq!(dead.start_line, line_of(alpha_crate, "fn dead_alpha"));
    assert!(dead.message.contains("dead_alpha"), "{}", dead.message);
}

/// @verify=CC-U25-04
#[tokio::test]
async fn design_graph_facts_full_tree_and_lines() {
    let alpha_crate = concat!(
        "// Crate a.\n",
        "use b::b;\n",
        "\n",
        "pub fn alpha() -> i32 {\n",
        "    b()\n",
        "}\n",
        "\n",
        "fn dead_alpha() -> i32 {\n",
        "    0\n",
        "}\n",
    );
    let beta_crate = concat!(
        "// Crate b.\n",
        "use a::alpha;\n",
        "\n",
        "pub fn b() -> i32 {\n",
        "    alpha()\n",
        "}\n",
        "\n",
        "fn dead_beta() -> i32 {\n",
        "    0\n",
        "}\n",
    );
    let files = [
        ("a/Cargo.toml", "[package]\nname = \"a\"\n"),
        ("a/src/lib.rs", alpha_crate),
        ("b/Cargo.toml", "[package]\nname = \"b\"\n"),
        ("b/src/lib.rs", beta_crate),
    ];
    let scope = AnalyzeScope {
        include: vec!["a/**".to_owned()],
        ..AnalyzeScope::default()
    };
    let result =
        run_design_scoped("graph-full-tree", &files, DesignOptions::default(), scope).await;
    assert_eq!(result.status, Status::Succeeded, "{result:?}");
    let report = design(&result);
    assert!(report.coverage.complete, "{:?}", report.coverage);
    assert!(
        report.coverage.partition.files_outside_scope > 0,
        "{:?}",
        report.coverage.partition
    );
    let cycle = report
        .findings
        .iter()
        .find(|finding| finding.rule == "circular_import")
        .expect("circular_import finding for the out-of-scope cycle");
    assert_eq!(cycle.path, "a/src/lib.rs");
    assert_eq!(cycle.start_line, line_of(alpha_crate, "use b::b;"));
    assert_ne!(cycle.start_line, 1);

    let inside = report
        .findings
        .iter()
        .find(|finding| finding.rule == "dead_code" && finding.path == "a/src/lib.rs")
        .expect("dead_code finding inside the scan scope");
    assert_eq!(inside.start_line, line_of(alpha_crate, "fn dead_alpha"));
    assert!(inside.message.contains("dead_alpha"), "{}", inside.message);

    let outside = report
        .findings
        .iter()
        .find(|finding| finding.rule == "dead_code" && finding.path == "b/src/lib.rs")
        .expect("dead_code finding outside the scan scope");
    assert_eq!(outside.start_line, line_of(beta_crate, "fn dead_beta"));
    assert!(outside.message.contains("dead_beta"), "{}", outside.message);

    for name in [
        "structure_rules",
        "circular_import",
        "dead_code",
        "architecture_rules",
        "fan_out",
    ] {
        let check = report
            .checks
            .iter()
            .find(|check| check.name == name)
            .unwrap_or_else(|| panic!("missing {name} check"));
        assert_eq!(check.status, FamilyCheckStatus::Computed, "{check:?}");
    }
}
