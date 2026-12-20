//! Bug-hunter (`hunt`) tests: deterministic detectors, profiles, fingerprints, recheck
//! comparison and the hunt catalog entries. No database, network or model is used.

use std::fmt::Write as _;

use coding::domain::{CreateJobRequest, JobKind};
use coding::hunt::{HuntSpec, build_recheck, detectors, resolve_mode, scan_tree};
use coding::workspace::{Tree, TreeFile};

fn tree_of(files: &[(&str, &str)]) -> Tree {
    let mut tree = Tree::new();
    for (path, text) in files {
        tree.insert(
            (*path).to_owned(),
            TreeFile::regular(text.as_bytes().to_vec(), false),
        );
    }
    tree
}

#[test]
fn auto_profile_scans_every_detected_language_and_explicit_profile_is_language_bound() {
    let tree = tree_of(&[
        ("src/lib.rs", "pub fn f(x: Option<i32>) { x.unwrap(); }\n"),
        ("app/main.py", "import os\nos.system(\"ls\")\n"),
        ("README.md", "TODO not code\n"),
    ]);
    let auto = scan_tree(&tree, &HuntSpec::default()).expect("auto scan");
    assert_eq!(auto.profile, "auto");
    assert_eq!(
        auto.profiles_applied,
        vec!["python".to_owned(), "rust".to_owned()]
    );
    assert!(auto.findings.iter().any(|f| f.rule_id == "rust.unwrap"));
    assert!(
        auto.findings
            .iter()
            .any(|f| f.rule_id == "python.os_system")
    );

    let rust_only = scan_tree(
        &tree,
        &HuntSpec {
            profile: Some("rust".to_owned()),
            ..HuntSpec::default()
        },
    )
    .expect("rust scan");
    assert_eq!(rust_only.profile, "rust");
    assert_eq!(rust_only.profiles_applied, vec!["rust".to_owned()]);
    assert!(
        rust_only
            .findings
            .iter()
            .all(|f| f.file.to_ascii_lowercase().ends_with(".rs"))
    );
}

#[test]
fn findings_are_normalized_with_rule_location_evidence_and_stable_fingerprint() {
    let tree = tree_of(&[(
        "src/lib.rs",
        "pub fn a() {\n    // panics on bad input\n    let value = None.unwrap();\n}\n",
    )]);
    let first = scan_tree(&tree, &HuntSpec::default()).expect("scan");
    let second = scan_tree(&tree, &HuntSpec::default()).expect("scan again");
    assert_eq!(first, second);
    let finding = first
        .findings
        .iter()
        .find(|f| f.rule_id == "rust.unwrap")
        .expect("unwrap finding");
    assert_eq!(finding.file, "src/lib.rs");
    assert_eq!(finding.line, 3);
    assert_eq!(finding.severity, "medium");
    assert!(finding.evidence.contains("unwrap"));
    assert_eq!(finding.fingerprint.len(), 64);
    assert_eq!(first.digest.len(), 64);
}

#[test]
fn recheck_reports_new_fixed_and_unchanged_fingerprints() {
    let baseline_tree = tree_of(&[
        ("src/a.rs", "pub fn a() { panic!(\"x\"); }\n"),
        ("src/b.rs", "pub fn b(x: Option<i32>) { x.unwrap(); }\n"),
    ]);
    let current_tree = tree_of(&[
        (
            "src/a.rs",
            "// moved a bit\npub fn a() { panic!(\"x\"); }\n",
        ),
        ("src/c.rs", "pub fn c() { unsafe { go(); } }\n"),
    ]);
    let baseline = scan_tree(&baseline_tree, &HuntSpec::default()).expect("baseline");
    let current = scan_tree(&current_tree, &HuntSpec::default()).expect("current");
    let report = build_recheck(&baseline.findings, &current.findings, "baseline-job");
    assert_eq!(report.baseline_findings, 2);
    assert_eq!(report.current_findings, 2);
    assert_eq!(report.counts.unchanged, 1);
    assert_eq!(report.counts.new, 1);
    assert_eq!(report.counts.fixed, 1);
    assert_eq!(report.unchanged[0].rule_id, "rust.panic_macro");
    // The unchanged finding moved from line 1 to line 2 but keeps its fingerprint.
    assert_eq!(report.unchanged[0].line, 2);
    assert_eq!(report.new[0].rule_id, "rust.unsafe_block");
    assert_eq!(report.fixed[0].rule_id, "rust.unwrap");
}

#[test]
fn hunt_spec_rejects_unknown_fields_and_mode_validation_is_strict() {
    let parsed: Result<HuntSpec, _> = serde_json::from_str(r#"{"profile":"rust","timeout":10}"#);
    assert!(parsed.is_err());
    assert_eq!(resolve_mode(&HuntSpec::default()).expect("hunt"), "hunt");
    assert!(
        resolve_mode(&HuntSpec {
            mode: Some("recheck".to_owned()),
            ..HuntSpec::default()
        })
        .is_err()
    );
    assert_eq!(
        resolve_mode(&HuntSpec {
            baseline_job_id: Some("job".to_owned()),
            ..HuntSpec::default()
        })
        .expect("inferred recheck"),
        "recheck"
    );
    assert!(detectors::parse_profile("cobol").is_err());
}

#[test]
fn every_profile_has_at_least_one_detector_rule() {
    for &profile in detectors::PROFILES {
        let sample = match profile {
            "rust" => "fn f() { panic!(\"x\"); }",
            "python" => "except:",
            "js" => "var x = 1;",
            "go" => "func f() { panic(\"x\") }",
            "c" => "int f() { gets(buf); }",
            "java" => "class X { void f() { System.out.println(1); } }",
            "csharp" => "class X { void F() { Console.WriteLine(1); } }",
            other => panic!("unexpected profile {other}"),
        };
        let found = detectors::detect(profile, "sample", sample);
        assert!(
            !found.is_empty(),
            "profile {profile} produced no findings for its sample"
        );
    }
}

#[test]
fn catalog_hunt_entries_produce_valid_hunt_jobs() {
    let hunt = coding::action_catalog::find("job.hunt").expect("job.hunt");
    let mut values = serde_json::Map::new();
    values.insert(
        "source".to_owned(),
        serde_json::json!({"kind": "workspace", "id": "ws-1"}),
    );
    let request = hunt.build_request(&values).expect("hunt build");
    let parsed: CreateJobRequest = serde_json::from_value(request.body).expect("CreateJobRequest");
    assert_eq!(parsed.kind, JobKind::Hunt);
    assert!(parsed.input.hunt.is_some());

    let recheck = coding::action_catalog::find("job.hunt_recheck").expect("job.hunt_recheck");
    let mut values = serde_json::Map::new();
    values.insert(
        "source".to_owned(),
        serde_json::json!({"kind": "workspace", "id": "ws-1"}),
    );
    values.insert(
        "baseline_job_id".to_owned(),
        serde_json::json!("00000000-0000-4000-8000-000000000001"),
    );
    let request = recheck.build_request(&values).expect("recheck build");
    let parsed: CreateJobRequest = serde_json::from_value(request.body).expect("CreateJobRequest");
    assert_eq!(parsed.kind, JobKind::Hunt);
    let spec = parsed.input.hunt.expect("hunt spec");
    assert_eq!(spec.mode.as_deref(), Some("recheck"));
    assert_eq!(
        spec.baseline_job_id.as_deref(),
        Some("00000000-0000-4000-8000-000000000001")
    );
}

#[test]
fn structural_detectors_report_syntax_error_and_oversized_function() {
    let broken = tree_of(&[("src/bad.rs", "pub fn broken( {\n    let x = 1;\n}\n")]);
    let scan = scan_tree(&broken, &HuntSpec::default()).expect("scan");
    let syntax = scan
        .findings
        .iter()
        .find(|finding| finding.rule_id == "common.syntax_error")
        .expect("syntax error finding");
    assert_eq!(syntax.severity, "high");
    assert_eq!(syntax.file, "src/bad.rs");

    let mut long = String::from("pub fn long_one() {\n");
    for index in 0..120 {
        let _ = writeln!(long, "    let x{index} = {index};");
    }
    long.push_str("}\n");
    let long_tree = tree_of(&[("src/long.rs", long.as_str())]);
    let scan = scan_tree(&long_tree, &HuntSpec::default()).expect("scan long");
    let oversized = scan
        .findings
        .iter()
        .find(|finding| finding.rule_id == "common.oversized_function")
        .expect("oversized function finding");
    assert_eq!(oversized.line, 1);
    assert!(
        oversized.evidence.contains("long_one"),
        "{}",
        oversized.evidence
    );

    let short = tree_of(&[("src/short.rs", "pub fn short() {}\n")]);
    let scan = scan_tree(&short, &HuntSpec::default()).expect("scan short");
    assert!(
        !scan
            .findings
            .iter()
            .any(|finding| finding.rule_id.starts_with("common.syntax_error")
                || finding.rule_id == "common.oversized_function")
    );
}

#[test]
fn not_scanned_entries_carry_their_reason() {
    let tree = tree_of(&[
        ("src/lib.rs", "pub fn ok() {}\n"),
        ("README.md", "docs\n"),
        ("vendor/drop.rs", "pub fn g() {}\n"),
    ]);
    let spec = HuntSpec {
        exclude: vec!["vendor/**".to_owned()],
        ..HuntSpec::default()
    };
    let scan = scan_tree(&tree, &spec).expect("scan");
    assert_eq!(scan.files_scanned, 1);
    assert_eq!(scan.files_skipped, 2);
    let reasons: Vec<(&str, &str)> = scan
        .not_scanned
        .iter()
        .map(|entry| (entry.path.as_str(), entry.reason.as_str()))
        .collect();
    assert_eq!(
        reasons,
        vec![
            ("README.md", "unsupported_extension"),
            ("vendor/drop.rs", "excluded_by_filter"),
        ]
    );
    assert!(!scan.not_scanned_truncated);
}
