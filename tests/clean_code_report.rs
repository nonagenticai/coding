//! Consolidated clean-code summary tests (`coding.clean_code/1`).
//!
//! Verify tags: CC-U8-01 (the summary aggregates the five aspects from one analyze result),
//! CC-U8-04 (missing and artifact-mode aspects are represented honestly).

#![allow(clippy::similar_names)] // reason: binding names mirror the five wire aspect names.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use coding::domain::{AnalyzeFamily, AnalyzeSpec, InlineFile, JobInput, JobKind, Source};
use coding::runner::clean_code::{self, ASPECTS, Aspect, AspectStatus, Metrics, Summary};
use coding::runner::exec::{self, Cancellation};
use coding::runner::result::{
    AnalysisReport, DataArchitectureEngine, DataArchitectureMetrics, DataArchitectureReport,
    DesignEngine, DesignMetrics, DesignReport, DocumentationCoverage,
    DocumentationCoveragePartition, DocumentationEngine, DocumentationFinding,
    DocumentationMetrics, DocumentationReport, DuplicationArtifactManifest, DuplicationCluster,
    DuplicationDelivery, DuplicationEngine, DuplicationGate, DuplicationGateMetric,
    DuplicationLocation, DuplicationReport, DuplicationTruncationReason, FamilyCheck,
    FamilyCheckStatus, FamilyCoverage, FamilyCoveragePartition, FamilyFinding, FamilyReport,
    FamilyStatus, FindingsArtifactManifest, RunnerResult, Status, TestsCoverageDelta, TestsEngine,
    TestsGate, TestsGateMetric, TestsMetrics, TestsPatchCoverage, TestsReport,
};
use coding::runner::spec::{ArtifactUpload, RunnerSpec};

fn family_finding(
    rule: &str,
    severity: &str,
    path: &str,
    start_line: u32,
    end_line: u32,
    hint: &str,
) -> FamilyFinding {
    FamilyFinding {
        rule: rule.to_owned(),
        severity: severity.to_owned(),
        message: format!("{rule} at {path}:{start_line}"),
        path: path.to_owned(),
        start_line,
        end_line,
        evidence: Some(format!("evidence for {rule}")),
        heuristic: false,
        hint: hint.to_owned(),
        verify_ids: Vec::new(),
    }
}

fn documentation_finding(
    rule: &str,
    severity: &str,
    path: &str,
    start_line: u32,
    heuristic: bool,
) -> DocumentationFinding {
    DocumentationFinding {
        rule: rule.to_owned(),
        severity: severity.to_owned(),
        message: format!("{rule} at {path}:{start_line}"),
        path: path.to_owned(),
        start_line,
        end_line: start_line,
        evidence: Some(format!("evidence for {rule}")),
        heuristic,
        hint: format!("fix {rule}"),
    }
}

fn check(name: &str, status: FamilyCheckStatus, reason: Option<&str>) -> FamilyCheck {
    FamilyCheck {
        name: name.to_owned(),
        status,
        reason: reason.map(str::to_owned),
    }
}

fn cluster(
    cluster_id: &str,
    kind: &str,
    actionable: bool,
    path: &str,
    start_line: u32,
    end_line: u32,
) -> DuplicationCluster {
    DuplicationCluster {
        cluster_id: cluster_id.to_owned(),
        kind: kind.to_owned(),
        language: "Python".to_owned(),
        tokens: 50,
        lines: end_line - start_line + 1,
        similarity: if kind == "near" { 6_800 } else { 10_000 },
        similarity_metric: if kind == "near" {
            "token_sequence_shingle_jaccard_v2".to_owned()
        } else {
            "content_identity".to_owned()
        },
        granularity: "symbol".to_owned(),
        same_file: !actionable,
        overlap_lines: 0,
        min_pairwise_similarity_bp: 10_000,
        actionable,
        locations_total: 1,
        locations_omitted: 0,
        locations: vec![DuplicationLocation {
            path: path.to_owned(),
            start_line,
            end_line,
            symbol: Some("handle".to_owned()),
            role: "production".to_owned(),
        }],
    }
}

#[allow(clippy::too_many_arguments)] // reason: one builder mirrors every typed family field.
fn family_report(
    family: &str,
    status: FamilyStatus,
    reason: Option<&str>,
    duplication: Option<DuplicationReport>,
    documentation: Option<DocumentationReport>,
    design: Option<DesignReport>,
    tests: Option<TestsReport>,
    data_architecture: Option<DataArchitectureReport>,
) -> FamilyReport {
    FamilyReport {
        family: family.to_owned(),
        status,
        reason: reason.map(str::to_owned),
        findings: None,
        structure: None,
        complexity: None,
        duplication,
        dependencies: None,
        documentation,
        design,
        tests,
        data_architecture,
        scope_applied: None,
        scope_note: None,
        scope: None,
        duration_ms: 1,
    }
}

fn aspect<'a>(summary: &'a Summary, name: &str) -> &'a Aspect {
    summary
        .aspects
        .iter()
        .find(|aspect| aspect.aspect == name)
        .unwrap_or_else(|| panic!("missing aspect {name}"))
}

fn check_status(aspect: &Aspect, name: &str) -> FamilyCheckStatus {
    aspect
        .checks
        .iter()
        .find(|check| check.name == name)
        .unwrap_or_else(|| panic!("missing check {name}"))
        .status
}

#[allow(clippy::too_many_lines)] // reason: one five-aspect fixture built from the real result structs.
#[allow(clippy::field_reassign_with_default)] // reason: the fixture starts from the real Default and fills metric fields one by one.
fn full_report() -> AnalysisReport {
    let mut duplication = DuplicationReport::default();
    duplication.files = 8;
    duplication.loc = 400;
    duplication.clusters = 3;
    duplication.clusters_retained = 3;
    duplication.items_returned = 3;
    duplication.items_omitted = 0;
    duplication.duplicated_lines = 40;
    duplication.ratio_bp = 1_000;
    duplication.removable_lines = 20;
    duplication.removable_ratio_bp = 500;
    duplication.exact_normalized_duplicated_lines = 30;
    duplication.exact_normalized_ratio_bp = 750;
    duplication.files_with_duplicates = 3;
    duplication.units.loc_parsed = 400;
    duplication.items = vec![
        cluster("c1", "exact", true, "src/alpha.py", 10, 19),
        cluster("c2", "exact", true, "src/beta.py", 12, 18),
        cluster("c3", "near", false, "src/gamma.py", 42, 46),
    ];
    duplication.severity_counts =
        BTreeMap::from([("warning".to_owned(), 2), ("low".to_owned(), 1)]);
    duplication.gate = Some(DuplicationGate {
        metric: "exact-normalized-duplicated-lines/v1".to_owned(),
        basis: "removable-lines-union/v1".to_owned(),
        kinds: vec!["exact".to_owned(), "normalized".to_owned()],
        threshold_bp: 1_500,
        threshold_origin: "request".to_owned(),
        value_bp: 1_000,
        passed: true,
        exact_normalized_value_bp: 750,
        exact_normalized_passed: true,
        comparable_to_jscpd: false,
        enforced: false,
        verdict: "pass".to_owned(),
        indeterminate_reason: None,
        metrics: vec![DuplicationGateMetric {
            id: "exact-normalized-duplicated-lines/v1".to_owned(),
            kinds: vec!["exact".to_owned(), "normalized".to_owned()],
            value_bp: 1_000,
            passed: true,
            verdict: "pass".to_owned(),
            advisory: false,
        }],
    });

    let mut design_metrics = DesignMetrics::default();
    design_metrics.functions_analyzed = 12;
    design_metrics.functions_over_length = 2;
    design_metrics.functions_over_parameters = 1;
    design_metrics.functions_over_nesting = 1;
    design_metrics.boolean_flag_parameters = 1;
    design_metrics.typing_hygiene_issues = 2;
    design_metrics.suppressions_total = 2;
    design_metrics.suppressions_by_rule = BTreeMap::from([
        ("# type: ignore".to_owned(), 1),
        ("@ts-ignore".to_owned(), 1),
    ]);
    design_metrics.cycles = 1;
    design_metrics.high_fan_out_modules = 1;
    design_metrics.graph_nodes = 20;
    design_metrics.graph_edges = 30;
    design_metrics.graph_truncated = true;
    design_metrics.files_analyzed = 8;
    let design = DesignReport {
        engine: DesignEngine::default(),
        metrics: design_metrics,
        findings: vec![
            family_finding(
                "long_function",
                "error",
                "src/alpha.py",
                20,
                65,
                "split the function",
            ),
            family_finding(
                "parameter_count",
                "warning",
                "src/beta.py",
                5,
                5,
                "group parameters",
            ),
        ],
        findings_total: 2,
        findings_truncated: false,
        coverage: FamilyCoverage {
            complete: false,
            partition: FamilyCoveragePartition::default(),
        },
        checks: vec![
            check("structure_rules", FamilyCheckStatus::Computed, None),
            check(
                "new_suppressions",
                FamilyCheckStatus::NotComputed,
                Some("changed_lines not supplied"),
            ),
            check(
                "architecture_rules",
                FamilyCheckStatus::Unverified,
                Some("graph truncated"),
            ),
        ],
        severity_counts: BTreeMap::from([("error".to_owned(), 1), ("warning".to_owned(), 1)]),
        findings_artifact: None,
    };

    let documentation = DocumentationReport {
        engine: DocumentationEngine::default(),
        metrics: DocumentationMetrics {
            documented_symbols: 18,
            total_symbols: 20,
            doc_coverage_bp: 9_000,
            doc_coverage_percent: 90,
            files_analyzed: 7,
            files: Vec::new(),
        },
        findings: vec![
            documentation_finding("missing_doc", "warning", "src/alpha.py", 30, false),
            documentation_finding("todo_comment", "low", "src/beta.py", 7, false),
            documentation_finding("stale_reference", "warning", "README.md", 3, true),
        ],
        findings_total: 3,
        findings_truncated: false,
        coverage: DocumentationCoverage {
            complete: true,
            partition: DocumentationCoveragePartition::default(),
        },
        checks: vec![
            check("doc_coverage", FamilyCheckStatus::Computed, None),
            check("inventories", FamilyCheckStatus::Computed, None),
            check("stale_references", FamilyCheckStatus::Computed, None),
            check("broken_links", FamilyCheckStatus::Computed, None),
            check(
                "docs_sync",
                FamilyCheckStatus::NotComputed,
                Some("changed_lines not supplied"),
            ),
        ],
        severity_counts: BTreeMap::from([("warning".to_owned(), 2), ("low".to_owned(), 1)]),
        findings_artifact: None,
    };

    let mut data_metrics = DataArchitectureMetrics::default();
    data_metrics.migrations = 4;
    data_metrics.tables = 3;
    data_metrics.models = 3;
    data_metrics.foreign_keys = 2;
    data_metrics.migrations_replayed = 2;
    data_metrics.files_analyzed = 5;
    let data_architecture = DataArchitectureReport {
        engine: DataArchitectureEngine::default(),
        metrics: data_metrics,
        findings: vec![
            family_finding(
                "missing_primary_key",
                "warning",
                "migrations/0001.sql",
                1,
                4,
                "add a primary key",
            ),
            family_finding(
                "naming_convention",
                "low",
                "migrations/0003.sql",
                1,
                1,
                "rename the column",
            ),
        ],
        findings_total: 2,
        findings_truncated: false,
        coverage: FamilyCoverage {
            complete: true,
            partition: FamilyCoveragePartition::default(),
        },
        checks: vec![
            check("missing_primary_key", FamilyCheckStatus::Computed, None),
            check(
                "migration_immutability",
                FamilyCheckStatus::NotComputed,
                Some("no applied manifest or base revision"),
            ),
            check(
                "schema_drift",
                FamilyCheckStatus::NotComputed,
                Some("no executable migration path"),
            ),
        ],
        severity_counts: BTreeMap::from([("warning".to_owned(), 1), ("low".to_owned(), 1)]),
        findings_artifact: None,
    };

    let tests = TestsReport {
        engine: TestsEngine::default(),
        metrics: TestsMetrics {
            coverage_lines_bp: Some(8_500),
            coverage_functions_bp: Some(7_500),
            coverage_branches_bp: Some(6_500),
            files_analyzed: 6,
            skipped_tests: 1,
            flaky_tests: 0,
            patch_covered_lines: 4,
            patch_total_lines: 5,
            ..TestsMetrics::default()
        },
        findings: vec![
            family_finding(
                "skipped_test",
                "warning",
                "tests/test_app.py",
                12,
                12,
                "remove the skip marker",
            ),
            family_finding(
                "untested_change",
                "low",
                "src/app.py",
                20,
                20,
                "add a test covering the change",
            ),
        ],
        findings_total: 2,
        findings_truncated: false,
        coverage: FamilyCoverage {
            complete: true,
            partition: FamilyCoveragePartition::default(),
        },
        checks: vec![
            check("coverage_gate", FamilyCheckStatus::Computed, None),
            check("patch_coverage", FamilyCheckStatus::Computed, None),
            check(
                "coverage_delta",
                FamilyCheckStatus::NotComputed,
                Some("base coverage report not supplied"),
            ),
            check("skipped_tests", FamilyCheckStatus::Computed, None),
            check("assertion_free", FamilyCheckStatus::Computed, None),
            check(
                "flaky_tests",
                FamilyCheckStatus::NotComputed,
                Some("flaky_tests not supplied"),
            ),
            check("untested_change", FamilyCheckStatus::Computed, None),
        ],
        gate: Some(TestsGate {
            enforced: true,
            verdict: "pass".to_owned(),
            reason: None,
            metrics: vec![TestsGateMetric {
                metric: "lines".to_owned(),
                value_bp: Some(8_500),
                threshold_bp: 8_000,
                passed: Some(true),
                verdict: "pass".to_owned(),
            }],
        }),
        patch_coverage: TestsPatchCoverage {
            status: "computed".to_owned(),
            reason: None,
            covered_lines: 4,
            total_lines: 5,
            findings: 1,
        },
        coverage_delta: TestsCoverageDelta {
            status: "not_computed".to_owned(),
            reason: Some("base coverage report not supplied".to_owned()),
            lines_delta_bp: None,
            functions_delta_bp: None,
            branches_delta_bp: None,
        },
        severity_counts: BTreeMap::from([("warning".to_owned(), 1), ("low".to_owned(), 1)]),
        findings_artifact: None,
    };

    AnalysisReport {
        source: None,
        ecosystem: "python".to_owned(),
        families: vec![
            family_report(
                "duplication",
                FamilyStatus::Ran,
                None,
                Some(duplication),
                None,
                None,
                None,
                None,
            ),
            family_report(
                "design",
                FamilyStatus::Degraded,
                Some("design coverage incomplete: 1 of 9 eligible files were not analyzed"),
                None,
                None,
                Some(design),
                None,
                None,
            ),
            family_report(
                "documentation",
                FamilyStatus::Ran,
                None,
                None,
                Some(documentation),
                None,
                None,
                None,
            ),
            family_report(
                "data_architecture",
                FamilyStatus::Ran,
                None,
                None,
                None,
                None,
                None,
                Some(data_architecture),
            ),
            family_report(
                "tests",
                FamilyStatus::Ran,
                None,
                None,
                None,
                None,
                Some(tests),
                None,
            ),
        ],
    }
}

/// @verify=CC-U8-01
#[test]
#[allow(clippy::too_many_lines)] // reason: one scenario asserts every aspect's fields in order.
#[allow(clippy::assert_is_empty)] // reason: emptiness assertions keep the scenario readable.
fn clean_code_summary_aggregates_five_aspects() {
    let summary = clean_code::summarise(&[full_report()]);

    assert_eq!(summary.contract, "coding.clean_code/1");
    assert!(
        !summary.complete,
        "a degraded aspect makes the summary incomplete"
    );
    let names: Vec<&str> = summary.aspects.iter().map(|a| a.aspect.as_str()).collect();
    assert_eq!(names, ASPECTS.to_vec());
    assert_eq!(summary.aspects.len(), 5);

    // Duplication: clusters become findings with file:line, severity counts, metrics and gate.
    let duplication = aspect(&summary, "duplication");
    assert_eq!(duplication.status, AspectStatus::Complete);
    assert!(duplication.is_complete());
    assert_eq!(duplication.findings_total, 3);
    assert!(!duplication.findings_truncated);
    assert_eq!(duplication.severity_counts.get("warning"), Some(&2));
    assert_eq!(duplication.severity_counts.get("low"), Some(&1));
    assert_eq!(duplication.findings.len(), 3);
    let first = &duplication.findings[0];
    assert_eq!(first.rule, "duplication_exact");
    assert_eq!(first.severity, "warning");
    assert_eq!(first.path, "src/alpha.py");
    assert_eq!(first.start_line, 10);
    assert_eq!(first.end_line, 19);
    assert_eq!(first.location(), "src/alpha.py:10");
    assert_eq!(duplication.findings[2].severity, "low");
    match duplication.metrics.as_ref().expect("duplication metrics") {
        Metrics::Duplication(metrics) => {
            assert_eq!(metrics.files, 8);
            assert_eq!(metrics.clusters, 3);
            assert_eq!(metrics.duplicated_lines, 40);
            assert_eq!(metrics.ratio_bp, 1_000);
        }
        other => panic!("expected duplication metrics, got {other:?}"),
    }
    let dup_gate = duplication.gate.as_ref().expect("duplication gate");
    assert_eq!(dup_gate.verdict, "pass");
    assert!(!dup_gate.enforced);
    assert_eq!(dup_gate.metrics.len(), 1);
    assert_eq!(dup_gate.metrics[0].threshold_bp, Some(1_500));
    assert_eq!(
        check_status(duplication, "coverage"),
        FamilyCheckStatus::Computed
    );
    assert_eq!(
        check_status(duplication, "discovery"),
        FamilyCheckStatus::Computed
    );
    assert_eq!(
        check_status(duplication, "gate"),
        FamilyCheckStatus::Computed
    );
    assert!(duplication.artifacts.is_empty());

    // Design: complete:false => degraded, with findings, metrics, checks and tri-state statuses.
    let design = aspect(&summary, "design");
    assert_eq!(design.status, AspectStatus::Degraded);
    assert!(!design.is_complete());
    assert!(
        design
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("design coverage incomplete")),
        "design reason: {:?}",
        design.reason
    );
    assert_eq!(design.findings_total, 2);
    assert_eq!(design.findings.len(), 2);
    assert_eq!(design.severity_counts.get("error"), Some(&1));
    assert_eq!(design.severity_counts.get("warning"), Some(&1));
    assert_eq!(design.findings[0].rule, "long_function");
    assert_eq!(design.findings[0].severity, "error");
    assert_eq!(design.findings[0].path, "src/alpha.py");
    assert_eq!(design.findings[0].start_line, 20);
    assert_eq!(
        design.findings[0].hint.as_deref(),
        Some("split the function")
    );
    match design.metrics.as_ref().expect("design metrics") {
        Metrics::Design(metrics) => {
            assert_eq!(metrics.functions_over_length, 2);
            assert!(metrics.graph_truncated);
        }
        other => panic!("expected design metrics, got {other:?}"),
    }
    assert_eq!(
        check_status(design, "structure_rules"),
        FamilyCheckStatus::Computed
    );
    assert_eq!(
        check_status(design, "new_suppressions"),
        FamilyCheckStatus::NotComputed
    );
    assert_eq!(
        check_status(design, "architecture_rules"),
        FamilyCheckStatus::Unverified
    );
    assert!(design.gate.is_none());

    // Documentation: complete, findings with heuristic flag and per-check status.
    let documentation = aspect(&summary, "documentation");
    assert_eq!(documentation.status, AspectStatus::Complete);
    assert_eq!(documentation.findings_total, 3);
    assert_eq!(documentation.findings.len(), 3);
    assert_eq!(documentation.severity_counts.get("warning"), Some(&2));
    assert_eq!(documentation.severity_counts.get("low"), Some(&1));
    let stale = documentation
        .findings
        .iter()
        .find(|finding| finding.rule == "stale_reference")
        .expect("stale reference finding");
    assert!(stale.heuristic);
    assert_eq!(stale.location(), "README.md:3");
    match documentation
        .metrics
        .as_ref()
        .expect("documentation metrics")
    {
        Metrics::Documentation(metrics) => {
            assert_eq!(metrics.documented_symbols, 18);
            assert_eq!(metrics.total_symbols, 20);
            assert_eq!(metrics.doc_coverage_bp, 9_000);
        }
        other => panic!("expected documentation metrics, got {other:?}"),
    }
    assert_eq!(
        check_status(documentation, "doc_coverage"),
        FamilyCheckStatus::Computed
    );
    assert_eq!(
        check_status(documentation, "docs_sync"),
        FamilyCheckStatus::NotComputed
    );
    assert!(documentation.gate.is_none());

    // Data architecture: complete, findings with file:line and not-computed checks.
    let data_architecture = aspect(&summary, "data_architecture");
    assert_eq!(data_architecture.status, AspectStatus::Complete);
    assert_eq!(data_architecture.findings_total, 2);
    assert_eq!(data_architecture.severity_counts.get("warning"), Some(&1));
    assert_eq!(data_architecture.severity_counts.get("low"), Some(&1));
    assert_eq!(
        data_architecture.findings[0].location(),
        "migrations/0001.sql:1"
    );
    match data_architecture
        .metrics
        .as_ref()
        .expect("data architecture metrics")
    {
        Metrics::DataArchitecture(metrics) => {
            assert_eq!(metrics.migrations, 4);
            assert_eq!(metrics.tables, 3);
        }
        other => panic!("expected data architecture metrics, got {other:?}"),
    }
    assert_eq!(
        check_status(data_architecture, "migration_immutability"),
        FamilyCheckStatus::NotComputed
    );
    assert!(data_architecture.gate.is_none());

    // Tests: complete with a gate verdict and per-check tri-state statuses.
    let tests = aspect(&summary, "tests");
    assert_eq!(tests.status, AspectStatus::Complete);
    assert_eq!(tests.findings_total, 2);
    assert_eq!(tests.severity_counts.get("warning"), Some(&1));
    assert_eq!(tests.severity_counts.get("low"), Some(&1));
    assert_eq!(tests.findings[0].location(), "tests/test_app.py:12");
    match tests.metrics.as_ref().expect("tests metrics") {
        Metrics::Tests(metrics) => {
            assert_eq!(metrics.coverage_lines_bp, Some(8_500));
            assert_eq!(metrics.skipped_tests, 1);
        }
        other => panic!("expected tests metrics, got {other:?}"),
    }
    let tests_gate = tests.gate.as_ref().expect("tests gate");
    assert_eq!(tests_gate.verdict, "pass");
    assert!(tests_gate.enforced);
    assert_eq!(tests_gate.metrics.len(), 1);
    assert_eq!(tests_gate.metrics[0].id, "lines");
    assert_eq!(tests_gate.metrics[0].value_bp, Some(8_500));
    assert_eq!(
        check_status(tests, "coverage_delta"),
        FamilyCheckStatus::NotComputed
    );
    assert_eq!(
        check_status(tests, "coverage_gate"),
        FamilyCheckStatus::Computed
    );

    // Every finding carries a file and line.
    for aspect in &summary.aspects {
        for finding in &aspect.findings {
            assert!(
                !finding.path.is_empty(),
                "{} finding without path",
                aspect.aspect
            );
            assert!(
                finding.start_line >= 1,
                "{} finding without line",
                aspect.aspect
            );
        }
    }

    // Wire shape: contract id, snake_case statuses and camel-free snake_case keys.
    let value = serde_json::to_value(&summary).expect("serialises");
    assert_eq!(value["contract"], "coding.clean_code/1");
    assert_eq!(value["aspects"].as_array().expect("aspects").len(), 5);
    assert_eq!(value["aspects"][1]["status"], "degraded");
    assert_eq!(value["aspects"][1]["severity_counts"]["error"], 1);
    assert_eq!(value["aspects"][0]["findings"][0]["start_line"], 10);
    assert_eq!(value["aspects"][4]["gate"]["verdict"], "pass");
    assert_eq!(value["complete"], false);
}

/// @verify=CC-U8-04
#[test]
#[allow(clippy::too_many_lines)] // reason: one scenario asserts inline bounds, artifact pointer and not_run honesty.
#[allow(clippy::field_reassign_with_default)] // reason: the artifact fixture starts from the real Default and fills metric fields.
#[allow(clippy::assert_is_empty)] // reason: emptiness assertions keep the scenario readable.
fn clean_code_summary_marks_not_run_and_artifact_aspects() {
    let manifest = DuplicationArtifactManifest {
        format: "coding.duplication/6".to_owned(),
        encoding: "gzip+json".to_owned(),
        sha256: "a".repeat(64),
        compressed_bytes: 120,
        uncompressed_bytes: 240,
        clusters: 40,
        locations: 80,
        engine: DuplicationEngine::default(),
        complete: true,
    };
    let mut duplication = DuplicationReport::default();
    duplication.files = 10;
    duplication.loc = 600;
    duplication.clusters = 40;
    duplication.clusters_retained = 40;
    duplication.items_returned = 2;
    duplication.items_omitted = 38;
    duplication.duplicated_lines = 60;
    duplication.ratio_bp = 1_000;
    duplication.units.loc_parsed = 600;
    duplication.truncated = true;
    duplication.complete = false;
    duplication.truncation_reasons = vec![DuplicationTruncationReason::ItemCap];
    duplication.delivery = DuplicationDelivery {
        clusters_retained: 40,
        clusters_omitted: 0,
        items_returned: 2,
        items_omitted: 38,
        complete: false,
    };
    duplication.items = vec![
        cluster("c1", "exact", true, "src/alpha.py", 10, 19),
        cluster("c2", "near", false, "src/beta.py", 12, 16),
    ];
    duplication.artifact = Some(manifest.clone());
    duplication.severity_counts =
        BTreeMap::from([("warning".to_owned(), 20), ("low".to_owned(), 20)]);

    let report = AnalysisReport {
        source: None,
        ecosystem: "python".to_owned(),
        families: vec![family_report(
            "duplication",
            FamilyStatus::Ran,
            None,
            Some(duplication),
            None,
            None,
            None,
            None,
        )],
    };

    let summary = clean_code::summarise(&[report]);
    assert_eq!(summary.contract, "coding.clean_code/1");
    assert!(!summary.complete);
    let names: Vec<&str> = summary.aspects.iter().map(|a| a.aspect.as_str()).collect();
    assert_eq!(names, ASPECTS.to_vec());

    // Artifact mode: bounded inline findings with a truncation marker plus the artifact pointer.
    let duplication = aspect(&summary, "duplication");
    assert_eq!(duplication.status, AspectStatus::Degraded);
    assert_eq!(duplication.findings.len(), 2, "inline list stays bounded");
    assert_eq!(duplication.findings_total, 40, "true total is preserved");
    assert!(duplication.findings_truncated, "truncation marker is set");
    assert_eq!(duplication.severity_counts.get("warning"), Some(&20));
    assert_eq!(duplication.severity_counts.get("low"), Some(&20));
    let counts_total: u64 = duplication.severity_counts.values().sum();
    assert_eq!(counts_total, duplication.findings_total);
    assert_eq!(duplication.findings[0].location(), "src/alpha.py:10");
    assert_eq!(
        duplication.artifacts.len(),
        1,
        "artifact pointer is carried"
    );
    let pointer = duplication.artifact().expect("artifact pointer");
    assert_eq!(pointer.kind, "duplication_report");
    assert_eq!(pointer.format, "coding.duplication/6");
    assert_eq!(pointer.encoding, "gzip+json");
    assert_eq!(pointer.sha256, manifest.sha256);
    assert_eq!(pointer.clusters, Some(40));
    assert_eq!(pointer.locations, Some(80));
    assert_eq!(pointer.findings, None);
    assert_eq!(pointer.source, None);
    assert!(pointer.complete);
    match duplication.metrics.as_ref().expect("duplication metrics") {
        Metrics::Duplication(metrics) => {
            assert_eq!(metrics.clusters, 40);
            assert_eq!(metrics.items_returned, 2);
            assert_eq!(metrics.items_omitted, 38);
            assert_eq!(metrics.loc_parsed, 600);
        }
        other => panic!("expected duplication metrics, got {other:?}"),
    }

    // Absent aspect: not_run, never clean and never complete.
    let data_architecture = aspect(&summary, "data_architecture");
    assert_eq!(data_architecture.status, AspectStatus::NotRun);
    assert_eq!(data_architecture.status.as_str(), "not_run");
    assert!(!data_architecture.is_complete());
    assert_eq!(data_architecture.findings_total, 0);
    assert!(!data_architecture.findings_truncated);
    assert!(data_architecture.findings.is_empty());
    assert!(data_architecture.checks.is_empty());
    assert!(data_architecture.severity_counts.is_empty());
    assert!(data_architecture.metrics.is_none());
    assert!(data_architecture.gate.is_none());
    assert!(data_architecture.artifacts.is_empty());
    assert!(data_architecture.reason.is_some());

    for name in ["design", "documentation", "tests"] {
        let absent = aspect(&summary, name);
        assert_eq!(absent.status, AspectStatus::NotRun, "{name}");
        assert!(!absent.is_complete(), "{name}");
    }

    let value = serde_json::to_value(&summary).expect("serialises");
    assert_eq!(
        value["aspects"][0]["artifacts"][0]["sha256"].as_str(),
        Some(manifest.sha256.as_str())
    );
    assert_eq!(value["aspects"][0]["findings_truncated"], true);
    assert_eq!(
        value["aspects"][0]["findings"]
            .as_array()
            .expect("findings")
            .len(),
        2
    );
    assert_eq!(value["aspects"][3]["status"], "not_run");
}

/// @verify=CC-U22-01
/// The contract schema document the Rust code owns equals the committed web copy.
#[test]
fn clean_code_schema_file_matches_rust_definition() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/web/src/lib/insights/clean-code.v1.schema.json"
    );
    let text = std::fs::read_to_string(path).expect("web schema document");
    let on_disk: serde_json::Value = serde_json::from_str(&text).expect("valid JSON schema");
    assert_eq!(on_disk, clean_code::schema());
    assert_eq!(
        on_disk["properties"]["contract"]["const"],
        "coding.clean_code/1"
    );
}

fn inline_source(files: &[(&str, &str)]) -> Source {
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

fn analyze_spec(files: &[(&str, &str)], families: Vec<AnalyzeFamily>) -> RunnerSpec {
    RunnerSpec {
        job_id: "job-clean-code".to_owned(),
        tenant_id: "tenant-test".to_owned(),
        kind: JobKind::Analyze,
        attempt: 1,
        workspace_id: None,
        deadline_seconds: 120,
        input: JobInput {
            source: Some(inline_source(files)),
            analyze: Some(AnalyzeSpec {
                families,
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
        let path = std::env::temp_dir().join(format!("coding-cc-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        Self(path)
    }

    fn source(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn run_analyze(
    name: &str,
    files: &[(&str, &str)],
    families: Vec<AnalyzeFamily>,
) -> RunnerResult {
    let work = WorkDir::new(name);
    let spec = analyze_spec(files, families);
    let mut cancel = Cancellation::new().expect("signal handler");
    let result = exec::run_in(&spec, &mut cancel, work.source()).await;
    let _ = std::fs::remove_dir_all(work.source());
    result
}

#[derive(Clone)]
struct CapturedUpload {
    token: String,
    body: serde_json::Value,
}

/// Accept one artifact upload, capture its header token and JSON body, and answer 200 `{}`.
fn start_upload_stub() -> (String, Arc<Mutex<Vec<CapturedUpload>>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind upload stub");
    let address = listener.local_addr().expect("stub address");
    let captured: Arc<Mutex<Vec<CapturedUpload>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&captured);
    std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let mut received = Vec::new();
        let mut chunk = [0_u8; 8192];
        while let Ok(count) = stream.read(&mut chunk) {
            if count == 0 {
                break;
            }
            received.extend_from_slice(&chunk[..count]);
            if let Some(head_end) = received.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&received[..head_end]);
                let content_length = head
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .and_then(|value| value.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                if received.len() >= head_end + 4 + content_length {
                    break;
                }
            }
        }
        let Some(head_end) = received.windows(4).position(|w| w == b"\r\n\r\n") else {
            return;
        };
        let head = String::from_utf8_lossy(&received[..head_end]).into_owned();
        let token = head
            .lines()
            .find_map(|line| {
                line.to_ascii_lowercase()
                    .strip_prefix("x-artifact-token:")
                    .map(|value| value.trim().to_owned())
            })
            .unwrap_or_default();
        let body_bytes = received.get(head_end + 4..).unwrap_or(&[]);
        if let Ok(body) = serde_json::from_slice::<serde_json::Value>(body_bytes) {
            sink.lock()
                .expect("capture lock")
                .push(CapturedUpload { token, body });
        }
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
        let _ = stream.flush();
    });
    (
        format!("http://{address}/api/jobs/artifacts/upload"),
        captured,
    )
}

/// @verify=CC-U22-01
#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: one scenario asserts every aspect's canonical fields and the wire shape.
#[allow(clippy::assert_is_empty)] // reason: emptiness assertions keep the not_run scenario readable.
async fn analyze_result_carries_canonical_summary() {
    let files = [
        (
            "app.py",
            "def undocumented(value):\n    return value + 1\n\n\n\
             def typed(value: int) -> int:\n    return value + 2\n",
        ),
        ("tests/test_app.py", "def test_one():\n    assert True\n"),
        (
            "migrations/0001_init.sql",
            "CREATE TABLE widgets (\n    name TEXT\n);\n",
        ),
    ];
    let result = run_analyze(
        "canonical-summary",
        &files,
        vec![
            AnalyzeFamily::Duplication,
            AnalyzeFamily::Design,
            AnalyzeFamily::Documentation,
            AnalyzeFamily::DataArchitecture,
            AnalyzeFamily::Tests,
        ],
    )
    .await;
    assert_eq!(result.status, Status::Succeeded, "{result:?}");
    let summary = result
        .clean_code
        .as_ref()
        .expect("analyze result carries the canonical clean-code summary");
    assert_eq!(summary.contract, "coding.clean_code/1");
    assert_eq!(summary.aspects.len(), 5);
    let names: Vec<&str> = summary.aspects.iter().map(|a| a.aspect.as_str()).collect();
    assert_eq!(names, ASPECTS.to_vec());
    for aspect in &summary.aspects {
        assert_ne!(
            aspect.status,
            AspectStatus::NotRun,
            "{} aspect must be reported",
            aspect.aspect
        );
        let severity_total: u64 = aspect.severity_counts.values().sum();
        assert_eq!(
            severity_total, aspect.findings_total,
            "{} severity counts must cover the full finding total",
            aspect.aspect
        );
        assert!(
            u64::try_from(aspect.findings.len()).unwrap_or(u64::MAX) <= aspect.findings_total,
            "{} inline list must not exceed the total",
            aspect.aspect
        );
        for finding in &aspect.findings {
            assert!(!finding.path.is_empty(), "{}", aspect.aspect);
            assert!(finding.start_line >= 1, "{}", aspect.aspect);
            assert_eq!(
                finding.file_line,
                format!("{}:{}", finding.path, finding.start_line),
                "{} file:line",
                aspect.aspect
            );
            assert_eq!(finding.location(), finding.file_line);
        }
    }
    let documentation = aspect(summary, "documentation");
    assert_eq!(documentation.status, AspectStatus::Complete);
    assert_eq!(documentation.findings_total, 3);
    assert_eq!(documentation.severity_counts.get("low"), Some(&3));
    let tests = aspect(summary, "tests");
    assert_eq!(
        tests.status,
        AspectStatus::Degraded,
        "the tests gate is indeterminate without coverage input"
    );
    assert!(
        tests
            .reason
            .as_deref()
            .is_some_and(|reason| !reason.is_empty()),
        "a degraded aspect carries its reason"
    );
    assert!(!summary.complete);

    let wire = serde_json::to_value(&result).expect("result serialises");
    assert_eq!(wire["clean_code"]["contract"], "coding.clean_code/1");
    assert_eq!(wire["clean_code"]["complete"], false);
    let wire_aspects = wire["clean_code"]["aspects"]
        .as_array()
        .expect("wire aspects");
    assert_eq!(wire_aspects.len(), 5);
    assert_eq!(wire_aspects[0]["aspect"], "duplication");
    assert_eq!(wire_aspects[2]["aspect"], "documentation");
    assert_eq!(wire_aspects[2]["status"], "complete");
    let finding = &wire_aspects[2]["findings"][0];
    assert_eq!(finding["path"], "app.py");
    assert_eq!(finding["file_line"], "app.py:1");

    // A subset run still carries the summary; unselected aspects are `not_run`, never clean.
    let subset = run_analyze(
        "subset-summary",
        &files,
        vec![
            AnalyzeFamily::Duplication,
            AnalyzeFamily::Design,
            AnalyzeFamily::Documentation,
            AnalyzeFamily::Tests,
        ],
    )
    .await;
    let summary = subset.clean_code.as_ref().expect("subset summary");
    let data_architecture = aspect(summary, "data_architecture");
    assert_eq!(data_architecture.status, AspectStatus::NotRun);
    assert_eq!(data_architecture.status.as_str(), "not_run");
    assert_eq!(data_architecture.findings_total, 0);
    assert!(data_architecture.findings.is_empty());
    assert!(data_architecture.checks.is_empty());
    assert!(data_architecture.reason.is_some());
    assert!(!summary.complete);
    assert_ne!(aspect(summary, "duplication").status, AspectStatus::NotRun);
}

/// @verify=CC-U22-04
#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: one scenario drives upload capture, summary bounds, counts and artifact resolution.
async fn artifact_carries_full_findings_with_inline_bound() {
    let mut source = String::new();
    for index in 0..150 {
        let _ = write!(
            source,
            "def public_fn_{index}(value):\n    return value + {index}\n\n"
        );
    }
    let files = [("app.py", source.as_str())];
    let (url, captured) = start_upload_stub();
    let token = "ab".repeat(16);
    let work = WorkDir::new("full-findings-artifact");
    let mut spec = analyze_spec(&files, vec![AnalyzeFamily::Documentation]);
    spec.artifact_upload = Some(ArtifactUpload {
        url,
        token: token.clone(),
    });
    let mut cancel = Cancellation::new().expect("signal handler");
    let result = exec::run_in(&spec, &mut cancel, work.source()).await;
    let _ = std::fs::remove_dir_all(work.source());
    assert_eq!(result.status, Status::Succeeded, "{result:?}");
    let summary = result.clean_code.as_ref().expect("clean-code summary");
    let documentation = aspect(summary, "documentation");
    assert_eq!(documentation.findings_total, 150);
    assert!(documentation.findings_truncated);
    assert_eq!(
        documentation.findings.len(),
        clean_code::MAX_INLINE_FINDINGS
    );
    assert_eq!(documentation.severity_counts.get("low"), Some(&150));
    let total: u64 = documentation.severity_counts.values().sum();
    assert_eq!(total, documentation.findings_total);
    assert_eq!(documentation.status, AspectStatus::Complete);
    let pointer = documentation
        .artifact()
        .expect("finding-list artifact pointer");
    assert_eq!(pointer.kind, "clean_code_findings_documentation");
    assert_eq!(pointer.format, "coding.clean_code/1");
    assert_eq!(pointer.encoding, "gzip+json");
    assert_eq!(pointer.findings, Some(150));
    assert!(pointer.complete);
    assert_eq!(pointer.source, None);

    let persisted = result.analysis[0].families[0]
        .documentation
        .as_ref()
        .and_then(|report| report.findings_artifact.clone())
        .expect("family report carries the findings artifact manifest");
    assert_eq!(
        persisted,
        FindingsArtifactManifest {
            kind: pointer.kind.clone(),
            format: pointer.format.clone(),
            encoding: pointer.encoding.clone(),
            sha256: pointer.sha256.clone(),
            compressed_bytes: pointer.compressed_bytes,
            uncompressed_bytes: pointer.uncompressed_bytes,
            findings: 150,
            complete: true,
        }
    );

    let captured = captured.lock().expect("capture lock").clone();
    assert_eq!(captured.len(), 1, "one finding-list artifact uploaded");
    assert_eq!(captured[0].token, token);
    let body = &captured[0].body;
    assert_eq!(body["kind"], "clean_code_findings_documentation");
    assert_eq!(body["format"], "coding.clean_code/1");
    assert_eq!(body["encoding"], "gzip+json");
    assert!(body.get("source").is_none());
    let encoded = body["data"].as_str().expect("artifact data");
    let compressed = coding::workspace::base64_decode(encoded).expect("valid base64");
    let mut decoder = flate2::read::GzDecoder::new(compressed.as_slice());
    let mut payload_bytes = Vec::new();
    decoder
        .read_to_end(&mut payload_bytes)
        .expect("gzip payload");
    assert_eq!(
        coding::workspace::sha256_hex(&payload_bytes),
        pointer.sha256,
        "artifact pointer resolves to the uploaded complete finding list"
    );
    let payload: serde_json::Value = serde_json::from_slice(&payload_bytes).expect("artifact JSON");
    assert_eq!(payload["format"], "coding.clean_code/1");
    assert_eq!(payload["aspect"], "documentation");
    assert_eq!(payload["findings_total"], 150);
    let findings = payload["findings"].as_array().expect("payload findings");
    assert_eq!(findings.len(), 150);
    assert_eq!(findings[0]["rule"], "missing_doc");
    assert_eq!(findings[0]["severity"], "low");
    assert_eq!(findings[0]["file_line"], "app.py:1");
    assert_eq!(findings[149]["file_line"], "app.py:448");
}
