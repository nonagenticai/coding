//! Clean-code `documentation` analysis family tests (`coding.documentation/1`).
//!
//! Verify tags: CC-U4-01 (doc coverage), CC-U4-02 (TODO/commented-code inventory), CC-U4-03
//! (incomplete scan is degraded), CC-U4-04 (heuristic stale references vs exact links),
//! CC-U4-05 (`docs_sync` not computed without `changed`).

use std::path::{Path, PathBuf};

use coding::domain::{
    AnalyzeFamily, AnalyzeScope, AnalyzeSpec, ChangedLineRange, ChangedSpec, DocumentationOptions,
    InlineFile, JobInput, JobKind, Source,
};
use coding::runner::exec::{self, Cancellation};
use coding::runner::result::{
    CheckStatus, DocumentationReport, FamilyCheckStatus, FamilyStatus, RunnerResult, Status,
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

fn analyze_spec(
    source: Source,
    options: DocumentationOptions,
    changed: Option<ChangedSpec>,
) -> RunnerSpec {
    spec_with(source, options, changed, AnalyzeScope::default(), None)
}

fn spec_with(
    source: Source,
    options: DocumentationOptions,
    changed: Option<ChangedSpec>,
    scope: AnalyzeScope,
    base_snapshot: Option<Source>,
) -> RunnerSpec {
    RunnerSpec {
        job_id: "job-documentation".to_owned(),
        tenant_id: "tenant-test".to_owned(),
        kind: JobKind::Analyze,
        attempt: 1,
        workspace_id: None,
        deadline_seconds: 120,
        input: JobInput {
            source: Some(source),
            analyze: Some(AnalyzeSpec {
                families: vec![AnalyzeFamily::Documentation],
                scope,
                changed,
                base_snapshot,
                documentation: options,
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
        let path = std::env::temp_dir().join(format!("coding-doc-{}-{name}", std::process::id()));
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

async fn run_documentation(
    name: &str,
    files: &[(&str, &str)],
    options: DocumentationOptions,
    changed: Option<ChangedSpec>,
) -> RunnerResult {
    let work = WorkDir::new(name);
    let spec = analyze_spec(inline(files), options, changed);
    let mut cancel = Cancellation::new().expect("signal handler");
    exec::run_in(&spec, &mut cancel, work.source()).await
}

fn documentation(result: &RunnerResult) -> &DocumentationReport {
    result.analysis[0].families[0]
        .documentation
        .as_ref()
        .expect("documentation report")
}

/// @verify=CC-U4-01
#[tokio::test]
async fn documentation_reports_doc_coverage() {
    let source = "def documented():\n    \"\"\"Return one.\"\"\"\n    return 1\n\n\ndef bare():\n    return 2\n";
    let result = run_documentation(
        "coverage",
        &[("app.py", source)],
        DocumentationOptions::default(),
        None,
    )
    .await;
    assert_eq!(result.status, Status::Succeeded, "{result:?}");
    let family = &result.analysis[0].families[0];
    assert_eq!(family.family, "documentation");
    assert_eq!(family.status, FamilyStatus::Ran);
    let report = documentation(&result);
    assert_eq!(report.engine.contract, "coding.documentation/1");
    assert_eq!(report.metrics.documented_symbols, 1);
    assert_eq!(report.metrics.total_symbols, 2);
    assert_eq!(report.metrics.doc_coverage_bp, 5_000);
    assert_eq!(report.metrics.doc_coverage_percent, 50);
    let missing: Vec<_> = report
        .findings
        .iter()
        .filter(|finding| finding.rule == "missing_doc")
        .collect();
    assert_eq!(missing.len(), 1, "{:?}", report.findings);
    let finding = missing[0];
    assert!(finding.message.contains("bare"), "{}", finding.message);
    assert_eq!(finding.path, "app.py");
    assert_eq!(finding.start_line, 6, "{finding:?}");
    assert_ne!(finding.hint, "");
    assert!(!finding.heuristic);
}

/// @verify=CC-U4-02
#[tokio::test]
async fn documentation_inventories_todos_and_commented_code() {
    let source = "def active():\n    \"\"\"Active function.\"\"\"\n    # TODO: clean this up\n    # old = compute()\n    # return old\n    return 1\n";
    let result = run_documentation(
        "inventories",
        &[("app.py", source)],
        DocumentationOptions::default(),
        None,
    )
    .await;
    assert_eq!(result.status, Status::Succeeded, "{result:?}");
    let report = documentation(&result);
    let todo = report
        .findings
        .iter()
        .find(|finding| finding.rule == "todo_comment")
        .expect("todo_comment finding");
    assert_eq!(todo.path, "app.py");
    assert_eq!(todo.start_line, 3, "{todo:?}");
    assert_ne!(todo.hint, "");
    let commented = report
        .findings
        .iter()
        .find(|finding| finding.rule == "commented_code")
        .expect("commented_code finding");
    assert_eq!(commented.path, "app.py");
    assert_eq!(commented.start_line, 4, "{commented:?}");
    assert_eq!(commented.end_line, 5, "{commented:?}");
    assert_ne!(commented.hint, "");
    assert!(!commented.heuristic);
}

/// @verify=CC-U4-03
#[tokio::test]
async fn documentation_partial_scope_is_degraded() {
    let files = [
        ("a.py", "def a():\n    \"\"\"A.\"\"\"\n    return 1\n"),
        ("b.py", "def b():\n    \"\"\"B.\"\"\"\n    return 2\n"),
        ("c.py", "def c():\n    \"\"\"C.\"\"\"\n    return 3\n"),
    ];
    let result = run_documentation(
        "partial",
        &files,
        DocumentationOptions { max_files: Some(1) },
        None,
    )
    .await;
    assert_eq!(result.status, Status::Failed, "{result:?}");
    let family = &result.analysis[0].families[0];
    assert_eq!(family.status, FamilyStatus::Degraded, "{family:?}");
    assert!(
        family
            .reason
            .as_deref()
            .is_some_and(|reason| !reason.is_empty())
    );
    let report = documentation(&result);
    assert!(!report.coverage.complete);
    let partition = &report.coverage.partition;
    assert!(partition.partition_valid(), "{partition:?}");
    assert_eq!(partition.files_eligible, 3);
    assert_eq!(partition.files_analyzed, 1);
    assert!(partition.files_skipped.cap > 0, "{partition:?}");
    let check = result
        .checks
        .iter()
        .find(|check| check.name == "analysis:documentation")
        .expect("analysis:documentation check");
    assert_ne!(check.status, CheckStatus::Passed);
    let coverage_check = report
        .checks
        .iter()
        .find(|check| check.name == "doc_coverage")
        .expect("doc_coverage check");
    assert_eq!(coverage_check.status, FamilyCheckStatus::Unverified);
    assert!(
        coverage_check
            .reason
            .as_deref()
            .is_some_and(|reason| !reason.is_empty())
    );
}

/// @verify=CC-U4-04
#[tokio::test]
async fn documentation_marks_heuristic_stale_refs_and_exact_links() {
    let markdown = "# Guide\n\nSee `docs/missing.md` for details and [x](../nope.md).\n";
    let rust = "/// Calls missing_symbol for details.\npub fn documented() -> i32 {\n    1\n}\n";
    let result = run_documentation(
        "stale-links",
        &[("docs/guide.md", markdown), ("src/lib.rs", rust)],
        DocumentationOptions::default(),
        None,
    )
    .await;
    assert_eq!(result.status, Status::Succeeded, "{result:?}");
    let report = documentation(&result);
    let stale_symbol = report
        .findings
        .iter()
        .find(|finding| {
            finding.rule == "stale_reference" && finding.message.contains("missing_symbol")
        })
        .expect("stale symbol finding");
    assert!(stale_symbol.heuristic, "{stale_symbol:?}");
    assert_eq!(stale_symbol.severity, "warning");
    assert_eq!(stale_symbol.path, "src/lib.rs");
    assert_eq!(stale_symbol.start_line, 1, "{stale_symbol:?}");
    let stale_path = report
        .findings
        .iter()
        .find(|finding| {
            finding.rule == "stale_reference" && finding.message.contains("docs/missing.md")
        })
        .expect("stale path finding");
    assert!(stale_path.heuristic, "{stale_path:?}");
    assert_eq!(stale_path.severity, "warning");
    let broken = report
        .findings
        .iter()
        .find(|finding| finding.rule == "broken_relative_link")
        .expect("broken relative link finding");
    assert!(!broken.heuristic, "{broken:?}");
    assert!(broken.message.contains("nope.md"), "{}", broken.message);
    assert_eq!(broken.path, "docs/guide.md");
    assert_eq!(broken.start_line, 3, "{broken:?}");
    assert_ne!(broken.hint, "");
}

/// @verify=CC-U4-05
#[tokio::test]
async fn documentation_docs_sync_not_computed_without_changed() {
    let source = "def documented():\n    \"\"\"Documented.\"\"\"\n    return 1\n";
    let result = run_documentation(
        "docs-sync",
        &[("app.py", source)],
        DocumentationOptions::default(),
        None,
    )
    .await;
    assert_eq!(result.status, Status::Succeeded, "{result:?}");
    let report = documentation(&result);
    let docs_sync = report
        .checks
        .iter()
        .find(|check| check.name == "docs_sync")
        .expect("docs_sync check");
    assert_eq!(docs_sync.status, FamilyCheckStatus::NotComputed);
    assert!(
        docs_sync
            .reason
            .as_deref()
            .is_some_and(|reason| !reason.is_empty())
    );
    let others: Vec<_> = report
        .checks
        .iter()
        .filter(|check| check.name != "docs_sync")
        .collect();
    assert!(
        others
            .iter()
            .all(|check| check.status == FamilyCheckStatus::Computed),
        "{others:?}"
    );
    assert!(
        report
            .checks
            .iter()
            .any(|check| check.status == FamilyCheckStatus::Computed)
    );
    assert!(
        report
            .checks
            .iter()
            .any(|check| check.status == FamilyCheckStatus::NotComputed)
    );
}

#[tokio::test]
async fn documentation_docs_sync_flags_changed_public_symbol_without_doc_change() {
    let source = "def documented():\n    \"\"\"Documented.\"\"\"\n    return 1\n";
    let changed = ChangedSpec {
        base_revision: None,
        changed_lines: vec![ChangedLineRange {
            path: "app.py".to_owned(),
            start_line: 1,
            end_line: 1,
        }],
    };
    let result = run_documentation(
        "docs-sync-changed",
        &[("app.py", source)],
        DocumentationOptions::default(),
        Some(changed),
    )
    .await;
    assert_eq!(result.status, Status::Succeeded, "{result:?}");
    let report = documentation(&result);
    let docs_sync = report
        .checks
        .iter()
        .find(|check| check.name == "docs_sync")
        .expect("docs_sync check");
    assert_eq!(docs_sync.status, FamilyCheckStatus::Computed);
    let finding = report
        .findings
        .iter()
        .find(|finding| finding.rule == "docs_out_of_sync")
        .expect("docs_out_of_sync finding");
    assert_eq!(finding.path, "app.py");
    assert_eq!(finding.start_line, 1, "{finding:?}");
    assert!(!finding.heuristic);

    let synced = ChangedSpec {
        base_revision: None,
        changed_lines: vec![ChangedLineRange {
            path: "app.py".to_owned(),
            start_line: 1,
            end_line: 2,
        }],
    };
    let synced_result = run_documentation(
        "docs-sync-synced",
        &[("app.py", source)],
        DocumentationOptions::default(),
        Some(synced),
    )
    .await;
    assert_eq!(synced_result.status, Status::Succeeded, "{synced_result:?}");
    let synced_report = documentation(&synced_result);
    assert!(
        synced_report
            .findings
            .iter()
            .all(|finding| finding.rule != "docs_out_of_sync")
    );
}

/// @verify=CC-U25-01
#[tokio::test]
async fn docs_links_and_stale_refs_resolve_against_full_tree() {
    use std::fmt::Write as _;

    // The narrowed scope analyses docs/guide.md only; src/outside.py sits outside it. The link,
    // the path token and the symbol name must still resolve against the full workspace tree,
    // and the stale-validation budget must scale beyond the old 64-token cap.
    let outside =
        "def outside_symbol():\n    \"\"\"Defined outside the scan scope.\"\"\"\n    return 1\n";
    let mut guide = String::from(
        "# Guide\n\n\
         See [module](../src/outside.py) and `src/outside.py` and `outside_symbol`.\n\
         Missing target [broken](../src/missing.py).\n\n\
         Stale names:\n",
    );
    for index in 0..80 {
        let _ = writeln!(guide, "- `stale_symbol_{index}`");
    }
    let work = WorkDir::new("full-tree");
    let scope = AnalyzeScope {
        include: vec!["docs/**".to_owned()],
        ..AnalyzeScope::default()
    };
    let spec = spec_with(
        inline(&[
            ("docs/guide.md", guide.as_str()),
            ("src/outside.py", outside),
        ]),
        DocumentationOptions::default(),
        None,
        scope,
        None,
    );
    let mut cancel = Cancellation::new().expect("signal handler");
    let result = exec::run_in(&spec, &mut cancel, work.source()).await;
    assert_eq!(result.status, Status::Succeeded, "{result:?}");
    let report = documentation(&result);
    let broken: Vec<_> = report
        .findings
        .iter()
        .filter(|finding| finding.rule == "broken_relative_link")
        .collect();
    assert_eq!(broken.len(), 1, "{broken:?}");
    assert!(
        broken[0].message.contains("missing.py"),
        "{}",
        broken[0].message
    );
    assert!(
        report.findings.iter().all(|finding| {
            !finding.message.contains("outside_symbol")
                && !finding.message.contains("src/outside.py")
        }),
        "{:?}",
        report.findings
    );
    let stale_references = report
        .checks
        .iter()
        .find(|check| check.name == "stale_references")
        .expect("stale_references check");
    assert_eq!(
        stale_references.status,
        FamilyCheckStatus::Computed,
        "{stale_references:?}"
    );
    assert!(stale_references.reason.is_none(), "{stale_references:?}");
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.rule == "stale_reference"
                && finding.message.contains("stale_symbol_0")),
        "{:?}",
        report.findings
    );
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.rule == "stale_reference"
                && finding.message.contains("stale_symbol_79")),
        "{:?}",
        report.findings
    );
}

/// @verify=CC-U25-02
#[tokio::test]
async fn docs_sync_uses_base_revision() {
    let base_source = "def stable():\n    \"\"\"Stable.\"\"\"\n    return 1\n\n\ndef changed_api(value: int) -> int:\n    \"\"\"Original doc.\"\"\"\n    return value\n";
    let current_source = "def stable():\n    \"\"\"Stable.\"\"\"\n    return 1\n\n\ndef changed_api(value: int, extra: int = 0) -> int:\n    \"\"\"Original doc.\"\"\"\n    return value + extra\n";
    let changed = ChangedSpec {
        base_revision: Some("0".to_owned()),
        changed_lines: Vec::new(),
    };
    let work = WorkDir::new("docs-sync-base");
    let spec = spec_with(
        inline(&[("app.py", current_source)]),
        DocumentationOptions::default(),
        Some(changed),
        AnalyzeScope::default(),
        Some(inline(&[("app.py", base_source)])),
    );
    let mut cancel = Cancellation::new().expect("signal handler");
    let result = exec::run_in(&spec, &mut cancel, work.source()).await;
    assert_eq!(result.status, Status::Succeeded, "{result:?}");
    let report = documentation(&result);
    let docs_sync = report
        .checks
        .iter()
        .find(|check| check.name == "docs_sync")
        .expect("docs_sync check");
    assert_eq!(
        docs_sync.status,
        FamilyCheckStatus::Computed,
        "{docs_sync:?}"
    );
    let finding = report
        .findings
        .iter()
        .find(|finding| finding.rule == "docs_out_of_sync")
        .expect("docs_out_of_sync finding for the changed public API");
    assert_eq!(finding.path, "app.py");
    assert!(
        finding.message.contains("changed_api"),
        "{}",
        finding.message
    );
    assert!(!finding.heuristic);
    assert_ne!(finding.hint, "");
    assert!(
        report
            .findings
            .iter()
            .all(|finding| !finding.message.contains("stable")),
        "{:?}",
        report.findings
    );

    // A documentation change alongside the API change satisfies docs-sync.
    let synced_source = "def stable():\n    \"\"\"Stable.\"\"\"\n    return 1\n\n\ndef changed_api(value: int, extra: int = 0) -> int:\n    \"\"\"Updated doc for the new parameter.\"\"\"\n    return value + extra\n";
    let work = WorkDir::new("docs-sync-base-synced");
    let spec = spec_with(
        inline(&[("app.py", synced_source)]),
        DocumentationOptions::default(),
        Some(ChangedSpec {
            base_revision: Some("0".to_owned()),
            changed_lines: Vec::new(),
        }),
        AnalyzeScope::default(),
        Some(inline(&[("app.py", base_source)])),
    );
    let mut cancel = Cancellation::new().expect("signal handler");
    let result = exec::run_in(&spec, &mut cancel, work.source()).await;
    assert_eq!(result.status, Status::Succeeded, "{result:?}");
    let report = documentation(&result);
    let docs_sync = report
        .checks
        .iter()
        .find(|check| check.name == "docs_sync")
        .expect("docs_sync check");
    assert_eq!(
        docs_sync.status,
        FamilyCheckStatus::Computed,
        "{docs_sync:?}"
    );
    assert!(
        report
            .findings
            .iter()
            .all(|finding| finding.rule != "docs_out_of_sync"),
        "{:?}",
        report.findings
    );
}
