//! Regression test: one `documentation` analyze run builds the workspace symbol index once and
//! reuses it for every stale-reference validation (`coding.documentation/1`).
//!
//! Verify tags: CC-U25-07 (one index build for many stale symbols).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use coding::domain::{
    AnalyzeFamily, AnalyzeScope, AnalyzeSpec, DocumentationOptions, InlineFile, JobInput, JobKind,
    Source,
};
use coding::intelligence::claim_references::symbol_index_build_count_for_test;
use coding::runner::exec::{self, Cancellation};
use coding::runner::result::{DocumentationReport, FamilyCheckStatus, RunnerResult, Status};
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

fn analyze_spec(source: Source, options: DocumentationOptions) -> RunnerSpec {
    RunnerSpec {
        job_id: "job-documentation-index".to_owned(),
        tenant_id: "tenant-test".to_owned(),
        kind: JobKind::Analyze,
        attempt: 1,
        workspace_id: None,
        deadline_seconds: 120,
        input: JobInput {
            source: Some(source),
            analyze: Some(AnalyzeSpec {
                families: vec![AnalyzeFamily::Documentation],
                scope: AnalyzeScope::default(),
                changed: None,
                base_snapshot: None,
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
) -> RunnerResult {
    let work = WorkDir::new(name);
    let spec = analyze_spec(inline(files), options);
    let mut cancel = Cancellation::new().expect("signal handler");
    exec::run_in(&spec, &mut cancel, work.source()).await
}

fn documentation(result: &RunnerResult) -> &DocumentationReport {
    result.analysis[0].families[0]
        .documentation
        .as_ref()
        .expect("documentation report")
}

/// @verify=CC-U25-07
#[tokio::test]
async fn documentation_analyze_builds_symbol_index_once_for_many_stale_symbols() {
    let rust = "//! Library.\n/// Adds one.\npub fn documented_add() -> i32 {\n    1\n}\n";
    let python = "def defined_helper():\n    \"\"\"Defined helper.\"\"\"\n    return 1\n";
    let mut guide =
        String::from("# Guide\n\nSee `documented_add` and `defined_helper`.\n\nStale names:\n");
    for index in 0..80 {
        let _ = writeln!(guide, "- `stale_symbol_{index}`");
    }
    let files = [
        ("src/lib.rs", rust),
        ("app.py", python),
        ("docs/guide.md", guide.as_str()),
    ];

    // This test binary has a single test, so the process-global build counter is not disturbed
    // by sibling tests.
    let before = symbol_index_build_count_for_test();
    let result = run_documentation("index-once", &files, DocumentationOptions::default()).await;
    let builds = symbol_index_build_count_for_test() - before;

    assert_eq!(result.status, Status::Succeeded, "{result:?}");
    // One index build for the whole run, however many unique symbols the comments mention. The
    // pre-fix code built a full-tree index for every validated name (twice: function and class).
    assert_eq!(
        builds, 1,
        "symbol index built {builds} times for 80 stale symbols"
    );
    let report = documentation(&result);
    let stale: Vec<&str> = report
        .findings
        .iter()
        .filter(|finding| finding.rule == "stale_reference")
        .map(|finding| finding.message.as_str())
        .collect();
    assert_eq!(stale.len(), 80, "{:?}", report.findings);
    for index in 0..80 {
        let needle = format!("`stale_symbol_{index}`");
        assert!(
            stale.iter().any(|message| message.contains(&needle)),
            "missing stale finding for {needle}: {:?}",
            report.findings
        );
    }
    assert!(
        report.findings.iter().all(|finding| {
            !finding.message.contains("documented_add")
                && !finding.message.contains("defined_helper")
        }),
        "{:?}",
        report.findings
    );
    let stale_check = report
        .checks
        .iter()
        .find(|check| check.name == "stale_references")
        .expect("stale_references check");
    assert_eq!(
        stale_check.status,
        FamilyCheckStatus::Computed,
        "{stale_check:?}"
    );
    assert!(stale_check.reason.is_none(), "{stale_check:?}");
}
