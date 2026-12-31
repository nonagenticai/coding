//! Clean-code `data_architecture` analysis family tests (`coding.data_architecture/1`).
//!
//! Verify tags: CC-U7-01 (schema/migration findings), CC-U7-02 (checksum change and destructive
//! migration), CC-U7-03 (drift not computed without replay), CC-U7-04 (rules without inputs are
//! not computed), CC-U7-05 (allow marker and missing manifest).

use std::path::{Path, PathBuf};

use coding::domain::{
    AnalyzeFamily, AnalyzeSpec, AppliedMigration, ChangedSpec, DataArchitectureOptions, InlineFile,
    JobInput, JobKind, Source,
};
use coding::runner::exec::{self, Cancellation};
use coding::runner::result::{
    CheckStatus, DataArchitectureReport, FamilyCheck, FamilyCheckStatus, FamilyStatus,
    RunnerResult, Status,
};
use coding::runner::spec::RunnerSpec;

const MIGRATION_0001: &str = "CREATE TABLE users (\n    id SERIAL PRIMARY KEY,\n    name TEXT NOT NULL\n);\nCREATE TABLE orders (\n    id SERIAL PRIMARY KEY,\n    user_id INTEGER NOT NULL,\n    CONSTRAINT fk_orders_user FOREIGN KEY (user_id) REFERENCES users(id)\n);\n";
const MIGRATION_0003: &str =
    "CREATE TABLE orphan_log (\n    id SERIAL PRIMARY KEY,\n    msg TEXT\n);\n";
const MODELS_PY: &str = "class User:\n    pass\n\n\nclass Order:\n    pass\n";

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
    options: DataArchitectureOptions,
    changed: Option<ChangedSpec>,
) -> RunnerSpec {
    analyze_spec_with_base(source, options, changed, None)
}

fn analyze_spec_with_base(
    source: Source,
    options: DataArchitectureOptions,
    changed: Option<ChangedSpec>,
    base_snapshot: Option<Source>,
) -> RunnerSpec {
    RunnerSpec {
        job_id: "job-data-architecture".to_owned(),
        tenant_id: "tenant-test".to_owned(),
        kind: JobKind::Analyze,
        attempt: 1,
        workspace_id: None,
        deadline_seconds: 120,
        input: JobInput {
            source: Some(source),
            analyze: Some(AnalyzeSpec {
                families: vec![AnalyzeFamily::DataArchitecture],
                changed,
                base_snapshot,
                data_architecture: options,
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
            std::env::temp_dir().join(format!("coding-data-arch-{}-{name}", std::process::id()));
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

async fn run_data_architecture(
    name: &str,
    files: &[(&str, &str)],
    options: DataArchitectureOptions,
    changed: Option<ChangedSpec>,
) -> RunnerResult {
    let work = WorkDir::new(name);
    let spec = analyze_spec(inline(files), options, changed);
    let mut cancel = Cancellation::new().expect("signal handler");
    let result = exec::run_in(&spec, &mut cancel, work.source()).await;
    let _ = std::fs::remove_dir_all(work.source());
    result
}

fn da_report(result: &RunnerResult) -> &DataArchitectureReport {
    result.analysis[0].families[0]
        .data_architecture
        .as_ref()
        .expect("data_architecture report")
}

fn family_check<'a>(report: &'a DataArchitectureReport, name: &str) -> &'a FamilyCheck {
    report
        .checks
        .iter()
        .find(|check| check.name == name)
        .unwrap_or_else(|| panic!("missing check {name}"))
}

/// @verify=CC-U7-01
#[tokio::test]
async fn data_architecture_rules_report_schema_findings() {
    let files = [
        ("pyproject.toml", "[project]\nname = \"demo\"\n"),
        ("migrations/0001_init.sql", MIGRATION_0001),
        ("migrations/0003_log.sql", MIGRATION_0003),
        ("models.py", MODELS_PY),
    ];
    let result = run_data_architecture(
        "schema-rules",
        &files,
        DataArchitectureOptions::default(),
        None,
    )
    .await;
    let report = da_report(&result);
    assert_eq!(report.engine.contract, "coding.data_architecture/1");

    let fk = report
        .findings
        .iter()
        .find(|finding| finding.rule == "fk_without_index")
        .expect("fk_without_index finding");
    assert_eq!(fk.path, "migrations/0001_init.sql");
    assert_eq!(fk.start_line, 8, "{fk:?}");
    assert!(fk.message.contains("orders.user_id"), "{}", fk.message);
    assert_ne!(fk.hint, "");

    let orphan = report
        .findings
        .iter()
        .find(|finding| finding.rule == "orphan_table")
        .expect("orphan_table finding");
    assert_eq!(orphan.path, "migrations/0003_log.sql");
    assert_eq!(orphan.start_line, 1, "{orphan:?}");
    assert!(orphan.message.contains("orphan_log"), "{}", orphan.message);
    assert_ne!(orphan.hint, "");

    let gap = report
        .findings
        .iter()
        .find(|finding| finding.rule == "migration_gap")
        .expect("migration_gap finding");
    assert_eq!(gap.path, "migrations/0003_log.sql");
    assert_eq!(gap.start_line, 1, "{gap:?}");
    assert!(gap.message.contains("expected 2"), "{}", gap.message);
    assert_ne!(gap.hint, "");

    assert_eq!(
        family_check(report, "missing_primary_key").status,
        FamilyCheckStatus::Computed
    );
    assert_eq!(
        family_check(report, "fk_without_index").status,
        FamilyCheckStatus::Computed
    );
    assert_eq!(
        family_check(report, "orphan_table").status,
        FamilyCheckStatus::Computed
    );
    assert_eq!(
        family_check(report, "migration_gap").status,
        FamilyCheckStatus::Computed
    );
    // Immutability and drift have no inputs, so the family is never reported clean.
    let family = &result.analysis[0].families[0];
    assert_eq!(family.status, FamilyStatus::Degraded, "{family:?}");
}

/// @verify=CC-U7-04
#[tokio::test]
async fn data_architecture_rules_without_inputs_are_not_computed() {
    let migrations_only = [
        ("pyproject.toml", "[project]\nname = \"demo\"\n"),
        (
            "migrations/0001_init.sql",
            "CREATE TABLE users (\n    id SERIAL PRIMARY KEY\n);\n",
        ),
    ];
    let result = run_data_architecture(
        "no-models",
        &migrations_only,
        DataArchitectureOptions::default(),
        None,
    )
    .await;
    let report = da_report(&result);
    let orphan = family_check(report, "orphan_table");
    assert_eq!(orphan.status, FamilyCheckStatus::NotComputed, "{orphan:?}");
    assert!(
        orphan
            .reason
            .as_deref()
            .is_some_and(|reason| !reason.is_empty())
    );
    assert_eq!(
        result.analysis[0].families[0].status,
        FamilyStatus::Degraded
    );
    assert_ne!(
        result
            .checks
            .iter()
            .find(|check| check.name == "analysis:data_architecture")
            .expect("data_architecture check")
            .status,
        CheckStatus::Passed
    );

    let empty_tree = [
        ("pyproject.toml", "[project]\nname = \"demo\"\n"),
        ("src/app.py", "def hello():\n    return 1\n"),
    ];
    let empty = run_data_architecture(
        "no-inputs",
        &empty_tree,
        DataArchitectureOptions::default(),
        None,
    )
    .await;
    let empty_report = da_report(&empty);
    for name in [
        "missing_primary_key",
        "fk_without_index",
        "naming_convention",
        "nullability",
        "orphan_table",
        "migration_gap",
    ] {
        let check = family_check(empty_report, name);
        assert_eq!(check.status, FamilyCheckStatus::NotComputed, "{check:?}");
        assert!(
            check
                .reason
                .as_deref()
                .is_some_and(|reason| !reason.is_empty()),
            "{check:?}"
        );
    }
    assert_eq!(empty.analysis[0].families[0].status, FamilyStatus::Degraded);
    assert_ne!(
        empty
            .checks
            .iter()
            .find(|check| check.name == "analysis:data_architecture")
            .expect("data_architecture check")
            .status,
        CheckStatus::Passed
    );
}

/// @verify=CC-U7-02
#[tokio::test]
async fn data_architecture_flags_checksum_change_and_destructive_migration() {
    let files = [
        ("pyproject.toml", "[project]\nname = \"demo\"\n"),
        (
            "migrations/0001_init.sql",
            "CREATE TABLE users (\n    id SERIAL PRIMARY KEY,\n    name TEXT NOT NULL\n);\n",
        ),
        (
            "migrations/0002_drop.sql",
            "ALTER TABLE users DROP COLUMN name;\n",
        ),
    ];
    let options = DataArchitectureOptions {
        applied: vec![AppliedMigration {
            path: "migrations/0001_init.sql".to_owned(),
            checksum: "0000000000000000000000000000000000000000000000000000000000000000".to_owned(),
        }],
    };
    let result = run_data_architecture("checksum-destructive", &files, options, None).await;
    let report = da_report(&result);
    let changed = report
        .findings
        .iter()
        .find(|finding| finding.rule == "migration_changed_after_base")
        .expect("migration_changed_after_base finding");
    assert_eq!(changed.path, "migrations/0001_init.sql");
    assert_eq!(changed.start_line, 1, "{changed:?}");
    assert_ne!(changed.hint, "");
    let destructive = report
        .findings
        .iter()
        .find(|finding| finding.rule == "destructive_migration")
        .expect("destructive_migration finding");
    assert_eq!(destructive.path, "migrations/0002_drop.sql");
    assert_eq!(destructive.start_line, 1, "{destructive:?}");
    assert_ne!(destructive.hint, "");
    assert_eq!(
        family_check(report, "migration_immutability").status,
        FamilyCheckStatus::Computed
    );
    assert_eq!(
        family_check(report, "destructive_migration").status,
        FamilyCheckStatus::Computed
    );
}

/// @verify=CC-U7-05
#[tokio::test]
async fn data_architecture_allow_marker_and_missing_manifest() {
    let files = [
        ("pyproject.toml", "[project]\nname = \"demo\"\n"),
        (
            "migrations/0001_init.sql",
            "CREATE TABLE users (\n    id SERIAL PRIMARY KEY,\n    name TEXT NOT NULL\n);\n",
        ),
        (
            "migrations/0002_drop.sql",
            "ALTER TABLE users DROP COLUMN name; -- coding: allow-destructive\n",
        ),
    ];
    let result = run_data_architecture(
        "allow-marker",
        &files,
        DataArchitectureOptions::default(),
        None,
    )
    .await;
    let report = da_report(&result);
    assert!(
        report
            .findings
            .iter()
            .all(|finding| finding.rule != "destructive_migration"),
        "{:?}",
        report.findings
    );
    assert_eq!(
        family_check(report, "destructive_migration").status,
        FamilyCheckStatus::Computed
    );
    let immutability = family_check(report, "migration_immutability");
    assert_eq!(
        immutability.status,
        FamilyCheckStatus::NotComputed,
        "{immutability:?}"
    );
    assert!(
        immutability
            .reason
            .as_deref()
            .is_some_and(|reason| !reason.is_empty())
    );
}

/// @verify=CC-U7-03
#[tokio::test]
async fn data_architecture_drift_is_not_computed_without_replay() {
    let bad_replay = [
        ("pyproject.toml", "[project]\nname = \"demo\"\n"),
        ("models.py", "class User:\n    pass\n"),
        ("migrations/0001_bad.sql", "THIS IS NOT VALID SQL;\n"),
    ];
    let failed = run_data_architecture(
        "drift-replay-fails",
        &bad_replay,
        DataArchitectureOptions::default(),
        None,
    )
    .await;
    let failed_report = da_report(&failed);
    let drift = family_check(failed_report, "schema_drift");
    assert_eq!(drift.status, FamilyCheckStatus::NotComputed, "{drift:?}");
    assert!(
        drift
            .reason
            .as_deref()
            .is_some_and(|reason| !reason.is_empty())
    );
    assert_eq!(
        failed.analysis[0].families[0].status,
        FamilyStatus::Degraded
    );
    assert_ne!(
        failed
            .checks
            .iter()
            .find(|check| check.name == "analysis:data_architecture")
            .expect("data_architecture check")
            .status,
        CheckStatus::Passed
    );

    let no_migration_path = [
        ("pyproject.toml", "[project]\nname = \"demo\"\n"),
        ("models.py", "class User:\n    pass\n"),
        ("migrations/0001_init.py", "def upgrade():\n    pass\n"),
    ];
    let unsupported = run_data_architecture(
        "drift-no-path",
        &no_migration_path,
        DataArchitectureOptions::default(),
        None,
    )
    .await;
    let unsupported_report = da_report(&unsupported);
    let unsupported_drift = family_check(unsupported_report, "schema_drift");
    assert_eq!(
        unsupported_drift.status,
        FamilyCheckStatus::NotComputed,
        "{unsupported_drift:?}"
    );
    let unsupported_reason = unsupported_drift.reason.as_deref().expect("drift reason");
    assert!(
        unsupported_reason.contains("no SQL migration files"),
        "{unsupported_reason}"
    );
    assert_eq!(
        unsupported.analysis[0].families[0].status,
        FamilyStatus::Degraded
    );
    assert_eq!(failed.status, Status::Failed, "{failed:?}");
}

/// @verify=CC-U25-05
#[tokio::test]
async fn migration_immutability_from_workspace_revision() {
    let base_migration =
        "CREATE TABLE users (\n    id SERIAL PRIMARY KEY,\n    name TEXT NOT NULL\n);\n";
    let changed_migration = "CREATE TABLE users (\n    id SERIAL PRIMARY KEY,\n    name TEXT NOT NULL,\n    email TEXT\n);\n";
    let base_files = [
        ("pyproject.toml", "[project]\nname = \"demo\"\n"),
        ("migrations/0001_init.sql", base_migration),
    ];
    let current_files = [
        ("pyproject.toml", "[project]\nname = \"demo\"\n"),
        ("migrations/0001_init.sql", changed_migration),
    ];
    let changed = ChangedSpec {
        base_revision: Some("0".to_owned()),
        changed_lines: Vec::new(),
    };
    let work = WorkDir::new("workspace-revision");
    let spec = analyze_spec_with_base(
        inline(&current_files),
        DataArchitectureOptions::default(),
        Some(changed),
        Some(inline(&base_files)),
    );
    let mut cancel = Cancellation::new().expect("signal handler");
    let result = exec::run_in(&spec, &mut cancel, work.source()).await;
    assert!(
        !work.source().join("src").join(".git").exists(),
        "the runner tree must not carry git history"
    );
    let report = da_report(&result);
    let finding = report
        .findings
        .iter()
        .find(|finding| finding.rule == "migration_changed_after_base")
        .expect("migration_changed_after_base finding");
    assert_eq!(finding.path, "migrations/0001_init.sql");
    assert_eq!(finding.start_line, 1, "{finding:?}");
    assert_ne!(finding.hint, "");
    let check = family_check(report, "migration_immutability");
    assert_eq!(check.status, FamilyCheckStatus::Computed, "{check:?}");
    assert!(check.reason.is_none(), "{check:?}");
}

/// @verify=CC-U25-06
#[tokio::test]
async fn schema_drift_compares_columns() {
    let files = [
        ("pyproject.toml", "[project]\nname = \"demo\"\n"),
        (
            "migrations/0001_init.sql",
            "CREATE TABLE users (\n    id SERIAL PRIMARY KEY,\n    name TEXT NOT NULL\n);\n",
        ),
        (
            "models/schema.sql",
            "CREATE TABLE users (\n    id SERIAL PRIMARY KEY,\n    name TEXT NOT NULL,\n    email TEXT NOT NULL\n);\n",
        ),
    ];
    let result = run_data_architecture(
        "drift-columns",
        &files,
        DataArchitectureOptions::default(),
        None,
    )
    .await;
    let report = da_report(&result);
    let drift = family_check(report, "schema_drift");
    if coding::runner::postgres::available() {
        assert_eq!(drift.status, FamilyCheckStatus::Computed, "{drift:?}");
        let finding = report
            .findings
            .iter()
            .find(|finding| finding.rule == "schema_drift" && finding.message.contains("email"))
            .expect("schema_drift finding for the missing column");
        assert!(
            finding.message.contains("users.email"),
            "{}",
            finding.message
        );
        assert!(
            finding.message.to_ascii_lowercase().contains("text"),
            "{}",
            finding.message
        );
        assert_eq!(finding.path, "models/schema.sql");
        assert!(finding.start_line > 0, "{finding:?}");
    } else {
        assert_eq!(drift.status, FamilyCheckStatus::NotComputed, "{drift:?}");
        assert!(
            drift.reason.as_deref().is_some_and(|reason| {
                reason.contains("PostgreSQL 19") || reason.contains("not available")
            }),
            "{drift:?}"
        );
    }
}
