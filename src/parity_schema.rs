//! `parity_schema`: the computed database schema diff between a ported target and its origins.
//!
//! Every side gets its own fresh throwaway PostgreSQL 19 database from
//! [`crate::runner::postgres`]. The schema is built by one compiled-in per-profile migration
//! step — `uv run alembic upgrade head` for a Python tree with `alembic.ini`, `sqlx migrate run`
//! for a Rust tree with a `migrations/` directory, or `schema.sql` through `psql` when a tree
//! carries one — never by an argv from the payload. The catalogs are then introspected into a
//! deterministic normalized snapshot and the target is diffed against the union of the origins
//! after each source's optional mapping and ignore list is applied.
//!
//! The report states only what was computed. When the database binaries, the migration step or
//! the catalog read is unavailable the report says `computed: false` with a reason and never
//! reports `equal: true`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::postgres::PgPoolOptions;
use tokio::time::Instant as TokioInstant;

use crate::domain::{JobInput, ParitySchemaMapping, Profile};
use crate::runner::exec::{Cancellation, ChildCtx, Mode, Stop, run_child};
use crate::runner::postgres;
use crate::runner::result::{Check, CheckStatus, RunnerResult, Status};

/// Capture cap for a migration child's output in an error message.
const MIGRATION_CAPTURE_BYTES: usize = 64 * 1024;
/// The most objects listed in the report; counts always describe the whole comparison.
const MAX_OBJECTS: usize = 500;
/// The most differences listed per object.
const MAX_DIFFERENCES_PER_OBJECT: usize = 64;
/// The longest quoted value in one difference.
const MAX_VALUE_TEXT: usize = 512;
/// The whole structured report stays well inside the result-line budget.
const MAX_REPORT_BYTES: usize = 96 * 1024;

/// A normalized database snapshot: tables, enums and sequences keyed by `schema.name`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaSnapshot {
    /// Tables and their columns, constraints and indexes.
    pub tables: BTreeMap<String, TableSnapshot>,
    /// Enum types and their labels in sort order.
    pub enums: BTreeMap<String, EnumSnapshot>,
    /// Sequences and their type/start/increment.
    pub sequences: BTreeMap<String, SequenceSnapshot>,
}

/// One table's comparable shape.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableSnapshot {
    /// Columns in ordinal order.
    pub columns: Vec<ColumnSnapshot>,
    /// Primary-key column names in key order; empty when there is no primary key.
    pub primary_key: Vec<String>,
    /// Foreign keys sorted by their definition.
    pub foreign_keys: Vec<ForeignKeySnapshot>,
    /// Unique constraints sorted by their column lists.
    pub unique_constraints: Vec<UniqueConstraintSnapshot>,
    /// Check constraints sorted by definition (names are not compared).
    pub check_constraints: Vec<CheckConstraintSnapshot>,
    /// Non-constraint indexes sorted by definition (names are not compared).
    pub indexes: Vec<IndexSnapshot>,
}

/// One column's comparable shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColumnSnapshot {
    pub name: String,
    pub data_type: String,
    pub nullable: bool,
    pub default: Option<String>,
    pub ordinal: i32,
}

/// One foreign-key constraint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForeignKeySnapshot {
    pub columns: Vec<String>,
    pub references_table: String,
    pub references_columns: Vec<String>,
    pub on_update: String,
    pub on_delete: String,
}

/// One unique constraint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UniqueConstraintSnapshot {
    pub columns: Vec<String>,
}

/// One check constraint, by normalized definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckConstraintSnapshot {
    pub definition: String,
}

/// One non-constraint index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexSnapshot {
    pub unique: bool,
    pub method: String,
    pub predicate: Option<String>,
    pub keys: Vec<String>,
    pub nulls_not_distinct: bool,
}

/// One enum type and its labels in sort order.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnumSnapshot {
    pub labels: Vec<String>,
}

/// One sequence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SequenceSnapshot {
    pub data_type: String,
    pub start: i64,
    pub increment: i64,
}

/// One value quoted in a difference, capped.
#[derive(Debug, Clone, Serialize)]
pub struct Difference {
    /// The origin source this difference was computed against.
    pub source: String,
    /// JSON Pointer inside the object snapshot.
    pub pointer: String,
    /// The origin's value, or `None` when absent there.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected: Option<Value>,
    /// The target's value, or `None` when absent there.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual: Option<Value>,
}

/// What the comparison found for one object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectStatus {
    /// Present on the target and equal to every origin declaring it.
    Equal,
    /// Present, but at least one difference was computed.
    Differ,
    /// An origin declares the object and the target does not.
    Missing,
    /// The target declares an object no origin declares.
    Extra,
}

/// One object in the bounded report.
#[derive(Debug, Clone, Serialize)]
pub struct ObjectReport {
    /// `table`, `enum` or `sequence`.
    pub kind: String,
    /// Normalized `schema.name`.
    pub name: String,
    /// What was found.
    pub status: ObjectStatus,
    /// Origins declaring this object.
    pub against: Vec<String>,
    /// Computed differences in deterministic order.
    pub differences: Vec<Difference>,
}

/// Counts over the whole comparison, independent of report truncation.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct Counts {
    /// Union objects compared plus target-only objects.
    pub objects: usize,
    /// Objects equal to every origin declaring them.
    pub equal: usize,
    /// Objects with at least one difference.
    pub differ: usize,
    /// Objects an origin declares and the target omits.
    pub missing: usize,
    /// Objects only the target declares.
    pub extra: usize,
}

/// The structured result of one `parity_schema` job.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    /// Whether the comparison actually computed a diff.
    pub computed: bool,
    /// Why it did not compute, when it did not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The target source name.
    pub target: String,
    /// Every source name in the job, in order.
    pub sources: Vec<String>,
    /// True only when computed and every kind of difference is zero.
    pub equal: bool,
    /// Counts over the whole comparison.
    pub counts: Counts,
    /// One entry per object, bounded while keeping the counts exact.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub objects: Vec<ObjectReport>,
    /// Per-side errors, when any occurred.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
    /// Whether the object list or its differences were capped.
    pub truncated: bool,
}

impl Report {
    /// Keep the report inside [`MAX_REPORT_BYTES`]: differences first, then object entries.
    /// Counts and `equal` were computed before any trimming and are never changed.
    #[must_use]
    pub fn capped(mut self) -> Self {
        if serialised_len(&self) <= MAX_REPORT_BYTES {
            return self;
        }
        self.truncated = true;
        for object in &mut self.objects {
            object.differences.truncate(2);
        }
        let mut keep = self.objects.len();
        while serialised_len(&self) > MAX_REPORT_BYTES {
            keep /= 2;
            if keep == 0 {
                self.objects.clear();
                break;
            }
            self.objects.truncate(keep);
        }
        if serialised_len(&self) > MAX_REPORT_BYTES {
            for object in &mut self.objects {
                object.differences.clear();
            }
        }
        if serialised_len(&self) > MAX_REPORT_BYTES {
            self.drop_entries();
        }
        self
    }

    /// Last-resort trim for the result writer: keep counts and the verdict, drop object detail.
    pub fn drop_entries(&mut self) {
        self.truncated = true;
        self.objects.clear();
    }
}

fn serialised_len(report: &Report) -> usize {
    serde_json::to_vec(report).map_or(usize::MAX, |bytes| bytes.len())
}

/// One side to snapshot: name, profile and its materialised root directory.
#[derive(Debug, Clone)]
pub struct Side {
    pub name: String,
    pub profile: Profile,
    pub dir: PathBuf,
}

enum SideSnapshot {
    Ok(SchemaSnapshot),
    Unavailable(String),
    Stopped(Status, String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Migration {
    Alembic,
    Sqlx,
    SchemaSql,
}

/// Run one `parity_schema` job. Always returns a result with a report.
// reason: one linear flow — start a fresh database per side, migrate, introspect, compare, emit.
#[allow(clippy::too_many_lines)]
pub async fn execute(
    input: &JobInput,
    sides: &[Side],
    work_dir: &Path,
    deadline: TokioInstant,
    cancel: &mut Cancellation,
    mut result: RunnerResult,
) -> RunnerResult {
    let source_names: Vec<String> = sides.iter().map(|side| side.name.clone()).collect();
    let Some(parity) = input.parity.clone() else {
        return finish_invalid(result, "kind parity_schema carries no input.parity");
    };
    let schema_spec = parity.schema.clone().unwrap_or_default();
    let started = TokioInstant::now();

    if let Err(error) = input.validate(crate::domain::JobKind::ParitySchema) {
        return finish_invalid(result, &error.message);
    }

    let Some(target) = sides.iter().find(|side| side.name == parity.target) else {
        return finish_uncomputed(
            result,
            &parity.target,
            &source_names,
            vec![format!(
                "input.parity.target {:?} names no source in this job",
                parity.target
            )],
        );
    };
    let origins: Vec<&Side> = sides
        .iter()
        .filter(|side| side.name != parity.target)
        .collect();

    if !postgres::available() {
        return finish_uncomputed(
            result,
            &parity.target,
            &source_names,
            vec![
                "the throwaway PostgreSQL 19 binaries (/usr/lib/postgresql/19/bin/initdb) are not \
                 available on this host"
                    .to_owned(),
            ],
        );
    }

    // Snapshot the target first, then every origin in declaration order. Each side gets its own
    // fresh cluster under a distinct scratch directory; the handle is dropped (and the cluster
    // stopped) before the next side starts.
    let ordering: Vec<&Side> = std::iter::once(target)
        .chain(origins.iter().copied())
        .collect();
    let mut snapshots: BTreeMap<String, SchemaSnapshot> = BTreeMap::new();
    let mut errors: Vec<String> = Vec::new();
    let mut stopped: Option<(Status, String)> = None;
    for (index, side) in ordering.iter().enumerate() {
        if cancel.received().await {
            return stop(
                result,
                Status::Cancelled,
                "the job was cancelled during parity_schema",
            );
        }
        if TokioInstant::now() >= deadline {
            return stop(
                result,
                Status::Timeout,
                "the job deadline was reached during parity_schema",
            );
        }
        let mapping = schema_spec.mapping.get(&side.name);
        let ignore = schema_spec
            .ignore
            .get(&side.name)
            .map_or(&[][..], Vec::as_slice);
        match snapshot_side(side, work_dir, index, deadline, cancel).await {
            SideSnapshot::Ok(raw) => {
                snapshots.insert(side.name.clone(), normalize_snapshot(raw, mapping, ignore));
            }
            SideSnapshot::Unavailable(reason) => {
                errors.push(format!("source {:?}: {reason}", side.name));
            }
            SideSnapshot::Stopped(status, summary) => {
                stopped = Some((status, summary));
                break;
            }
        }
    }
    if let Some((status, summary)) = stopped {
        return stop(result, status, &summary);
    }
    if !errors.is_empty() {
        return finish_uncomputed(result, &parity.target, &source_names, errors);
    }
    if cancel.received().await {
        return stop(
            result,
            Status::Cancelled,
            "the job was cancelled during parity_schema",
        );
    }
    if TokioInstant::now() >= deadline {
        return stop(
            result,
            Status::Timeout,
            "the job deadline was reached during parity_schema",
        );
    }

    let target_snapshot = snapshots.get(&parity.target).cloned().unwrap_or_default();
    let origin_snapshots: Vec<(String, SchemaSnapshot)> = origins
        .iter()
        .filter_map(|origin| {
            snapshots
                .get(&origin.name)
                .map(|snapshot| (origin.name.clone(), snapshot.clone()))
        })
        .collect();
    let comparison = compare_snapshots(&parity.target, &target_snapshot, &origin_snapshots);
    let elapsed = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    result.checks.push(Check {
        source: None,
        name: "schema snapshots".to_owned(),
        status: CheckStatus::Passed,
        exit_code: Some(0),
        duration_ms: elapsed,
        output_tail: None,
        findings: None,
        reason: None,
    });
    result.checks.push(Check {
        source: None,
        name: "schema diff".to_owned(),
        status: if comparison.equal {
            CheckStatus::Passed
        } else {
            CheckStatus::Failed
        },
        exit_code: Some(i32::from(!comparison.equal)),
        duration_ms: elapsed,
        output_tail: (!comparison.equal).then(|| comparison.summary_lines()),
        findings: None,
        reason: None,
    });
    let summary = comparison.summary();
    result.status = if comparison.equal {
        Status::Succeeded
    } else {
        Status::Failed
    };
    result.summary = summary;
    result.parity_schema = Some(comparison.capped());
    result
}

fn stop(mut result: RunnerResult, status: Status, summary: &str) -> RunnerResult {
    result.status = status;
    result.summary = String::from(summary);
    result
}

fn finish_invalid(mut result: RunnerResult, reason: &str) -> RunnerResult {
    result.status = Status::InvalidSpec;
    result.summary = String::from(reason);
    result.error = Some(reason.to_owned());
    result
}

fn finish_uncomputed(
    mut result: RunnerResult,
    target: &str,
    sources: &[String],
    errors: Vec<String>,
) -> RunnerResult {
    let reason = errors
        .first()
        .cloned()
        .unwrap_or_else(|| "the schema comparison could not run".to_owned());
    result.checks.push(Check {
        source: None,
        name: "schema diff".to_owned(),
        status: CheckStatus::Failed,
        exit_code: Some(1),
        duration_ms: 0,
        output_tail: Some(errors.join("\n")),
        findings: None,
        reason: Some(reason.clone()),
    });
    result.status = Status::Failed;
    result.summary = format!("the schema comparison did not run: {reason}");
    result.parity_schema = Some(
        Report {
            computed: false,
            reason: Some(reason),
            target: target.to_owned(),
            sources: sources.to_vec(),
            equal: false,
            counts: Counts::default(),
            objects: Vec::new(),
            errors,
            truncated: false,
        }
        .capped(),
    );
    result
}

/// Snapshot one side: fresh cluster, compiled-in migration, catalog introspection.
// reason: one linear setup sequence; every failure returns a reason for `computed: false`.
#[allow(clippy::too_many_lines)]
async fn snapshot_side(
    side: &Side,
    work_dir: &Path,
    index: usize,
    deadline: TokioInstant,
    cancel: &mut Cancellation,
) -> SideSnapshot {
    let scratch = work_dir.join(format!("parity-schema-{index}"));
    if let Err(error) = std::fs::create_dir_all(&scratch) {
        return SideSnapshot::Unavailable(format!(
            "could not create scratch directory {:?}: {error}",
            scratch.display()
        ));
    }
    let cluster = match postgres::start_ephemeral(&scratch).await {
        Ok(cluster) => cluster,
        Err(error) => return SideSnapshot::Unavailable(format!("throwaway Postgres: {error}")),
    };
    let dsn = cluster.url();

    let Some(migration) = detect_migration(side) else {
        return SideSnapshot::Unavailable(format!(
            "source {:?}: no migration step available (no alembic.ini on a Python tree, no \
             migrations with sqlx on a Rust tree, and no schema.sql)",
            side.name
        ));
    };
    if let Err(failure) = run_migration(migration, &dsn, &side.dir, side, deadline, cancel).await {
        return failure;
    }
    if cancel.received().await {
        return SideSnapshot::Stopped(
            Status::Cancelled,
            "the job was cancelled during parity_schema".to_owned(),
        );
    }
    if TokioInstant::now() >= deadline {
        return SideSnapshot::Stopped(
            Status::Timeout,
            "the job deadline was reached during parity_schema".to_owned(),
        );
    }
    match introspect(&dsn).await {
        Ok(snapshot) => SideSnapshot::Ok(snapshot),
        Err(error) => SideSnapshot::Unavailable(format!("catalog introspection failed: {error}")),
    }
}

fn detect_migration(side: &Side) -> Option<Migration> {
    detect_migration_in(&side.dir, side.profile)
}

/// Pure migration-step choice for one materialised tree: the profile's own migration tool first,
/// then `schema.sql` for any profile (the fallback for trees without Alembic/sqlx, including
/// Java and C#).
fn detect_migration_in(dir: &Path, profile: Profile) -> Option<Migration> {
    if profile == Profile::Python
        && (dir.join("alembic.ini").is_file() || dir.join("migrations").join("env.py").is_file())
    {
        return Some(Migration::Alembic);
    }
    if profile == Profile::Rust
        && dir.join("migrations").is_dir()
        && dir.join("Cargo.toml").is_file()
        && cargo_mentions_sqlx(&dir.join("Cargo.toml"))
    {
        return Some(Migration::Sqlx);
    }
    if dir.join("schema.sql").is_file() {
        return Some(Migration::SchemaSql);
    }
    None
}

fn cargo_mentions_sqlx(path: &Path) -> bool {
    const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    if metadata.len() > MAX_MANIFEST_BYTES {
        return false;
    }
    std::fs::read_to_string(path).is_ok_and(|text| text.contains("sqlx"))
}

fn sqlalchemy_dsn(url: &str) -> String {
    if let Some(rest) = url
        .strip_prefix("postgres://")
        .or_else(|| url.strip_prefix("postgresql://"))
    {
        format!("postgresql+psycopg://{rest}")
    } else {
        url.to_owned()
    }
}

#[allow(clippy::too_many_lines)]
async fn run_migration(
    migration: Migration,
    dsn: &str,
    dir: &Path,
    side: &Side,
    deadline: TokioInstant,
    cancel: &mut Cancellation,
) -> Result<(), SideSnapshot> {
    let python_env = crate::runner::mutate::python_env();
    let alias = sqlalchemy_dsn(dsn);
    let mut owned_env: Vec<(String, String)> = Vec::new();
    let (program, args): (String, Vec<String>) = match migration {
        Migration::Alembic => {
            for (key, value) in python_env {
                owned_env.push((key.to_owned(), value.to_owned()));
            }
            owned_env.push(("TEST_DATABASE_URL".to_owned(), dsn.to_owned()));
            owned_env.push(("DATABASE_URL".to_owned(), alias));
            (
                "uv".to_owned(),
                vec![
                    "run".to_owned(),
                    "alembic".to_owned(),
                    "upgrade".to_owned(),
                    "head".to_owned(),
                ],
            )
        }
        Migration::Sqlx => {
            owned_env.push(("TEST_DATABASE_URL".to_owned(), dsn.to_owned()));
            owned_env.push(("DATABASE_URL".to_owned(), dsn.to_owned()));
            (
                "sqlx".to_owned(),
                vec!["migrate".to_owned(), "run".to_owned()],
            )
        }
        Migration::SchemaSql => (
            postgres::binary("psql").to_string_lossy().into_owned(),
            vec![
                "-v".to_owned(),
                "ON_ERROR_STOP=1".to_owned(),
                "-f".to_owned(),
                "schema.sql".to_owned(),
                dsn.to_owned(),
            ],
        ),
    };
    let invocation: Vec<String> = if migration == Migration::SchemaSql {
        // The psql binary is an absolute image path; validate the argv as `psql` so the
        // parity-side psql rule checks its flags, relative .sql path and DSN shape.
        std::iter::once("psql".to_owned())
            .chain(args.clone())
            .collect()
    } else {
        std::iter::once(program.clone())
            .chain(args.clone())
            .collect()
    };
    if let Err(error) = crate::runner::command::validate_side_argv(&invocation) {
        return Err(SideSnapshot::Unavailable(format!(
            "source {:?}: the compiled-in migration argv is not allowlisted: {error}",
            side.name
        )));
    }
    let env_refs: Vec<(&str, &str)> = owned_env
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let target_dir = PathBuf::from(format!("{}.target", dir.display()));
    let outcome = run_child(
        Mode::Bounded {
            stdout_cap: MIGRATION_CAPTURE_BYTES,
            stderr_cap: MIGRATION_CAPTURE_BYTES,
        },
        &program,
        &arg_refs,
        &ChildCtx {
            dir,
            target_dir: &target_dir,
            env: &env_refs,
        },
        deadline,
        cancel,
    )
    .await;
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(error) => {
            return Err(SideSnapshot::Unavailable(format!(
                "source {:?}: the migration program {program:?} could not start: {error}",
                side.name
            )));
        }
    };
    match outcome.stop {
        Stop::TimedOut => Err(SideSnapshot::Stopped(
            Status::Timeout,
            "the job deadline was reached during parity_schema".to_owned(),
        )),
        Stop::Cancelled => Err(SideSnapshot::Stopped(
            Status::Cancelled,
            "the job was cancelled during parity_schema".to_owned(),
        )),
        Stop::Exited(Some(0)) => Ok(()),
        Stop::Exited(code) => Err(SideSnapshot::Unavailable(format!(
            "source {:?}: the migration step failed (exit {code:?}): {}",
            side.name,
            tail(&outcome.stderr, 1024)
        ))),
    }
}

fn tail(text: &str, keep: usize) -> String {
    let mut start = text.len().saturating_sub(keep);
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    text[start..].trim().to_owned()
}

/// Query the user-visible catalogs into a raw snapshot.
// reason: one linear catalog pass over tables, columns, constraints, indexes, enums and sequences.
#[allow(clippy::too_many_lines)]
async fn introspect(dsn: &str) -> Result<SchemaSnapshot, String> {
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(dsn)
        .await
        .map_err(|error| error.to_string())?;
    let outcome = introspect_pool(&pool).await;
    pool.close().await;
    outcome
}

const SYSTEM_SCHEMA_FILTER: &str =
    "n.nspname NOT IN ('pg_catalog','information_schema','pg_toast') AND n.nspname NOT LIKE 'pg_%'";

#[allow(clippy::too_many_lines)]
#[allow(clippy::type_complexity)]
async fn introspect_pool(pool: &sqlx::PgPool) -> Result<SchemaSnapshot, String> {
    let mut snapshot = SchemaSnapshot::default();

    let tables_sql = format!(
        "SELECT n.nspname::text, c.relname::text FROM pg_class c \
         JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE c.relkind IN ('r','p') AND {SYSTEM_SCHEMA_FILTER} \
         ORDER BY n.nspname, c.relname"
    );
    let tables: Vec<(String, String)> = sqlx::query_as(sqlx::AssertSqlSafe(tables_sql.as_str()))
        .fetch_all(pool)
        .await
        .map_err(|error| format!("tables: {error}"))?;
    for (schema, table) in tables {
        snapshot
            .tables
            .entry(format!("{schema}.{table}"))
            .or_default();
    }

    let columns_sql = format!(
        "SELECT n.nspname::text, c.relname::text, a.attname::text, \
                format_type(a.atttypid, a.atttypmod)::text, NOT a.attnotnull, \
                pg_get_expr(d.adbin, d.adrelid)::text, a.attnum::int \
         FROM pg_class c \
         JOIN pg_namespace n ON n.oid = c.relnamespace \
         JOIN pg_attribute a ON a.attrelid = c.oid \
         LEFT JOIN pg_attrdef d ON d.adrelid = c.oid AND d.adnum = a.attnum \
         WHERE c.relkind IN ('r','p') AND a.attnum > 0 AND NOT a.attisdropped \
           AND {SYSTEM_SCHEMA_FILTER} \
         ORDER BY n.nspname, c.relname, a.attnum"
    );
    let columns: Vec<(String, String, String, String, bool, Option<String>, i32)> =
        sqlx::query_as(sqlx::AssertSqlSafe(columns_sql.as_str()))
            .fetch_all(pool)
            .await
            .map_err(|error| format!("columns: {error}"))?;
    for (schema, table, name, data_type, nullable, default, ordinal) in columns {
        snapshot
            .tables
            .entry(format!("{schema}.{table}"))
            .or_default()
            .columns
            .push(ColumnSnapshot {
                name,
                data_type,
                nullable,
                default,
                ordinal,
            });
    }

    let key_constraints_sql = format!(
        "SELECT n.nspname::text, c.relname::text, con.conname::text, con.contype::text, \
                a.attname::text, k.ord::int \
         FROM pg_constraint con \
         JOIN pg_class c ON c.oid = con.conrelid \
         JOIN pg_namespace n ON n.oid = c.relnamespace \
         JOIN LATERAL unnest(con.conkey) WITH ORDINALITY AS k(attnum, ord) ON true \
         JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = k.attnum \
         WHERE con.contype IN ('p','u') AND {SYSTEM_SCHEMA_FILTER} \
         ORDER BY n.nspname, c.relname, con.conname, k.ord"
    );
    let key_constraints: Vec<(String, String, String, String, String, i32)> =
        sqlx::query_as(sqlx::AssertSqlSafe(key_constraints_sql.as_str()))
            .fetch_all(pool)
            .await
            .map_err(|error| format!("key constraints: {error}"))?;
    let mut groups: BTreeMap<(String, String, String, String), Vec<(i32, String)>> =
        BTreeMap::new();
    for (schema, table, conname, contype, column, ord) in key_constraints {
        groups
            .entry((schema, table, conname, contype))
            .or_default()
            .push((ord, column));
    }
    for ((schema, table, _conname, contype), mut entries) in groups {
        entries.sort_by_key(|(ord, _)| *ord);
        let cols: Vec<String> = entries.into_iter().map(|(_, column)| column).collect();
        let Some(table_snapshot) = snapshot.tables.get_mut(&format!("{schema}.{table}")) else {
            continue;
        };
        if contype == "p" {
            table_snapshot.primary_key = cols;
        } else {
            table_snapshot
                .unique_constraints
                .push(UniqueConstraintSnapshot { columns: cols });
        }
    }

    let fk_meta_sql = format!(
        "SELECT con.oid::bigint, n.nspname::text, c.relname::text, con.conname::text, \
                fn.nspname::text, fc.relname::text, con.confupdtype::text, \
                con.confdeltype::text \
         FROM pg_constraint con \
         JOIN pg_class c ON c.oid = con.conrelid \
         JOIN pg_namespace n ON n.oid = c.relnamespace \
         JOIN pg_class fc ON fc.oid = con.confrelid \
         JOIN pg_namespace fn ON fn.oid = fc.relnamespace \
         WHERE con.contype = 'f' AND {SYSTEM_SCHEMA_FILTER} \
         ORDER BY n.nspname, c.relname, con.conname"
    );
    let fk_meta: Vec<(i64, String, String, String, String, String, String, String)> =
        sqlx::query_as(sqlx::AssertSqlSafe(fk_meta_sql.as_str()))
            .fetch_all(pool)
            .await
            .map_err(|error| format!("foreign keys: {error}"))?;
    let fk_columns_sql = format!(
        "SELECT con.oid::bigint, a.attname::text, af.attname::text, k.ord::int \
         FROM pg_constraint con \
         JOIN pg_class c ON c.oid = con.conrelid \
         JOIN pg_namespace n ON n.oid = c.relnamespace \
         JOIN pg_class fc ON fc.oid = con.confrelid \
         JOIN LATERAL unnest(con.conkey, con.confkey) WITH ORDINALITY \
              AS k(attnum, refattnum, ord) ON true \
         JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = k.attnum \
         JOIN pg_attribute af ON af.attrelid = con.confrelid AND af.attnum = k.refattnum \
         WHERE con.contype = 'f' AND {SYSTEM_SCHEMA_FILTER} \
         ORDER BY con.oid, k.ord"
    );
    let fk_columns: Vec<(i64, String, String, i32)> =
        sqlx::query_as(sqlx::AssertSqlSafe(fk_columns_sql.as_str()))
            .fetch_all(pool)
            .await
            .map_err(|error| format!("foreign key columns: {error}"))?;
    let mut fk_columns_by_oid: BTreeMap<i64, Vec<(i32, String, String)>> = BTreeMap::new();
    for (oid, column, ref_column, ord) in fk_columns {
        fk_columns_by_oid
            .entry(oid)
            .or_default()
            .push((ord, column, ref_column));
    }
    for (oid, schema, table, _conname, ref_schema, ref_table, on_update, on_delete) in fk_meta {
        let mut entries = fk_columns_by_oid.remove(&oid).unwrap_or_default();
        entries.sort_by_key(|(ord, _, _)| *ord);
        let mut columns = Vec::with_capacity(entries.len());
        let mut references_columns = Vec::with_capacity(entries.len());
        for (_, column, ref_column) in entries {
            columns.push(column);
            references_columns.push(ref_column);
        }
        if let Some(table_snapshot) = snapshot.tables.get_mut(&format!("{schema}.{table}")) {
            table_snapshot.foreign_keys.push(ForeignKeySnapshot {
                columns,
                references_table: format!("{ref_schema}.{ref_table}"),
                references_columns,
                on_update: action_name(&on_update),
                on_delete: action_name(&on_delete),
            });
        }
    }

    let checks_sql = format!(
        "SELECT n.nspname::text, c.relname::text, pg_get_constraintdef(con.oid, true)::text \
         FROM pg_constraint con \
         JOIN pg_class c ON c.oid = con.conrelid \
         JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE con.contype = 'c' AND {SYSTEM_SCHEMA_FILTER} \
         ORDER BY n.nspname, c.relname, con.conname"
    );
    let checks: Vec<(String, String, String)> =
        sqlx::query_as(sqlx::AssertSqlSafe(checks_sql.as_str()))
            .fetch_all(pool)
            .await
            .map_err(|error| format!("check constraints: {error}"))?;
    for (schema, table, definition) in checks {
        if let Some(table_snapshot) = snapshot.tables.get_mut(&format!("{schema}.{table}")) {
            table_snapshot
                .check_constraints
                .push(CheckConstraintSnapshot { definition });
        }
    }

    let index_meta_sql = format!(
        "SELECT i.indexrelid::bigint, n.nspname::text, c.relname::text, i.indisunique, \
                i.indnullsnotdistinct, am.amname::text, \
                pg_get_expr(i.indpred, i.indrelid)::text \
         FROM pg_index i \
         JOIN pg_class ic ON ic.oid = i.indexrelid \
         JOIN pg_class c ON c.oid = i.indrelid \
         JOIN pg_namespace n ON n.oid = c.relnamespace \
         JOIN pg_am am ON am.oid = ic.relam \
         WHERE {SYSTEM_SCHEMA_FILTER} \
           AND NOT EXISTS (SELECT 1 FROM pg_constraint con \
                           WHERE con.conindid = i.indexrelid \
                             AND con.contype IN ('p','u','x')) \
         ORDER BY n.nspname, c.relname, ic.relname"
    );
    let index_meta: Vec<(i64, String, String, bool, bool, String, Option<String>)> =
        sqlx::query_as(sqlx::AssertSqlSafe(index_meta_sql.as_str()))
            .fetch_all(pool)
            .await
            .map_err(|error| format!("indexes: {error}"))?;
    let index_keys_sql = format!(
        "SELECT i.indexrelid::bigint, \
                CASE WHEN a.attname IS NOT NULL THEN a.attname::text \
                     ELSE pg_get_indexdef(i.indexrelid, k.ord::int, true)::text END, \
                k.ord::int \
         FROM pg_index i \
         JOIN pg_class c ON c.oid = i.indrelid \
         JOIN pg_namespace n ON n.oid = c.relnamespace \
         JOIN LATERAL unnest(i.indkey::smallint[]) WITH ORDINALITY AS k(attnum, ord) ON true \
         LEFT JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum \
         WHERE {SYSTEM_SCHEMA_FILTER} \
           AND NOT EXISTS (SELECT 1 FROM pg_constraint con \
                           WHERE con.conindid = i.indexrelid \
                             AND con.contype IN ('p','u','x')) \
         ORDER BY i.indexrelid, k.ord"
    );
    let index_keys: Vec<(i64, String, i32)> =
        sqlx::query_as(sqlx::AssertSqlSafe(index_keys_sql.as_str()))
            .fetch_all(pool)
            .await
            .map_err(|error| format!("index keys: {error}"))?;
    let mut index_keys_by_oid: BTreeMap<i64, Vec<(i32, String)>> = BTreeMap::new();
    for (oid, key, ord) in index_keys {
        index_keys_by_oid.entry(oid).or_default().push((ord, key));
    }
    for (oid, schema, table, unique, nulls_not_distinct, method, predicate) in index_meta {
        let mut keys = index_keys_by_oid.remove(&oid).unwrap_or_default();
        keys.sort_by_key(|(ord, _)| *ord);
        let keys: Vec<String> = keys.into_iter().map(|(_, key)| key).collect();
        if let Some(table_snapshot) = snapshot.tables.get_mut(&format!("{schema}.{table}")) {
            table_snapshot.indexes.push(IndexSnapshot {
                unique,
                method,
                predicate,
                keys,
                nulls_not_distinct,
            });
        }
    }

    let enums_sql = format!(
        "SELECT n.nspname::text, t.typname::text, e.enumlabel::text \
         FROM pg_type t \
         JOIN pg_namespace n ON n.oid = t.typnamespace \
         JOIN pg_enum e ON e.enumtypid = t.oid \
         WHERE {SYSTEM_SCHEMA_FILTER} \
         ORDER BY n.nspname, t.typname, e.enumsortorder"
    );
    let enums: Vec<(String, String, String)> =
        sqlx::query_as(sqlx::AssertSqlSafe(enums_sql.as_str()))
            .fetch_all(pool)
            .await
            .map_err(|error| format!("enums: {error}"))?;
    for (schema, name, label) in enums {
        snapshot
            .enums
            .entry(format!("{schema}.{name}"))
            .or_default()
            .labels
            .push(label);
    }

    let sequences_sql = format!(
        "SELECT n.nspname::text, c.relname::text, format_type(s.seqtypid, NULL::integer)::text, \
                s.seqstart::bigint, s.seqincrement::bigint \
         FROM pg_class c \
         JOIN pg_namespace n ON n.oid = c.relnamespace \
         JOIN pg_sequence s ON s.seqrelid = c.oid \
         WHERE c.relkind = 'S' AND {SYSTEM_SCHEMA_FILTER} \
         ORDER BY n.nspname, c.relname"
    );
    let sequences: Vec<(String, String, String, i64, i64)> =
        sqlx::query_as(sqlx::AssertSqlSafe(sequences_sql.as_str()))
            .fetch_all(pool)
            .await
            .map_err(|error| format!("sequences: {error}"))?;
    for (schema, name, data_type, start, increment) in sequences {
        snapshot.sequences.insert(
            format!("{schema}.{name}"),
            SequenceSnapshot {
                data_type,
                start,
                increment,
            },
        );
    }

    for table in snapshot.tables.values_mut() {
        table
            .unique_constraints
            .sort_by(|left, right| left.columns.cmp(&right.columns));
        table
            .check_constraints
            .sort_by(|left, right| left.definition.cmp(&right.definition));
        table.foreign_keys.sort_by(|left, right| {
            (
                &left.columns,
                &left.references_table,
                &left.references_columns,
                &left.on_update,
                &left.on_delete,
            )
                .cmp(&(
                    &right.columns,
                    &right.references_table,
                    &right.references_columns,
                    &right.on_update,
                    &right.on_delete,
                ))
        });
        table.indexes.sort_by(|left, right| {
            (
                left.unique,
                &left.method,
                &left.predicate,
                &left.keys,
                left.nulls_not_distinct,
            )
                .cmp(&(
                    right.unique,
                    &right.method,
                    &right.predicate,
                    &right.keys,
                    right.nulls_not_distinct,
                ))
        });
    }

    Ok(snapshot)
}

fn action_name(code: &str) -> String {
    match code {
        "a" => "NO ACTION".to_owned(),
        "r" => "RESTRICT".to_owned(),
        "c" => "CASCADE".to_owned(),
        "n" => "SET NULL".to_owned(),
        "d" => "SET DEFAULT".to_owned(),
        other => other.to_owned(),
    }
}

fn normalize_schema(schema: &str, mapping: Option<&ParitySchemaMapping>) -> String {
    match mapping.and_then(|mapping| mapping.schema.as_deref()) {
        Some(from) if from == schema => "public".to_owned(),
        _ => schema.to_owned(),
    }
}

fn normalize_table_name(
    schema: &str,
    name: &str,
    mapping: Option<&ParitySchemaMapping>,
) -> (String, String) {
    let out_schema = normalize_schema(schema, mapping);
    let out_name = match mapping.and_then(|mapping| mapping.table_prefix.as_deref()) {
        Some(prefix) if !prefix.is_empty() => name.strip_prefix(prefix).unwrap_or(name).to_owned(),
        _ => name.to_owned(),
    };
    (out_schema, out_name)
}

fn normalize_text(text: &str, mapping: Option<&ParitySchemaMapping>) -> String {
    let mut out = text.to_owned();
    if let Some(mapping) = mapping {
        if let Some(from) = mapping.schema.as_deref()
            && !from.is_empty()
            && from != "public"
        {
            out = out.replace(&format!("{from}."), "public.");
        }
        if let Some(prefix) = mapping.table_prefix.as_deref()
            && !prefix.is_empty()
        {
            out = out.replace(prefix, "");
        }
    }
    out
}

fn matches_ignore(
    kind: &str,
    raw_schema: &str,
    raw_name: &str,
    schema: &str,
    name: &str,
    ignore: &[String],
) -> bool {
    if ignore.is_empty() {
        return false;
    }
    let raw_qualified = format!("{raw_schema}.{raw_name}");
    let qualified = format!("{schema}.{name}");
    ignore.iter().any(|entry| {
        let (entry_kind, pattern) = match entry.split_once(':') {
            Some((prefix, rest)) if matches!(prefix, "table" | "enum" | "sequence") => {
                (Some(prefix), rest)
            }
            _ => (None, entry.as_str()),
        };
        if let Some(entry_kind) = entry_kind
            && entry_kind != kind
        {
            return false;
        }
        pattern == qualified || pattern == raw_qualified || pattern == name || pattern == raw_name
    })
}

fn normalize_snapshot(
    raw: SchemaSnapshot,
    mapping: Option<&ParitySchemaMapping>,
    ignore: &[String],
) -> SchemaSnapshot {
    let mut snapshot = SchemaSnapshot::default();
    for (key, table) in raw.tables {
        let Some((raw_schema, raw_name)) = key.split_once('.') else {
            continue;
        };
        let (schema, name) = normalize_table_name(raw_schema, raw_name, mapping);
        if matches_ignore("table", raw_schema, raw_name, &schema, &name, ignore) {
            continue;
        }
        let mut normalized_table = TableSnapshot {
            columns: table
                .columns
                .into_iter()
                .map(|column| ColumnSnapshot {
                    default: column.default.map(|value| normalize_text(&value, mapping)),
                    ..column
                })
                .collect(),
            primary_key: table.primary_key,
            foreign_keys: table
                .foreign_keys
                .into_iter()
                .map(|mut foreign_key| {
                    if let Some((ref_schema, ref_name)) =
                        foreign_key.references_table.split_once('.')
                    {
                        let (out_schema, out_name) =
                            normalize_table_name(ref_schema, ref_name, mapping);
                        foreign_key.references_table = format!("{out_schema}.{out_name}");
                    }
                    foreign_key
                })
                .collect(),
            unique_constraints: table.unique_constraints,
            check_constraints: table
                .check_constraints
                .into_iter()
                .map(|check| CheckConstraintSnapshot {
                    definition: normalize_text(&check.definition, mapping),
                })
                .collect(),
            indexes: table
                .indexes
                .into_iter()
                .map(|index| IndexSnapshot {
                    predicate: index.predicate.map(|value| normalize_text(&value, mapping)),
                    keys: index
                        .keys
                        .into_iter()
                        .map(|key| normalize_text(&key, mapping))
                        .collect(),
                    ..index
                })
                .collect(),
        };
        normalized_table
            .unique_constraints
            .sort_by(|left, right| left.columns.cmp(&right.columns));
        normalized_table
            .check_constraints
            .sort_by(|left, right| left.definition.cmp(&right.definition));
        snapshot
            .tables
            .insert(format!("{schema}.{name}"), normalized_table);
    }
    for (key, enum_type) in raw.enums {
        let Some((raw_schema, raw_name)) = key.split_once('.') else {
            continue;
        };
        let schema = normalize_schema(raw_schema, mapping);
        if matches_ignore("enum", raw_schema, raw_name, &schema, raw_name, ignore) {
            continue;
        }
        snapshot
            .enums
            .insert(format!("{schema}.{raw_name}"), enum_type);
    }
    for (key, sequence) in raw.sequences {
        let Some((raw_schema, raw_name)) = key.split_once('.') else {
            continue;
        };
        let (schema, name) = normalize_table_name(raw_schema, raw_name, mapping);
        if matches_ignore("sequence", raw_schema, raw_name, &schema, &name, ignore) {
            continue;
        }
        snapshot
            .sequences
            .insert(format!("{schema}.{name}"), sequence);
    }
    snapshot
}

impl Report {
    fn summary(&self) -> String {
        let counts = self.counts;
        if self.equal {
            format!("schema equal: {} objects compared", counts.objects)
        } else {
            format!(
                "schema differs: {} of {} objects differ, {} missing, {} target-only",
                counts.differ, counts.objects, counts.missing, counts.extra
            )
        }
    }

    fn summary_lines(&self) -> String {
        let mut lines = Vec::new();
        for object in &self.objects {
            match object.status {
                ObjectStatus::Equal => continue,
                ObjectStatus::Missing => {
                    lines.push(format!(
                        "{} {}: missing in target",
                        object.kind, object.name
                    ));
                }
                ObjectStatus::Extra => {
                    lines.push(format!(
                        "{} {}: declared only by the target",
                        object.kind, object.name
                    ));
                }
                ObjectStatus::Differ => {
                    for difference in &object.differences {
                        lines.push(format!(
                            "{} {} [{}] {}: expected {}, got {}",
                            object.kind,
                            object.name,
                            difference.source,
                            difference.pointer,
                            quote(difference.expected.as_ref()),
                            quote(difference.actual.as_ref()),
                        ));
                        if lines.len() >= 20 {
                            break;
                        }
                    }
                }
            }
            if lines.len() >= 20 {
                break;
            }
        }
        if lines.is_empty() {
            "no differences".to_owned()
        } else {
            lines.join("\n")
        }
    }
}

fn quote(value: Option<&Value>) -> String {
    match value {
        Some(value) => {
            let text = value.to_string();
            if text.len() <= 120 {
                text
            } else {
                let mut cut = 120;
                while !text.is_char_boundary(cut) {
                    cut -= 1;
                }
                format!("{}…", &text[..cut])
            }
        }
        None => "<absent>".to_owned(),
    }
}

/// Compare the target snapshot against the union of origin snapshots. Pure.
#[must_use]
pub fn compare_snapshots(
    target_name: &str,
    target: &SchemaSnapshot,
    origins: &[(String, SchemaSnapshot)],
) -> Report {
    let mut counts = Counts::default();
    let mut objects: Vec<ObjectReport> = Vec::new();
    let mut failed = false;
    let mut truncated = false;

    let table_origins: Vec<(&str, &BTreeMap<String, TableSnapshot>)> = origins
        .iter()
        .map(|(name, snapshot)| (name.as_str(), &snapshot.tables))
        .collect();
    let enum_origins: Vec<(&str, &BTreeMap<String, EnumSnapshot>)> = origins
        .iter()
        .map(|(name, snapshot)| (name.as_str(), &snapshot.enums))
        .collect();
    let sequence_origins: Vec<(&str, &BTreeMap<String, SequenceSnapshot>)> = origins
        .iter()
        .map(|(name, snapshot)| (name.as_str(), &snapshot.sequences))
        .collect();
    compare_kind(
        "table",
        &target.tables,
        &table_origins,
        &mut counts,
        &mut objects,
        &mut failed,
        &mut truncated,
    );
    compare_kind(
        "enum",
        &target.enums,
        &enum_origins,
        &mut counts,
        &mut objects,
        &mut failed,
        &mut truncated,
    );
    compare_kind(
        "sequence",
        &target.sequences,
        &sequence_origins,
        &mut counts,
        &mut objects,
        &mut failed,
        &mut truncated,
    );

    let equal = !failed && counts.differ == 0 && counts.missing == 0 && counts.extra == 0;
    Report {
        computed: true,
        reason: None,
        target: target_name.to_owned(),
        sources: std::iter::once(target_name.to_owned())
            .chain(origins.iter().map(|(name, _)| name.clone()))
            .collect(),
        equal,
        counts,
        objects,
        errors: Vec::new(),
        truncated,
    }
}

#[allow(clippy::too_many_lines)]
fn compare_kind<T>(
    kind: &str,
    target: &BTreeMap<String, T>,
    origins: &[(&str, &BTreeMap<String, T>)],
    counts: &mut Counts,
    objects: &mut Vec<ObjectReport>,
    failed: &mut bool,
    truncated: &mut bool,
) where
    T: Serialize,
{
    let keys: BTreeSet<String> = origins
        .iter()
        .flat_map(|(_, map)| map.keys().cloned())
        .collect();
    for key in &keys {
        counts.objects += 1;
        let against: Vec<(&str, &T)> = origins
            .iter()
            .filter_map(|(name, map)| map.get(key).map(|value| (*name, value)))
            .collect();
        let Some(target_value) = target.get(key) else {
            counts.missing += 1;
            *failed = true;
            push_object(
                objects,
                truncated,
                ObjectReport {
                    kind: kind.to_owned(),
                    name: key.clone(),
                    status: ObjectStatus::Missing,
                    against: against.iter().map(|(name, _)| (*name).to_owned()).collect(),
                    differences: Vec::new(),
                },
            );
            continue;
        };
        let Ok(target_json) = serde_json::to_value(target_value) else {
            counts.differ += 1;
            *failed = true;
            push_object(
                objects,
                truncated,
                ObjectReport {
                    kind: kind.to_owned(),
                    name: key.clone(),
                    status: ObjectStatus::Differ,
                    against: against.iter().map(|(name, _)| (*name).to_owned()).collect(),
                    differences: Vec::new(),
                },
            );
            continue;
        };
        let mut differences = Vec::new();
        for &(origin_name, origin_value) in &against {
            if differences.len() >= MAX_DIFFERENCES_PER_OBJECT {
                break;
            }
            let Ok(origin_json) = serde_json::to_value(origin_value) else {
                continue;
            };
            diff_values(
                &origin_json,
                &target_json,
                "",
                origin_name,
                &mut differences,
                MAX_DIFFERENCES_PER_OBJECT,
            );
        }
        if differences.len() >= MAX_DIFFERENCES_PER_OBJECT {
            *truncated = true;
        }
        let status = if differences.is_empty() {
            counts.equal += 1;
            ObjectStatus::Equal
        } else {
            counts.differ += 1;
            *failed = true;
            ObjectStatus::Differ
        };
        push_object(
            objects,
            truncated,
            ObjectReport {
                kind: kind.to_owned(),
                name: key.clone(),
                status,
                against: against.iter().map(|(name, _)| (*name).to_owned()).collect(),
                differences,
            },
        );
    }
    let extras: Vec<&String> = target.keys().filter(|key| !keys.contains(*key)).collect();
    for key in extras {
        counts.objects += 1;
        counts.extra += 1;
        *failed = true;
        push_object(
            objects,
            truncated,
            ObjectReport {
                kind: kind.to_owned(),
                name: key.clone(),
                status: ObjectStatus::Extra,
                against: Vec::new(),
                differences: Vec::new(),
            },
        );
    }
}

fn push_object(objects: &mut Vec<ObjectReport>, truncated: &mut bool, report: ObjectReport) {
    if objects.len() >= MAX_OBJECTS {
        *truncated = true;
        return;
    }
    objects.push(report);
}

#[allow(clippy::too_many_lines)]
fn diff_values(
    expected: &Value,
    actual: &Value,
    pointer: &str,
    source: &str,
    out: &mut Vec<Difference>,
    limit: usize,
) {
    if out.len() >= limit {
        return;
    }
    match (expected, actual) {
        (Value::Object(expected), Value::Object(actual)) => {
            let keys: BTreeSet<&String> = expected.keys().chain(actual.keys()).collect();
            for key in keys {
                let child = format!("{pointer}/{}", escape(key));
                match (expected.get(key), actual.get(key)) {
                    (Some(expected), Some(actual)) => {
                        diff_values(expected, actual, &child, source, out, limit);
                    }
                    (Some(expected), None) => out.push(Difference {
                        source: source.to_owned(),
                        pointer: child,
                        expected: Some(bounded(expected)),
                        actual: None,
                    }),
                    (None, Some(actual)) => out.push(Difference {
                        source: source.to_owned(),
                        pointer: child,
                        expected: None,
                        actual: Some(bounded(actual)),
                    }),
                    (None, None) => {}
                }
            }
        }
        (Value::Array(expected), Value::Array(actual)) if expected.len() != actual.len() => {
            out.push(Difference {
                source: source.to_owned(),
                pointer: pointer.to_owned(),
                expected: Some(bounded(&Value::Array(expected.clone()))),
                actual: Some(bounded(&Value::Array(actual.clone()))),
            });
        }
        (Value::Array(expected), Value::Array(actual)) => {
            for (index, (expected, actual)) in expected.iter().zip(actual).enumerate() {
                diff_values(
                    expected,
                    actual,
                    &format!("{pointer}/{index}"),
                    source,
                    out,
                    limit,
                );
            }
        }
        _ => {
            if expected != actual {
                out.push(Difference {
                    source: source.to_owned(),
                    pointer: pointer.to_owned(),
                    expected: Some(bounded(expected)),
                    actual: Some(bounded(actual)),
                });
            }
        }
    }
}

fn escape(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

fn bounded(value: &Value) -> Value {
    let text = value.to_string();
    if text.len() <= MAX_VALUE_TEXT {
        return value.clone();
    }
    let mut cut = MAX_VALUE_TEXT;
    while !text.is_char_boundary(cut) {
        cut -= 1;
    }
    Value::String(format!("{}…", &text[..cut]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn column(name: &str, data_type: &str, nullable: bool) -> ColumnSnapshot {
        ColumnSnapshot {
            name: name.to_owned(),
            data_type: data_type.to_owned(),
            nullable,
            default: None,
            ordinal: 1,
        }
    }

    fn table(columns: Vec<ColumnSnapshot>) -> TableSnapshot {
        TableSnapshot {
            columns,
            ..TableSnapshot::default()
        }
    }

    fn snapshot() -> SchemaSnapshot {
        let mut tables = BTreeMap::new();
        tables.insert(
            "public.users".to_owned(),
            table(vec![
                column("id", "integer", false),
                column("email", "text", false),
            ]),
        );
        let mut enums = BTreeMap::new();
        enums.insert(
            "public.role".to_owned(),
            EnumSnapshot {
                labels: vec!["admin".to_owned(), "member".to_owned()],
            },
        );
        let mut sequences = BTreeMap::new();
        sequences.insert(
            "public.users_id_seq".to_owned(),
            SequenceSnapshot {
                data_type: "integer".to_owned(),
                start: 1,
                increment: 1,
            },
        );
        SchemaSnapshot {
            tables,
            enums,
            sequences,
        }
    }

    #[test]
    fn identical_snapshots_are_equal() {
        let report = compare_snapshots("target", &snapshot(), &[("origin".to_owned(), snapshot())]);
        assert!(report.equal, "{report:?}");
        assert!(report.computed);
        assert_eq!(report.counts.objects, 3);
        assert_eq!(report.counts.equal, 3);
    }

    #[test]
    fn a_column_type_difference_is_reported_at_its_pointer() {
        let origin = snapshot();
        let mut target = snapshot();
        target
            .tables
            .get_mut("public.users")
            .expect("users")
            .columns[1]
            .data_type = "varchar(255)".to_owned();
        let report = compare_snapshots("target", &target, &[("origin".to_owned(), origin)]);
        assert!(!report.equal);
        assert_eq!(report.counts.differ, 1);
        let object = report
            .objects
            .iter()
            .find(|object| object.name == "public.users")
            .expect("users object");
        assert_eq!(object.status, ObjectStatus::Differ);
        let difference = &object.differences[0];
        assert_eq!(difference.pointer, "/columns/1/data_type");
        assert_eq!(difference.expected, Some(serde_json::json!("text")));
        assert_eq!(difference.actual, Some(serde_json::json!("varchar(255)")));
    }

    #[test]
    fn missing_and_extra_objects_fail_the_comparison() {
        let origin = snapshot();
        let mut target = snapshot();
        target.tables.remove("public.users");
        target.tables.insert(
            "public.notes".to_owned(),
            table(vec![column("id", "integer", false)]),
        );
        let report = compare_snapshots("target", &target, &[("origin".to_owned(), origin)]);
        assert!(!report.equal);
        assert_eq!(report.counts.missing, 1);
        assert_eq!(report.counts.extra, 1);
        assert!(
            report
                .objects
                .iter()
                .any(|object| object.status == ObjectStatus::Missing)
        );
        assert!(
            report
                .objects
                .iter()
                .any(|object| object.status == ObjectStatus::Extra)
        );
    }

    #[test]
    fn mapping_normalizes_schema_and_table_prefix() {
        let mut raw = SchemaSnapshot::default();
        raw.tables.insert(
            "app.legacy_users".to_owned(),
            TableSnapshot {
                columns: vec![column("id", "integer", false)],
                foreign_keys: vec![ForeignKeySnapshot {
                    columns: vec!["account_id".to_owned()],
                    references_table: "app.legacy_accounts".to_owned(),
                    references_columns: vec!["id".to_owned()],
                    on_update: "NO ACTION".to_owned(),
                    on_delete: "NO ACTION".to_owned(),
                }],
                ..TableSnapshot::default()
            },
        );
        raw.sequences.insert(
            "app.legacy_users_id_seq".to_owned(),
            SequenceSnapshot {
                data_type: "integer".to_owned(),
                start: 1,
                increment: 1,
            },
        );
        let mapping = ParitySchemaMapping {
            schema: Some("app".to_owned()),
            table_prefix: Some("legacy_".to_owned()),
        };
        let normalized = normalize_snapshot(raw, Some(&mapping), &[]);
        assert!(normalized.tables.contains_key("public.users"));
        assert_eq!(
            normalized.tables["public.users"].foreign_keys[0].references_table,
            "public.accounts"
        );
        assert!(normalized.sequences.contains_key("public.users_id_seq"));
    }

    #[test]
    fn an_ignored_object_is_dropped_from_its_source() {
        let mut raw = schema_snapshot_with_migration_table();
        let normalized = normalize_snapshot(raw.clone(), None, &["alembic_version".to_owned()]);
        assert!(!normalized.tables.contains_key("public.alembic_version"));
        assert!(normalized.tables.contains_key("public.users"));
        raw.tables.remove("public.alembic_version");
        assert_eq!(normalized, raw);
    }

    fn schema_snapshot_with_migration_table() -> SchemaSnapshot {
        let mut snap = snapshot();
        snap.tables.insert(
            "public.alembic_version".to_owned(),
            table(vec![column("version_num", "text", false)]),
        );
        snap
    }

    #[test]
    fn a_report_over_the_cap_is_truncated_but_counts_survive() {
        let mut report = Report {
            computed: true,
            reason: None,
            target: "target".to_owned(),
            sources: vec!["target".to_owned(), "origin".to_owned()],
            equal: false,
            counts: Counts {
                objects: 200,
                equal: 0,
                differ: 200,
                missing: 0,
                extra: 0,
            },
            objects: Vec::new(),
            errors: Vec::new(),
            truncated: false,
        };
        for index in 0..MAX_OBJECTS + 20 {
            report.objects.push(ObjectReport {
                kind: "table".to_owned(),
                name: format!("public.t{index}"),
                status: ObjectStatus::Differ,
                against: vec!["origin".to_owned()],
                differences: (0..10)
                    .map(|inner| Difference {
                        source: "origin".to_owned(),
                        pointer: format!("/columns/{inner}"),
                        expected: Some(Value::String("e".repeat(MAX_VALUE_TEXT))),
                        actual: Some(Value::String("a".repeat(MAX_VALUE_TEXT))),
                    })
                    .collect(),
            });
        }
        let report = report.capped();
        assert!(report.truncated);
        assert!(serialised_len(&report) <= MAX_REPORT_BYTES);
        assert_eq!(report.counts.objects, 200);
        assert_eq!(report.counts.differ, 200);
    }

    #[test]
    fn an_unavailable_side_reports_computed_false_and_never_equal() {
        let result = RunnerResult::new(Status::Succeeded, "");
        let finished = finish_uncomputed(
            result,
            "target",
            &["target".to_owned(), "origin".to_owned()],
            vec!["no migration step".to_owned()],
        );
        assert_eq!(finished.status, Status::Failed);
        let report = finished.parity_schema.expect("report");
        assert!(!report.computed);
        assert!(!report.equal);
        assert_eq!(report.reason.as_deref(), Some("no migration step"));
    }

    #[test]
    fn migration_detection_prefers_profile_manifests_then_schema_sql() {
        fn temp_dir(name: &str) -> PathBuf {
            let pid = std::process::id();
            let dir = std::env::temp_dir().join(format!("coding-parity-schema-{pid}-{name}"));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("temp dir");
            dir
        }
        let py_alembic = temp_dir("py-alembic");
        std::fs::write(py_alembic.join("alembic.ini"), "[alembic]\n").expect("write");
        assert_eq!(
            detect_migration_in(&py_alembic, Profile::Python),
            Some(Migration::Alembic)
        );
        assert_eq!(detect_migration_in(&py_alembic, Profile::Rust), None);

        let py_env = temp_dir("py-env");
        std::fs::create_dir_all(py_env.join("migrations")).expect("migrations");
        std::fs::write(py_env.join("migrations/env.py"), "").expect("write");
        assert_eq!(
            detect_migration_in(&py_env, Profile::Python),
            Some(Migration::Alembic)
        );

        let rust_sqlx = temp_dir("rust-sqlx");
        std::fs::create_dir_all(rust_sqlx.join("migrations")).expect("migrations");
        std::fs::write(
            rust_sqlx.join("Cargo.toml"),
            "[package]\nname = \"x\"\n[dependencies]\nsqlx = \"0.8\"\n",
        )
        .expect("write");
        assert_eq!(
            detect_migration_in(&rust_sqlx, Profile::Rust),
            Some(Migration::Sqlx)
        );
        assert_eq!(detect_migration_in(&rust_sqlx, Profile::Python), None);

        let rust_plain = temp_dir("rust-plain");
        std::fs::create_dir_all(rust_plain.join("migrations")).expect("migrations");
        std::fs::write(rust_plain.join("Cargo.toml"), "[package]\nname = \"x\"\n").expect("write");
        assert_eq!(detect_migration_in(&rust_plain, Profile::Rust), None);

        let schema = temp_dir("schema-sql");
        std::fs::write(schema.join("schema.sql"), "SELECT 1;\n").expect("write");
        for profile in [
            Profile::Rust,
            Profile::Python,
            Profile::Java,
            Profile::CSharp,
        ] {
            assert_eq!(
                detect_migration_in(&schema, profile),
                Some(Migration::SchemaSql),
                "{profile:?} falls back to schema.sql"
            );
        }

        let empty = temp_dir("empty");
        assert_eq!(detect_migration_in(&empty, Profile::Python), None);
        for dir in [py_alembic, py_env, rust_sqlx, rust_plain, schema, empty] {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn action_codes_are_named() {
        assert_eq!(action_name("c"), "CASCADE");
        assert_eq!(action_name("n"), "SET NULL");
        assert_eq!(action_name("a"), "NO ACTION");
    }
}
