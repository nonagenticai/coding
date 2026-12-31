//! Deterministic `data_architecture` analysis family (`coding.data_architecture/1`).
//!
//! Reports static schema and migration rules (missing primary key, foreign key without index,
//! naming, nullability, orphan tables, migration numbering gaps), destructive-migration
//! detection with the `-- coding: allow-destructive` marker, migration immutability against a
//! caller-supplied `applied` checksum manifest or `changed.base_revision`, and schema-versus-
//! migration drift by replaying SQL migrations against the Pod's throwaway PostgreSQL 19.
//! Rules without an input and a replay that did not run are `not_computed` with a reason, never
//! clean.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::LazyLock;
use std::time::Duration;

use regex::Regex;

use crate::domain::{AnalyzeScope, ChangedSpec, DataArchitectureOptions};
use crate::intelligence::analysis_ext;
use crate::intelligence::graph;
use crate::runner::analysis::{
    MAX_ANALYSIS_WALK_FILES, MAX_ANALYZE_FILE_BYTES, ScopeFilter, collect_source_files,
};
use crate::runner::clean_code::{canonical_family_findings, findings_artifact, severity_histogram};
use crate::runner::postgres;
use crate::runner::result::{
    DATA_ARCHITECTURE_CONTRACT, DATA_ARCHITECTURE_ENGINE_NAME, DATA_ARCHITECTURE_ENGINE_VERSION,
    DataArchitectureEngine, DataArchitectureMetrics, DataArchitectureReport, FamilyCheck,
    FamilyCheckStatus, FamilyCoverage, FamilyCoveragePartition, FamilyFinding, ReportArtifact,
};
use crate::workspace::{Tree, sha256_hex};

/// Maximum eligible files the data-architecture family reads from one tree.
pub const MAX_DATA_ARCHITECTURE_FILES: usize = 5_000;
/// Maximum findings returned in one data-architecture report.
pub const MAX_DATA_ARCHITECTURE_FINDINGS: usize = 100;
/// Maximum source bytes the family reads from one tree.
const MAX_DATA_ARCHITECTURE_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum evidence characters kept on one finding.
const MAX_EVIDENCE_CHARS: usize = 160;
/// Timeout for one replay or query invocation against the throwaway cluster.
const REPLAY_STEP_TIMEOUT: Duration = Duration::from_secs(30);
/// The destructive-statement allow marker.
pub const ALLOW_DESTRUCTIVE_MARKER: &str = "-- coding: allow-destructive";

static CREATE_TABLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)create\s+table\s+(?:if\s+not\s+exists\s+)?([A-Za-z_][A-Za-z0-9_.]*)")
        .expect("create table")
});
static REF_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)references\s+([A-Za-z_][A-Za-z0-9_.]*)").expect("references")
});
static FK_TABLE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)foreign\s+key\s*\(([^)]*)\)").expect("foreign key"));
static INDEX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)create\s+(?:unique\s+)?index\s+(?:concurrently\s+)?(?:if\s+not\s+exists\s+)?[A-Za-z0-9_."']*\s*on\s+([A-Za-z_][A-Za-z0-9_.]*)\s*\(([^)]*)\)"#,
    )
    .expect("create index")
});
static ALTER_TABLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?([A-Za-z_][A-Za-z0-9_.]*)")
        .expect("alter table")
});
static ADD_COLUMN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\badd\s+(?:column\s+)?(?:if\s+not\s+exists\s+)?([A-Za-z_][A-Za-z0-9_]*)")
        .expect("add column")
});
static ADD_PK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\badd\s+(?:constraint\s+\w+\s+)?primary\s+key\s*\(").expect("add pk")
});
static DESTRUCTIVE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\bdrop\s+(?:table|column|constraint|index|schema|type|view)\b|\balter\s+table\b[^;]*\bdrop\b|\btruncate\b",
    )
    .expect("destructive")
});
static NUMBER_PREFIX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\d+)").expect("number prefix"));
static SNAKE_CASE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z][a-z0-9_]*$").expect("snake case"));

#[derive(Debug, Clone)]
struct ColumnDef {
    name: String,
    type_hint: String,
    line: u32,
    not_null: bool,
    is_pk: bool,
    is_unique: bool,
    references: Option<String>,
}

/// One column declared by a model SQL DDL file, with its real source location.
#[derive(Debug, Clone)]
struct DeclaredColumn {
    name: String,
    type_hint: String,
    path: String,
    line: u32,
}

#[derive(Debug, Clone)]
struct TableDef {
    name: String,
    path: String,
    line: u32,
    columns: Vec<ColumnDef>,
    has_pk: bool,
}

#[derive(Debug, Clone)]
struct FkDef {
    table: String,
    column: String,
    path: String,
    line: u32,
}

#[derive(Debug, Clone)]
struct IndexDef {
    table: String,
    first_column: String,
}

fn source_lang_ext(path: &str) -> bool {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let extension = name
        .rsplit_once('.')
        .map_or("", |(_, ext)| ext)
        .to_ascii_lowercase();
    matches!(
        extension.as_str(),
        "rs" | "py"
            | "js"
            | "jsx"
            | "mjs"
            | "cjs"
            | "ts"
            | "mts"
            | "cts"
            | "tsx"
            | "go"
            | "c"
            | "h"
            | "cc"
            | "cpp"
            | "cxx"
            | "hpp"
            | "hh"
            | "hxx"
            | "java"
            | "cs"
    )
}

fn is_sql(path: &str) -> bool {
    path.rsplit(['/', '\\'])
        .next()
        .and_then(|name| name.rsplit_once('.'))
        .is_some_and(|(_, extension)| extension.eq_ignore_ascii_case("sql"))
}

fn is_migration_path(path: &str) -> bool {
    if !is_sql(path) {
        return false;
    }
    let segments: Vec<&str> = path.split('/').collect();
    let has_migration_dir = segments
        .iter()
        .take(segments.len().saturating_sub(1))
        .any(|segment| matches!(*segment, "migrations" | "migration" | "migrate"));
    let name = segments.last().copied().unwrap_or(path);
    let numbered = name.chars().next().is_some_and(|ch| ch.is_ascii_digit());
    has_migration_dir || numbered
}

fn normalize_table(name: &str) -> String {
    let last = name.rsplit('.').next().unwrap_or(name);
    last.trim_matches(|ch| ch == '"' || ch == '`' || ch == '[' || ch == ']')
        .to_owned()
}

fn clamp_evidence(text: &str) -> String {
    text.chars().take(MAX_EVIDENCE_CHARS).collect()
}

#[allow(clippy::too_many_arguments)] // reason: one constructor for the shared finding record.
fn finding(
    rule: &str,
    severity: &str,
    message: String,
    path: &str,
    start_line: u32,
    end_line: u32,
    evidence: Option<String>,
    hint: String,
) -> FamilyFinding {
    FamilyFinding {
        rule: rule.to_owned(),
        severity: severity.to_owned(),
        message,
        path: path.to_owned(),
        start_line,
        end_line,
        evidence: evidence.map(|text| clamp_evidence(&text)),
        heuristic: false,
        hint,
    }
}

fn line_of_offset(text: &str, offset: usize) -> u32 {
    let end = offset.min(text.len());
    u32::try_from(text[..end].bytes().filter(|byte| *byte == b'\n').count() + 1).unwrap_or(u32::MAX)
}

fn find_matching_paren(text: &str, open: usize) -> Option<usize> {
    let mut depth = 0i32;
    for (offset, ch) in text[open..].char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(open + offset);
                }
            }
            _ => {}
        }
    }
    None
}

fn split_top_level(text: &str, start: usize, end: usize) -> Vec<(usize, &str)> {
    let mut parts = Vec::new();
    let mut part_start = start;
    let mut depth = 0i32;
    for (offset, ch) in text[start..end].char_indices() {
        let absolute = start + offset;
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                parts.push((part_start, &text[part_start..absolute]));
                part_start = absolute + 1;
            }
            _ => {}
        }
    }
    parts.push((part_start, &text[part_start..end]));
    parts
}

fn leading_ws_len(text: &str) -> usize {
    text.len() - text.trim_start().len()
}

/// Keywords that end a column's declared type inside a `CREATE TABLE` / `ADD COLUMN` entry.
const TYPE_STOP_WORDS: &[&str] = &[
    "not",
    "null",
    "default",
    "primary",
    "unique",
    "references",
    "check",
    "constraint",
    "generated",
    "collate",
    "autoincrement",
    "auto_increment",
];

/// The SQL type declared in the remainder of a column entry, e.g. `TEXT`, `SERIAL`,
/// `VARCHAR(255)`, `DOUBLE PRECISION`, `TIMESTAMP WITH TIME ZONE`; stops at a constraint word.
fn column_type_hint(text: &str) -> String {
    let mut words: Vec<&str> = Vec::new();
    for word in text.split_whitespace() {
        let cleaned = word.trim_end_matches([',', ';']);
        let lower = cleaned.to_ascii_lowercase();
        if cleaned.is_empty()
            || TYPE_STOP_WORDS.iter().any(|stop| *stop == lower)
            || cleaned.starts_with('(')
        {
            break;
        }
        words.push(cleaned);
        if words.len() >= 4 {
            break;
        }
    }
    words.join(" ").to_ascii_uppercase()
}

/// [`column_type_hint`] for a full `CREATE TABLE` column entry whose first word is the name.
fn column_type_hint_for_entry(entry: &str) -> String {
    let mut words = entry.split_whitespace();
    if words.next().is_none() {
        return String::new();
    }
    let rest: Vec<&str> = words.collect();
    column_type_hint(&rest.join(" "))
}

/// Canonical type family shared by a declared SQL type and PostgreSQL's `data_type` spelling, so
/// aliases (`SERIAL`/`integer`, `VARCHAR`/`character varying`) are not reported as drift. `None`
/// when the type is unknown and therefore not comparable.
fn type_family(raw: &str) -> Option<&'static str> {
    let base = raw
        .trim()
        .trim_matches('"')
        .split('(')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let family = match base.as_str() {
        "serial" | "serial4" | "int" | "int4" | "integer" => "integer",
        "bigserial" | "serial8" | "bigint" | "int8" => "bigint",
        "smallserial" | "serial2" | "smallint" | "int2" => "smallint",
        "text" | "varchar" | "character varying" | "char" | "character" | "bpchar" | "citext" => {
            "text"
        }
        "bool" | "boolean" => "boolean",
        "real" | "float4" => "real",
        "double precision" | "float8" => "double precision",
        "numeric" | "decimal" => "numeric",
        "timestamptz" | "timestamp with time zone" => "timestamp with time zone",
        "timestamp" | "timestamp without time zone" => "timestamp without time zone",
        "time" | "time without time zone" => "time without time zone",
        "timetz" | "time with time zone" => "time with time zone",
        "date" => "date",
        "uuid" => "uuid",
        "json" => "json",
        "jsonb" => "jsonb",
        "bytea" => "bytea",
        _ => return None,
    };
    Some(family)
}

#[allow(clippy::too_many_lines, clippy::similar_names)] // reason: one linear SQL DDL scanner over tables, keys and indexes.
fn parse_sql(path: &str, text: &str) -> (Vec<TableDef>, Vec<FkDef>, Vec<IndexDef>) {
    let mut tables: Vec<TableDef> = Vec::new();
    let mut foreign_keys: Vec<FkDef> = Vec::new();
    let mut indexes: Vec<IndexDef> = Vec::new();

    for capture in CREATE_TABLE_RE.captures_iter(text) {
        let Some(name_match) = capture.get(1) else {
            continue;
        };
        let name = normalize_table(name_match.as_str());
        let Some(whole) = capture.get(0) else {
            continue;
        };
        let line = line_of_offset(text, whole.start());
        let after = whole.end();
        let Some(open_rel) = text[after..].find('(') else {
            continue;
        };
        let open = after + open_rel;
        let Some(close) = find_matching_paren(text, open) else {
            continue;
        };
        let mut created_table = TableDef {
            name: name.clone(),
            path: path.to_owned(),
            line,
            columns: Vec::new(),
            has_pk: false,
        };
        for (offset, raw_entry) in split_top_level(text, open + 1, close) {
            let entry = raw_entry.trim();
            if entry.is_empty() || entry.starts_with("--") {
                continue;
            }
            let entry_line = line_of_offset(text, offset.saturating_add(leading_ws_len(raw_entry)));
            let upper = entry.to_ascii_uppercase();
            if upper.starts_with("PRIMARY KEY")
                || (upper.starts_with("CONSTRAINT") && upper.contains("PRIMARY KEY"))
            {
                created_table.has_pk = true;
                continue;
            }
            if upper.starts_with("FOREIGN KEY")
                || (upper.starts_with("CONSTRAINT") && upper.contains("FOREIGN KEY"))
            {
                if let Some(captured_cols) = FK_TABLE_RE.captures(entry).and_then(|cap| cap.get(1))
                {
                    let first = captured_cols
                        .as_str()
                        .split(',')
                        .next()
                        .unwrap_or("")
                        .trim();
                    let column = first.trim_matches(|ch| ch == '"' || ch == '`').to_owned();
                    if !column.is_empty() {
                        foreign_keys.push(FkDef {
                            table: name.clone(),
                            column,
                            path: path.to_owned(),
                            line: entry_line,
                        });
                    }
                }
                continue;
            }
            if upper.starts_with("CONSTRAINT")
                || upper.starts_with("UNIQUE")
                || upper.starts_with("CHECK")
                || upper.starts_with("KEY")
                || upper.starts_with("INDEX")
                || upper.starts_with("EXCLUDE")
            {
                continue;
            }
            let column_name = entry
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_matches(|ch| ch == '"' || ch == '`' || ch == ',')
                .to_owned();
            if column_name.is_empty() {
                continue;
            }
            let is_pk = upper.contains("PRIMARY KEY");
            let not_null = is_pk || upper.contains("NOT NULL");
            let is_unique = upper.contains("UNIQUE");
            let references = REF_RE
                .captures(entry)
                .and_then(|cap| cap.get(1))
                .map(|matched| normalize_table(matched.as_str()));
            if references.is_some() {
                foreign_keys.push(FkDef {
                    table: name.clone(),
                    column: column_name.clone(),
                    path: path.to_owned(),
                    line: entry_line,
                });
            }
            if is_pk {
                created_table.has_pk = true;
            }
            let type_hint = column_type_hint_for_entry(entry);
            created_table.columns.push(ColumnDef {
                name: column_name,
                type_hint,
                line: entry_line,
                not_null,
                is_pk,
                is_unique,
                references,
            });
        }
        tables.push(created_table);
    }

    for capture in INDEX_RE.captures_iter(text) {
        let Some(table_match) = capture.get(1) else {
            continue;
        };
        let Some(columns) = capture.get(2) else {
            continue;
        };
        let table_name = normalize_table(table_match.as_str());
        let first_column = columns
            .as_str()
            .split(',')
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches(|ch| ch == '"' || ch == '`')
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_owned();
        indexes.push(IndexDef {
            table: table_name,
            first_column,
        });
    }

    // ALTER TABLE statements: added constraints/columns apply to the created table.
    for capture in ALTER_TABLE_RE.captures_iter(text) {
        let Some(table_match) = capture.get(1) else {
            continue;
        };
        let Some(whole) = capture.get(0) else {
            continue;
        };
        let table_name = normalize_table(table_match.as_str());
        let start = whole.start();
        let end = text[start..]
            .find(';')
            .map_or(text.len(), |offset| start + offset);
        let statement = &text[start..end];
        let statement_upper = statement.to_ascii_uppercase();
        let statement_line = line_of_offset(text, start);
        if statement_upper.contains("FOREIGN KEY") {
            if let Some(captured_cols) = FK_TABLE_RE.captures(statement).and_then(|cap| cap.get(1))
            {
                let first = captured_cols
                    .as_str()
                    .split(',')
                    .next()
                    .unwrap_or("")
                    .trim();
                let column = first.trim_matches(|ch| ch == '"' || ch == '`').to_owned();
                if !column.is_empty() {
                    foreign_keys.push(FkDef {
                        table: table_name.clone(),
                        column,
                        path: path.to_owned(),
                        line: statement_line,
                    });
                }
            }
        } else if statement_upper.contains(" ADD ")
            && REF_RE.is_match(statement)
            && let Some(column_match) = ADD_COLUMN_RE.captures(statement).and_then(|cap| cap.get(1))
        {
            let column = column_match.as_str().to_owned();
            let type_hint = column_type_hint(&statement[column_match.end()..]);
            let references = REF_RE
                .captures(statement)
                .and_then(|cap| cap.get(1))
                .map(|matched| normalize_table(matched.as_str()));
            let not_null = statement_upper.contains("NOT NULL");
            foreign_keys.push(FkDef {
                table: table_name.clone(),
                column: column.clone(),
                path: path.to_owned(),
                line: statement_line,
            });
            if let Some(existing) = tables.iter_mut().find(|table| table.name == table_name) {
                existing.columns.push(ColumnDef {
                    name: column,
                    type_hint,
                    line: statement_line,
                    not_null,
                    is_pk: false,
                    is_unique: statement_upper.contains("UNIQUE"),
                    references,
                });
            }
        }
        if ADD_PK_RE.is_match(statement)
            && let Some(existing) = tables.iter_mut().find(|table| table.name == table_name)
        {
            existing.has_pk = true;
        }
    }

    (tables, foreign_keys, indexes)
}

fn allow_marker_on(line: &str) -> bool {
    line.contains(ALLOW_DESTRUCTIVE_MARKER)
}

fn scan_destructive(path: &str, text: &str, findings: &mut Vec<FamilyFinding>) {
    let lines: Vec<&str> = text.lines().collect();
    for (index, raw) in lines.iter().copied().enumerate() {
        let code = raw.split("--").next().unwrap_or(raw);
        if !DESTRUCTIVE_RE.is_match(code) {
            continue;
        }
        let marked = allow_marker_on(raw)
            || index
                .checked_sub(1)
                .and_then(|previous| lines.get(previous))
                .is_some_and(|previous| {
                    previous.trim_start().starts_with("--") && allow_marker_on(previous)
                });
        if marked {
            continue;
        }
        let line_no = u32::try_from(index.saturating_add(1)).unwrap_or(u32::MAX);
        findings.push(finding(
            "destructive_migration",
            "warning",
            format!("Destructive migration statement on line {line_no}"),
            path,
            line_no,
            line_no,
            Some(raw.trim().to_owned()),
            format!(
                "Add `{ALLOW_DESTRUCTIVE_MARKER}` if this removal is intended, or write a \
                     forward migration instead."
            ),
        ));
    }
}

/// Run the `data_architecture` family over one materialised tree.
///
/// # Errors
///
/// A message when the request's analyze scope globs fail to compile.
#[allow(clippy::too_many_lines, clippy::similar_names)] // reason: one linear walk, SQL parse, rule pass and report assembly.
pub(crate) async fn analyze(
    dir: &Path,
    scope: &AnalyzeScope,
    options: &DataArchitectureOptions,
    changed: Option<&ChangedSpec>,
    base_dir: Option<&Path>,
    scratch_root: &Path,
) -> Result<(DataArchitectureReport, Option<ReportArtifact>), String> {
    let filter = ScopeFilter::from_scope(scope)?;
    let (paths, walk_truncated) = collect_source_files(dir, MAX_ANALYSIS_WALK_FILES);
    let mut partition = FamilyCoveragePartition::default();
    let mut files: BTreeMap<String, String> = BTreeMap::new();
    let mut bytes_read: u64 = 0;
    let file_byte_cap = u64::try_from(MAX_ANALYZE_FILE_BYTES).unwrap_or(u64::MAX);
    for relative in paths {
        partition.files_walked = partition.files_walked.saturating_add(1);
        if !filter.in_scope(&relative) {
            partition.files_outside_scope = partition.files_outside_scope.saturating_add(1);
            continue;
        }
        partition.files_eligible = partition.files_eligible.saturating_add(1);
        if !source_lang_ext(&relative) && !is_sql(&relative) {
            partition.files_skipped.unsupported_language = partition
                .files_skipped
                .unsupported_language
                .saturating_add(1);
            continue;
        }
        if usize::try_from(partition.files_analyzed).unwrap_or(usize::MAX)
            >= MAX_DATA_ARCHITECTURE_FILES
        {
            partition.files_skipped.cap = partition.files_skipped.cap.saturating_add(1);
            continue;
        }
        let path = dir.join(&relative);
        let Ok(metadata) = std::fs::metadata(&path) else {
            partition.files_skipped.unreadable =
                partition.files_skipped.unreadable.saturating_add(1);
            continue;
        };
        if metadata.len() > file_byte_cap {
            partition.files_skipped.too_large = partition.files_skipped.too_large.saturating_add(1);
            continue;
        }
        if bytes_read.saturating_add(metadata.len()) > MAX_DATA_ARCHITECTURE_BYTES {
            partition.files_skipped.cap = partition.files_skipped.cap.saturating_add(1);
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            partition.files_skipped.unreadable =
                partition.files_skipped.unreadable.saturating_add(1);
            continue;
        };
        bytes_read = bytes_read.saturating_add(metadata.len());
        partition.files_analyzed = partition.files_analyzed.saturating_add(1);
        files.insert(relative, text);
    }
    debug_assert!(
        partition.partition_valid(),
        "data_architecture coverage partition invariant violated: {partition:?}"
    );

    let graph_files: BTreeMap<&str, &str> = files
        .iter()
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let tree = Tree::new();
    let graph = graph::build(&tree, &graph_files);
    let models_report = analysis_ext::data_models(&graph, &graph_files);

    let migrations: Vec<(String, String)> = files
        .iter()
        .filter(|(path, _)| is_migration_path(path.as_str()))
        .map(|(path, text)| (path.clone(), text.clone()))
        .collect();

    let mut tables: Vec<TableDef> = Vec::new();
    let mut foreign_keys: Vec<FkDef> = Vec::new();
    let mut indexes: Vec<IndexDef> = Vec::new();
    for (path, text) in &migrations {
        let (file_tables, file_fks, file_indexes) = parse_sql(path, text);
        tables.extend(file_tables);
        foreign_keys.extend(file_fks);
        indexes.extend(file_indexes);
    }

    let mut referenced_tables: BTreeSet<String> = BTreeSet::new();
    let mut model_locations: BTreeMap<String, (String, u32)> = BTreeMap::new();
    // Columns (with types and real source lines) declared by model SQL DDL files, keyed by
    // lowercased table name; used for column/type-level drift against the replayed schema.
    let mut declared_columns: BTreeMap<String, Vec<DeclaredColumn>> = BTreeMap::new();
    for model in &models_report.models {
        if let Some(table_name) = &model.table {
            let normalized = normalize_table(table_name);
            referenced_tables.insert(normalized.clone());
            model_locations
                .entry(normalized)
                .or_insert_with(|| (model.file.clone(), model.line));
        }
    }
    for (path, text) in &files {
        if is_sql(path) && !is_migration_path(path) {
            let (model_tables, _, _) = parse_sql(path, text);
            for table in model_tables {
                let normalized = normalize_table(&table.name);
                referenced_tables.insert(normalized.clone());
                model_locations
                    .entry(normalized.clone())
                    .or_insert_with(|| (path.clone(), table.line));
                let entry = declared_columns
                    .entry(normalized.to_ascii_lowercase())
                    .or_default();
                for column in table.columns {
                    if entry
                        .iter()
                        .any(|existing| existing.name.eq_ignore_ascii_case(&column.name))
                    {
                        continue;
                    }
                    entry.push(DeclaredColumn {
                        name: column.name,
                        type_hint: column.type_hint,
                        path: path.clone(),
                        line: column.line,
                    });
                }
            }
        }
    }
    let has_model_source = !models_report.models.is_empty() || !model_locations.is_empty();

    let mut findings: Vec<FamilyFinding> = Vec::new();
    let migrations_empty = migrations.is_empty();

    if !migrations_empty {
        for created_table in &tables {
            if !created_table.has_pk {
                findings.push(finding(
                    "missing_primary_key",
                    "warning",
                    format!("Table `{}` has no primary key", created_table.name),
                    &created_table.path,
                    created_table.line,
                    created_table.line,
                    Some(format!("CREATE TABLE {}", created_table.name)),
                    format!("Declare a primary key on table `{}`.", created_table.name),
                ));
            }
            if !SNAKE_CASE_RE.is_match(&created_table.name) {
                findings.push(finding(
                    "naming_convention",
                    "low",
                    format!("Table `{}` does not use snake_case", created_table.name),
                    &created_table.path,
                    created_table.line,
                    created_table.line,
                    Some(created_table.name.clone()),
                    format!(
                        "Rename `{}` to a lowercase snake_case name.",
                        created_table.name
                    ),
                ));
            }
            for column in &created_table.columns {
                if !SNAKE_CASE_RE.is_match(&column.name) {
                    findings.push(finding(
                        "naming_convention",
                        "low",
                        format!(
                            "Column `{}.{}` does not use snake_case",
                            created_table.name, column.name
                        ),
                        &created_table.path,
                        column.line,
                        column.line,
                        Some(format!("{} {}", created_table.name, column.name)),
                        format!("Rename `{}` to a lowercase snake_case name.", column.name),
                    ));
                }
                if column.references.is_some() && !column.not_null {
                    findings.push(finding(
                        "nullability",
                        "warning",
                        format!(
                            "Foreign-key column `{}.{}` is nullable; declare NOT NULL",
                            created_table.name, column.name
                        ),
                        &created_table.path,
                        column.line,
                        column.line,
                        Some(format!("{} {}", created_table.name, column.name)),
                        format!(
                            "Add NOT NULL to `{}.{}` or justify the nullable reference.",
                            created_table.name, column.name
                        ),
                    ));
                }
            }
        }
        for fk in &foreign_keys {
            let indexed = indexes.iter().any(|index_def| {
                index_def.table == fk.table && index_def.first_column == fk.column
            }) || tables.iter().any(|created_table| {
                created_table.name == fk.table
                    && created_table.columns.iter().any(|column| {
                        column.name == fk.column && (column.is_pk || column.is_unique)
                    })
            });
            if !indexed {
                findings.push(finding(
                    "fk_without_index",
                    "warning",
                    format!(
                        "Foreign key `{}.{}` has no supporting index",
                        fk.table, fk.column
                    ),
                    &fk.path,
                    fk.line,
                    fk.line,
                    Some(format!("{} ({})", fk.table, fk.column)),
                    format!("Add CREATE INDEX ON {} ({}).", fk.table, fk.column),
                ));
            }
        }
        if has_model_source {
            for created_table in &tables {
                if !referenced_tables.contains(&created_table.name) {
                    findings.push(finding(
                        "orphan_table",
                        "warning",
                        format!(
                            "Table `{}` is declared in migrations but referenced by no model",
                            created_table.name
                        ),
                        &created_table.path,
                        created_table.line,
                        created_table.line,
                        Some(format!("CREATE TABLE {}", created_table.name)),
                        format!(
                            "Add a model for `{}` or remove the table in a migration.",
                            created_table.name
                        ),
                    ));
                }
            }
        }
        // Migration numbering gaps.
        let mut numbered: Vec<(u64, String)> = Vec::new();
        for (path, _) in &migrations {
            let name = path.rsplit('/').next().unwrap_or(path);
            if let Some(capture) = NUMBER_PREFIX_RE.captures(name)
                && let Some(digits) = capture.get(1)
                && let Ok(value) = digits.as_str().parse::<u64>()
            {
                numbered.push((value, path.clone()));
            }
        }
        numbered.sort();
        for pair in numbered.windows(2) {
            let (before_num, before_path) = &pair[0];
            let (after_num, after_path) = &pair[1];
            if *after_num == *before_num {
                findings.push(finding(
                    "migration_gap",
                    "warning",
                    format!(
                        "Duplicate migration number {after_num}: `{before_path}` and \
                         `{after_path}`"
                    ),
                    after_path,
                    1,
                    1,
                    Some(format!("{before_num} then {after_num}")),
                    "Renumber one migration so every migration number is unique and ordered."
                        .to_owned(),
                ));
            } else if *after_num > before_num.saturating_add(1) {
                findings.push(finding(
                    "migration_gap",
                    "warning",
                    format!(
                        "Migration numbering gap: expected {} after {before_num} before \
                         {after_num}",
                        before_num.saturating_add(1)
                    ),
                    after_path,
                    1,
                    1,
                    Some(format!("{before_num} then {after_num}")),
                    "Number migrations consecutively so ordering and gaps are unambiguous."
                        .to_owned(),
                ));
            }
        }
        for (path, text) in &migrations {
            scan_destructive(path, text, &mut findings);
        }
    }

    // Migration immutability.
    let mut metrics = DataArchitectureMetrics {
        migrations: u64::try_from(migrations.len()).unwrap_or(u64::MAX),
        tables: u64::try_from(tables.len()).unwrap_or(u64::MAX),
        models: u64::try_from(models_report.models.len()).unwrap_or(u64::MAX),
        foreign_keys: u64::try_from(foreign_keys.len()).unwrap_or(u64::MAX),
        files_analyzed: partition.files_analyzed,
        ..DataArchitectureMetrics::default()
    };
    let mut immutability_reason: Option<String> = None;
    if !options.applied.is_empty() {
        for entry in &options.applied {
            let normalized_path = entry.path.trim_start_matches("./").to_owned();
            let expected = entry
                .checksum
                .trim()
                .strip_prefix("sha256:")
                .unwrap_or(entry.checksum.trim())
                .to_ascii_lowercase();
            if let Some(text) = files.get(&normalized_path) {
                metrics.immutability_compared = metrics.immutability_compared.saturating_add(1);
                let actual = sha256_hex(text.as_bytes());
                if actual != expected {
                    findings.push(finding(
                        "migration_changed_after_base",
                        "warning",
                        format!(
                            "Migration `{normalized_path}` changed after it was applied (checksum \
                             differs)"
                        ),
                        &normalized_path,
                        1,
                        1,
                        Some(format!("applied {expected}; current {actual}")),
                        "Do not edit applied migrations; add a new forward migration instead."
                            .to_owned(),
                    ));
                }
            } else {
                findings.push(finding(
                    "migration_changed_after_base",
                    "warning",
                    format!(
                        "Migration `{normalized_path}` in the applied manifest is missing from \
                         the tree"
                    ),
                    &normalized_path,
                    1,
                    1,
                    Some(entry.checksum.clone()),
                    "Restore the applied migration or add a forward migration that supersedes it."
                        .to_owned(),
                ));
            }
        }
    } else if let Some(base) = changed.and_then(|spec| spec.base_revision.as_deref()) {
        match compare_with_base(base_dir, dir, base, &files, &mut findings, &mut metrics) {
            Ok(()) => {}
            Err(reason) => immutability_reason = Some(reason),
        }
    } else {
        immutability_reason =
            Some("no applied manifest or changed.base_revision supplied".to_owned());
    }
    let immutability_check = if let Some(reason) = immutability_reason {
        FamilyCheck {
            name: "migration_immutability".to_owned(),
            status: FamilyCheckStatus::NotComputed,
            reason: Some(reason),
        }
    } else {
        FamilyCheck {
            name: "migration_immutability".to_owned(),
            status: FamilyCheckStatus::Computed,
            reason: None,
        }
    };

    // Schema-versus-migration drift via replayed SQL migrations.
    let (drift_check, drift_findings, replayed) = replay_and_diff(
        dir,
        &migrations,
        has_model_source,
        &referenced_tables,
        &model_locations,
        &declared_columns,
        &tables,
        scratch_root,
    )
    .await;
    metrics.migrations_replayed = replayed;
    findings.extend(drift_findings);

    findings.sort_by(|left, right| {
        (
            left.path.as_str(),
            left.start_line,
            left.end_line,
            left.rule.as_str(),
            left.message.as_str(),
        )
            .cmp(&(
                right.path.as_str(),
                right.start_line,
                right.end_line,
                right.rule.as_str(),
                right.message.as_str(),
            ))
    });
    let findings_total = findings.len();
    let findings_truncated = findings_total > MAX_DATA_ARCHITECTURE_FINDINGS;
    let severity_counts =
        severity_histogram(findings.iter().map(|finding| finding.severity.as_str()));
    let artifact = if findings_truncated {
        findings_artifact(
            "data_architecture",
            &canonical_family_findings(None, &findings),
        )
    } else {
        None
    };
    findings.truncate(MAX_DATA_ARCHITECTURE_FINDINGS);

    let scan_complete = partition.files_skipped.cap == 0
        && partition.files_skipped.unreadable == 0
        && partition.files_skipped.too_large == 0
        && !walk_truncated;
    let rule_check = |name: &str| -> FamilyCheck {
        if migrations_empty {
            FamilyCheck {
                name: name.to_owned(),
                status: FamilyCheckStatus::NotComputed,
                reason: Some("no migration files found".to_owned()),
            }
        } else {
            FamilyCheck {
                name: name.to_owned(),
                status: FamilyCheckStatus::Computed,
                reason: None,
            }
        }
    };
    let orphan_check = if migrations_empty {
        FamilyCheck {
            name: "orphan_table".to_owned(),
            status: FamilyCheckStatus::NotComputed,
            reason: Some("no migration files found".to_owned()),
        }
    } else if !has_model_source {
        FamilyCheck {
            name: "orphan_table".to_owned(),
            status: FamilyCheckStatus::NotComputed,
            reason: Some("no parseable model source".to_owned()),
        }
    } else {
        FamilyCheck {
            name: "orphan_table".to_owned(),
            status: FamilyCheckStatus::Computed,
            reason: None,
        }
    };
    let checks = vec![
        rule_check("missing_primary_key"),
        rule_check("fk_without_index"),
        rule_check("naming_convention"),
        rule_check("nullability"),
        orphan_check,
        rule_check("migration_gap"),
        rule_check("destructive_migration"),
        immutability_check,
        drift_check,
    ];

    Ok((
        DataArchitectureReport {
            engine: DataArchitectureEngine {
                name: DATA_ARCHITECTURE_ENGINE_NAME,
                version: DATA_ARCHITECTURE_ENGINE_VERSION,
                contract: DATA_ARCHITECTURE_CONTRACT,
            },
            metrics,
            findings,
            findings_total,
            findings_truncated,
            coverage: FamilyCoverage {
                complete: scan_complete,
                partition,
            },
            checks,
            severity_counts,
            findings_artifact: None,
        },
        artifact,
    ))
}

#[allow(clippy::too_many_lines)] // reason: snapshot comparison plus the git-ref fallback.
fn compare_with_base(
    base_dir: Option<&Path>,
    dir: &Path,
    base: &str,
    files: &BTreeMap<String, String>,
    findings: &mut Vec<FamilyFinding>,
    metrics: &mut DataArchitectureMetrics,
) -> Result<(), String> {
    if let Some(base_root) = base_dir
        && base_root.is_dir()
    {
        return compare_with_base_tree(base_root, base, files, findings, metrics);
    }
    if base.starts_with('-') || base.chars().any(char::is_control) {
        return Err("changed.base_revision is not a valid git ref".to_owned());
    }
    if !dir.join(".git").exists() {
        return Err(format!(
            "changed.base_revision {base} cannot be read: no base revision snapshot was \
             supplied to the runner and the materialised tree carries no git history; supply \
             applied manifest entries or a workspace base revision snapshot"
        ));
    }
    let mut command = std::process::Command::new("git");
    command
        .arg("-C")
        .arg(dir)
        .args(["ls-tree", "-r", "--name-only", base])
        .env_clear();
    for (key, value) in crate::runner::child_env::base_environment() {
        command.env(key, value);
    }
    let output = command
        .output()
        .map_err(|error| format!("git ls-tree failed to start: {error}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("git ls-tree {base} failed: {}", stderr.trim()));
    }
    let base_list = String::from_utf8_lossy(&output.stdout);
    for path in base_list
        .lines()
        .map(str::trim)
        .filter(|path| !path.is_empty() && is_migration_path(path))
    {
        let spec = format!("{base}:{path}");
        let mut command = std::process::Command::new("git");
        command
            .arg("-C")
            .arg(dir)
            .args(["show", spec.as_str()])
            .env_clear();
        for (key, value) in crate::runner::child_env::base_environment() {
            command.env(key, value);
        }
        let show = command
            .output()
            .map_err(|error| format!("git show failed to start: {error}"))?;
        if !show.status.success() {
            continue;
        }
        metrics.immutability_compared = metrics.immutability_compared.saturating_add(1);
        let base_checksum = sha256_hex(&show.stdout);
        match files.get(path) {
            Some(current) => {
                let current_checksum = sha256_hex(current.as_bytes());
                if current_checksum != base_checksum {
                    findings.push(finding(
                        "migration_changed_after_base",
                        "warning",
                        format!("Migration `{path}` changed after base {base}"),
                        path,
                        1,
                        1,
                        Some(format!("base {base_checksum}; current {current_checksum}")),
                        "Do not edit migrations already present at the base; add a forward \
                         migration instead."
                            .to_owned(),
                    ));
                }
            }
            None => findings.push(finding(
                "migration_changed_after_base",
                "warning",
                format!("Migration `{path}` present at base {base} was removed"),
                path,
                1,
                1,
                Some(base_checksum),
                "Restore the migration or add a forward migration that supersedes it.".to_owned(),
            )),
        }
    }
    Ok(())
}

/// Compare the current migrations with the materialised workspace base-revision snapshot (no
/// `.git` required): a migration present at the base whose content changed or that was removed
/// is `migration_changed_after_base`.
fn compare_with_base_tree(
    base_root: &Path,
    base: &str,
    files: &BTreeMap<String, String>,
    findings: &mut Vec<FamilyFinding>,
    metrics: &mut DataArchitectureMetrics,
) -> Result<(), String> {
    let (paths, walk_truncated) = collect_source_files(base_root, MAX_ANALYSIS_WALK_FILES);
    if walk_truncated {
        return Err(format!(
            "changed.base_revision {base} snapshot walk hit the file cap; immutability is not \
             computed"
        ));
    }
    let file_byte_cap = u64::try_from(MAX_ANALYZE_FILE_BYTES).unwrap_or(u64::MAX);
    let mut base_migrations: Vec<(String, Vec<u8>)> = Vec::new();
    let mut bytes_read: u64 = 0;
    for relative in paths {
        if !is_migration_path(&relative) {
            continue;
        }
        let path = base_root.join(&relative);
        let Ok(metadata) = std::fs::metadata(&path) else {
            return Err(format!(
                "changed.base_revision {base}: base migration {relative} is unreadable"
            ));
        };
        if metadata.len() > file_byte_cap {
            return Err(format!(
                "changed.base_revision {base}: base migration {relative} exceeds the file size \
                 cap"
            ));
        }
        if bytes_read.saturating_add(metadata.len()) > MAX_DATA_ARCHITECTURE_BYTES {
            return Err(format!(
                "changed.base_revision {base}: base migrations exceed the byte budget"
            ));
        }
        let Ok(data) = std::fs::read(&path) else {
            return Err(format!(
                "changed.base_revision {base}: base migration {relative} is unreadable"
            ));
        };
        bytes_read = bytes_read.saturating_add(metadata.len());
        base_migrations.push((relative, data));
    }
    base_migrations.sort_by(|left, right| left.0.cmp(&right.0));
    for (path, data) in base_migrations {
        metrics.immutability_compared = metrics.immutability_compared.saturating_add(1);
        let base_checksum = sha256_hex(&data);
        match files.get(&path) {
            Some(current) => {
                let current_checksum = sha256_hex(current.as_bytes());
                if current_checksum != base_checksum {
                    findings.push(finding(
                        "migration_changed_after_base",
                        "warning",
                        format!("Migration `{path}` changed after base {base}"),
                        &path,
                        1,
                        1,
                        Some(format!("base {base_checksum}; current {current_checksum}")),
                        "Do not edit migrations already present at the base; add a forward \
                         migration instead."
                            .to_owned(),
                    ));
                }
            }
            None => findings.push(finding(
                "migration_changed_after_base",
                "warning",
                format!("Migration `{path}` present at base {base} was removed"),
                &path,
                1,
                1,
                Some(base_checksum),
                "Restore the migration or add a forward migration that supersedes it.".to_owned(),
            )),
        }
    }
    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::similar_names
)] // reason: replay plumbing plus the schema diff over declared models.
async fn replay_and_diff(
    dir: &Path,
    migrations: &[(String, String)],
    has_model_source: bool,
    referenced_tables: &BTreeSet<String>,
    model_locations: &BTreeMap<String, (String, u32)>,
    declared_columns: &BTreeMap<String, Vec<DeclaredColumn>>,
    tables: &[TableDef],
    scratch_root: &Path,
) -> (FamilyCheck, Vec<FamilyFinding>, u64) {
    let not_computed = |reason: String| -> (FamilyCheck, Vec<FamilyFinding>, u64) {
        (
            FamilyCheck {
                name: "schema_drift".to_owned(),
                status: FamilyCheckStatus::NotComputed,
                reason: Some(reason),
            },
            Vec::new(),
            0,
        )
    };
    if migrations.is_empty() {
        return not_computed("no SQL migration files to replay".to_owned());
    }
    if !has_model_source {
        return not_computed("no parseable model source to diff against".to_owned());
    }
    if !postgres::available() {
        return not_computed(
            "the throwaway PostgreSQL 19 binaries (/usr/lib/postgresql/19/bin/initdb) are not \
             available on this host; schema replay did not run"
                .to_owned(),
        );
    }
    let scratch = scratch_root.join("data-architecture-replay");
    if let Err(error) = std::fs::create_dir_all(&scratch) {
        return not_computed(format!(
            "could not create scratch directory {:?}: {error}",
            scratch.display()
        ));
    }
    let cluster = match postgres::start_ephemeral(&scratch).await {
        Ok(cluster) => cluster,
        Err(error) => {
            let _ = std::fs::remove_dir_all(&scratch);
            return not_computed(format!("PostgreSQL replay could not start: {error}"));
        }
    };
    for (path, _) in migrations {
        let absolute = dir.join(path);
        if let Err(error) = cluster.run_sql_file(&absolute, REPLAY_STEP_TIMEOUT).await {
            drop(cluster);
            let _ = std::fs::remove_dir_all(&scratch);
            return not_computed(format!("PostgreSQL replay of {path} failed: {error}"));
        }
    }
    let query = "SELECT table_name FROM information_schema.tables \
                 WHERE table_schema = 'public' ORDER BY 1";
    let lines = match cluster.query_lines(query, REPLAY_STEP_TIMEOUT).await {
        Ok(lines) => lines,
        Err(error) => {
            drop(cluster);
            let _ = std::fs::remove_dir_all(&scratch);
            return not_computed(format!("PostgreSQL replay schema query failed: {error}"));
        }
    };
    let column_query = "SELECT table_name, column_name, data_type FROM \
                        information_schema.columns WHERE table_schema = 'public' \
                        ORDER BY table_name, ordinal_position";
    let column_lines = match cluster.query_lines(column_query, REPLAY_STEP_TIMEOUT).await {
        Ok(lines) => lines,
        Err(error) => {
            drop(cluster);
            let _ = std::fs::remove_dir_all(&scratch);
            return not_computed(format!("PostgreSQL replay column query failed: {error}"));
        }
    };
    drop(cluster);
    let _ = std::fs::remove_dir_all(&scratch);

    let replayed = u64::try_from(migrations.len()).unwrap_or(u64::MAX);
    let db_tables: BTreeSet<String> = lines
        .into_iter()
        .map(|line| line.to_ascii_lowercase())
        .collect();
    let mut db_columns: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for line in &column_lines {
        let mut parts = line.split('|');
        let (Some(table), Some(column), Some(data_type)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        db_columns
            .entry(table.to_ascii_lowercase())
            .or_default()
            .insert(column.to_ascii_lowercase(), data_type.to_owned());
    }
    let declared: BTreeSet<String> = referenced_tables
        .iter()
        .map(|table| table.to_ascii_lowercase())
        .collect();
    let first_migration = migrations
        .first()
        .map_or("migrations", |(path, _)| path.as_str());
    let mut findings = Vec::new();
    for table in &declared {
        if db_tables.contains(table) {
            continue;
        }
        let (path, line) = model_locations
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(table))
            .map_or_else(
                || (first_migration.to_owned(), 1u32),
                |(_, loc)| (loc.0.clone(), loc.1),
            );
        findings.push(finding(
            "schema_drift",
            "warning",
            format!("Declared model table `{table}` is missing from the replayed schema"),
            &path,
            line,
            line,
            None,
            format!("Write a migration that creates `{table}` or update the model."),
        ));
    }
    for table in &db_tables {
        if declared.contains(table) {
            continue;
        }
        let (path, line) = tables
            .iter()
            .find(|created_table| created_table.name.eq_ignore_ascii_case(table))
            .map_or_else(
                || (first_migration.to_owned(), 1),
                |created_table| (created_table.path.clone(), created_table.line),
            );
        findings.push(finding(
            "schema_drift",
            "warning",
            format!("Table `{table}` exists in the replayed schema but has no declared model"),
            &path,
            line,
            line,
            None,
            format!("Add a model for `{table}` or remove the table in a migration."),
        ));
    }
    // Column/type-level drift for tables whose model declares columns.
    for (table, columns) in declared_columns {
        if !db_tables.contains(table) {
            continue;
        }
        let Some(actual_columns) = db_columns.get(table) else {
            continue;
        };
        let model_location = model_locations
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(table));
        for column in columns {
            let actual_type = actual_columns
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(&column.name))
                .map(|(_, data_type)| data_type.as_str());
            let Some(actual_type) = actual_type else {
                findings.push(finding(
                    "schema_drift",
                    "warning",
                    format!(
                        "Declared column `{table}.{}` ({}) is missing from the replayed schema",
                        column.name, column.type_hint
                    ),
                    &column.path,
                    column.line,
                    column.line,
                    Some(format!("declared {} {}", column.name, column.type_hint)),
                    format!(
                        "Write a migration that adds column `{table}.{}` or update the model.",
                        column.name
                    ),
                ));
                continue;
            };
            let declared_family = type_family(&column.type_hint);
            let actual_family = type_family(actual_type);
            if let (Some(declared_family), Some(actual_family)) = (declared_family, actual_family)
                && declared_family != actual_family
            {
                findings.push(finding(
                    "schema_drift",
                    "warning",
                    format!(
                        "Column `{table}.{}` is declared as {} but the replayed schema has \
                         {actual_type}",
                        column.name, column.type_hint
                    ),
                    &column.path,
                    column.line,
                    column.line,
                    Some(format!(
                        "declared {}; actual {actual_type}",
                        column.type_hint
                    )),
                    format!(
                        "Align column `{table}.{}` between the model and the migrations.",
                        column.name
                    ),
                ));
            }
        }
        for (name, data_type) in actual_columns {
            if columns
                .iter()
                .any(|column| column.name.eq_ignore_ascii_case(name))
            {
                continue;
            }
            let (path, line) = model_location.map_or_else(
                || (first_migration.to_owned(), 1u32),
                |(_, loc)| (loc.0.clone(), loc.1),
            );
            findings.push(finding(
                "schema_drift",
                "warning",
                format!(
                    "Column `{table}.{name}` ({data_type}) exists in the replayed schema but is \
                     not declared by any model"
                ),
                &path,
                line,
                line,
                None,
                format!("Add `{name}` to the model for `{table}` or drop it in a migration."),
            ));
        }
    }
    (
        FamilyCheck {
            name: "schema_drift".to_owned(),
            status: FamilyCheckStatus::Computed,
            reason: None,
        },
        findings,
        replayed,
    )
}
