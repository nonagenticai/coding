//! Shared evidence-bundle assembly: deterministic ordering, bounded source slices, citations,
//! signal statuses and the versioned envelope digest.
//!
//! Collectors add raw findings, signals, metrics and slice requests to a [`BundleDraft`]; the
//! single [`BundleDraft::finish`] step sorts and caps findings, extracts bounded source slices
//! with exact line ranges, attaches citations, computes the digest and refuses to invent data.

use std::collections::BTreeMap;

use axum::http::StatusCode;
use serde_json::{Value, json};

use crate::error::AppError;
use crate::intelligence::{Scope, truncate};
use crate::routes::annotations::engine::types::{
    AiBoundary, EVIDENCE_SCHEMA, EvidenceBundle, EvidenceCitation, EvidenceFinding, EvidenceLimits,
    EvidenceScopeView, MAX_EVIDENCE_CITATIONS, MAX_FINDING_TEXT_BYTES, MAX_SOURCE_SLICE_BYTES,
    MAX_SOURCE_SLICES, MAX_SOURCE_TOTAL_BYTES, SignalStatus, SourceSlice,
};
use crate::workspace::{Tree, TreeFile};
use crate::workspace_store::{self, WorkspaceMeta};

/// Resolved inputs shared by every evidence collector.
pub(crate) struct EvidenceContext<'a> {
    pub(crate) pool: &'a sqlx::PgPool,
    pub(crate) tenant: &'a str,
    pub(crate) workspace_id: &'a str,
    pub(crate) revision: i64,
    pub(crate) revision_requested: Option<i64>,
    pub(crate) scope_view: &'a EvidenceScopeView,
    pub(crate) scope: &'a Scope,
    pub(crate) tree: &'a Tree,
    pub(crate) max_items: u32,
}

/// One finding before deterministic sorting, id assignment and text bounding.
#[derive(Debug, Clone)]
pub(crate) struct RawFinding {
    pub(crate) source: String,
    pub(crate) rule_id: String,
    pub(crate) category: String,
    pub(crate) severity: String,
    pub(crate) title: String,
    pub(crate) message: String,
    pub(crate) path: Option<String>,
    pub(crate) start_line: Option<u32>,
    pub(crate) end_line: Option<u32>,
    pub(crate) evidence: Option<String>,
    pub(crate) details: Value,
}

impl RawFinding {
    pub(crate) fn new(
        source: &str,
        rule_id: impl Into<String>,
        category: impl Into<String>,
        severity: &str,
        title: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            source: source.to_owned(),
            rule_id: rule_id.into(),
            category: category.into(),
            severity: severity.to_owned(),
            title: title.into(),
            message: message.into(),
            path: None,
            start_line: None,
            end_line: None,
            evidence: None,
            details: json!({}),
        }
    }

    pub(crate) fn at_path(
        mut self,
        path: impl Into<String>,
        start: Option<u32>,
        end: Option<u32>,
    ) -> Self {
        self.path = Some(path.into());
        self.start_line = start;
        self.end_line = end;
        self
    }

    pub(crate) fn with_evidence(mut self, evidence: impl Into<String>) -> Self {
        self.evidence = Some(evidence.into());
        self
    }

    pub(crate) fn with_details(mut self, details: Value) -> Self {
        self.details = details;
        self
    }
}

/// One requested source slice (workspace-relative path and inclusive 1-based lines).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct SliceRequest {
    pub(crate) path: String,
    pub(crate) start_line: u32,
    pub(crate) end_line: u32,
}

/// Mutable draft assembled by one evidence collector.
pub(crate) struct BundleDraft {
    bundle: String,
    insight_type: Option<String>,
    workspace_id: String,
    revision: i64,
    revision_requested: Option<i64>,
    scope: EvidenceScopeView,
    ai_boundary: AiBoundary,
    metrics: Value,
    graph_facts: Value,
    signals: Vec<SignalStatus>,
    findings: Vec<RawFinding>,
    slices: Vec<SliceRequest>,
    citations: Vec<EvidenceCitation>,
    truncated: bool,
    max_items: u32,
}

impl BundleDraft {
    #[allow(clippy::too_many_arguments)] // reason: one constructor mirrors the bundle envelope.
    pub(crate) fn new(
        bundle: &str,
        insight_type: Option<String>,
        workspace_id: String,
        revision: i64,
        revision_requested: Option<i64>,
        scope: EvidenceScopeView,
        max_items: u32,
        ai_boundary: AiBoundary,
    ) -> Self {
        Self {
            bundle: bundle.to_owned(),
            insight_type,
            workspace_id,
            revision,
            revision_requested,
            scope,
            ai_boundary,
            metrics: json!({}),
            graph_facts: json!({"applicable": false}),
            signals: Vec::new(),
            findings: Vec::new(),
            slices: Vec::new(),
            citations: Vec::new(),
            truncated: false,
            max_items,
        }
    }

    pub(crate) fn set_metrics(&mut self, metrics: Value) {
        self.metrics = metrics;
    }

    pub(crate) fn set_graph_facts(&mut self, facts: Value) {
        self.graph_facts = facts;
    }

    pub(crate) fn add_finding(&mut self, finding: RawFinding) {
        self.findings.push(finding);
    }

    pub(crate) fn add_signal(
        &mut self,
        signal: &str,
        status: &str,
        reason: Option<&str>,
        details: Value,
    ) {
        self.signals.push(SignalStatus {
            signal: signal.to_owned(),
            status: status.to_owned(),
            reason: reason.map(str::to_owned),
            details,
        });
    }

    pub(crate) fn add_citation(&mut self, citation: EvidenceCitation) {
        self.citations.push(citation);
    }

    pub(crate) fn add_slice(&mut self, path: impl Into<String>, start_line: u32, end_line: u32) {
        self.slices.push(SliceRequest {
            path: path.into(),
            start_line,
            end_line,
        });
    }

    /// Finalize the draft into a sorted, bounded, cited and digested bundle.
    #[allow(clippy::too_many_lines)] // reason: one bounded sort, cap, citation and digest finalization.
    pub(crate) fn finish(mut self, tree: &Tree) -> EvidenceBundle {
        let max_items = usize::try_from(self.max_items).unwrap_or(usize::MAX);
        self.findings.sort_by(|left, right| {
            (
                severity_rank(&left.severity),
                left.source.as_str(),
                left.rule_id.as_str(),
                left.category.as_str(),
                left.path.as_deref(),
                left.start_line,
                left.end_line,
                left.message.as_str(),
            )
                .cmp(&(
                    severity_rank(&right.severity),
                    right.source.as_str(),
                    right.rule_id.as_str(),
                    right.category.as_str(),
                    right.path.as_deref(),
                    right.start_line,
                    right.end_line,
                    right.message.as_str(),
                ))
        });
        self.findings.dedup_by(|left, right| {
            left.source == right.source
                && left.rule_id == right.rule_id
                && left.category == right.category
                && left.path == right.path
                && left.start_line == right.start_line
                && left.end_line == right.end_line
                && left.message == right.message
        });
        if self.findings.len() > max_items {
            self.findings.truncate(max_items);
            self.truncated = true;
        }
        let mut findings = Vec::with_capacity(self.findings.len());
        for (index, raw) in self.findings.into_iter().enumerate() {
            if let (Some(path), Some(start_line)) = (&raw.path, raw.start_line) {
                let end_line = raw.end_line.unwrap_or(start_line).max(start_line);
                let (slice_start, slice_end) = if start_line == end_line {
                    (
                        start_line.saturating_sub(2).max(1),
                        end_line.saturating_add(2),
                    )
                } else {
                    (start_line, end_line)
                };
                self.slices.push(SliceRequest {
                    path: path.clone(),
                    start_line: slice_start,
                    end_line: slice_end,
                });
            }
            let mut bounded = |text: String| -> String {
                if text.len() > MAX_FINDING_TEXT_BYTES {
                    self.truncated = true;
                    truncate(&text, MAX_FINDING_TEXT_BYTES)
                } else {
                    text
                }
            };
            findings.push(EvidenceFinding {
                id: format!("f-{:04}", index + 1),
                source: raw.source,
                rule_id: raw.rule_id,
                category: raw.category,
                severity: raw.severity,
                title: bounded(raw.title),
                message: bounded(raw.message),
                path: raw.path,
                start_line: raw.start_line,
                end_line: raw.end_line,
                evidence: raw.evidence.map(bounded),
                details: raw.details,
            });
        }

        let mut slices: Vec<SourceSlice> = Vec::new();
        self.slices.sort();
        self.slices.dedup();
        let mut total_bytes: usize = 0;
        for request in &self.slices {
            if slices.len() >= MAX_SOURCE_SLICES {
                self.truncated = true;
                break;
            }
            let remaining = MAX_SOURCE_TOTAL_BYTES.saturating_sub(total_bytes);
            if remaining == 0 {
                self.truncated = true;
                break;
            }
            let Some((text, truncated)) = extract_slice(
                tree,
                &request.path,
                request.start_line,
                request.end_line,
                remaining,
            ) else {
                continue;
            };
            if truncated {
                self.truncated = true;
            }
            let range = clamped_range(tree, &request.path, request.start_line, request.end_line);
            let Some((start_line, end_line)) = range else {
                continue;
            };
            let bytes = text.len();
            total_bytes = total_bytes.saturating_add(bytes);
            slices.push(SourceSlice {
                path: request.path.clone(),
                start_line,
                end_line,
                text,
                bytes,
                truncated,
            });
            self.citations.push(file_range_citation(
                &self.workspace_id,
                self.revision,
                &request.path,
                start_line,
                end_line,
            ));
        }

        self.citations.push(EvidenceCitation {
            kind: "workspace_revision".to_owned(),
            workspace_id: self.workspace_id.clone(),
            revision: self.revision,
            path: None,
            start_line: None,
            end_line: None,
            job_id: None,
            run_id: None,
            table: None,
            row_id: None,
            note: Some("pinned workspace revision".to_owned()),
        });
        self.citations.sort();
        self.citations.dedup();
        if self.citations.len() > MAX_EVIDENCE_CITATIONS {
            self.citations.truncate(MAX_EVIDENCE_CITATIONS);
            self.truncated = true;
        }

        self.signals
            .sort_by(|left, right| left.signal.cmp(&right.signal));
        if self.signals.len() > 64 {
            self.signals.truncate(64);
            self.truncated = true;
        }

        let mut bundle = EvidenceBundle {
            schema: EVIDENCE_SCHEMA.to_owned(),
            bundle: self.bundle,
            insight_type: self.insight_type,
            workspace_id: self.workspace_id,
            revision: self.revision,
            revision_requested: self.revision_requested,
            scope: self.scope,
            ai_boundary: self.ai_boundary,
            metrics: self.metrics,
            graph_facts: self.graph_facts,
            findings,
            source_slices: slices,
            citations: self.citations,
            signals: self.signals,
            truncated: self.truncated,
            limits: EvidenceLimits {
                max_items: self.max_items,
                source_slice_bytes: MAX_SOURCE_SLICE_BYTES,
                source_total_bytes: MAX_SOURCE_TOTAL_BYTES,
                max_slices: MAX_SOURCE_SLICES,
            },
            digest: String::new(),
        };
        bundle.digest = crate::intelligence::digest_value(&bundle).unwrap_or_default();
        bundle
    }
}

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        _ => 4,
    }
}

/// Create a bundle draft with the common envelope and an explicit AI-boundary statement.
#[allow(clippy::too_many_arguments)] // reason: one constructor mirrors the bundle envelope.
pub(crate) fn base_draft(
    bundle_name: &str,
    insight_type: Option<&str>,
    workspace_id: &str,
    revision: i64,
    revision_requested: Option<i64>,
    scope: &EvidenceScopeView,
    max_items: u32,
    statement: &str,
) -> BundleDraft {
    BundleDraft::new(
        bundle_name,
        insight_type.map(str::to_owned),
        workspace_id.to_owned(),
        revision,
        revision_requested,
        scope.clone(),
        max_items,
        AiBoundary::new(statement),
    )
}

fn clamped_range(tree: &Tree, path: &str, start_line: u32, end_line: u32) -> Option<(u32, u32)> {
    let file = tree.get(path)?;
    if file.symlink {
        return None;
    }
    let text = std::str::from_utf8(&file.data).ok()?;
    let total = u32::try_from(text.lines().count()).unwrap_or(u32::MAX);
    if total == 0 || start_line == 0 {
        return None;
    }
    let start = start_line.min(total);
    let end = end_line.max(start).min(total);
    Some((start, end))
}

fn extract_slice(
    tree: &Tree,
    path: &str,
    start_line: u32,
    end_line: u32,
    budget: usize,
) -> Option<(String, bool)> {
    let file = tree.get(path)?;
    if file.symlink || crate::workspace::is_binary(&file.data) {
        return None;
    }
    let text = std::str::from_utf8(&file.data).ok()?;
    let lines: Vec<&str> = text.lines().collect();
    let total = u32::try_from(lines.len()).unwrap_or(u32::MAX);
    if total == 0 || start_line == 0 {
        return None;
    }
    let start = start_line.min(total);
    let end = end_line.max(start).min(total);
    let start_index = usize::try_from(start - 1).ok()?;
    let end_index = usize::try_from(end).ok()?;
    if start_index >= lines.len() || end_index > lines.len() || end_index <= start_index {
        return None;
    }
    let joined = lines[start_index..end_index].join("\n");
    let allowed = MAX_SOURCE_SLICE_BYTES.min(budget);
    if joined.len() > allowed {
        Some((truncate(&joined, allowed), true))
    } else {
        Some((joined, false))
    }
}

/// Build a file-range citation.
pub(crate) fn file_range_citation(
    workspace_id: &str,
    revision: i64,
    path: &str,
    start_line: u32,
    end_line: u32,
) -> EvidenceCitation {
    EvidenceCitation {
        kind: "file_range".to_owned(),
        workspace_id: workspace_id.to_owned(),
        revision,
        path: Some(path.to_owned()),
        start_line: Some(start_line),
        end_line: Some(end_line),
        job_id: None,
        run_id: None,
        table: None,
        row_id: None,
        note: None,
    }
}

/// Build a job citation.
pub(crate) fn job_citation(
    workspace_id: &str,
    revision: i64,
    job_id: &str,
    note: &str,
) -> EvidenceCitation {
    EvidenceCitation {
        kind: "job".to_owned(),
        workspace_id: workspace_id.to_owned(),
        revision,
        path: None,
        start_line: None,
        end_line: None,
        job_id: Some(job_id.to_owned()),
        run_id: None,
        table: None,
        row_id: None,
        note: Some(note.to_owned()),
    }
}

/// Build a test-run citation.
pub(crate) fn run_citation(
    workspace_id: &str,
    revision: i64,
    run_id: &str,
    note: &str,
) -> EvidenceCitation {
    EvidenceCitation {
        kind: "table_row".to_owned(),
        workspace_id: workspace_id.to_owned(),
        revision,
        path: None,
        start_line: None,
        end_line: None,
        job_id: None,
        run_id: Some(run_id.to_owned()),
        table: Some("test_runs".to_owned()),
        row_id: Some(run_id.to_owned()),
        note: Some(note.to_owned()),
    }
}

/// Build a table-row citation.
pub(crate) fn table_citation(
    workspace_id: &str,
    revision: i64,
    table: &str,
    row_id: &str,
    note: &str,
) -> EvidenceCitation {
    EvidenceCitation {
        kind: "table_row".to_owned(),
        workspace_id: workspace_id.to_owned(),
        revision,
        path: None,
        start_line: None,
        end_line: None,
        job_id: None,
        run_id: None,
        table: Some(table.to_owned()),
        row_id: Some(row_id.to_owned()),
        note: Some(note.to_owned()),
    }
}

/// Convert the view model back into the intelligence scope.
pub(crate) fn scope_from_view(view: &EvidenceScopeView) -> Scope {
    Scope {
        path_prefix: view.path_prefix.clone(),
        include: view.include.clone(),
        exclude: view.exclude.clone(),
        languages: view.languages.clone(),
    }
}

/// Validate and load a workspace tree at the requested revision (or current).
///
/// # Errors
///
/// `workspace_not_found` (404), `workspace_not_ready` (409), `revision_not_found` (404),
/// `AppError::BadRequest` for a malformed id and `409 workspace_blob_missing` (deterministic,
/// non-retryable) when a referenced blob is missing.
pub(crate) async fn load_revision_tree(
    pool: &sqlx::PgPool,
    tenant: &str,
    workspace_id: &str,
    revision: Option<i64>,
) -> Result<(WorkspaceMeta, i64, Tree), AppError> {
    let workspace_id =
        crate::routes::annotations::engine::validate::validate_workspace_id(workspace_id)
            .map_err(AppError::BadRequest)?;
    let Some(requested) = revision else {
        let (meta, tree) = workspace_store::load_snapshot(pool, tenant, &workspace_id).await?;
        let current = meta.revision;
        return Ok((meta, current, tree));
    };
    workspace_store::ensure_ready(pool, tenant, &workspace_id).await?;
    let meta = workspace_store::get(pool, tenant, &workspace_id).await?;
    let exists: Option<(i64,)> = sqlx::query_as(
        "SELECT revision FROM workspace_revisions \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND revision = $3",
    )
    .bind(tenant)
    .bind(&workspace_id)
    .bind(requested)
    .fetch_optional(pool)
    .await
    .map_err(map_uuid)?;
    if exists.is_none() {
        return Err(AppError::coded(
            StatusCode::NOT_FOUND,
            "revision_not_found",
            format!("workspace {workspace_id} has no revision {requested}"),
        ));
    }
    let rows: Vec<(String, i32, Option<Vec<u8>>)> = sqlx::query_as(
        r"
        SELECT f.path, f.mode, b.bytes
        FROM workspace_revision_files f
        LEFT JOIN workspace_blobs b
          ON b.tenant_id = f.tenant_id AND b.sha256 = f.sha256
        WHERE f.tenant_id = $1 AND f.workspace_id = $2::uuid AND f.revision = $3
        ORDER BY f.path
        ",
    )
    .bind(tenant)
    .bind(&workspace_id)
    .bind(requested)
    .fetch_all(pool)
    .await
    .map_err(map_uuid)?;
    let mut tree = Tree::new();
    for (path, mode, bytes) in rows {
        let Some(data) = bytes else {
            return Err(workspace_store::blob_missing(&workspace_id, None, &path));
        };
        let symlink = mode == crate::workspace::SYMLINK_MODE;
        let executable = mode & 0o111 != 0;
        tree.insert(
            path,
            TreeFile {
                data,
                executable,
                symlink,
            },
        );
    }
    Ok((meta, requested, tree))
}

fn map_uuid(error: sqlx::Error) -> AppError {
    match error {
        sqlx::Error::Database(ref db) if db.code().as_deref() == Some("22P02") => {
            AppError::BadRequest("invalid id".to_owned())
        }
        other => AppError::Database(other),
    }
}

/// Validate a scope and return the selected UTF-8 files.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid path prefix or glob.
pub(crate) fn select_scope<'a>(
    tree: &'a Tree,
    scope: &Scope,
) -> Result<BTreeMap<&'a str, &'a str>, AppError> {
    scope.select(tree).map_err(AppError::BadRequest)
}

/// Build a text-only tree containing only the files `scope` selects.
///
/// # Errors
///
/// `AppError::BadRequest` for an invalid path prefix or glob.
pub(crate) fn filtered_text_tree(tree: &Tree, scope: &Scope) -> Result<Tree, AppError> {
    let selected = select_scope(tree, scope)?;
    let mut out = Tree::new();
    for (path, text) in selected {
        out.insert(
            path.to_owned(),
            TreeFile::regular(text.as_bytes().to_vec(), false),
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routes::annotations::engine::types::{
        DEFAULT_EVIDENCE_ITEMS, MAX_SOURCE_SLICE_BYTES, MAX_SOURCE_TOTAL_BYTES,
    };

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

    fn draft(max_items: u32) -> BundleDraft {
        BundleDraft::new(
            "test",
            None,
            "00000000-0000-4000-8000-000000000001".to_owned(),
            3,
            Some(3),
            EvidenceScopeView {
                path_prefix: None,
                include: Vec::new(),
                exclude: Vec::new(),
                languages: Vec::new(),
            },
            max_items,
            AiBoundary::new("no model call"),
        )
    }

    #[test]
    fn finish_sorts_caps_and_assigns_ids() {
        let tree = tree_of(&[("src/a.rs", "fn a() {}\nfn b() {\n  panic!();\n}\n")]);
        let mut draft = draft(2);
        draft.add_finding(
            RawFinding::new("hunt", "rust.b", "bug", "high", "B", "second").at_path(
                "src/a.rs",
                Some(3),
                Some(3),
            ),
        );
        draft.add_finding(
            RawFinding::new("hunt", "rust.a", "bug", "low", "A", "first").at_path(
                "src/a.rs",
                Some(1),
                Some(1),
            ),
        );
        draft.add_finding(RawFinding::new(
            "hunt", "rust.c", "bug", "info", "C", "third",
        ));
        let bundle = draft.finish(&tree);
        assert_eq!(bundle.schema, EVIDENCE_SCHEMA);
        assert_eq!(bundle.findings.len(), 2);
        assert!(bundle.truncated);
        assert_eq!(bundle.findings[0].rule_id, "rust.b");
        assert_eq!(bundle.findings[0].id, "f-0001");
        assert_eq!(bundle.findings[1].rule_id, "rust.a");
        assert_eq!(bundle.findings[1].id, "f-0002");
        assert_ne!(bundle.digest, "");
    }

    #[test]
    fn slices_are_bounded_cited_and_ordered() {
        let long_line = "x".repeat(MAX_SOURCE_SLICE_BYTES + 100);
        let tree = tree_of(&[
            ("src/a.rs", &format!("line1\nline2\n{long_line}\nline4\n")),
            ("src/b.rs", "alpha\nbeta\n"),
        ]);
        let mut draft = draft(DEFAULT_EVIDENCE_ITEMS);
        draft.add_slice("src/b.rs", 1, 2);
        draft.add_slice("src/a.rs", 1, 3);
        draft.add_slice("src/a.rs", 1, 3);
        let bundle = draft.finish(&tree);
        assert_eq!(bundle.source_slices.len(), 2);
        assert_eq!(bundle.source_slices[0].path, "src/a.rs");
        assert_eq!(bundle.source_slices[0].start_line, 1);
        assert_eq!(bundle.source_slices[0].end_line, 3);
        assert!(bundle.source_slices[0].truncated);
        assert!(bundle.source_slices[0].bytes <= MAX_SOURCE_SLICE_BYTES);
        assert_eq!(bundle.source_slices[1].path, "src/b.rs");
        assert_eq!(bundle.source_slices[1].text, "alpha\nbeta");
        let citing: Vec<_> = bundle
            .citations
            .iter()
            .filter(|citation| citation.kind == "file_range")
            .collect();
        assert_eq!(citing.len(), 2);
        assert!(
            bundle
                .citations
                .iter()
                .any(|c| c.kind == "workspace_revision")
        );
        assert!(bundle.truncated);
    }

    #[test]
    fn total_slice_budget_stops_and_marks_truncated() {
        let line = "y".repeat(MAX_SOURCE_SLICE_BYTES);
        let mut files = Vec::new();
        for index in 0..(MAX_SOURCE_TOTAL_BYTES / MAX_SOURCE_SLICE_BYTES + 5) {
            let path = format!("src/f{index}.txt");
            files.push((path, line.clone()));
        }
        let mut tree = Tree::new();
        for (path, text) in &files {
            tree.insert(
                path.clone(),
                TreeFile::regular(text.as_bytes().to_vec(), false),
            );
        }
        let mut draft = draft(200);
        for (path, _) in &files {
            draft.add_slice(path.clone(), 1, 1);
        }
        let bundle = draft.finish(&tree);
        let total: usize = bundle.source_slices.iter().map(|slice| slice.bytes).sum();
        assert!(total <= MAX_SOURCE_TOTAL_BYTES);
        assert!(bundle.truncated);
    }

    #[test]
    fn digest_is_deterministic_for_same_input() {
        let tree = tree_of(&[("a.txt", "one\ntwo\n")]);
        let build = || {
            let mut draft = draft(50);
            draft.add_finding(RawFinding::new("src", "r", "c", "low", "t", "m").at_path(
                "a.txt",
                Some(1),
                Some(1),
            ));
            draft.add_signal("s", "available", None, json!({}));
            draft.finish(&tree)
        };
        let first = build();
        let second = build();
        assert_eq!(first.digest, second.digest);
        assert_eq!(first.findings, second.findings);
        assert_eq!(first.source_slices, second.source_slices);
    }

    #[test]
    fn binary_and_missing_paths_produce_no_slice() {
        let mut tree = Tree::new();
        tree.insert(
            "bin.dat".to_owned(),
            TreeFile::regular(vec![0, 1, 2], false),
        );
        let mut draft = draft(10);
        draft.add_slice("bin.dat", 1, 1);
        draft.add_slice("missing.rs", 1, 1);
        let bundle = draft.finish(&tree);
        assert_eq!(bundle.source_slices.len(), 0);
        assert_eq!(bundle.citations.len(), 1);
        assert_eq!(bundle.citations[0].kind, "workspace_revision");
    }
}
