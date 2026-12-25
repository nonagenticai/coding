//! Deterministic `documentation` analysis family (`coding.documentation/1`).
//!
//! Reports public-symbol documentation coverage (documented/total and basis points, repo-wide
//! and per file), `missing_doc` findings, a `todo_comment` inventory, `commented_code` blocks,
//! heuristic `stale_reference` findings over comments and markdown (checked through the
//! claim-reference validators), exact `broken_relative_link` findings for markdown links, and
//! `docs_out_of_sync` for a changed public API only when `input.analyze.changed` supplies
//! `changed_lines`. Every eligible in-scope file is accounted for in the coverage partition;
//! an incomplete scan is degraded and never reported clean.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

use crate::domain::{AnalyzeScope, ChangedLineRange, ChangedSpec, DocumentationOptions};
use crate::intelligence::claim_references;
use crate::runner::analysis::{
    MAX_ANALYSIS_WALK_FILES, MAX_ANALYZE_FILE_BYTES, ScopeFilter, collect_source_files,
};
use crate::runner::clean_code::{
    canonical_documentation_findings, findings_artifact, severity_histogram,
};
use crate::runner::result::{
    DOCUMENTATION_CONTRACT, DOCUMENTATION_ENGINE_NAME, DOCUMENTATION_ENGINE_VERSION,
    DocumentationCoverage, DocumentationCoveragePartition, DocumentationEngine,
    DocumentationFileMetric, DocumentationFinding, DocumentationMetrics, DocumentationReport,
    FamilyCheck, FamilyCheckStatus, ReportArtifact,
};
use crate::symbols::{self, Outline, Symbol};
use crate::workspace::{Tree, TreeFile};

/// Default maximum number of eligible files the documentation family reads from one tree.
pub const MAX_DOCUMENTATION_FILES: usize = 5_000;
/// Maximum findings returned in one documentation report.
pub const MAX_DOCUMENTATION_FINDINGS: usize = 100;
/// Maximum per-file coverage rows returned in one documentation report.
pub const MAX_DOCUMENTATION_FILE_METRICS: usize = 100;
/// Maximum source and markdown bytes the family reads from one tree.
pub const MAX_DOCUMENTATION_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum public and private symbols indexed before the scan is marked incomplete.
pub const MAX_DOCUMENTATION_SYMBOLS: u64 = 20_000;
/// Maximum stale-reference tokens inspected in one file.
const MAX_STALE_TOKENS_PER_FILE: usize = 100;
/// Maximum claim-reference symbol validations per run.
const MAX_SYMBOL_VALIDATIONS: usize = 64;
/// Maximum markdown links inspected in one file.
const MAX_LINKS_PER_FILE: usize = 200;
/// Maximum evidence characters kept on one finding.
const MAX_EVIDENCE_CHARS: usize = 160;

static MD_LINK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"!?\[([^\]]*)\]\(([^)]+)\)").expect("md link regex compiles"));
static BACKTICK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"`([^`\n]+)`").expect("backtick regex compiles"));
static IDENT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z_][A-Za-z0-9_]*").expect("ident regex compiles"));
static WORD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\S+").expect("word regex compiles"));

/// Source languages the documentation family parses for public symbols.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DocLang {
    Rust,
    Python,
    JavaScript,
    TypeScript,
    Tsx,
    Go,
    C,
    Cpp,
    Java,
    CSharp,
}

/// Run the `documentation` family over one materialised tree.
///
/// # Errors
///
/// A message when the request's analyze scope globs fail to compile.
#[allow(clippy::too_many_lines)] // reason: one linear walk, symbol pass, scan pass and report assembly.
pub(crate) fn analyze(
    dir: &Path,
    scope: &AnalyzeScope,
    options: &DocumentationOptions,
    changed: Option<&ChangedSpec>,
) -> Result<(DocumentationReport, Option<ReportArtifact>), String> {
    let filter = ScopeFilter::from_scope(scope)?;
    let cap = options.max_files.map_or(MAX_DOCUMENTATION_FILES, |value| {
        usize::try_from(value)
            .unwrap_or(MAX_DOCUMENTATION_FILES)
            .max(1)
    });
    let (paths, walk_truncated) = collect_source_files(dir, MAX_ANALYSIS_WALK_FILES);
    let mut partition = DocumentationCoveragePartition::default();
    let mut tree = Tree::new();
    let mut bytes_read: u64 = 0;
    let file_byte_cap = u64::try_from(MAX_ANALYZE_FILE_BYTES).unwrap_or(u64::MAX);
    for relative in paths {
        partition.files_walked = partition.files_walked.saturating_add(1);
        if !filter.in_scope(&relative) {
            partition.files_outside_scope = partition.files_outside_scope.saturating_add(1);
            continue;
        }
        partition.files_eligible = partition.files_eligible.saturating_add(1);
        if !is_documentation_file(&relative) {
            partition.files_skipped.unsupported_language = partition
                .files_skipped
                .unsupported_language
                .saturating_add(1);
            continue;
        }
        if usize::try_from(partition.files_analyzed).unwrap_or(usize::MAX) >= cap {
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
        if bytes_read.saturating_add(metadata.len()) > MAX_DOCUMENTATION_BYTES {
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
        tree.insert(relative, TreeFile::regular(text.into_bytes(), false));
    }
    debug_assert!(
        partition.partition_valid(),
        "documentation coverage partition invariant violated: {partition:?}"
    );

    // Phase A: per-file public-symbol coverage, the workspace symbol index and missing docs.
    let mut findings: Vec<DocumentationFinding> = Vec::new();
    let mut defined_names: BTreeSet<String> = BTreeSet::new();
    let mut public_symbols: Vec<PublicSymbolInfo> = Vec::new();
    let mut file_metrics: Vec<DocumentationFileMetric> = Vec::new();
    let mut documented_total: u64 = 0;
    let mut symbols_total: u64 = 0;
    let mut symbols_truncated = false;
    for (path, file) in &tree {
        let Some(lang) = doc_lang(path) else {
            continue;
        };
        let Ok(text) = std::str::from_utf8(&file.data) else {
            continue;
        };
        let analyzed = analyze_file_symbols(path, lang, text);
        if symbols_total.saturating_add(analyzed.total_symbols) > MAX_DOCUMENTATION_SYMBOLS {
            symbols_truncated = true;
            break;
        }
        documented_total = documented_total.saturating_add(analyzed.documented_symbols);
        symbols_total = symbols_total.saturating_add(analyzed.total_symbols);
        defined_names.extend(analyzed.symbol_names);
        public_symbols.extend(analyzed.public_symbols);
        findings.extend(analyzed.missing_findings);
        if analyzed.total_symbols > 0 && file_metrics.len() < MAX_DOCUMENTATION_FILE_METRICS {
            let (bp, _) = coverage_bp(analyzed.documented_symbols, analyzed.total_symbols);
            file_metrics.push(DocumentationFileMetric {
                path: path.clone(),
                documented_symbols: analyzed.documented_symbols,
                total_symbols: analyzed.total_symbols,
                doc_coverage_bp: bp,
            });
        }
    }

    // Phase B: inventories, stale references, broken relative links and commented-out code.
    let mut stale = StaleScanner::new(&tree, &defined_names);
    for (path, file) in &tree {
        let Ok(text) = std::str::from_utf8(&file.data) else {
            continue;
        };
        let markdown = is_markdown_path(path);
        let lang = doc_lang(path);
        let mut block_state = BlockComment::default();
        let mut commented_run: Vec<(u32, String)> = Vec::new();
        let mut stale_seen: BTreeSet<String> = BTreeSet::new();
        let mut tokens_this_file: usize = 0;
        let mut links_this_file: usize = 0;
        for (index, raw_line) in text.lines().enumerate() {
            let line_no = u32::try_from(index.saturating_add(1)).unwrap_or(u32::MAX);
            if markdown {
                push_todo_finding(&mut findings, path, line_no, raw_line);
                scan_markdown_links(
                    path,
                    line_no,
                    raw_line,
                    &tree,
                    &mut findings,
                    &mut links_this_file,
                );
                let cleaned = strip_markdown_links(raw_line);
                stale.scan_text(
                    path,
                    line_no,
                    &cleaned,
                    &mut stale_seen,
                    &mut tokens_this_file,
                );
                continue;
            }
            let Some(lang) = lang else {
                continue;
            };
            let comment = extract_comment(lang, raw_line, &mut block_state);
            if let Some(comment) = &comment {
                push_todo_finding(&mut findings, path, line_no, &comment.text);
                stale.scan_text(
                    path,
                    line_no,
                    &comment.text,
                    &mut stale_seen,
                    &mut tokens_this_file,
                );
            }
            let raw_trimmed = raw_line.trim_start();
            let is_doc_comment = raw_trimmed.starts_with("///")
                || raw_trimmed.starts_with("//!")
                || raw_trimmed.starts_with("/**")
                || raw_trimmed.starts_with("/*!");
            let has_todo = comment
                .as_ref()
                .is_some_and(|line| contains_todo_marker(&line.text));
            match &comment {
                Some(line) if line.full_line && !is_doc_comment && !has_todo => {
                    commented_run.push((line_no, line.text.clone()));
                }
                _ => flush_commented_run(&mut commented_run, path, &mut findings),
            }
        }
        flush_commented_run(&mut commented_run, path, &mut findings);
    }
    findings.extend(std::mem::take(&mut stale.findings));

    let (docs_sync_check, docs_sync_findings) = docs_sync(changed, &public_symbols, &tree);
    findings.extend(docs_sync_findings);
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
    let findings_truncated = findings_total > MAX_DOCUMENTATION_FINDINGS;
    let severity_counts =
        severity_histogram(findings.iter().map(|finding| finding.severity.as_str()));
    let artifact = if findings_truncated {
        findings_artifact(
            "documentation",
            &canonical_documentation_findings(None, &findings),
        )
    } else {
        None
    };
    findings.truncate(MAX_DOCUMENTATION_FINDINGS);

    let complete = partition.files_skipped.cap == 0
        && partition.files_skipped.unreadable == 0
        && partition.files_skipped.too_large == 0
        && !walk_truncated
        && !symbols_truncated;
    let incomplete_reason = if complete {
        None
    } else if partition.files_skipped.cap > 0 {
        Some(format!(
            "coverage incomplete: {} eligible files skipped by the read cap",
            partition.files_skipped.cap
        ))
    } else if walk_truncated {
        Some("coverage incomplete: source walk cap reached".to_owned())
    } else if symbols_truncated {
        Some("coverage incomplete: symbol outline cap reached".to_owned())
    } else {
        Some(format!(
            "coverage incomplete: {} eligible files unreadable or too large",
            partition
                .files_skipped
                .unreadable
                .saturating_add(partition.files_skipped.too_large)
        ))
    };
    let base_status = if complete {
        FamilyCheckStatus::Computed
    } else {
        FamilyCheckStatus::Unverified
    };
    let (stale_status, stale_reason) = if let Some(reason) = &incomplete_reason {
        (FamilyCheckStatus::Unverified, Some(reason.clone()))
    } else if stale.budget_exhausted {
        (
            FamilyCheckStatus::Unverified,
            Some(
                "symbol validation budget exhausted; remaining references were not checked"
                    .to_owned(),
            ),
        )
    } else if stale.unverified {
        (
            FamilyCheckStatus::Unverified,
            Some("some symbol references could not be computed".to_owned()),
        )
    } else {
        (FamilyCheckStatus::Computed, None)
    };
    let checks = vec![
        FamilyCheck {
            name: "doc_coverage".to_owned(),
            status: base_status,
            reason: incomplete_reason.clone(),
        },
        FamilyCheck {
            name: "inventories".to_owned(),
            status: base_status,
            reason: incomplete_reason.clone(),
        },
        FamilyCheck {
            name: "stale_references".to_owned(),
            status: stale_status,
            reason: stale_reason,
        },
        FamilyCheck {
            name: "broken_links".to_owned(),
            status: base_status,
            reason: incomplete_reason,
        },
        docs_sync_check,
    ];
    let (doc_coverage_bp, doc_coverage_percent) = coverage_bp(documented_total, symbols_total);
    Ok((
        DocumentationReport {
            engine: DocumentationEngine {
                name: DOCUMENTATION_ENGINE_NAME,
                version: DOCUMENTATION_ENGINE_VERSION,
                contract: DOCUMENTATION_CONTRACT,
            },
            metrics: DocumentationMetrics {
                documented_symbols: documented_total,
                total_symbols: symbols_total,
                doc_coverage_bp,
                doc_coverage_percent,
                files_analyzed: partition.files_analyzed,
                files: file_metrics,
            },
            findings,
            findings_total,
            findings_truncated,
            coverage: DocumentationCoverage {
                complete,
                partition,
            },
            checks,
            severity_counts,
            findings_artifact: None,
        },
        artifact,
    ))
}

// ── file classification ─────────────────────────────────────────────────────────────────────

fn path_extension(path: &str) -> String {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let Some((_, extension)) = name.rsplit_once('.') else {
        return String::new();
    };
    extension.to_ascii_lowercase()
}

fn is_markdown_path(path: &str) -> bool {
    matches!(path_extension(path).as_str(), "md" | "markdown")
}

fn doc_lang(path: &str) -> Option<DocLang> {
    let extension = path_extension(path);
    Some(match extension.as_str() {
        "rs" => DocLang::Rust,
        "py" => DocLang::Python,
        "js" | "jsx" | "mjs" | "cjs" => DocLang::JavaScript,
        "ts" | "mts" | "cts" => DocLang::TypeScript,
        "tsx" => DocLang::Tsx,
        "go" => DocLang::Go,
        "c" | "h" => DocLang::C,
        "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" => DocLang::Cpp,
        "java" => DocLang::Java,
        "cs" => DocLang::CSharp,
        _ => return None,
    })
}

fn is_documentation_file(path: &str) -> bool {
    doc_lang(path).is_some() || is_markdown_path(path)
}

// ── coverage ────────────────────────────────────────────────────────────────────────────────

struct PublicSymbolInfo {
    path: String,
    name: String,
    kind: String,
    start_line: u32,
    end_line: u32,
    doc_span: Option<(u32, u32)>,
}

struct FileAnalysis {
    public_symbols: Vec<PublicSymbolInfo>,
    symbol_names: Vec<String>,
    missing_findings: Vec<DocumentationFinding>,
    documented_symbols: u64,
    total_symbols: u64,
}

fn analyze_file_symbols(path: &str, lang: DocLang, text: &str) -> FileAnalysis {
    let mut outline = Outline::default();
    symbols::parse_file_complete(path, text, &mut outline);
    let lines: Vec<&str> = text.lines().collect();
    let mut analysis = FileAnalysis {
        public_symbols: Vec::new(),
        symbol_names: Vec::new(),
        missing_findings: Vec::new(),
        documented_symbols: 0,
        total_symbols: 0,
    };
    for symbol in &outline.symbols {
        if symbol.name.is_empty() || symbol.name.starts_with('<') || symbol.kind == "impl" {
            continue;
        }
        analysis.symbol_names.push(symbol.name.clone());
        if !is_public_symbol(lang, symbol, &lines) {
            continue;
        }
        analysis.total_symbols = analysis.total_symbols.saturating_add(1);
        let doc_span = documentation_span(lang, &lines, symbol);
        if doc_span.is_some() {
            analysis.documented_symbols = analysis.documented_symbols.saturating_add(1);
        } else {
            analysis.missing_findings.push(DocumentationFinding {
                rule: "missing_doc".to_owned(),
                severity: "low".to_owned(),
                message: format!(
                    "Public {} `{}` has no documentation",
                    symbol.kind, symbol.name
                ),
                path: path.to_owned(),
                start_line: symbol.start_line,
                end_line: symbol.end_line,
                evidence: Some(clamp(
                    &format!("{} {}", symbol.kind, symbol.name),
                    MAX_EVIDENCE_CHARS,
                )),
                heuristic: false,
                hint: format!("Add a doc comment describing `{}`.", symbol.name),
            });
        }
        analysis.public_symbols.push(PublicSymbolInfo {
            path: path.to_owned(),
            name: symbol.name.clone(),
            kind: symbol.kind.clone(),
            start_line: symbol.start_line,
            end_line: symbol.end_line,
            doc_span,
        });
    }
    analysis
}

fn is_public_symbol(lang: DocLang, symbol: &Symbol, lines: &[&str]) -> bool {
    let Some(line_index) = usize::try_from(symbol.start_line)
        .ok()
        .and_then(|line| line.checked_sub(1))
    else {
        return false;
    };
    let declaration = lines.get(line_index).copied().unwrap_or("");
    let previous = line_index
        .checked_sub(1)
        .and_then(|index| lines.get(index).copied())
        .unwrap_or("");
    match lang {
        DocLang::Python => {
            if symbol.name.starts_with('_') {
                return false;
            }
            !symbol
                .parent
                .as_deref()
                .is_some_and(|parent| parent.rsplit('.').next().unwrap_or(parent).starts_with('_'))
        }
        DocLang::Rust => rust_is_public(declaration),
        DocLang::Go => symbol.name.chars().next().is_some_and(char::is_uppercase),
        DocLang::JavaScript | DocLang::TypeScript | DocLang::Tsx => {
            js_is_public(symbol, declaration, previous)
        }
        DocLang::Java | DocLang::CSharp => line_has_token(declaration, "public"),
        DocLang::C | DocLang::Cpp => !line_has_token(declaration, "static"),
    }
}

fn line_has_token(line: &str, wanted: &str) -> bool {
    line.split(|c: char| !c.is_alphanumeric() && c != '_')
        .any(|token| token == wanted)
}

fn rust_is_public(declaration: &str) -> bool {
    declaration.split_whitespace().any(|token| {
        token == "pub"
            || (token.starts_with("pub(")
                && !token.starts_with("pub(crate")
                && !token.starts_with("pub(super")
                && !token.starts_with("pub(self")
                && !token.starts_with("pub(in"))
    })
}

fn js_is_public(symbol: &Symbol, declaration: &str, previous: &str) -> bool {
    if symbol.name.starts_with('#') || symbol.name.starts_with('_') {
        return false;
    }
    if symbol.kind == "method" {
        return !line_has_token(declaration, "private")
            && !line_has_token(declaration, "protected");
    }
    line_has_token(declaration, "export") || line_has_token(previous, "export")
}

fn coverage_bp(documented: u64, total: u64) -> (u32, u32) {
    if total == 0 {
        return (10_000, 100);
    }
    let scaled = documented.saturating_mul(10_000).saturating_add(total / 2);
    let bp = u32::try_from((scaled / total).min(10_000)).unwrap_or(10_000);
    (bp, bp / 100)
}

// ── documentation spans and docstrings ──────────────────────────────────────────────────────

fn documentation_span(lang: DocLang, lines: &[&str], symbol: &Symbol) -> Option<(u32, u32)> {
    let start_line = usize::try_from(symbol.start_line).ok()?;
    if start_line == 0 || start_line > lines.len() {
        return None;
    }
    match lang {
        DocLang::Python => python_docstring_span(lines, start_line),
        DocLang::Rust => comment_doc_span(lines, start_line, true),
        DocLang::JavaScript
        | DocLang::TypeScript
        | DocLang::Tsx
        | DocLang::Go
        | DocLang::C
        | DocLang::Cpp
        | DocLang::Java
        | DocLang::CSharp => comment_doc_span(lines, start_line, false),
    }
}

#[allow(clippy::too_many_lines)] // reason: one linear walk upward over the contiguous doc block.
fn comment_doc_span(lines: &[&str], start_line: usize, rust: bool) -> Option<(u32, u32)> {
    let mut line_no = start_line - 1;
    let mut top: Option<u32> = None;
    let mut bottom: u32 = 0;
    while line_no >= 1 {
        let prev = lines[line_no - 1].trim();
        if prev.is_empty() {
            break;
        }
        if rust {
            if prev.starts_with("///") || prev.starts_with("//!") || prev.starts_with("#[doc") {
                if top.is_none() {
                    bottom = u32::try_from(line_no).unwrap_or(u32::MAX);
                }
                top = Some(u32::try_from(line_no).unwrap_or(u32::MAX));
                line_no -= 1;
                continue;
            }
            if prev.starts_with("*/") || prev.ends_with("*/") {
                if let Some(open_line) = find_block_open(lines, line_no) {
                    let open = lines[open_line - 1].trim();
                    if open.starts_with("/**") || open.starts_with("/*!") {
                        let start = u32::try_from(open_line).unwrap_or(u32::MAX);
                        let end = u32::try_from(line_no).unwrap_or(u32::MAX);
                        return Some((start, end));
                    }
                }
                break;
            }
            if prev.starts_with("#[") {
                line_no -= 1;
                continue;
            }
            break;
        }
        if prev.contains("/*") && prev.ends_with("*/") {
            let line = u32::try_from(line_no).unwrap_or(u32::MAX);
            return Some((line, line));
        }
        if prev.starts_with("*/") || prev.ends_with("*/") {
            if let Some(open_line) = find_block_open(lines, line_no) {
                let start = u32::try_from(open_line).unwrap_or(u32::MAX);
                let end = u32::try_from(line_no).unwrap_or(u32::MAX);
                return Some((start, end));
            }
            break;
        }
        if prev.starts_with("//") || prev.starts_with('*') || prev.starts_with("/*") {
            if top.is_none() {
                bottom = u32::try_from(line_no).unwrap_or(u32::MAX);
            }
            top = Some(u32::try_from(line_no).unwrap_or(u32::MAX));
            line_no -= 1;
            continue;
        }
        if prev.starts_with('@')
            || prev.starts_with("#[")
            || prev == "export"
            || prev.starts_with("export ")
        {
            line_no -= 1;
            continue;
        }
        break;
    }
    top.map(|start| (start, bottom))
}

fn find_block_open(lines: &[&str], end_line: usize) -> Option<usize> {
    let mut line_no = end_line;
    while line_no >= 1 {
        if lines[line_no - 1].contains("/*") {
            return Some(line_no);
        }
        line_no -= 1;
    }
    None
}

fn python_docstring_span(lines: &[&str], start_line: usize) -> Option<(u32, u32)> {
    let mut header_index = start_line - 1;
    while header_index < lines.len() {
        if lines[header_index].trim().ends_with(':') {
            break;
        }
        header_index += 1;
    }
    if header_index >= lines.len() {
        return None;
    }
    let mut index = header_index + 1;
    while index < lines.len() {
        let trimmed = lines[index].trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            index += 1;
            continue;
        }
        let (offset, quote, triple) = python_string_literal(trimmed)?;
        let start = u32::try_from(index + 1).unwrap_or(u32::MAX);
        if !triple {
            return Some((start, start));
        }
        let after_open = &trimmed[offset + quote.len()..];
        if after_open.contains(quote) {
            return Some((start, start));
        }
        let mut end_index = index + 1;
        while end_index < lines.len() {
            if lines[end_index].contains(quote) {
                let end = u32::try_from(end_index + 1).unwrap_or(u32::MAX);
                return Some((start, end));
            }
            end_index += 1;
        }
        let end = u32::try_from(lines.len()).unwrap_or(u32::MAX);
        return Some((start, end));
    }
    None
}

fn python_string_literal(trimmed: &str) -> Option<(usize, &'static str, bool)> {
    let mut offset = 0usize;
    for ch in trimmed.chars() {
        if matches!(ch, 'r' | 'R' | 'b' | 'B' | 'u' | 'U' | 'f' | 'F') {
            offset += ch.len_utf8();
        } else {
            break;
        }
    }
    let rest = &trimmed[offset..];
    for quote in ["\"\"\"", "'''"] {
        if rest.starts_with(quote) {
            return Some((offset, quote, true));
        }
    }
    for quote in ["\"", "'"] {
        if rest.starts_with(quote) {
            return Some((offset, quote, false));
        }
    }
    None
}

// ── comment extraction ──────────────────────────────────────────────────────────────────────

#[derive(Debug, Default)]
struct BlockComment {
    in_block: bool,
    full_line: bool,
}

struct CommentLine {
    text: String,
    full_line: bool,
}

fn extract_comment(lang: DocLang, line: &str, state: &mut BlockComment) -> Option<CommentLine> {
    if state.in_block {
        if let Some(end) = line.find("*/") {
            let text = strip_block_star(&line[..end]);
            let full_line = state.full_line;
            state.in_block = false;
            state.full_line = false;
            return Some(CommentLine { text, full_line });
        }
        let text = strip_block_star(line);
        return Some(CommentLine {
            text,
            full_line: state.full_line,
        });
    }
    let first_non_ws = line
        .char_indices()
        .find(|(_, ch)| !ch.is_whitespace())
        .map(|(index, _)| index);
    let bytes = line.as_bytes();
    let slash_comments = lang != DocLang::Python;
    let hash_comments = lang == DocLang::Python;
    let mut index = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    while index < bytes.len() {
        let byte = bytes[index];
        if let Some(active) = quote {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == active {
                quote = None;
            }
            index += 1;
            continue;
        }
        match byte {
            b'"' | b'`' => {
                quote = Some(byte);
                index += 1;
            }
            b'\'' => {
                let is_lifetime = lang == DocLang::Rust
                    && bytes.get(index + 1).is_some_and(u8::is_ascii_alphabetic)
                    && bytes.get(index + 2) != Some(&b'\'');
                if !is_lifetime {
                    quote = Some(byte);
                }
                index += 1;
            }
            b'/' if slash_comments && bytes.get(index + 1) == Some(&b'/') => {
                let text = line[index + 2..].trim().to_owned();
                return Some(CommentLine {
                    text,
                    full_line: first_non_ws == Some(index),
                });
            }
            b'/' if slash_comments && bytes.get(index + 1) == Some(&b'*') => {
                let full_line = first_non_ws == Some(index);
                let after = index + 2;
                if let Some(offset) = line[after..].find("*/") {
                    let text = strip_block_star(&line[after..after + offset]);
                    return Some(CommentLine { text, full_line });
                }
                state.in_block = true;
                state.full_line = full_line;
                let text = strip_block_star(&line[after..]);
                return Some(CommentLine { text, full_line });
            }
            b'#' if hash_comments => {
                let text = line[index + 1..].trim().to_owned();
                return Some(CommentLine {
                    text,
                    full_line: first_non_ws == Some(index),
                });
            }
            _ => index += 1,
        }
    }
    None
}

fn strip_block_star(text: &str) -> String {
    text.trim().trim_start_matches('*').trim().to_owned()
}

// ── TODO inventory and commented-out code ───────────────────────────────────────────────────

fn contains_todo_marker(text: &str) -> bool {
    text.split(|c: char| !c.is_alphanumeric() && c != '_')
        .any(|token| token == "TODO" || token == "FIXME")
}

fn push_todo_finding(
    findings: &mut Vec<DocumentationFinding>,
    path: &str,
    line_no: u32,
    text: &str,
) {
    if !contains_todo_marker(text) {
        return;
    }
    let marker = if text
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .any(|token| token == "FIXME")
    {
        "FIXME"
    } else {
        "TODO"
    };
    let snippet = clamp(text, MAX_EVIDENCE_CHARS);
    findings.push(DocumentationFinding {
        rule: "todo_comment".to_owned(),
        severity: "low".to_owned(),
        message: format!("{marker} comment: {snippet}"),
        path: path.to_owned(),
        start_line: line_no,
        end_line: line_no,
        evidence: Some(snippet),
        heuristic: false,
        hint: "Resolve the TODO/FIXME comment or link it to a tracked issue.".to_owned(),
    });
}

fn flush_commented_run(
    run: &mut Vec<(u32, String)>,
    path: &str,
    findings: &mut Vec<DocumentationFinding>,
) {
    if run.is_empty() {
        return;
    }
    let start_line = run[0].0;
    let end_line = run[run.len() - 1].0;
    let line_count = run.len();
    let mut code_lines = 0usize;
    let mut first_code: Option<String> = None;
    for (_, text) in run.iter() {
        let cleaned = text.trim().trim_start_matches('*').trim();
        if is_code_like(cleaned) {
            code_lines += 1;
            if first_code.is_none() {
                first_code = Some(cleaned.to_owned());
            }
        }
    }
    let single_strong = line_count == 1 && first_code.as_deref().is_some_and(is_strong_code_line);
    let majority = line_count >= 2 && code_lines > 0 && code_lines.saturating_mul(2) >= line_count;
    if code_lines >= 2 || majority || single_strong {
        let evidence = first_code.unwrap_or_else(|| run[0].1.clone());
        findings.push(DocumentationFinding {
            rule: "commented_code".to_owned(),
            severity: "low".to_owned(),
            message: format!("Commented-out code block ({line_count} lines)"),
            path: path.to_owned(),
            start_line,
            end_line,
            evidence: Some(clamp(&evidence, MAX_EVIDENCE_CHARS)),
            heuristic: false,
            hint: "Remove commented-out code; version control preserves history.".to_owned(),
        });
    }
    run.clear();
}

const CODE_PREFIXES: &[&str] = &[
    "def ",
    "class ",
    "fn ",
    "pub fn ",
    "pub struct ",
    "pub enum ",
    "pub trait ",
    "function ",
    "const ",
    "let ",
    "var ",
    "import ",
    "from ",
    "return ",
    "struct ",
    "enum ",
    "trait ",
    "impl ",
    "async fn ",
    "raise ",
    "print(",
    "console.log(",
    "println!(",
    "func ",
    "package ",
];

fn is_code_like(content: &str) -> bool {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if CODE_PREFIXES.iter().any(|prefix| lower.starts_with(prefix)) {
        return true;
    }
    let without_suffix = trimmed
        .strip_suffix(';')
        .or_else(|| trimmed.strip_suffix('{'))
        .or_else(|| trimmed.strip_suffix('}'));
    if let Some(prefix) = without_suffix {
        let prefix = prefix.trim();
        if prefix.len() >= 2
            && prefix
                .chars()
                .last()
                .is_some_and(|last| last.is_alphanumeric() || matches!(last, ')' | ']' | '_'))
        {
            return true;
        }
    }
    has_assignment(trimmed)
        || has_call(trimmed)
        || trimmed.contains("->")
        || trimmed.contains("=>")
        || trimmed.contains("==")
        || trimmed.contains("!=")
}

fn is_strong_code_line(content: &str) -> bool {
    if content.is_empty() {
        return false;
    }
    let lower = content.to_ascii_lowercase();
    CODE_PREFIXES.iter().any(|prefix| lower.starts_with(prefix))
        || has_assignment(content)
        || content.ends_with(';')
        || content.ends_with('}')
        || content.contains("()")
}

fn has_assignment(trimmed: &str) -> bool {
    let bytes = trimmed.as_bytes();
    for (index, byte) in bytes.iter().enumerate() {
        if *byte != b'=' {
            continue;
        }
        let prev = index.checked_sub(1).map(|position| bytes[position]);
        let next = bytes.get(index + 1).copied();
        if matches!(next, Some(b'=' | b'>'))
            || matches!(prev, Some(b'=' | b'!' | b'<' | b'>' | b'-'))
        {
            continue;
        }
        let left = trimmed[..index].trim();
        if left.is_empty() {
            continue;
        }
        let first = left.chars().next().unwrap_or(' ');
        let last = left.chars().last().unwrap_or(' ');
        if (first.is_ascii_alphabetic() || matches!(first, '_' | '.' | '#'))
            && (last.is_alphanumeric() || matches!(last, '_' | ')' | ']'))
        {
            return true;
        }
    }
    false
}

fn has_call(trimmed: &str) -> bool {
    let Some(open) = trimmed.find('(') else {
        return false;
    };
    if !trimmed.contains(')') {
        return false;
    }
    let before = trimmed[..open].trim_end();
    before
        .chars()
        .last()
        .is_some_and(|last| last.is_alphanumeric() || matches!(last, '_' | '!'))
}

// ── markdown links ──────────────────────────────────────────────────────────────────────────

fn strip_markdown_links(line: &str) -> String {
    MD_LINK_RE.replace_all(line, " ").into_owned()
}

fn scan_markdown_links(
    path: &str,
    line_no: u32,
    line: &str,
    tree: &Tree,
    findings: &mut Vec<DocumentationFinding>,
    count: &mut usize,
) {
    for caps in MD_LINK_RE.captures_iter(line) {
        if *count >= MAX_LINKS_PER_FILE {
            break;
        }
        *count += 1;
        let Some(target_match) = caps.get(2) else {
            continue;
        };
        let raw_target = target_match.as_str().trim();
        let target = raw_target
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_matches(['<', '>']);
        let path_part = target.split(['#', '?']).next().unwrap_or("");
        if path_part.is_empty() || is_external_target(path_part) {
            continue;
        }
        let resolved = resolve_relative_path(path, path_part);
        match resolved {
            Some(resolved) if tree_path_exists(tree, &resolved) => {}
            Some(resolved) => {
                findings.push(broken_link_finding(path, line_no, raw_target, &resolved));
            }
            None => findings.push(broken_link_finding(path, line_no, raw_target, path_part)),
        }
    }
}

fn broken_link_finding(
    path: &str,
    line_no: u32,
    raw_target: &str,
    resolved: &str,
) -> DocumentationFinding {
    DocumentationFinding {
        rule: "broken_relative_link".to_owned(),
        severity: "warning".to_owned(),
        message: format!("Broken relative link `{raw_target}`: target `{resolved}` does not exist"),
        path: path.to_owned(),
        start_line: line_no,
        end_line: line_no,
        evidence: Some(clamp(raw_target, MAX_EVIDENCE_CHARS)),
        heuristic: false,
        hint: format!("Fix or remove the broken link `{raw_target}`."),
    }
}

fn is_external_target(target: &str) -> bool {
    target.contains("://")
        || target.starts_with('/')
        || target.starts_with('#')
        || target.starts_with("mailto:")
        || target.starts_with("tel:")
        || target.starts_with("javascript:")
        || target.starts_with("data:")
}

fn resolve_relative_path(markdown_path: &str, target: &str) -> Option<String> {
    let base_dir = markdown_path.rsplit_once('/').map_or("", |(dir, _)| dir);
    let mut segments: Vec<&str> = if base_dir.is_empty() {
        Vec::new()
    } else {
        base_dir.split('/').collect()
    };
    for segment in target.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop()?;
            }
            other => segments.push(other),
        }
    }
    if segments.is_empty() {
        return None;
    }
    Some(segments.join("/"))
}

fn tree_path_exists(tree: &Tree, path: &str) -> bool {
    if tree.contains_key(path) {
        return true;
    }
    let prefix = format!("{path}/");
    tree.keys().any(|key| key.starts_with(&prefix))
}

// ── stale references ────────────────────────────────────────────────────────────────────────

const STOP_WORDS: &[&str] = &[
    "fn",
    "pub",
    "let",
    "mut",
    "const",
    "var",
    "def",
    "class",
    "function",
    "return",
    "import",
    "from",
    "struct",
    "enum",
    "trait",
    "impl",
    "match",
    "async",
    "await",
    "self",
    "this",
    "true",
    "false",
    "null",
    "none",
    "if",
    "else",
    "for",
    "while",
    "loop",
    "break",
    "continue",
    "try",
    "catch",
    "except",
    "finally",
    "raise",
    "throw",
    "new",
    "type",
    "interface",
    "public",
    "private",
    "protected",
    "static",
    "void",
    "int",
    "str",
    "string",
    "bool",
    "boolean",
    "float",
    "double",
    "char",
    "byte",
    "use",
    "mod",
    "crate",
    "super",
    "where",
    "in",
    "is",
    "as",
    "not",
    "and",
    "or",
    "todo",
    "fixme",
    "xxx",
    "hack",
    "the",
    "with",
    "see",
    "also",
    "note",
    "warning",
    "example",
    "returns",
    "args",
    "param",
    "params",
    "method",
    "function",
    "value",
    "error",
];

const PATH_EXTENSIONS: &[&str] = &[
    "rs", "py", "js", "jsx", "mjs", "cjs", "ts", "tsx", "go", "c", "h", "cc", "cpp", "hpp", "java",
    "cs", "md", "markdown", "sql", "toml", "json", "yaml", "yml", "sh", "txt", "html", "css",
];

enum SymbolCheck {
    Found,
    Missing,
    Unverified,
}

struct StaleScanner<'a> {
    tree: &'a Tree,
    defined_names: &'a BTreeSet<String>,
    validation_budget: usize,
    budget_exhausted: bool,
    unverified: bool,
    findings: Vec<DocumentationFinding>,
}

impl<'a> StaleScanner<'a> {
    fn new(tree: &'a Tree, defined_names: &'a BTreeSet<String>) -> Self {
        Self {
            tree,
            defined_names,
            validation_budget: MAX_SYMBOL_VALIDATIONS,
            budget_exhausted: false,
            unverified: false,
            findings: Vec::new(),
        }
    }

    #[allow(clippy::too_many_lines)] // reason: one bounded extraction over one text line.
    fn scan_text(
        &mut self,
        path: &str,
        line_no: u32,
        text: &str,
        seen: &mut BTreeSet<String>,
        tokens: &mut usize,
    ) {
        let mut prose = String::new();
        let mut last = 0usize;
        for caps in BACKTICK_RE.captures_iter(text) {
            let Some(full) = caps.get(0) else {
                continue;
            };
            let Some(inner) = caps.get(1) else {
                continue;
            };
            prose.push_str(&text[last..full.start()]);
            prose.push(' ');
            last = full.end();
            if *tokens >= MAX_STALE_TOKENS_PER_FILE {
                continue;
            }
            let token = trim_token(inner.as_str());
            if token.is_empty()
                || token.chars().any(char::is_whitespace)
                || token.chars().count() > 256
            {
                continue;
            }
            if looks_like_path(token) {
                self.check_path(path, line_no, token, seen, tokens);
            } else if is_symbol_token(token) {
                let name = token.strip_suffix("()").unwrap_or(token);
                if name.len() >= 3 && !is_stop_word(name) {
                    self.check_symbol(path, line_no, token, seen, tokens);
                }
            }
        }
        if last < text.len() {
            prose.push_str(&text[last..]);
        }
        let mut symbol_text = String::new();
        for word in WORD_RE.find_iter(&prose) {
            let raw = word.as_str();
            let token = trim_token(raw);
            if token.is_empty() {
                symbol_text.push(' ');
                continue;
            }
            if looks_like_path(token) {
                if *tokens < MAX_STALE_TOKENS_PER_FILE {
                    self.check_path(path, line_no, token, seen, tokens);
                }
                symbol_text.push(' ');
            } else {
                symbol_text.push_str(raw);
                symbol_text.push(' ');
            }
        }
        for mat in IDENT_RE.find_iter(&symbol_text) {
            if *tokens >= MAX_STALE_TOKENS_PER_FILE {
                break;
            }
            let token = mat.as_str();
            if token.len() < 3 || is_stop_word(token) {
                continue;
            }
            let rest = &symbol_text[mat.end()..];
            let shaped =
                token.contains('_') || has_camel_case(token) || rest.trim_start().starts_with('(');
            if !shaped {
                continue;
            }
            self.check_symbol(path, line_no, token, seen, tokens);
        }
    }

    fn check_path(
        &mut self,
        path: &str,
        line_no: u32,
        token: &str,
        seen: &mut BTreeSet<String>,
        tokens: &mut usize,
    ) {
        let key = format!("{line_no}:path:{token}");
        if !seen.insert(key) {
            return;
        }
        *tokens = tokens.saturating_add(1);
        let (file_path, line) = split_path_line(token);
        match claim_references::validate_file_reference(self.tree, &file_path, line, true) {
            Ok(report) => {
                if report.valid == Some(false) {
                    self.findings.push(stale_finding(
                        path,
                        line_no,
                        token,
                        &format!(
                            "Stale reference `{token}`: path `{file_path}` does not exist in the \
                             workspace"
                        ),
                        &format!("Remove or update the stale path reference `{token}`."),
                    ));
                }
            }
            Err(_) => self.unverified = true,
        }
    }

    fn check_symbol(
        &mut self,
        path: &str,
        line_no: u32,
        token: &str,
        seen: &mut BTreeSet<String>,
        tokens: &mut usize,
    ) {
        let name = token.strip_suffix("()").unwrap_or(token);
        let key = format!("{line_no}:symbol:{name}");
        if !seen.insert(key) {
            return;
        }
        *tokens = tokens.saturating_add(1);
        let last = name.rsplit('.').next().unwrap_or(name);
        if self.defined_names.contains(name) || self.defined_names.contains(last) {
            return;
        }
        if self.validation_budget == 0 {
            self.budget_exhausted = true;
            return;
        }
        self.validation_budget -= 1;
        match symbol_validation(self.tree, name) {
            SymbolCheck::Found => {}
            SymbolCheck::Missing => self.findings.push(stale_finding(
                path,
                line_no,
                token,
                &format!("Stale reference `{name}`: symbol not found in the workspace"),
                &format!("Remove or update the stale symbol reference `{name}`."),
            )),
            SymbolCheck::Unverified => {
                // The claim validator abstained (for example the Rust macro guard sees the
                // name mentioned in this very comment), but the workspace symbol outline has
                // no definition for it: report the heuristic stale reference and keep the
                // check honest as unverified.
                self.unverified = true;
                self.findings.push(stale_finding(
                    path,
                    line_no,
                    token,
                    &format!("Stale reference `{name}`: symbol not found in the workspace"),
                    &format!("Remove or update the stale symbol reference `{name}`."),
                ));
            }
        }
    }
}

fn symbol_validation(tree: &Tree, name: &str) -> SymbolCheck {
    let mut computed = true;
    match claim_references::validate_function_reference(tree, name, None) {
        Ok(report) => match report.valid {
            Some(true) => return SymbolCheck::Found,
            Some(false) => {}
            None => computed = false,
        },
        Err(_) => return SymbolCheck::Unverified,
    }
    match claim_references::validate_class_reference(tree, name, None) {
        Ok(report) => match report.valid {
            Some(true) => SymbolCheck::Found,
            Some(false) => {
                if computed {
                    SymbolCheck::Missing
                } else {
                    SymbolCheck::Unverified
                }
            }
            None => SymbolCheck::Unverified,
        },
        Err(_) => SymbolCheck::Unverified,
    }
}

fn stale_finding(
    path: &str,
    line_no: u32,
    token: &str,
    message: &str,
    hint: &str,
) -> DocumentationFinding {
    DocumentationFinding {
        rule: "stale_reference".to_owned(),
        severity: "warning".to_owned(),
        message: message.to_owned(),
        path: path.to_owned(),
        start_line: line_no,
        end_line: line_no,
        evidence: Some(clamp(token, MAX_EVIDENCE_CHARS)),
        heuristic: true,
        hint: hint.to_owned(),
    }
}

fn trim_token(raw: &str) -> &str {
    let mut token = raw.trim().trim_start_matches(['(', '[', '{', '"', '\'']);
    loop {
        let trimmed = token
            .trim_end_matches(|ch: char| {
                matches!(
                    ch,
                    '.' | ',' | ';' | ':' | '!' | '?' | ')' | ']' | '}' | '"' | '\''
                )
            })
            .trim_end_matches('(');
        if trimmed.len() == token.len() {
            break;
        }
        token = trimmed;
    }
    token
}

fn split_path_line(token: &str) -> (String, Option<u32>) {
    if let Some((path, line)) = token.rsplit_once(':')
        && !path.is_empty()
        && !line.is_empty()
        && line.bytes().all(|byte| byte.is_ascii_digit())
        && let Ok(parsed) = line.parse::<u32>()
    {
        return (path.to_owned(), Some(parsed));
    }
    (token.to_owned(), None)
}

fn looks_like_path(token: &str) -> bool {
    if token.contains("://") || token.starts_with('/') || token.starts_with('#') {
        return false;
    }
    let (path, _) = split_path_line(token);
    let path = path.as_str();
    if path.contains('/') && path.chars().any(char::is_alphanumeric) {
        return true;
    }
    if path.ends_with('/') {
        return true;
    }
    path.rsplit_once('.').is_some_and(|(stem, extension)| {
        !stem.is_empty()
            && !extension.is_empty()
            && extension.chars().all(|ch| ch.is_ascii_alphanumeric())
            && PATH_EXTENSIONS.contains(&extension.to_ascii_lowercase().as_str())
    })
}

fn is_symbol_token(token: &str) -> bool {
    let name = token.strip_suffix("()").unwrap_or(token);
    if name.is_empty() || name.len() > 256 {
        return false;
    }
    name.split('.').all(is_identifier_segment)
}

fn is_identifier_segment(segment: &str) -> bool {
    let mut chars = segment.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

fn is_stop_word(token: &str) -> bool {
    STOP_WORDS
        .iter()
        .any(|word| word.eq_ignore_ascii_case(token))
}

fn has_camel_case(token: &str) -> bool {
    let mut previous_lower = false;
    for ch in token.chars() {
        if ch.is_uppercase() && previous_lower {
            return true;
        }
        previous_lower = ch.is_lowercase();
    }
    false
}

fn clamp(text: &str, max_chars: usize) -> String {
    let trimmed = text.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_owned();
    }
    let mut out: String = trimmed.chars().take(max_chars).collect();
    out.push_str("...");
    out
}

// ── docs-sync ───────────────────────────────────────────────────────────────────────────────

fn docs_sync(
    changed: Option<&ChangedSpec>,
    public_symbols: &[PublicSymbolInfo],
    tree: &Tree,
) -> (FamilyCheck, Vec<DocumentationFinding>) {
    let Some(changed) = changed else {
        return (
            FamilyCheck {
                name: "docs_sync".to_owned(),
                status: FamilyCheckStatus::NotComputed,
                reason: Some("changed_lines not supplied".to_owned()),
            },
            Vec::new(),
        );
    };
    if changed.changed_lines.is_empty() {
        let reason = if changed.base_revision.is_some() {
            "base_revision diff unavailable in runner; supply changed_lines"
        } else {
            "changed_lines not supplied"
        };
        return (
            FamilyCheck {
                name: "docs_sync".to_owned(),
                status: FamilyCheckStatus::NotComputed,
                reason: Some(reason.to_owned()),
            },
            Vec::new(),
        );
    }
    let mut ranges_by_file: BTreeMap<&str, Vec<(u32, u32)>> = BTreeMap::new();
    let mut markdown_changes: Vec<&ChangedLineRange> = Vec::new();
    for range in &changed.changed_lines {
        ranges_by_file
            .entry(range.path.as_str())
            .or_default()
            .push((range.start_line, range.end_line));
        if is_markdown_path(&range.path) {
            markdown_changes.push(range);
        }
    }
    let mut findings = Vec::new();
    for symbol in public_symbols {
        let Some(ranges) = ranges_by_file.get(symbol.path.as_str()) else {
            continue;
        };
        let declaration_changed = ranges
            .iter()
            .any(|&(start, end)| (start..=end).contains(&symbol.start_line));
        if !declaration_changed {
            continue;
        }
        let same_file_doc_changed = symbol.doc_span.is_some_and(|(doc_start, doc_end)| {
            ranges
                .iter()
                .any(|&(start, end)| start <= doc_end && end >= doc_start)
        });
        let markdown_doc_changed = markdown_changes
            .iter()
            .any(|range| markdown_range_mentions(tree, range, &symbol.name));
        if same_file_doc_changed || markdown_doc_changed {
            continue;
        }
        findings.push(DocumentationFinding {
            rule: "docs_out_of_sync".to_owned(),
            severity: "warning".to_owned(),
            message: format!(
                "Public {} `{}` changed without a matching documentation change",
                symbol.kind, symbol.name
            ),
            path: symbol.path.clone(),
            start_line: symbol.start_line,
            end_line: symbol.end_line,
            evidence: Some(clamp(&symbol.name, MAX_EVIDENCE_CHARS)),
            heuristic: false,
            hint: format!(
                "Update the documentation for `{}` to match the change.",
                symbol.name
            ),
        });
    }
    (
        FamilyCheck {
            name: "docs_sync".to_owned(),
            status: FamilyCheckStatus::Computed,
            reason: None,
        },
        findings,
    )
}

fn markdown_range_mentions(tree: &Tree, range: &ChangedLineRange, symbol: &str) -> bool {
    let Some(file) = tree.get(&range.path) else {
        return false;
    };
    let Ok(text) = std::str::from_utf8(&file.data) else {
        return false;
    };
    let member = symbol.rsplit('.').next().unwrap_or(symbol);
    for (index, line) in text.lines().enumerate() {
        let line_no = u32::try_from(index.saturating_add(1)).unwrap_or(u32::MAX);
        if !(range.start_line..=range.end_line).contains(&line_no) {
            continue;
        }
        if IDENT_RE.find_iter(line).any(|mat| mat.as_str() == member) {
            return true;
        }
    }
    false
}
