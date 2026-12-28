//! Tri-state reference claims over a workspace [`Tree`]: file paths and lines, functions and
//! classes.
//!
//! Verdicts are `true`, `false` or `null` (`not computed`). `false` is only returned after a
//! complete, clean search; a parse error, an unresolved base, a macro-generated mention, a
//! dynamic/monkeypatch assignment, a header or an external module yields `null` with a reason.
//! No filesystem, process or network access happens here.

#![allow(clippy::too_many_lines)]
#![allow(clippy::missing_errors_doc)]
#![allow(clippy::missing_panics_doc)]
#![allow(clippy::single_match_else)]
#![allow(clippy::map_unwrap_or)]
#![allow(clippy::uninlined_format_args)]
#![allow(clippy::collapsible_if)]
#![allow(clippy::assigning_clones)]
#![allow(clippy::manual_map)]
#![allow(clippy::needless_lifetimes)]
#![allow(clippy::doc_markdown)]
#![allow(clippy::option_if_let_else)]
#![allow(clippy::match_same_arms)]
#![allow(clippy::similar_names)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicUsize, Ordering};

use regex::Regex;
use serde::{Deserialize, Serialize};
use tree_sitter::{Language, Node, Parser};

use crate::symbols::{self, Outline};
use crate::workspace::{Tree, validate_path};
use crate::workspace_store::FileMeta;

use super::{digest_value, truncate};

/// Schema identifier of a file-reference report.
pub const FILE_REFERENCE_SCHEMA: &str = "coding.file_reference/1";
/// Schema identifier of a function-reference report.
pub const FUNCTION_REFERENCE_SCHEMA: &str = "coding.function_reference/1";
/// Schema identifier of a class-reference report.
pub const CLASS_REFERENCE_SCHEMA: &str = "coding.class_reference/1";

/// The most files one reference request parses.
pub const MAX_REFERENCE_FILES: usize = 2_000;
/// The most bytes one reference request reads.
pub const MAX_REFERENCE_BYTES: u64 = 32 * 1024 * 1024;
/// The most dotted-name candidate files one unlocated owner check reads.
pub const MAX_OWNER_FILES: usize = 10;
/// The most inheritance/base hops followed.
pub const MAX_BASE_HOPS: usize = 5;
/// The most re-export hops followed.
pub const MAX_REEXPORT_HOPS: usize = 3;

/// Directory basenames the container-style search skips.
pub const VENDOR_EXCLUDE_DIRS: &[&str] = &[
    ".git",
    ".venv",
    "venv",
    "site-packages",
    "node_modules",
    ".tox",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".eggs",
    "*.egg-info",
];

/// Languages covered by reference search.
pub const SEARCHED_LANGUAGES: &[&str] = &[
    "python",
    "javascript",
    "typescript",
    "go",
    "java",
    "rust",
    "cpp",
    "c_sharp",
];

const FUNCTION_KINDS: &[&str] = &[
    "function",
    "method",
    "const_function",
    "operator",
    "macro",
    "delegate",
    "constructor",
];
const CLASS_KINDS: &[&str] = &[
    "class",
    "interface",
    "struct",
    "trait",
    "enum",
    "record",
    "type",
    "union",
];
const CLASS_REFERENCE_KINDS: &[&str] = &[
    "class",
    "interface",
    "struct",
    "trait",
    "enum",
    "record",
    "type",
    "union",
    "concept",
];
const MEMBER_KINDS: &[&str] = &["property", "field", "event", "indexer"];
const HEADER_EXTENSIONS: &[&str] = &["h", "hpp", "hh", "hxx", "h++"];

/// One file-reference result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileReferenceReport {
    /// Document schema id.
    pub schema: String,
    /// `true` exists (and has the claimed line); `false` absent or out of range; `null` not computed.
    pub valid: Option<bool>,
    /// The claimed path, normalized.
    pub file_path: String,
    /// Whether a regular file (or symlink entry) exists at the path.
    pub exists: bool,
    /// Whether a directory exists at the path.
    pub is_dir: Option<bool>,
    /// Whether the claimed line exists (`null` when no line was claimed or it could not be counted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_exists: Option<bool>,
    /// Line count when a line was claimed and could be computed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_count: Option<u32>,
    /// Deterministic suggestion when the path is missing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggestion: Option<String>,
    /// Resolution mode stated explicitly on the response.
    pub resolution: String,
    /// Languages searched for file existence (`["*"]`).
    pub searched_languages: Vec<String>,
    /// Directory basenames not searched (none for a direct tree lookup).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded_dirs: Vec<String>,
    /// Why the claim was false or not computed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Content digest without this field.
    pub digest: String,
}

/// One symbol definition found for a reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefinitionDetail {
    /// Workspace-relative file.
    pub file: String,
    /// 1-based definition line.
    pub line: u32,
    /// Symbol kind from the outline.
    pub kind: String,
    /// Parent type/namespace, when the outline records one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// Definition name.
    pub name: String,
}

/// Details of the primary definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolDetails {
    /// Primary definition file.
    pub file: String,
    /// Primary definition line.
    pub line: u32,
    /// Primary definition kind.
    pub kind: String,
    /// Primary definition parent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// Source marker (`symbols`).
    pub source: String,
    /// Number of matching definitions.
    pub definition_count: usize,
    /// Every matching definition.
    pub definitions: Vec<DefinitionDetail>,
}

fn vendor_excluded_dirs() -> Vec<String> {
    VENDOR_EXCLUDE_DIRS
        .iter()
        .map(|name| (*name).to_owned())
        .collect()
}

/// A function-reference result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionReferenceReport {
    /// Document schema id.
    pub schema: String,
    /// `true` found; `false` clean absence; `null` not computed.
    pub valid: Option<bool>,
    /// Claimed function name.
    pub function_name: String,
    /// Primary definition details when found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<SymbolDetails>,
    /// Every file a matching definition was found in.
    pub found_in: Vec<String>,
    /// Whether the definition is in the claimed `file_path`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_file: Option<bool>,
    /// Whether the requested file type is searchable.
    pub language_supported: bool,
    /// Resolution mode.
    pub resolution: String,
    /// Languages searched.
    pub searched_languages: Vec<String>,
    /// Directory basenames not searched.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded_dirs: Vec<String>,
    /// Why the claim was false or not computed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Content digest without this field.
    pub digest: String,
}

/// A class-reference result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassReferenceReport {
    /// Document schema id.
    pub schema: String,
    /// `true` found; `false` clean absence; `null` not computed.
    pub valid: Option<bool>,
    /// Claimed class name.
    pub class_name: String,
    /// Every file a matching definition was found in.
    pub found_in: Vec<String>,
    /// Whether the definition is in the claimed `file_path`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_file: Option<bool>,
    /// Whether the requested file type is searchable.
    pub language_supported: bool,
    /// Dotted names only: `in_repo` or `external`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_resolution: Option<String>,
    /// Dotted names only: the module prefix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    /// Dotted names only: the class name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Dotted names only: module search roots.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub module_search_roots: Vec<String>,
    /// Primary definition details when found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<SymbolDetails>,
    /// Resolution mode.
    pub resolution: String,
    /// Languages searched.
    pub searched_languages: Vec<String>,
    /// Directory basenames not searched.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded_dirs: Vec<String>,
    /// Why the claim was false or not computed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Content digest without this field.
    pub digest: String,
}

fn normalize_workspace_path(path: &str) -> Result<String, String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err("file_path must not be empty".to_owned());
    }
    let mut value = trimmed;
    if let Some(rest) = value.strip_prefix("/workspace/") {
        value = rest;
    }
    while let Some(rest) = value.strip_prefix("./") {
        value = rest;
    }
    validate_path(value).map_err(|error| error.to_string())?;
    Ok(value.to_owned())
}

fn count_lines(data: &[u8]) -> u32 {
    if data.is_empty() {
        return 0;
    }
    let newlines = data.split(|&byte| byte == b'\n').count().saturating_sub(1);
    let trailing = usize::from(data.last() != Some(&b'\n'));
    u32::try_from(newlines.saturating_add(trailing)).unwrap_or(u32::MAX)
}

fn similar_paths(tree: &Tree, claimed: &str) -> Vec<String> {
    let basename = claimed.rsplit('/').next().unwrap_or(claimed);
    let mut out: Vec<String> = tree
        .keys()
        .filter(|path| {
            path.rsplit('/').next().unwrap_or(path) == basename
                || path.contains(claimed)
                || claimed.ends_with(path.as_str())
        })
        .take(10)
        .cloned()
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Validate a file-reference claim (path and optional 1-based line) against `tree`.
///
/// # Errors
///
/// A message when `file_path` is not a valid workspace-relative path.
pub fn validate_file_reference(
    tree: &Tree,
    file_path: &str,
    line: Option<u32>,
    allow_dir: bool,
) -> Result<FileReferenceReport, String> {
    let normalized = normalize_workspace_path(file_path)?;
    let existing = tree.get(&normalized);
    let exists = existing.is_some();
    let dir_exists = !exists
        && tree
            .keys()
            .any(|path| path.starts_with(&format!("{normalized}/")));
    let is_dir = Some(dir_exists);
    let mut line_exists = None;
    let mut line_count = None;
    let mut note = None;
    let mut suggestion = None;
    let valid;
    if let Some(file) = existing {
        if let Some(claimed_line) = line {
            if file.symlink {
                note = Some(format!(
                    "'{normalized}' is a symlink entry; its line count could not be computed, \
                     so whether it has line {claimed_line} is NOT computed (valid=null)."
                ));
                valid = None;
            } else {
                let count = count_lines(&file.data);
                line_count = Some(count);
                let has_line = claimed_line >= 1 && claimed_line <= count;
                line_exists = Some(has_line);
                if has_line {
                    valid = Some(true);
                } else {
                    valid = Some(false);
                    note = Some(format!(
                        "The file has {count} line(s); line {claimed_line} does not exist."
                    ));
                }
            }
        } else {
            valid = Some(true);
        }
    } else if dir_exists {
        if !allow_dir {
            valid = Some(false);
            note = Some(
                "A DIRECTORY exists at this path, but a file was claimed; set allow_dir=true if \
                 a directory satisfies the reference."
                    .to_owned(),
            );
        } else if let Some(claimed_line) = line {
            valid = Some(false);
            note = Some(format!(
                "Line {claimed_line} was requested, but the path is a directory."
            ));
        } else {
            valid = Some(true);
        }
    } else {
        valid = Some(false);
        let candidates = similar_paths(tree, &normalized);
        if !candidates.is_empty() {
            suggestion = Some(format!(
                "Not found, did you mean one of these? {}",
                candidates.join(", ")
            ));
        }
    }
    let mut report = FileReferenceReport {
        schema: FILE_REFERENCE_SCHEMA.to_owned(),
        valid,
        file_path: normalized,
        exists,
        is_dir,
        line_exists,
        line_count,
        suggestion,
        resolution: "workspace_tree".to_owned(),
        searched_languages: vec!["*".to_owned()],
        excluded_dirs: vendor_excluded_dirs(),
        note,
        digest: String::new(),
    };
    if let Ok(digest) = digest_value(&report) {
        report.digest = digest;
    }
    Ok(report)
}

// ─────────────────────────────────────────────────────────────────────────────
// Workspace symbol index
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefKind {
    Function,
    Class,
}

impl RefKind {
    fn noun(self) -> &'static str {
        match self {
            Self::Function => "function/method",
            Self::Class => "class/type",
        }
    }

    fn bare_accepted(self) -> &'static [&'static str] {
        match self {
            Self::Function => FUNCTION_KINDS,
            Self::Class => CLASS_REFERENCE_KINDS,
        }
    }
}

#[derive(Debug, Clone)]
struct ParsedImport {
    module: String,
    source_name: String,
    local: String,
    kind: ImportKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ImportKind {
    Named,
    Default,
    Namespace,
    Module,
}

#[derive(Debug, Clone)]
struct ReexportEntry {
    exported: String,
    source_module: String,
    source_name: String,
    namespace: bool,
    unresolved_reason: Option<String>,
}

#[derive(Debug, Clone)]
struct FileInfo {
    path: String,
    language: String,
    text: String,
    symbols: Vec<symbols::Symbol>,
    has_parse_error: bool,
    parse_error_line: Option<u32>,
    bases: BTreeMap<String, Vec<String>>,
    impl_traits: Vec<(String, String)>,
    imports: Vec<ParsedImport>,
    reexports: Vec<ReexportEntry>,
    star_reexport: bool,
    namespace_exports: Vec<String>,
    wholesale_reexport: bool,
    package: Option<String>,
    uses_rust: BTreeMap<String, String>,
}

/// Count of workspace symbol index builds in this process (test observability hook).
static INDEX_BUILDS: AtomicUsize = AtomicUsize::new(0);

/// Number of workspace symbol index builds since process start (exposed for tests that assert
/// one index build is reused across many reference validations).
#[must_use]
pub fn symbol_index_build_count_for_test() -> usize {
    INDEX_BUILDS.load(Ordering::Relaxed)
}

/// A prebuilt workspace symbol index, reusable across many reference validations over one tree.
pub(crate) struct SymbolIndex {
    index: Index,
}

impl SymbolIndex {
    /// Build the symbol index once over `tree`.
    pub(crate) fn build(tree: &Tree) -> Self {
        Self {
            index: Index::build(tree),
        }
    }
}

struct Index {
    files: BTreeMap<String, FileInfo>,
    all_paths: BTreeSet<String>,
    other_texts: BTreeMap<String, String>,
    complete: bool,
    truncation_note: Option<String>,
}

/// The paths whose contents a function or class reference check reads, decided from metadata.
///
/// Mirrors [`Index::build`], including where its caps stop it. A file flagged binary may still
/// be readable there (only a NUL byte makes it binary), so it is read but not counted: the plan
/// can only stop later than the index, never earlier.
#[must_use]
pub fn reference_reads(files: &[FileMeta]) -> BTreeSet<String> {
    let mut reads = BTreeSet::new();
    let mut counted = 0usize;
    let mut bytes: u64 = 0;
    for file in files {
        if is_vendor_path(&file.path) {
            continue;
        }
        if language_of_path(&file.path).is_some() {
            if counted >= MAX_REFERENCE_FILES {
                break;
            }
            if file.is_symlink() {
                continue;
            }
            reads.insert(file.path.clone());
            if file.binary {
                continue;
            }
            bytes = bytes.saturating_add(u64::try_from(file.size).unwrap_or(0));
            if bytes > MAX_REFERENCE_BYTES {
                break;
            }
            counted += 1;
        } else if !file.is_symlink() && is_unsearched_source(&file.path) {
            reads.insert(file.path.clone());
        }
    }
    reads
}

/// The one path whose contents a file-reference check reads: only a claimed line needs them.
#[must_use]
pub fn file_reference_read(file_path: &str, line: Option<u32>) -> Option<String> {
    line?;
    normalize_workspace_path(file_path).ok()
}

impl Index {
    fn build(tree: &Tree) -> Self {
        INDEX_BUILDS.fetch_add(1, Ordering::Relaxed);
        let mut files = BTreeMap::new();
        let mut all_paths = BTreeSet::new();
        let mut other_texts = BTreeMap::new();
        let mut complete = true;
        let mut truncation_note = None;
        let mut bytes: u64 = 0;
        for (path, file) in tree {
            all_paths.insert(path.clone());
            if is_vendor_path(path) {
                continue;
            }
            if let Some(language) = language_of_path(path) {
                if files.len() >= MAX_REFERENCE_FILES {
                    complete = false;
                    truncation_note = Some(format!(
                        "the search stopped after the first {MAX_REFERENCE_FILES} files"
                    ));
                    break;
                }
                if file.symlink {
                    continue;
                }
                let Ok(text) = std::str::from_utf8(&file.data) else {
                    continue;
                };
                let size = u64::try_from(file.data.len()).unwrap_or(u64::MAX);
                if bytes.saturating_add(size) > MAX_REFERENCE_BYTES {
                    complete = false;
                    truncation_note = Some(format!(
                        "the search stopped at the {MAX_REFERENCE_BYTES}-byte source budget"
                    ));
                    break;
                }
                bytes = bytes.saturating_add(size);
                files.insert(path.clone(), build_file_info(path, language, text));
            } else if !file.symlink
                && is_unsearched_source(path)
                && let Ok(text) = std::str::from_utf8(&file.data)
            {
                other_texts.insert(path.clone(), text.to_owned());
            }
        }
        Self {
            files,
            all_paths,
            other_texts,
            complete,
            truncation_note,
        }
    }

    fn module_files(&self, module: &str) -> Vec<String> {
        let rel = module.replace('.', "/");
        let mut out = Vec::new();
        for prefix in ["", "src/"] {
            for candidate in [
                format!("{prefix}{rel}.py"),
                format!("{prefix}{rel}/__init__.py"),
            ] {
                if self.all_paths.contains(&candidate) {
                    out.push(candidate);
                }
            }
        }
        out.sort();
        out.dedup();
        out
    }

    fn top_level_package_exists(&self, module: &str) -> bool {
        let top = module.split('.').next().unwrap_or(module);
        let rel = top.replace('.', "/");
        ["", "src/"].iter().any(|prefix| {
            self.all_paths.contains(&format!("{prefix}{rel}.py"))
                || self
                    .all_paths
                    .contains(&format!("{prefix}{rel}/__init__.py"))
                || self
                    .all_paths
                    .iter()
                    .any(|path| path.starts_with(&format!("{prefix}{rel}/")))
        })
    }
}

fn is_unsearched_source(path: &str) -> bool {
    let lowered = path.to_ascii_lowercase();
    [
        ".vue", ".svelte", ".kt", ".kts", ".scala", ".swift", ".php", ".rb",
    ]
    .iter()
    .any(|ext| lowered.ends_with(ext))
}

fn is_vendor_path(path: &str) -> bool {
    path.split('/').any(|component| {
        component == ".git"
            || component == ".venv"
            || component == "venv"
            || component == "site-packages"
            || component == "node_modules"
            || component == ".tox"
            || component == "__pycache__"
            || component == ".mypy_cache"
            || component == ".pytest_cache"
            || component == ".eggs"
            || component.ends_with(".egg-info")
    })
}

fn language_of_path(path: &str) -> Option<&'static str> {
    let ext = path
        .rsplit_once('.')
        .map(|(_, ext)| ext.to_ascii_lowercase())?;
    Some(match ext.as_str() {
        "py" | "pyw" => "python",
        "js" | "jsx" | "mjs" | "cjs" => "javascript",
        "ts" | "tsx" | "mts" | "cts" => "typescript",
        "go" => "go",
        "java" => "java",
        "rs" => "rust",
        "c" | "h" | "cc" | "cpp" | "cxx" | "c++" | "hpp" | "hh" | "hxx" | "h++" => "cpp",
        "cs" => "c_sharp",
        _ => return None,
    })
}

fn tree_sitter_language(language: &str, path: &str) -> Option<Language> {
    let ext = path
        .rsplit_once('.')
        .map(|(_, ext)| ext.to_ascii_lowercase());
    Some(match language {
        "python" => Language::new(tree_sitter_python::LANGUAGE),
        "javascript" => Language::new(tree_sitter_javascript::LANGUAGE),
        "typescript" => {
            if ext.as_deref() == Some("tsx") {
                Language::new(tree_sitter_typescript::LANGUAGE_TSX)
            } else {
                Language::new(tree_sitter_typescript::LANGUAGE_TYPESCRIPT)
            }
        }
        "go" => Language::new(tree_sitter_go::LANGUAGE),
        "java" => Language::new(tree_sitter_java::LANGUAGE),
        "rust" => Language::new(tree_sitter_rust::LANGUAGE),
        "cpp" => {
            if ext.as_deref().is_some_and(|ext| matches!(ext, "c" | "h")) {
                Language::new(tree_sitter_c::LANGUAGE)
            } else {
                Language::new(tree_sitter_cpp::LANGUAGE)
            }
        }
        "c_sharp" => Language::new(tree_sitter_c_sharp::LANGUAGE),
        _ => return None,
    })
}

fn build_file_info(path: &str, language: &'static str, text: &str) -> FileInfo {
    let mut outline = Outline::default();
    symbols::parse_file(path, text, &mut outline);
    let (has_parse_error, parse_error_line) = parse_error_state(path, language, text);
    let mut info = FileInfo {
        path: path.to_owned(),
        language: language.to_owned(),
        text: text.to_owned(),
        symbols: outline.symbols,
        has_parse_error,
        parse_error_line,
        bases: BTreeMap::new(),
        impl_traits: Vec::new(),
        imports: Vec::new(),
        reexports: Vec::new(),
        star_reexport: false,
        namespace_exports: Vec::new(),
        wholesale_reexport: false,
        package: None,
        uses_rust: BTreeMap::new(),
    };
    match language {
        "python" => parse_python_meta(&mut info),
        "javascript" | "typescript" => parse_js_meta(&mut info),
        "rust" => parse_rust_meta(&mut info),
        "java" => parse_java_meta(&mut info),
        "c_sharp" => parse_csharp_meta(&mut info),
        "cpp" => parse_cpp_meta(&mut info),
        _ => {}
    }
    info
}

fn parse_error_state(path: &str, language: &str, text: &str) -> (bool, Option<u32>) {
    let Some(ts_language) = tree_sitter_language(language, path) else {
        return (false, None);
    };
    let mut parser = Parser::new();
    if parser.set_language(&ts_language).is_err() {
        return (false, None);
    }
    let Some(tree) = parser.parse(text, None) else {
        return (false, None);
    };
    let root = tree.root_node();
    if !root.has_error() {
        return (false, None);
    }
    let line = first_error_line(root);
    (true, line)
}

fn first_error_line(root: Node<'_>) -> Option<u32> {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.is_error() || node.is_missing() {
            return Some(u32::try_from(node.start_position().row + 1).unwrap_or(u32::MAX));
        }
        if !node.has_error() {
            continue;
        }
        for index in (0..u32::try_from(node.named_child_count()).unwrap_or(u32::MAX)).rev() {
            if let Some(child) = node.named_child(index) {
                stack.push(child);
            }
        }
    }
    None
}

// ─────────────────────────────────────────────────────────────────────────────
// Language metadata extraction
// ─────────────────────────────────────────────────────────────────────────────

static PY_CLASS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*class\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(([^)]*)\))?\s*:")
        .expect("python class regex")
});
static PY_FROM_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*from\s+([.\w]+)\s+import\s+([^\n]+)").expect("python from regex")
});
static PY_IMPORT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^\s*import\s+([^\n]+)").expect("python import regex"));
static JS_CLASS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bclass\s+([A-Za-z_$][A-Za-z0-9_$]*)(?:\s+extends\s+([A-Za-z_$][A-Za-z0-9_$.]*))?")
        .expect("js class regex")
});
static JS_INTERFACE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\binterface\s+([A-Za-z_$][A-Za-z0-9_$]*)\s+extends\s+([^{]+)")
        .expect("js interface regex")
});
static JS_IMPORT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)\bimport\s+(?:type\s+)?([^;'"]*?)\s*\bfrom\s*['"]([^'"]+)['"]"#)
        .expect("js import regex")
});
static JS_IMPORT_EQUALS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?m)^\s*import\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)"#,
    )
    .expect("js import equals regex")
});
static JS_EXPORT_LIST_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)\bexport\s+(?:type\s+)?\{([^}]*)\}\s*(?:from\s*['"]([^'"]+)['"])?"#)
        .expect("js export list regex")
});
static JS_EXPORT_STAR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?s)\bexport\s+\*\s*(?:as\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*)?from\s*['"]([^'"]+)['"]"#,
    )
    .expect("js export star regex")
});
static JS_WHOLESALE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bexport\s*=(?:[^=]|$)|\bmodule\.exports\s*=\s*require\s*\(")
        .expect("js wholesale regex")
});
static JS_NAMESPACE_IMPORT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\*\s*as\s+([A-Za-z_$][A-Za-z0-9_$]*)").expect("js namespace regex")
});
static RUST_IMPL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"impl\s+(?:<[^>]*>\s*)?([A-Za-z_][A-Za-z0-9_:]*)\s+for\s+([A-Za-z_][A-Za-z0-9_:]*)")
        .expect("rust impl regex")
});
static RUST_USE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^\s*(pub\s+)?use\s+([^;]+);").expect("rust use regex"));
static JAVA_PACKAGE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^\s*package\s+([\w.]+)\s*;").expect("java package regex"));
static JAVA_IMPORT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^\s*import\s+([\w.]+)\s*;").expect("java import regex"));
static JAVA_CLASS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:class|interface)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:extends\s+([A-Za-z_][\w.]*))?",
    )
    .expect("java class regex")
});
static JAVA_INTERFACE_EXTENDS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\binterface\s+([A-Za-z_][A-Za-z0-9_]*)\s+extends\s+([^{]+)")
        .expect("java interface regex")
});
static CSHARP_PACKAGE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*namespace\s+([A-Za-z_][\w.]*)").expect("csharp namespace regex")
});
static CSHARP_BASE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:class|struct|record|interface)\s+([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([^{]+)")
        .expect("csharp base regex")
});
static CPP_BASE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:class|struct)\s+([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([^{]+)")
        .expect("cpp base regex")
});
static CPP_INCLUDE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?m)^\s*#\s*include\s*"([^"]+)""#).expect("cpp include regex"));

fn parse_python_meta(info: &mut FileInfo) {
    for capture in PY_CLASS_RE.captures_iter(&info.text) {
        let Some(name) = capture.get(1) else {
            continue;
        };
        let mut bases = Vec::new();
        if let Some(list) = capture.get(2) {
            for raw in list.as_str().split(',') {
                let base = raw.split('=').next().unwrap_or(raw).trim();
                if base.is_empty() {
                    continue;
                }
                bases.push(base.to_owned());
            }
        }
        info.bases.insert(name.as_str().to_owned(), bases);
    }
    for capture in PY_FROM_RE.captures_iter(&info.text) {
        let Some(module) = capture.get(1) else {
            continue;
        };
        let Some(body) = capture.get(2) else {
            continue;
        };
        let body = body
            .as_str()
            .trim()
            .trim_start_matches('(')
            .trim_end_matches(')');
        for item in body.split(',') {
            let trimmed = item.split('#').next().unwrap_or(item).trim();
            if trimmed.is_empty() {
                continue;
            }
            let (source_name, exported) = match trimmed.split_once(" as ") {
                Some((name, alias)) => (name.trim(), alias.trim()),
                None => (trimmed.split_whitespace().next().unwrap_or(""), trimmed),
            };
            if source_name.is_empty() || source_name == "*" {
                continue;
            }
            info.imports.push(ParsedImport {
                module: module.as_str().to_owned(),
                source_name: source_name.to_owned(),
                local: exported.to_owned(),
                kind: ImportKind::Named,
            });
            info.reexports.push(ReexportEntry {
                exported: exported.to_owned(),
                source_module: module.as_str().to_owned(),
                source_name: source_name.to_owned(),
                namespace: false,
                unresolved_reason: None,
            });
        }
    }
    for capture in PY_IMPORT_RE.captures_iter(&info.text) {
        let Some(body) = capture.get(1) else {
            continue;
        };
        for item in body.as_str().split(',') {
            let trimmed = item.split('#').next().unwrap_or(item).trim();
            if trimmed.is_empty() {
                continue;
            }
            let (module, local) = if let Some((module, alias)) = trimmed.split_once(" as ") {
                (module.trim(), alias.trim())
            } else {
                let module = trimmed.split_whitespace().next().unwrap_or(trimmed);
                (module, module.split('.').next().unwrap_or(module))
            };
            if module.is_empty() {
                continue;
            }
            info.imports.push(ParsedImport {
                module: module.to_owned(),
                source_name: module.rsplit('.').next().unwrap_or(module).to_owned(),
                local: local.to_owned(),
                kind: ImportKind::Module,
            });
        }
    }
}

fn clean_js_specifier(spec: &str) -> &str {
    spec.split('?')
        .next()
        .unwrap_or(spec)
        .split('#')
        .next()
        .unwrap_or(spec)
}

fn parse_js_import_clause(clause: &str, module: &str, imports: &mut Vec<ParsedImport>) {
    let mut rest = clause.trim().to_owned();
    if let Some(named_start) = rest.find('{')
        && let Some(named_end) = rest[named_start..].find('}')
    {
        let named = &rest[named_start + 1..named_start + named_end];
        for spec in named.split(',') {
            let spec = spec.trim().trim_start_matches("type ").trim();
            if spec.is_empty() {
                continue;
            }
            let (source_name, local) = match spec.split_once(" as ") {
                Some((source, alias)) => (source.trim(), alias.trim()),
                None => (spec.split_whitespace().next().unwrap_or(spec), spec),
            };
            let source_name = source_name.trim_matches(['\'', '"']);
            if source_name.is_empty() || local.is_empty() {
                continue;
            }
            imports.push(ParsedImport {
                module: module.to_owned(),
                source_name: source_name.to_owned(),
                local: local.trim().to_owned(),
                kind: ImportKind::Named,
            });
        }
        let before = rest[..named_start].trim().to_owned();
        let after = rest[named_start + named_end + 1..].trim().to_owned();
        rest = format!("{before} {after}");
    }
    if let Some(capture) = JS_NAMESPACE_IMPORT_RE.captures(&rest)
        && let Some(local) = capture.get(1)
    {
        imports.push(ParsedImport {
            module: module.to_owned(),
            source_name: "*".to_owned(),
            local: local.as_str().to_owned(),
            kind: ImportKind::Namespace,
        });
        return;
    }
    let default = rest.split([' ', ',', '\n', '\t']).find(|token| {
        !token.is_empty()
            && token
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
    });
    if let Some(local) = default {
        imports.push(ParsedImport {
            module: module.to_owned(),
            source_name: local.to_owned(),
            local: local.to_owned(),
            kind: ImportKind::Default,
        });
    }
}

fn parse_js_meta(info: &mut FileInfo) {
    for capture in JS_CLASS_RE.captures_iter(&info.text) {
        let Some(name) = capture.get(1) else {
            continue;
        };
        let bases = capture
            .get(2)
            .map_or_else(Vec::new, |base| vec![base.as_str().to_owned()]);
        info.bases.insert(name.as_str().to_owned(), bases);
    }
    for capture in JS_INTERFACE_RE.captures_iter(&info.text) {
        let Some(name) = capture.get(1) else {
            continue;
        };
        let bases = capture.get(2).map_or_else(Vec::new, |list| {
            list.as_str()
                .split(',')
                .filter_map(|raw| {
                    let base = raw.trim();
                    let base = base.split('<').next().unwrap_or(base).trim();
                    (!base.is_empty()).then(|| base.to_owned())
                })
                .collect::<Vec<_>>()
        });
        info.bases.insert(name.as_str().to_owned(), bases);
    }
    for capture in JS_IMPORT_RE.captures_iter(&info.text) {
        let Some(clause) = capture.get(1) else {
            continue;
        };
        let Some(module) = capture.get(2) else {
            continue;
        };
        parse_js_import_clause(
            clause.as_str(),
            clean_js_specifier(module.as_str()),
            &mut info.imports,
        );
    }
    for capture in JS_IMPORT_EQUALS_RE.captures_iter(&info.text) {
        let Some(local) = capture.get(1) else {
            continue;
        };
        let Some(module) = capture.get(2) else {
            continue;
        };
        info.imports.push(ParsedImport {
            module: clean_js_specifier(module.as_str()).to_owned(),
            source_name: local.as_str().to_owned(),
            local: local.as_str().to_owned(),
            kind: ImportKind::Default,
        });
    }
    for capture in JS_EXPORT_LIST_RE.captures_iter(&info.text) {
        let Some(list) = capture.get(1) else {
            continue;
        };
        let module = capture
            .get(2)
            .map(|value| clean_js_specifier(value.as_str()).to_owned());
        for spec in list.as_str().split(',') {
            let spec = spec.trim().trim_start_matches("type ").trim();
            if spec.is_empty() {
                continue;
            }
            let (source_name, exported) = match spec.split_once(" as ") {
                Some((source, alias)) => (source.trim(), alias.trim()),
                None => (spec.split_whitespace().next().unwrap_or(spec), spec),
            };
            let source_name = source_name.trim_matches(['\'', '"']).to_owned();
            if exported.is_empty() {
                continue;
            }
            if let Some(module) = &module {
                info.reexports.push(ReexportEntry {
                    exported: exported.to_owned(),
                    source_module: module.clone(),
                    source_name,
                    namespace: false,
                    unresolved_reason: None,
                });
            } else if let Some(binding) = info
                .imports
                .iter()
                .find(|import| import.local == source_name)
            {
                let source_name = if binding.kind == ImportKind::Named {
                    binding.source_name.clone()
                } else {
                    source_name.clone()
                };
                info.reexports.push(ReexportEntry {
                    exported: exported.to_owned(),
                    source_module: binding.module.clone(),
                    source_name,
                    namespace: false,
                    unresolved_reason: None,
                });
            } else {
                info.reexports.push(ReexportEntry {
                    exported: exported.to_owned(),
                    source_module: String::new(),
                    source_name: source_name.clone(),
                    namespace: false,
                    unresolved_reason: Some(format!(
                        "'{source_name}' is exported but not imported by a static import"
                    )),
                });
            }
        }
    }
    for capture in JS_EXPORT_STAR_RE.captures_iter(&info.text) {
        let Some(module) = capture.get(2) else {
            continue;
        };
        let module = clean_js_specifier(module.as_str()).to_owned();
        if let Some(namespace) = capture.get(1) {
            info.namespace_exports.push(namespace.as_str().to_owned());
            info.reexports.push(ReexportEntry {
                exported: namespace.as_str().to_owned(),
                source_module: module,
                source_name: "*".to_owned(),
                namespace: true,
                unresolved_reason: None,
            });
        } else {
            info.star_reexport = true;
            info.reexports.push(ReexportEntry {
                exported: "*".to_owned(),
                source_module: module,
                source_name: "*".to_owned(),
                namespace: false,
                unresolved_reason: None,
            });
        }
    }
    if JS_WHOLESALE_RE.is_match(&info.text) {
        info.wholesale_reexport = true;
    }
}

fn parse_rust_meta(info: &mut FileInfo) {
    for capture in RUST_IMPL_RE.captures_iter(&info.text) {
        let (Some(trait_name), Some(target)) = (capture.get(1), capture.get(2)) else {
            continue;
        };
        let target_simple = simple_type_name(target.as_str());
        info.impl_traits
            .push((target_simple, trait_name.as_str().to_owned()));
    }
    for capture in RUST_USE_RE.captures_iter(&info.text) {
        let is_pub = capture.get(1).is_some();
        let Some(path) = capture.get(2) else {
            continue;
        };
        let path_text = path.as_str().trim();
        if let Some((prefix, group)) = parse_rust_use_group(path_text) {
            for item in group.split(',') {
                let item = item.trim();
                if item.is_empty() {
                    continue;
                }
                let (name, alias) = match item.split_once(" as ") {
                    Some((name, alias)) => (name.trim(), alias.trim()),
                    None => (item, item.split("::").last().unwrap_or(item)),
                };
                let local = alias.to_owned();
                let full_module = format!("{}::{}", prefix.trim_end_matches("::"), name);
                info.uses_rust
                    .insert(local.clone(), parent_rust_path(&full_module));
                if is_pub {
                    info.reexports.push(ReexportEntry {
                        exported: local,
                        source_module: parent_rust_path(&full_module),
                        source_name: name.split("::").last().unwrap_or(name).to_owned(),
                        namespace: false,
                        unresolved_reason: None,
                    });
                }
            }
        } else {
            let (path_part, alias) = match path_text.split_once(" as ") {
                Some((path_part, alias)) => (path_part.trim(), Some(alias.trim())),
                None => (path_text, None),
            };
            let path_part = path_part.split('{').next().unwrap_or(path_part).trim();
            let source_name = path_part.rsplit("::").next().unwrap_or(path_part);
            let local = alias.unwrap_or(source_name);
            info.uses_rust
                .insert(local.to_owned(), parent_rust_path(path_part));
            if is_pub {
                info.reexports.push(ReexportEntry {
                    exported: local.to_owned(),
                    source_module: parent_rust_path(path_part),
                    source_name: source_name.to_owned(),
                    namespace: false,
                    unresolved_reason: None,
                });
            }
        }
    }
}

fn parse_rust_use_group(path: &str) -> Option<(String, String)> {
    let open = path.find('{')?;
    let close = path.rfind('}')?;
    if close <= open {
        return None;
    }
    let prefix = path[..open].trim();
    let group = &path[open + 1..close];
    Some((prefix.to_owned(), group.to_owned()))
}

fn parent_rust_path(path: &str) -> String {
    path.rsplit_once("::")
        .map_or_else(String::new, |(parent, _)| parent.to_owned())
}

fn parse_java_meta(info: &mut FileInfo) {
    if let Some(capture) = JAVA_PACKAGE_RE.captures(&info.text)
        && let Some(package) = capture.get(1)
    {
        info.package = Some(package.as_str().to_owned());
    }
    for capture in JAVA_IMPORT_RE.captures_iter(&info.text) {
        let Some(import) = capture.get(1) else {
            continue;
        };
        let path = import.as_str();
        let source_name = path.rsplit('.').next().unwrap_or(path);
        info.imports.push(ParsedImport {
            module: path.to_owned(),
            source_name: source_name.to_owned(),
            local: source_name.to_owned(),
            kind: ImportKind::Module,
        });
    }
    for capture in JAVA_CLASS_RE.captures_iter(&info.text) {
        let Some(name) = capture.get(1) else {
            continue;
        };
        let bases = capture
            .get(2)
            .map_or_else(Vec::new, |base| vec![base.as_str().to_owned()]);
        info.bases.insert(name.as_str().to_owned(), bases);
    }
    for capture in JAVA_INTERFACE_EXTENDS_RE.captures_iter(&info.text) {
        let Some(name) = capture.get(1) else {
            continue;
        };
        let bases = capture.get(2).map_or_else(Vec::new, |list| {
            list.as_str()
                .split(',')
                .filter_map(|raw| {
                    let base = raw.trim().split('<').next().unwrap_or(raw).trim();
                    (!base.is_empty()).then(|| base.to_owned())
                })
                .collect::<Vec<_>>()
        });
        info.bases.insert(name.as_str().to_owned(), bases);
    }
}

fn parse_csharp_meta(info: &mut FileInfo) {
    if let Some(capture) = CSHARP_PACKAGE_RE.captures(&info.text)
        && let Some(namespace) = capture.get(1)
    {
        info.package = Some(namespace.as_str().to_owned());
    }
    for capture in CSHARP_BASE_RE.captures_iter(&info.text) {
        let Some(name) = capture.get(1) else {
            continue;
        };
        let Some(list) = capture.get(2) else {
            continue;
        };
        let bases = list
            .as_str()
            .split(" where ")
            .next()
            .unwrap_or(list.as_str())
            .split(',')
            .filter_map(|raw| {
                let base = raw.trim().split('<').next().unwrap_or(raw).trim();
                let base = base.split_whitespace().last().unwrap_or(base);
                (!base.is_empty() && base != "new()").then(|| base.to_owned())
            })
            .collect();
        info.bases.insert(name.as_str().to_owned(), bases);
    }
}

fn parse_cpp_meta(info: &mut FileInfo) {
    for capture in CPP_BASE_RE.captures_iter(&info.text) {
        let Some(name) = capture.get(1) else {
            continue;
        };
        let Some(list) = capture.get(2) else {
            continue;
        };
        let bases = list
            .as_str()
            .split(',')
            .filter_map(|raw| {
                let base = raw
                    .trim()
                    .trim_start_matches("public")
                    .trim_start_matches("protected")
                    .trim_start_matches("private")
                    .trim_start_matches("virtual")
                    .trim()
                    .split('<')
                    .next()
                    .unwrap_or(raw)
                    .trim();
                let base = base.rsplit("::").next().unwrap_or(base).trim();
                (!base.is_empty()).then(|| base.to_owned())
            })
            .collect();
        info.bases.insert(name.as_str().to_owned(), bases);
    }
    for capture in CPP_INCLUDE_RE.captures_iter(&info.text) {
        let Some(include) = capture.get(1) else {
            continue;
        };
        info.imports.push(ParsedImport {
            module: include.as_str().to_owned(),
            source_name: include.as_str().to_owned(),
            local: include.as_str().to_owned(),
            kind: ImportKind::Module,
        });
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Symbol matching, inheritance and re-exports
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Default)]
struct MatchResult {
    verdict: Option<bool>,
    definitions: Vec<DefinitionDetail>,
    found_extra: Vec<String>,
    note: Option<String>,
}

impl MatchResult {
    fn found(definitions: Vec<DefinitionDetail>, note: Option<String>) -> Self {
        Self {
            verdict: Some(true),
            definitions,
            found_extra: Vec::new(),
            note,
        }
    }

    fn absent(note: Option<String>) -> Self {
        Self {
            verdict: Some(false),
            definitions: Vec::new(),
            found_extra: Vec::new(),
            note,
        }
    }

    fn undecided(note: String) -> Self {
        Self {
            verdict: None,
            definitions: Vec::new(),
            found_extra: Vec::new(),
            note: Some(note),
        }
    }
}

fn simple_type_name(name: &str) -> String {
    let base = name.trim().trim_start_matches(['&', '*']);
    let base = base.split('<').next().unwrap_or(base).trim();
    base.rsplit([':', '.'])
        .next()
        .unwrap_or(base)
        .trim()
        .to_owned()
}

fn parent_matches(parent: Option<&str>, owner: &str) -> bool {
    let Some(parent) = parent else {
        return false;
    };
    if parent == owner || parent.ends_with(&format!(".{owner}")) {
        return true;
    }
    if let Some(rest) = parent.strip_prefix("impl ") {
        let target = rest
            .split(" for ")
            .last()
            .unwrap_or(rest)
            .trim()
            .trim_matches(['<', '>']);
        return simple_type_name(target) == simple_type_name(owner);
    }
    false
}

fn definition_of(file: &FileInfo, symbol: &symbols::Symbol) -> DefinitionDetail {
    DefinitionDetail {
        file: file.path.clone(),
        line: symbol.start_line,
        kind: symbol.kind.clone(),
        parent: symbol.parent.clone(),
        name: symbol.name.clone(),
    }
}

fn mentions_word(text: &str, word: &str) -> bool {
    let Some(first) = word.chars().next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_' || first == '$') {
        return false;
    }
    let search = if first == '$' {
        word.trim_start_matches('$')
    } else {
        word
    };
    let bytes = text.as_bytes();
    let mut offset = 0usize;
    while let Some(found) = text[offset..].find(search) {
        let start = offset + found;
        let end = start + search.len();
        let before_ok =
            start == 0 || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
        let after_ok =
            end >= bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        if before_ok && after_ok {
            return true;
        }
        offset = end;
    }
    false
}

fn match_in_file(
    index: &Index,
    path: &str,
    name: &str,
    kind: RefKind,
    depth: usize,
    visited: &mut BTreeSet<(String, String)>,
) -> MatchResult {
    let Some(file) = index.files.get(path) else {
        if index.all_paths.contains(path) {
            return MatchResult::undecided(format!(
                "'{path}' is not a supported source file, so '{name}' was NOT computed (valid=null)."
            ));
        }
        return MatchResult::absent(Some(format!("'{path}' does not exist in the workspace.")));
    };
    if depth > MAX_REEXPORT_HOPS + 2 || !visited.insert((path.to_owned(), name.to_owned())) {
        return MatchResult::undecided(format!(
            "the reference walk revisited {path} for '{name}'; the chain was not followed to the end \
             (valid=null)."
        ));
    }
    let segments: Vec<&str> = name.split('.').collect();
    let member = segments.last().copied().unwrap_or(name);
    let owner = if segments.len() >= 2 {
        Some(segments[segments.len() - 2])
    } else {
        None
    };
    let accepted = |kind_name: &str| {
        if owner.is_some() {
            if kind == RefKind::Function {
                FUNCTION_KINDS.contains(&kind_name) || MEMBER_KINDS.contains(&kind_name)
            } else {
                CLASS_KINDS.contains(&kind_name)
            }
        } else {
            kind.bare_accepted().contains(&kind_name)
        }
    };
    let named: Vec<&symbols::Symbol> = file
        .symbols
        .iter()
        .filter(|symbol| symbol.name == member)
        .collect();
    if let Some(owner) = owner {
        let owner_types: Vec<&symbols::Symbol> = file
            .symbols
            .iter()
            .filter(|symbol| symbol.name == owner && CLASS_KINDS.contains(&symbol.kind.as_str()))
            .collect();
        if owner_types.is_empty() {
            if file.has_parse_error {
                let line = file.parse_error_line.unwrap_or(1);
                return MatchResult::undecided(format!(
                    "'{name}' was not found in {}, but the file has a parse error at line {line} \
                     that can hide a definition, so absence is NOT computed (valid=null).",
                    file.path
                ));
            }
            // The owner may name this file's module: a module-level definition can match.
            let module_hits: Vec<DefinitionDetail> = if owner_is_file_module(file, owner) {
                named
                    .iter()
                    .filter(|symbol| symbol.parent.is_none() && accepted(symbol.kind.as_str()))
                    .map(|symbol| definition_of(file, symbol))
                    .collect()
            } else {
                Vec::new()
            };
            if !module_hits.is_empty() {
                return MatchResult::found(module_hits, None);
            }
            if !named.is_empty() {
                let owner_symbol_exists = file.symbols.iter().any(|symbol| symbol.name == owner);
                if owner_symbol_exists {
                    return MatchResult::undecided(format!(
                        "'{name}' was not found in {path}: '{owner}' is not a type defined there \
                         (it may be a namespace, module or package qualifier), so the owner was \
                         NOT established (valid=null)."
                    ));
                }
                return MatchResult::absent(Some(format!(
                    "'{name}' was not found in {path}: '{member}' is defined there, but '{owner}' \
                     is not a type defined there, so no member '{name}' is established."
                )));
            }
            let result = absence_result(index, file, owner, kind, depth, visited);
            if result.verdict == Some(false) && !file.has_parse_error {
                return MatchResult::absent(Some(format!(
                    "No type '{owner}' is defined in {path}, so no {} '{name}' is defined there.",
                    kind.noun()
                )));
            }
            return result;
        }
        let on_owner: Vec<&symbols::Symbol> = named
            .iter()
            .copied()
            .filter(|symbol| parent_matches(symbol.parent.as_deref(), owner))
            .collect();
        let hits: Vec<DefinitionDetail> = on_owner
            .iter()
            .filter(|symbol| accepted(symbol.kind.as_str()))
            .map(|symbol| definition_of(file, symbol))
            .collect();
        if !hits.is_empty() {
            return MatchResult::found(hits, None);
        }
        if !on_owner.is_empty() {
            let kinds: BTreeSet<&str> =
                on_owner.iter().map(|symbol| symbol.kind.as_str()).collect();
            return MatchResult::undecided(format!(
                "'{name}' is defined in {path} as a {} of '{owner}', not as a {} (valid=null).",
                kinds.into_iter().collect::<Vec<_>>().join("/"),
                kind.noun()
            ));
        }
        // Follow the owner's bases.
        return resolve_owner_member(index, file, owner, member, kind, depth, visited);
    }
    let hits: Vec<DefinitionDetail> = named
        .iter()
        .filter(|symbol| accepted(symbol.kind.as_str()))
        .map(|symbol| definition_of(file, symbol))
        .collect();
    if !hits.is_empty() {
        if let Some(note) = macro_mention_note(file, name) {
            return MatchResult::undecided(note);
        }
        return MatchResult::found(hits, None);
    }
    if !named.is_empty() {
        let kinds: BTreeSet<&str> = named.iter().map(|symbol| symbol.kind.as_str()).collect();
        return MatchResult::undecided(format!(
            "'{name}' is defined in {path} as a {}, not as a {}; the name exists, so this is not \
             reported as absent (valid=null).",
            kinds.into_iter().collect::<Vec<_>>().join("/"),
            kind.noun()
        ));
    }
    absence_result(index, file, name, kind, depth, visited)
}

fn macro_mention_note(file: &FileInfo, word: &str) -> Option<String> {
    if matches!(file.language.as_str(), "rust" | "cpp") && mentions_word(&file.text, word) {
        return Some(format!(
            "'{word}' appears as a word in {}: it may be generated by a macro; macro expansion is \
             not analysed, so absence is NOT computed (valid=null).",
            file.path
        ));
    }
    None
}

fn absence_result(
    index: &Index,
    file: &FileInfo,
    word: &str,
    kind: RefKind,
    depth: usize,
    visited: &mut BTreeSet<(String, String)>,
) -> MatchResult {
    if file.has_parse_error {
        let line = file.parse_error_line.unwrap_or(1);
        return MatchResult::undecided(format!(
            "'{word}' was not found in {}, but the file has a parse error at line {line} that can \
             hide a definition, so absence is NOT computed (valid=null).",
            file.path
        ));
    }
    if is_header(&file.path) {
        return MatchResult::undecided(format!(
            "'{word}' was not found in the C/C++ header {}, but symbol extraction does not report \
             every prototype, so absence in a header is NOT computed (valid=null).",
            file.path
        ));
    }
    // Re-export chains.
    let reexport_matches: Vec<&ReexportEntry> = file
        .reexports
        .iter()
        .filter(|entry| entry.exported == word || entry.exported == "*")
        .collect();
    if !reexport_matches.is_empty() {
        return follow_reexports(index, file, word, kind, &reexport_matches, depth, visited);
    }
    if file.star_reexport
        || file.wholesale_reexport
        || file.namespace_exports.contains(&word.to_owned())
    {
        return MatchResult::undecided(format!(
            "'{word}' is not defined in {}, but the file re-exports wholesale (`export *` / \
             `export =` / CommonJS), so absence is NOT computed (valid=null).",
            file.path
        ));
    }
    if let Some(note) = macro_mention_note(file, word) {
        return MatchResult::undecided(note);
    }
    if matches!(file.language.as_str(), "javascript" | "typescript")
        && let Some(import) = file
            .imports
            .iter()
            .find(|import| import.source_name == word || import.local == word)
    {
        return MatchResult::undecided(format!(
            "'{word}' is not defined in {}, but the file imports '{word}' (from '{}'), so it may \
             be a re-export of a definition elsewhere; absence is NOT computed (valid=null).",
            file.path, import.module
        ));
    }
    if file.language == "c_sharp" && mentions_word(&file.text, word) {
        return MatchResult::undecided(format!(
            "'{word}' appears as a word in {} (C# partial/extension definitions can add members), \
             so absence is NOT computed (valid=null).",
            file.path
        ));
    }
    let noun = kind.noun();
    if file.language == "rust" {
        return MatchResult::absent(Some(format!(
            "'{word}' was not found in {}; no unowned {noun} is defined there (valid=false).",
            file.path
        )));
    }
    MatchResult::absent(Some(format!(
        "No {noun} '{word}' is defined in {}.",
        file.path
    )))
}

fn is_header(path: &str) -> bool {
    path.rsplit_once('.')
        .is_some_and(|(_, ext)| HEADER_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()))
}

fn resolve_owner_member(
    index: &Index,
    file: &FileInfo,
    owner: &str,
    member: &str,
    kind: RefKind,
    depth: usize,
    visited: &mut BTreeSet<(String, String)>,
) -> MatchResult {
    let owner_symbols: Vec<&symbols::Symbol> = file
        .symbols
        .iter()
        .filter(|symbol| symbol.name == owner && CLASS_KINDS.contains(&symbol.kind.as_str()))
        .collect();
    let mut blockers = member_blockers(index, file, owner, member, &owner_symbols);
    if blockers.is_empty()
        && file.language == "python"
        && python_monkeypatch_blocker(index, owner, member)
    {
        blockers.push(format!(
            "'{owner}.{member}' may be assigned or monkeypatched dynamically at runtime"
        ));
    }
    let bases: Vec<String> = {
        let mut list = file.bases.get(owner).cloned().unwrap_or_default();
        if file.language == "rust" {
            for (target, trait_path) in &file.impl_traits {
                if simple_type_name(target) == simple_type_name(owner) {
                    list.push(trait_path.clone());
                }
            }
        }
        list
    };
    if bases.is_empty() {
        if let Some(blocker) = blockers.first() {
            return MatchResult::undecided(inheritance_note(
                file,
                owner,
                member,
                kind,
                &format!("{blocker}; bases were not checked (valid=null)."),
            ));
        }
        return MatchResult::absent(Some(format!(
            "'{owner}' is a type defined in {}, but no {} '{member}' is defined there and it has \
             no bases; the definition is not there.",
            file.path,
            kind.noun()
        )));
    }
    if depth >= MAX_BASE_HOPS {
        return MatchResult::undecided(inheritance_note(
            file,
            owner,
            member,
            kind,
            &format!(
                "the base chain exceeded {MAX_BASE_HOPS} hops, so inheritance was not followed to \
                 the end (valid=null)."
            ),
        ));
    }
    let mut all_resolved = true;
    let mut unresolved_reasons = Vec::new();
    for base in &bases {
        match resolve_base(index, file, owner, base, depth, visited) {
            Ok(Some(BaseTarget::Object)) => {}
            Ok(Some(BaseTarget::Type(target_path, target_name))) => {
                let target_name_owned = target_name.clone();
                let result = match_member_on_type(
                    index,
                    &target_path,
                    &target_name_owned,
                    member,
                    kind,
                    depth + 1,
                    visited,
                );
                match result.verdict {
                    Some(true) => {
                        let mut definitions = result.definitions;
                        if definitions.is_empty()
                            && let Some(symbol) = index.files.get(&target_path).and_then(|target| {
                                target.symbols.iter().find(|symbol| {
                                    symbol.name == member
                                        && parent_matches(
                                            symbol.parent.as_deref(),
                                            &target_name_owned,
                                        )
                                })
                            })
                            && let Some(target_file) = index.files.get(&target_path)
                        {
                            definitions.push(definition_of(target_file, symbol));
                        }
                        let mut found = MatchResult::found(definitions, None);
                        let where_text = found.definitions.first().map_or_else(
                            || target_path.clone(),
                            |definition| format!("{}:{}", definition.file, definition.line),
                        );
                        found.note = Some(format!(
                            "'{owner}.{member}' is inherited from {base} ({where_text})."
                        ));
                        return found;
                    }
                    Some(false) => {}
                    None => {
                        all_resolved = false;
                        unresolved_reasons.push(result.note.unwrap_or_else(|| {
                            format!("base '{base}' could not be resolved in the workspace")
                        }));
                    }
                }
            }
            Ok(None) => {
                all_resolved = false;
            }
            Err(reason) => {
                all_resolved = false;
                unresolved_reasons.push(format!("base '{base}': {reason}"));
            }
        }
    }
    if all_resolved {
        if !blockers.is_empty() {
            return MatchResult::undecided(inheritance_note(
                file,
                owner,
                member,
                kind,
                &format!(
                    "every base was resolved and no {} '{member}' was found, but {} (valid=null).",
                    kind.noun(),
                    blockers.join("; ")
                ),
            ));
        }
        return MatchResult::absent(Some(format!(
            "'{owner}' is a type defined in {}, and '{member}' is absent there and on every base \
             (every base was resolved in the workspace and was parsed cleanly).",
            file.path
        )));
    }
    MatchResult::undecided(inheritance_note(
        file,
        owner,
        member,
        kind,
        &format!(
            "inheritance was NOT computed (valid=null): {}",
            unresolved_reasons.join("; ")
        ),
    ))
}

fn inheritance_note(
    file: &FileInfo,
    owner: &str,
    member: &str,
    kind: RefKind,
    detail: &str,
) -> String {
    format!(
        "'{owner}' is a type defined in {}, but no {} '{member}' is defined with '{owner}' as its \
         parent there; {detail}",
        file.path,
        kind.noun()
    )
}

fn match_member_on_type(
    index: &Index,
    path: &str,
    type_name: &str,
    member: &str,
    kind: RefKind,
    depth: usize,
    visited: &mut BTreeSet<(String, String)>,
) -> MatchResult {
    let Some(file) = index.files.get(path) else {
        return MatchResult::undecided(format!("'{path}' is not a supported source file"));
    };
    let accepted = |kind_name: &str| {
        if kind == RefKind::Function {
            FUNCTION_KINDS.contains(&kind_name) || MEMBER_KINDS.contains(&kind_name)
        } else {
            CLASS_KINDS.contains(&kind_name)
        }
    };
    let direct: Vec<DefinitionDetail> = file
        .symbols
        .iter()
        .filter(|symbol| {
            symbol.name == member
                && parent_matches(symbol.parent.as_deref(), type_name)
                && accepted(symbol.kind.as_str())
        })
        .map(|symbol| definition_of(file, symbol))
        .collect();
    if !direct.is_empty() {
        return MatchResult::found(direct, None);
    }
    let owner_exists = file
        .symbols
        .iter()
        .any(|symbol| symbol.name == type_name && CLASS_KINDS.contains(&symbol.kind.as_str()));
    if !owner_exists {
        return MatchResult::absent(None);
    }
    resolve_owner_member(index, file, type_name, member, kind, depth + 1, visited)
}

fn member_blockers(
    index: &Index,
    file: &FileInfo,
    owner: &str,
    member: &str,
    owner_symbols: &[&symbols::Symbol],
) -> Vec<String> {
    let mut out = Vec::new();
    match file.language.as_str() {
        "go" => out.push(
            "Go methods can be declared in any file of the package and embedded fields are not \
             extracted"
                .to_owned(),
        ),
        "rust" => out.push("Rust `impl` blocks can be anywhere in the crate".to_owned()),
        "c_sharp" => out.push(
            "C# extension methods (`static ... M(this Owner o)` in any static class) and partial \
             types can add members from any file"
                .to_owned(),
        ),
        "javascript" | "typescript" => {
            let owner_re = Regex::new(&format!(
                r"\b{}\s*\.\s*{}\s*=(?:[^=]|$)",
                regex_escape(owner),
                regex_escape(member)
            ))
            .ok();
            let proto_re = Regex::new(&format!(
                r"\b{}\.prototype\.{}\b",
                regex_escape(owner),
                regex_escape(member)
            ))
            .ok();
            let this_re =
                Regex::new(&format!(r"\bthis\.{}\s*=(?:[^=]|$)", regex_escape(member))).ok();
            if owner_re.as_ref().is_some_and(|re| re.is_match(&file.text))
                || proto_re.as_ref().is_some_and(|re| re.is_match(&file.text))
                || this_re.as_ref().is_some_and(|re| re.is_match(&file.text))
            {
                out.push(format!(
                    "'{member}' is assigned outside a class body (`this.`/prototype/static)"
                ));
            }
            if owner_symbols
                .iter()
                .any(|symbol| symbol.kind == "interface")
            {
                out.push(format!(
                    "'{owner}' is a TS interface (declarations merge across files)"
                ));
            }
        }
        _ => {}
    }
    if owner_symbols.iter().any(|symbol| symbol.kind == "type") {
        out.push(format!(
            "'{owner}' is a type alias (its members come from the aliased type)"
        ));
    }
    if owner_symbols.iter().any(|symbol| symbol.kind == "enum") {
        out.push("enum members are not extracted".to_owned());
    }
    if file.has_parse_error {
        out.push(format!(
            "{} has a parse error at line {}",
            file.path,
            file.parse_error_line.unwrap_or(1)
        ));
    }
    if is_header(&file.path) {
        out.push(format!(
            "{} is a C/C++ header (prototypes may be unreported)",
            file.path
        ));
    } else if file.language == "cpp" && mentions_word(&file.text, member) {
        out.push(format!(
            "'{member}' appears as a word in {} (it may be macro-generated)",
            file.path
        ));
    }
    if matches!(file.language.as_str(), "javascript" | "typescript") {
        for (path, candidate) in &index.files {
            if candidate.language != "javascript" && candidate.language != "typescript" {
                continue;
            }
            let proto_re = Regex::new(&format!(
                r"\b{}\.prototype\.{}\b",
                regex_escape(owner),
                regex_escape(member)
            ))
            .ok();
            let static_re = Regex::new(&format!(
                r"\b{}\s*\.\s*{}\s*=(?:[^=]|$)",
                regex_escape(owner),
                regex_escape(member)
            ))
            .ok();
            let interface_re =
                Regex::new(&format!(r"\binterface\s+{}\b", regex_escape(owner))).ok();
            if path != &file.path
                && (proto_re
                    .as_ref()
                    .is_some_and(|re| re.is_match(&candidate.text))
                    || static_re
                        .as_ref()
                        .is_some_and(|re| re.is_match(&candidate.text))
                    || interface_re
                        .as_ref()
                        .is_some_and(|re| re.is_match(&candidate.text)))
            {
                out.push(format!(
                    "another workspace file ({path}) may augment '{owner}' or assign '{member}'"
                ));
                break;
            }
        }
    }
    out
}

fn python_monkeypatch_blocker(index: &Index, owner: &str, member: &str) -> bool {
    let assign = Regex::new(&format!(
        r"\b{}\s*\.\s*{}\s*=(?:[^=]|$)",
        regex_escape(owner),
        regex_escape(member)
    ))
    .ok();
    let setattr = Regex::new(&format!(
        r#"setattr\s*\(\s*{}\s*,\s*['"]{}['"]"#,
        regex_escape(owner),
        regex_escape(member)
    ))
    .ok();
    index.files.values().any(|file| {
        file.language == "python"
            && (assign.as_ref().is_some_and(|re| re.is_match(&file.text))
                || setattr.as_ref().is_some_and(|re| re.is_match(&file.text)))
    })
}

fn regex_escape(text: &str) -> String {
    regex::escape(text)
}

enum BaseTarget {
    Object,
    Type(String, String),
}

fn resolve_base(
    index: &Index,
    file: &FileInfo,
    _owner: &str,
    base: &str,
    _depth: usize,
    _visited: &mut BTreeSet<(String, String)>,
) -> Result<Option<BaseTarget>, String> {
    let base = base.trim().trim_matches(['<', '>']);
    let base = base.split('<').next().unwrap_or(base).trim();
    if base.is_empty() {
        return Ok(Some(BaseTarget::Object));
    }
    if base == "object" || base == "Object" {
        return Ok(Some(BaseTarget::Object));
    }
    let simple = simple_type_name(base);
    match file.language.as_str() {
        "python" => {
            if base.contains('.') {
                let (module, class_name) = base
                    .rsplit_once('.')
                    .ok_or_else(|| "qualified base could not be parsed".to_owned())?;
                let candidates = python_module_candidate_paths(index, file, module);
                for candidate in candidates {
                    if let Some(target) = index.files.get(&candidate) {
                        if target.symbols.iter().any(|symbol| {
                            symbol.name == class_name && CLASS_KINDS.contains(&symbol.kind.as_str())
                        }) {
                            return Ok(Some(BaseTarget::Type(candidate, class_name.to_owned())));
                        }
                    } else if index.all_paths.contains(&candidate) {
                        return Err(format!(
                            "module '{module}' resolves to non-source file '{candidate}'"
                        ));
                    }
                }
                return Err(format!(
                    "qualified base '{base}' (module '{module}') is not a workspace module defining \
                     '{class_name}'"
                ));
            }
            if file
                .symbols
                .iter()
                .any(|symbol| symbol.name == simple && CLASS_KINDS.contains(&symbol.kind.as_str()))
            {
                return Ok(Some(BaseTarget::Type(file.path.clone(), simple)));
            }
            if let Some(binding) = file.imports.iter().find(|import| import.local == simple) {
                let module = binding.module.trim_start_matches('.');
                if binding.module.starts_with('.') {
                    let candidates =
                        python_relative_candidate_paths(index, &file.path, &binding.module);
                    for candidate in candidates {
                        if let Some(target) = index.files.get(&candidate)
                            && target.symbols.iter().any(|symbol| {
                                symbol.name == binding.source_name
                                    && CLASS_KINDS.contains(&symbol.kind.as_str())
                            })
                        {
                            return Ok(Some(BaseTarget::Type(
                                candidate,
                                binding.source_name.clone(),
                            )));
                        }
                    }
                    return Err(format!(
                        "relative module '{}' did not resolve to a workspace definition of '{}'",
                        binding.module, binding.source_name
                    ));
                }
                for candidate in index.module_files(module) {
                    if let Some(target) = index.files.get(&candidate)
                        && target.symbols.iter().any(|symbol| {
                            symbol.name == binding.source_name
                                && CLASS_KINDS.contains(&symbol.kind.as_str())
                        })
                    {
                        return Ok(Some(BaseTarget::Type(
                            candidate,
                            binding.source_name.clone(),
                        )));
                    }
                }
                if !index.module_files(module).is_empty() {
                    return Err(format!(
                        "module '{module}' does not define class '{}'",
                        binding.source_name
                    ));
                }
                return Err(format!(
                    "base '{simple}' is imported from '{module}' (external or not in this workspace)"
                ));
            }
            Err(format!(
                "base '{simple}' is not defined in {} and not imported there",
                file.path
            ))
        }
        "javascript" | "typescript" => {
            if file
                .symbols
                .iter()
                .any(|symbol| symbol.name == simple && CLASS_KINDS.contains(&symbol.kind.as_str()))
            {
                return Ok(Some(BaseTarget::Type(file.path.clone(), simple)));
            }
            let Some(binding) = file.imports.iter().find(|import| import.local == simple) else {
                return Err(format!(
                    "base '{simple}' is neither defined in nor imported by {}",
                    file.path
                ));
            };
            if !binding.module.starts_with('.') {
                return Err(format!(
                    "base '{simple}' is imported from '{}' (external package or path alias, not \
                     followed)",
                    binding.module
                ));
            }
            let candidate = resolve_js_relative(index, &file.path, &binding.module).ok_or_else(|| {
                format!(
                    "base '{simple}' is imported from '{}', which resolves to no workspace file",
                    binding.module
                )
            })?;
            let target_name = if binding.kind == ImportKind::Default {
                simple.clone()
            } else {
                binding.source_name.clone()
            };
            if let Some(target) = index.files.get(&candidate) {
                if target.symbols.iter().any(|symbol| {
                    symbol.name == target_name && CLASS_KINDS.contains(&symbol.kind.as_str())
                }) {
                    return Ok(Some(BaseTarget::Type(candidate, target_name)));
                }
                return Err(format!(
                    "'{target_name}' is not defined in '{candidate}' (imported from '{}')",
                    binding.module
                ));
            }
            Err(format!(
                "base '{simple}' resolves to unsupported file '{candidate}'"
            ))
        }
        "java" => {
            if base.contains('.') {
                return Err(format!(
                    "qualified base '{base}' is not resolved by name; only single-type imports and \
                     same-package bases are followed"
                ));
            }
            if file
                .symbols
                .iter()
                .any(|symbol| symbol.name == simple && CLASS_KINDS.contains(&symbol.kind.as_str()))
            {
                return Ok(Some(BaseTarget::Type(file.path.clone(), simple)));
            }
            if let Some(import) = file
                .imports
                .iter()
                .find(|import| import.source_name == simple && import.module.contains('.'))
            {
                if let Some(candidate) = find_java_type(index, &import.module) {
                    return Ok(Some(BaseTarget::Type(candidate, simple)));
                }
                return Err(format!(
                    "imported base '{simple}' from '{}' is not declared in the workspace",
                    import.module
                ));
            }
            if let Some(package) = &file.package {
                let candidates: Vec<String> = index
                    .files
                    .values()
                    .filter(|candidate| {
                        candidate.language == "java"
                            && candidate.package.as_deref() == Some(package.as_str())
                            && candidate.symbols.iter().any(|symbol| {
                                symbol.name == simple && CLASS_KINDS.contains(&symbol.kind.as_str())
                            })
                    })
                    .map(|candidate| candidate.path.clone())
                    .collect();
                if candidates.len() == 1 {
                    return Ok(Some(BaseTarget::Type(candidates[0].clone(), simple)));
                }
                if candidates.len() > 1 {
                    return Err(format!(
                        "base '{simple}' is defined in {} same-package files: ambiguous",
                        candidates.len()
                    ));
                }
            }
            Err(format!(
                "base '{simple}' is not defined in {} or in its package/imports",
                file.path
            ))
        }
        "c_sharp" => {
            if file
                .symbols
                .iter()
                .any(|symbol| symbol.name == simple && CLASS_KINDS.contains(&symbol.kind.as_str()))
            {
                return Ok(Some(BaseTarget::Type(file.path.clone(), simple)));
            }
            let candidates: Vec<String> = index
                .files
                .values()
                .filter(|candidate| {
                    candidate.language == "c_sharp"
                        && candidate.symbols.iter().any(|symbol| {
                            symbol.name == simple
                                && CLASS_KINDS.contains(&symbol.kind.as_str())
                                && symbol.parent.is_none()
                        })
                })
                .map(|candidate| candidate.path.clone())
                .collect();
            if candidates.len() == 1 {
                return Ok(Some(BaseTarget::Type(candidates[0].clone(), simple)));
            }
            if candidates.len() > 1 {
                return Err(format!(
                    "base '{simple}' is defined in several files: ambiguous"
                ));
            }
            Err(format!(
                "base '{simple}' is not proven to bind to a workspace definition"
            ))
        }
        "rust" => {
            let trait_name = simple_type_name(base);
            let parts: Vec<&str> = base.split("::").filter(|part| !part.is_empty()).collect();
            let module_path = if parts.len() > 1 {
                parts[..parts.len() - 1].join("::")
            } else {
                file.uses_rust.get(&trait_name).cloned().unwrap_or_default()
            };
            if !module_path.is_empty() {
                let candidates = rust_module_candidate_paths(index, &file.path, &module_path);
                for candidate in candidates {
                    if let Some(target) = index.files.get(&candidate)
                        && target
                            .symbols
                            .iter()
                            .any(|symbol| symbol.name == trait_name && symbol.kind == "trait")
                    {
                        return Ok(Some(BaseTarget::Type(candidate, trait_name)));
                    }
                }
                let head = parts.first().copied().unwrap_or("");
                if matches!(head, "crate" | "self" | "super")
                    || file.uses_rust.contains_key(&trait_name)
                {
                    return Err(format!(
                        "trait base '{base}' is not a module of this crate defining '{trait_name}'"
                    ));
                }
                return Err(format!(
                    "trait base '{base}' is an external crate or not a child module defining \
                     '{trait_name}'"
                ));
            }
            if file
                .symbols
                .iter()
                .any(|symbol| symbol.name == trait_name && symbol.kind == "trait")
            {
                return Ok(Some(BaseTarget::Type(file.path.clone(), trait_name)));
            }
            Err(format!(
                "trait base '{base}' is external or not resolved in this crate"
            ))
        }
        "cpp" => {
            if file
                .symbols
                .iter()
                .any(|symbol| symbol.name == simple && CLASS_KINDS.contains(&symbol.kind.as_str()))
            {
                return Ok(Some(BaseTarget::Type(file.path.clone(), simple)));
            }
            for import in &file.imports {
                let module = import.module.as_str();
                let base_dir = file.path.rsplit_once('/').map_or("", |(dir, _)| dir);
                let relative = if base_dir.is_empty() {
                    module.to_owned()
                } else {
                    format!("{base_dir}/{module}")
                };
                if let Some(target) = index.files.get(&relative)
                    && target.symbols.iter().any(|symbol| {
                        symbol.name == simple && CLASS_KINDS.contains(&symbol.kind.as_str())
                    })
                {
                    return Ok(Some(BaseTarget::Type(relative, simple)));
                }
                if let Some((path, _)) = index.files.iter().find(|(path, target)| {
                    (path.ends_with(&format!("/{module}")) || *path == module)
                        && target.symbols.iter().any(|symbol| {
                            symbol.name == simple && CLASS_KINDS.contains(&symbol.kind.as_str())
                        })
                }) {
                    return Ok(Some(BaseTarget::Type(path.clone(), simple)));
                }
            }
            Err(format!(
                "base '{simple}' is not defined in {} or in an included header",
                file.path
            ))
        }
        "go" => Err(format!("base '{simple}' is not resolved for Go")),
        _ => Err(format!(
            "base '{simple}' is not resolved for {}",
            file.language
        )),
    }
}

fn find_java_type(index: &Index, module: &str) -> Option<String> {
    let (package, class_name) = module.rsplit_once('.')?;
    index
        .files
        .values()
        .find(|file| {
            file.language == "java"
                && file.package.as_deref() == Some(package)
                && file.symbols.iter().any(|symbol| {
                    symbol.name == class_name && CLASS_KINDS.contains(&symbol.kind.as_str())
                })
        })
        .map(|file| file.path.clone())
}

fn json_path_for_python_module(index: &Index, module: &str) -> Vec<String> {
    let rel = module.replace('.', "/");
    ["", "src/"]
        .iter()
        .flat_map(|prefix| {
            [
                format!("{prefix}{rel}.py"),
                format!("{prefix}{rel}/__init__.py"),
            ]
        })
        .filter(|candidate| index.all_paths.contains(candidate))
        .collect()
}

fn python_module_candidate_paths(index: &Index, file: &FileInfo, module: &str) -> Vec<String> {
    if module.starts_with('.') {
        python_relative_candidate_paths(index, &file.path, module)
    } else {
        json_path_for_python_module(index, module)
    }
}

fn python_relative_candidate_paths(index: &Index, importer: &str, module: &str) -> Vec<String> {
    let rest = module.trim_start_matches('.');
    let level = module.len() - rest.len();
    let mut dir_parts: Vec<&str> = importer.split('/').collect();
    dir_parts.pop();
    let climb = level.saturating_sub(1);
    if climb > dir_parts.len() {
        return Vec::new();
    }
    dir_parts.truncate(dir_parts.len() - climb);
    if dir_parts.first().copied() == Some("src") {
        dir_parts.remove(0);
    }
    let mut rel_parts = dir_parts;
    if !rest.is_empty() {
        rel_parts.extend(rest.split('.'));
    }
    let rel = rel_parts.join("/");
    if rel.is_empty() {
        return Vec::new();
    }
    ["", "src/"]
        .iter()
        .flat_map(|prefix| {
            [
                format!("{prefix}{rel}.py"),
                format!("{prefix}{rel}/__init__.py"),
            ]
        })
        .filter(|candidate| index.all_paths.contains(candidate))
        .collect()
}

fn resolve_js_relative(index: &Index, importer: &str, specifier: &str) -> Option<String> {
    let specifier = clean_js_specifier(specifier);
    if !specifier.starts_with('.') {
        return None;
    }
    let mut parts: Vec<&str> = importer
        .rsplit_once('/')
        .map_or("", |(dir, _)| dir)
        .split('/')
        .filter(|part| !part.is_empty())
        .collect();
    for component in specifier.split('/') {
        match component {
            "." | "" => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    let stem = parts.join("/");
    let candidates = [
        stem.clone(),
        format!("{stem}.ts"),
        format!("{stem}.tsx"),
        format!("{stem}.js"),
        format!("{stem}.jsx"),
        format!("{stem}.mjs"),
        format!("{stem}.cjs"),
        format!("{stem}/index.ts"),
        format!("{stem}/index.tsx"),
        format!("{stem}/index.js"),
        format!("{stem}/index.jsx"),
    ];
    candidates
        .into_iter()
        .find(|candidate| index.all_paths.contains(candidate))
}

fn rust_crate_root(index: &Index, importer: &str) -> String {
    let mut dir = importer
        .rsplit_once('/')
        .map_or(String::new(), |(dir, _)| dir.to_owned());
    loop {
        let manifest = if dir.is_empty() {
            "Cargo.toml".to_owned()
        } else {
            format!("{dir}/Cargo.toml")
        };
        if index.all_paths.contains(&manifest) {
            return dir;
        }
        let Some(parent) = dir.rsplit_once('/').map(|(parent, _)| parent.to_owned()) else {
            return String::new();
        };
        dir.clear();
        dir.push_str(&parent);
    }
}

fn rust_module_candidate_paths(index: &Index, importer: &str, module: &str) -> Vec<String> {
    let parts: Vec<&str> = module.split("::").filter(|part| !part.is_empty()).collect();
    if parts.is_empty() {
        return Vec::new();
    }
    let importer_dir = importer
        .rsplit_once('/')
        .map_or(String::new(), |(dir, _)| dir.to_owned());
    let crate_root = rust_crate_root(index, importer);
    let crate_src = if crate_root.is_empty() {
        "src".to_owned()
    } else {
        format!("{crate_root}/src")
    };
    let (base, rest): (String, Vec<&str>) = if parts[0] == "crate" {
        (crate_src.clone(), parts[1..].to_vec())
    } else if parts[0] == "self" {
        let mut rest = parts[1..].to_vec();
        let mut base = importer_dir.clone();
        while rest.first().copied() == Some("self") {
            rest.remove(0);
        }
        if rest.first().copied() == Some("super") {
            rest.remove(0);
            if let Some(index) = base.rfind('/') {
                base.truncate(index);
            }
        }
        (base, rest)
    } else if parts[0] == "super" {
        let mut rest = parts.clone();
        let mut base = importer_dir;
        while rest.first().copied() == Some("super") {
            rest.remove(0);
            if let Some(index) = base.rfind('/') {
                base.truncate(index);
            } else {
                base.clear();
            }
        }
        (base, rest)
    } else {
        (importer_dir, parts)
    };
    let rel = rest.join("/");
    let mut out = Vec::new();
    if rel.is_empty() {
        if !base.is_empty() {
            out.push(format!("{base}.rs"));
            out.push(format!("{base}/mod.rs"));
        }
        if base.is_empty() || base == crate_root {
            out.push(format!("{crate_src}/lib.rs"));
            out.push(format!("{crate_src}/main.rs"));
        }
    } else {
        out.push(format!("{base}/{rel}.rs"));
        out.push(format!("{base}/{rel}/mod.rs"));
    }
    out.into_iter()
        .filter(|candidate| index.all_paths.contains(candidate))
        .collect()
}

fn follow_reexports(
    index: &Index,
    origin: &FileInfo,
    word: &str,
    kind: RefKind,
    entries: &[&ReexportEntry],
    depth: usize,
    visited: &mut BTreeSet<(String, String)>,
) -> MatchResult {
    if depth >= MAX_REEXPORT_HOPS {
        return MatchResult::undecided(format!(
            "'{word}' is re-exported by {}, but the chain is longer than {MAX_REEXPORT_HOPS} hops, \
             so it was not followed to the end (valid=null).",
            origin.path
        ));
    }
    let mut found_definitions = Vec::new();
    let mut targets = Vec::new();
    let mut reasons = Vec::new();
    let mut all_false = true;
    for entry in entries {
        if entry.namespace {
            return MatchResult::undecided(format!(
                "'{word}' is re-exported by {} as a namespace (`export * as {word}`), not as a \
                 definition of the claimed kind (valid=null).",
                origin.path
            ));
        }
        if let Some(reason) = &entry.unresolved_reason {
            all_false = false;
            reasons.push(reason.clone());
            continue;
        }
        if word != "*" && entry.exported == "*" && origin.language == "rust" {
            let lines_with_use: usize = origin
                .text
                .lines()
                .filter(|line| line.contains("pub use") && line.contains(word))
                .count();
            let occurrences = origin
                .text
                .split_whitespace()
                .filter(|token| {
                    token.trim_matches(|c: char| !(c.is_alphanumeric() || c == '_')) == word
                })
                .count();
            if occurrences > lines_with_use {
                reasons.push(format!(
                    "'{word}' also appears as a word in {} outside its `pub use` (it may be \
                     macro-generated)",
                    origin.path
                ));
            }
        }
        let target_path = resolve_reexport_module(index, origin, &entry.source_module);
        let Some(target_path) = target_path else {
            all_false = false;
            reasons.push(format!(
                "'{}' (in {}) is not a module of this workspace (external or path alias)",
                entry.source_module, origin.path
            ));
            continue;
        };
        targets.push(target_path.clone());
        let target_name = if entry.source_name == "*" {
            word.to_owned()
        } else {
            entry.source_name.clone()
        };
        let renamed = rename_reference(word, &entry.exported, &target_name);
        let result = match_in_file(index, &target_path, &renamed, kind, depth + 1, visited);
        match result.verdict {
            Some(true) => {
                found_definitions.extend(result.definitions);
            }
            Some(false) => {}
            None => {
                all_false = false;
                reasons.push(
                    result
                        .note
                        .unwrap_or_else(|| format!("'{renamed}' in {target_path} was not decided")),
                );
            }
        }
    }
    if !found_definitions.is_empty() {
        let mut result = MatchResult::found(found_definitions, None);
        let where_text: Vec<String> = result
            .definitions
            .iter()
            .map(|definition| definition.file.clone())
            .collect();
        result.note = Some(format!(
            "'{word}' is re-exported via {}; defined in {}.",
            origin.path,
            where_text.join(", ")
        ));
        return result;
    }
    if all_false && reasons.is_empty() {
        return MatchResult::absent(Some(format!(
            "'{word}' is not defined in {}; it is re-exported from {} and the chain was followed \
             to the end: no definition of the claimed kind there.",
            origin.path,
            targets.join(", ")
        )));
    }
    MatchResult::undecided(format!(
        "'{word}' is re-exported by {} (from {}), but the chain is not decided: {} (valid=null).",
        origin.path,
        if targets.is_empty() {
            "unresolved".to_owned()
        } else {
            targets.join(", ")
        },
        reasons.join("; ")
    ))
}

fn resolve_reexport_module(index: &Index, origin: &FileInfo, module: &str) -> Option<String> {
    match origin.language.as_str() {
        "python" => {
            let candidates = if module.starts_with('.') {
                python_relative_candidate_paths(index, &origin.path, module)
            } else {
                json_path_for_python_module(index, module)
            };
            candidates.into_iter().next()
        }
        "javascript" | "typescript" => resolve_js_relative(index, &origin.path, module),
        "rust" => {
            let target = if module.is_empty() {
                "crate".to_owned()
            } else {
                module.to_owned()
            };
            rust_module_candidate_paths(index, &origin.path, &target)
                .into_iter()
                .next()
        }
        _ => None,
    }
}

fn rename_reference(name: &str, looked_up: &str, target: &str) -> String {
    let segments: Vec<&str> = name.split('.').collect();
    if segments.len() >= 2 {
        let mut out = segments.clone();
        let owner_index = out.len() - 2;
        if out[owner_index] == looked_up {
            out[owner_index] = target;
            return out.join(".");
        }
    }
    if segments.last().copied() == Some(looked_up) {
        let mut out = segments;
        if let Some(last) = out.last_mut() {
            *last = target;
        }
        return out.join(".");
    }
    name.to_owned()
}

// ─────────────────────────────────────────────────────────────────────────────
// Public reference validation
// ─────────────────────────────────────────────────────────────────────────────

fn valid_identifier(segment: &str) -> bool {
    let mut chars = segment.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn valid_reference_name(name: &str, allow_dots: bool) -> Result<(), String> {
    if name.is_empty() || name.len() > 512 || name.contains('\n') || name.contains('\r') {
        return Err(format!("invalid symbol name {name:?}"));
    }
    let segments: Vec<&str> = name.split('.').collect();
    if !allow_dots && segments.len() != 1 {
        return Err(format!(
            "invalid symbol name {name:?}: expected a bare identifier"
        ));
    }
    if segments.is_empty() || !segments.iter().all(|segment| valid_identifier(segment)) {
        return Err(format!(
            "Invalid name '{name}': expected a bare identifier or a dotted name whose every \
             segment is a bare identifier (letters, digits, underscore; not starting with a digit)."
        ));
    }
    Ok(())
}

fn supported_file_language(path: &str) -> Option<String> {
    language_of_path(path).map(str::to_owned)
}

/// Validate a function or method reference claim (bare `name` or dotted `Owner.member`,
/// optionally module-qualified) against the workspace symbol index.
///
/// # Errors
///
/// A message when the name or `file_path` is invalid.
pub fn validate_function_reference(
    tree: &Tree,
    function_name: &str,
    file_path: Option<&str>,
) -> Result<FunctionReferenceReport, String> {
    validate_reference_name(function_name, true)?;
    let index = SymbolIndex::build(tree);
    function_reference_report(&index.index, function_name, file_path)
}

/// Validate a function or method reference claim against a prebuilt [`SymbolIndex`].
///
/// # Errors
///
/// A message when the name or `file_path` is invalid.
pub(crate) fn validate_function_reference_with_index(
    index: &SymbolIndex,
    function_name: &str,
    file_path: Option<&str>,
) -> Result<FunctionReferenceReport, String> {
    validate_reference_name(function_name, true)?;
    function_reference_report(&index.index, function_name, file_path)
}

fn function_reference_report(
    index: &Index,
    function_name: &str,
    file_path: Option<&str>,
) -> Result<FunctionReferenceReport, String> {
    let report = validate_symbol_reference(index, function_name, RefKind::Function, file_path)?;
    let mut report = FunctionReferenceReport {
        schema: FUNCTION_REFERENCE_SCHEMA.to_owned(),
        valid: report.valid,
        function_name: function_name.to_owned(),
        details: report.details,
        found_in: report.found_in,
        in_file: report.in_file,
        language_supported: report.language_supported,
        resolution: report.resolution,
        searched_languages: report.searched_languages,
        excluded_dirs: report.excluded_dirs,
        note: report.note,
        digest: String::new(),
    };
    if let Ok(digest) = digest_value(&report) {
        report.digest = digest;
    }
    Ok(report)
}

/// Validate a class or type reference claim (bare `Name` or dotted `module.Class`) against the
/// workspace symbol index. Dotted names resolve the module prefix first and never search the
/// last segment repo-wide.
///
/// # Errors
///
/// A message when the name or `file_path` is invalid.
pub fn validate_class_reference(
    tree: &Tree,
    class_name: &str,
    file_path: Option<&str>,
) -> Result<ClassReferenceReport, String> {
    validate_reference_name(class_name, true)?;
    let index = SymbolIndex::build(tree);
    class_reference_report(&index.index, class_name, file_path)
}

/// Validate a class or type reference claim against a prebuilt [`SymbolIndex`].
///
/// # Errors
///
/// A message when the name or `file_path` is invalid.
pub(crate) fn validate_class_reference_with_index(
    index: &SymbolIndex,
    class_name: &str,
    file_path: Option<&str>,
) -> Result<ClassReferenceReport, String> {
    validate_reference_name(class_name, true)?;
    class_reference_report(&index.index, class_name, file_path)
}

fn class_reference_report(
    index: &Index,
    class_name: &str,
    file_path: Option<&str>,
) -> Result<ClassReferenceReport, String> {
    if class_name.contains('.') {
        return validate_dotted_class_reference(index, class_name, file_path);
    }
    let report = validate_symbol_reference(index, class_name, RefKind::Class, file_path)?;
    let mut report = ClassReferenceReport {
        schema: CLASS_REFERENCE_SCHEMA.to_owned(),
        valid: report.valid,
        class_name: class_name.to_owned(),
        found_in: report.found_in,
        in_file: report.in_file,
        language_supported: report.language_supported,
        module_resolution: None,
        module: None,
        name: None,
        module_search_roots: Vec::new(),
        details: report.details,
        resolution: report.resolution,
        searched_languages: report.searched_languages,
        excluded_dirs: report.excluded_dirs,
        note: report.note,
        digest: String::new(),
    };
    if let Ok(digest) = digest_value(&report) {
        report.digest = digest;
    }
    Ok(report)
}

struct SymbolOutcome {
    valid: Option<bool>,
    details: Option<SymbolDetails>,
    found_in: Vec<String>,
    in_file: Option<bool>,
    language_supported: bool,
    resolution: String,
    searched_languages: Vec<String>,
    excluded_dirs: Vec<String>,
    note: Option<String>,
}

fn validate_reference_name(name: &str, allow_dots: bool) -> Result<(), String> {
    valid_reference_name(name, allow_dots)
}

#[allow(clippy::too_many_lines)]
fn validate_symbol_reference(
    index: &Index,
    name: &str,
    kind: RefKind,
    file_path: Option<&str>,
) -> Result<SymbolOutcome, String> {
    let located = match file_path {
        Some(path) => Some(normalize_workspace_path(path)?),
        None => None,
    };
    if let Some(path) = &located {
        let Some(language) = supported_file_language(path) else {
            return Ok(SymbolOutcome {
                valid: None,
                details: None,
                found_in: Vec::new(),
                in_file: None,
                language_supported: false,
                resolution: "workspace_tree".to_owned(),
                searched_languages: vec![language_of_path(path).unwrap_or("python").to_owned()],
                excluded_dirs: vendor_excluded_dirs(),
                note: Some(format!(
                    "'{path}' is a file type reference validation cannot search (supported: \
                     .rs, .py, .js, .ts, .go, .c, .cpp, .java, .cs); the claim was NOT computed \
                     (valid=null)."
                )),
            });
        };
        if language != "python" {
            let mut visited = BTreeSet::new();
            let result = if index.files.contains_key(path) || index.all_paths.contains(path) {
                match_in_file(index, path, name, kind, 0, &mut visited)
            } else {
                MatchResult::absent(Some(format!("'{path}' does not exist in the workspace.")))
            };
            let member = name.rsplit('.').next().unwrap_or(name);
            return Ok(outcome_from_match(
                result,
                index,
                Some(path),
                &language,
                member,
            ));
        }
        // Python located: decide module qualification, then in_file on the named file.
        let (local_name, qualified_error) = python_located_name(index, path, name);
        if let Some(reason) = qualified_error {
            return Ok(SymbolOutcome {
                valid: Some(false),
                details: None,
                found_in: Vec::new(),
                in_file: Some(false),
                language_supported: true,
                resolution: "workspace_tree".to_owned(),
                searched_languages: vec!["python".to_owned()],
                excluded_dirs: vendor_excluded_dirs(),
                note: Some(reason),
            });
        }
        let mut visited = BTreeSet::new();
        let local = match_in_file(index, path, &local_name, kind, 0, &mut visited);
        let workspace = scan_workspace(index, &local_name, kind, false);
        let mut found_in: BTreeSet<String> = workspace
            .definitions
            .iter()
            .map(|definition| definition.file.clone())
            .collect();
        found_in.extend(workspace.found_extra.iter().cloned());
        found_in.extend(local.found_extra.clone());
        found_in.extend(local.definitions.iter().map(|d| d.file.clone()));
        let member = local_name.rsplit('.').next().unwrap_or(&local_name);
        let member_defined_in_file = index
            .files
            .get(path)
            .is_some_and(|file| file.symbols.iter().any(|symbol| symbol.name == member));
        let in_file = match local.verdict {
            Some(true) => Some(true),
            Some(false) => Some(member_defined_in_file),
            None => None,
        };
        let valid = local.verdict;
        let mut note = local.note.clone();
        if valid != Some(true)
            && workspace.definitions.is_empty()
            && let Some(workspace_note) = workspace.note.clone()
            && local.verdict == Some(false)
        {
            note = Some(workspace_note);
        }
        if valid != Some(true) && !notes_mentions(note.as_deref(), path) {
            let suffix = format!(" The definition was not found in the claimed file '{path}'.");
            note = Some(note.map_or_else(
                || suffix.trim_start().to_owned(),
                |text| format!("{text}{suffix}"),
            ));
        }
        if valid == Some(true) {
            note = local.note.clone().or(Some(format!(
                "definition found in the claimed file '{path}'"
            )));
        }
        let details = if local.verdict == Some(true) {
            details_from(&local.definitions)
        } else if workspace.verdict == Some(true) && local.verdict != Some(false) {
            details_from(&workspace.definitions)
        } else {
            None
        };
        let found_in: Vec<String> = found_in.into_iter().collect();
        return Ok(SymbolOutcome {
            valid,
            details,
            found_in,
            in_file,
            language_supported: true,
            resolution: "workspace_tree".to_owned(),
            searched_languages: vec!["python".to_owned()],
            excluded_dirs: vendor_excluded_dirs(),
            note,
        });
    }

    // Module-qualified function/class name: verify the module prefix first.
    let split_candidate = module_qualified_candidate(index, name, kind);
    let lookup_owned = split_candidate.as_ref().map(|(_, rest)| rest.clone());
    let lookup_name = lookup_owned.as_deref().unwrap_or(name);
    if let Some((module_prefix, rest)) = split_candidate {
        let module_files = index.module_files(&module_prefix);
        if module_files.is_empty() {
            return Ok(SymbolOutcome {
                valid: Some(false),
                details: None,
                found_in: Vec::new(),
                in_file: None,
                language_supported: true,
                resolution: "workspace_tree".to_owned(),
                searched_languages: SEARCHED_LANGUAGES
                    .iter()
                    .map(|name| (*name).to_owned())
                    .collect(),
                excluded_dirs: vendor_excluded_dirs(),
                note: Some(format!(
                    "Module '{module_prefix}' is in this repository, but no module file exists at \
                     its path, so '{rest}' is not defined there."
                )),
            });
        }
        let mut found_defs = Vec::new();
        let mut notes = Vec::new();
        let mut undecided = false;
        for module_file in &module_files {
            let mut visited = BTreeSet::new();
            let result = match_in_file(index, module_file, &rest, kind, 0, &mut visited);
            match result.verdict {
                Some(true) => found_defs.extend(result.definitions),
                Some(false) => {
                    if let Some(note) = result.note {
                        notes.push(note);
                    }
                }
                None => {
                    undecided = true;
                    if let Some(note) = result.note {
                        notes.push(note);
                    }
                }
            }
        }
        if !found_defs.is_empty() {
            return Ok(SymbolOutcome {
                valid: Some(true),
                details: details_from(&found_defs),
                found_in: found_files(&found_defs),
                in_file: None,
                language_supported: true,
                resolution: "workspace_tree".to_owned(),
                searched_languages: SEARCHED_LANGUAGES
                    .iter()
                    .map(|name| (*name).to_owned())
                    .collect(),
                excluded_dirs: vendor_excluded_dirs(),
                note: Some(format!(
                    "module-qualified reference resolved through {module_prefix}"
                )),
            });
        }
        if undecided {
            return Ok(SymbolOutcome {
                valid: None,
                details: None,
                found_in: Vec::new(),
                in_file: None,
                language_supported: true,
                resolution: "workspace_tree".to_owned(),
                searched_languages: SEARCHED_LANGUAGES
                    .iter()
                    .map(|name| (*name).to_owned())
                    .collect(),
                excluded_dirs: vendor_excluded_dirs(),
                note: Some(notes.join(" ")),
            });
        }
        return Ok(SymbolOutcome {
            valid: Some(false),
            details: None,
            found_in: Vec::new(),
            in_file: None,
            language_supported: true,
            resolution: "workspace_tree".to_owned(),
            searched_languages: SEARCHED_LANGUAGES
                .iter()
                .map(|name| (*name).to_owned())
                .collect(),
            excluded_dirs: vendor_excluded_dirs(),
            note: notes.first().cloned().or_else(|| {
                Some(format!(
                    "'{rest}' is not defined in module '{module_prefix}'."
                ))
            }),
        });
    }

    let scan = scan_workspace(index, lookup_name, kind, true);
    let mut outcome = outcome_from_match(
        scan,
        index,
        None,
        "",
        lookup_name.rsplit('.').next().unwrap_or(lookup_name),
    );
    if outcome.valid == Some(true) && lookup_name.contains('.') {
        let owner = lookup_name
            .rsplit_once('.')
            .map_or("", |(owner, _)| owner.rsplit('.').next().unwrap_or(owner));
        if outcome.note.is_none() {
            outcome.note = Some(format!(
                "owner class '{owner}' was checked in the candidate files and the definition was found"
            ));
        }
    }
    Ok(outcome)
}

fn owner_is_file_module(file: &FileInfo, owner: &str) -> bool {
    let module = module_path_of_file(&file.path);
    module == owner
        || module.rsplit('.').next() == Some(owner)
        || file
            .path
            .rsplit('/')
            .next()
            .and_then(|name| name.rsplit_once('.'))
            .is_some_and(|(stem, _)| stem == owner)
}

fn module_path_of_file(path: &str) -> String {
    let mut base = path;
    if let Some(stripped) = base.strip_prefix("src/") {
        base = stripped;
    }
    if let Some((stem, _)) = base.rsplit_once('.') {
        base = stem;
    }
    if let Some(dir) = base.rsplit_once('/').map(|(dir, _)| dir)
        && base.ends_with("/__init__")
    {
        return dir.replace('/', ".");
    }
    if base.ends_with("/__init__") {
        return base.trim_end_matches("/__init__").replace('/', ".");
    }
    base.replace('/', ".")
}

fn python_located_name(index: &Index, path: &str, name: &str) -> (String, Option<String>) {
    let segments: Vec<&str> = name.split('.').collect();
    if segments.len() < 2 {
        return (name.to_owned(), None);
    }
    let file_module = module_path_of_file(path);
    let bare_module_prefix = segments[..segments.len() - 1].join(".");
    if file_module == bare_module_prefix
        || index
            .module_files(&bare_module_prefix)
            .iter()
            .any(|file| file == path)
    {
        return (segments[segments.len() - 1].to_owned(), None);
    }
    if segments.len() < 3 {
        return (name.to_owned(), None);
    }
    let first = segments[0];
    let first_is_type = index.files.get(path).is_some_and(|file| {
        file.symbols
            .iter()
            .any(|symbol| symbol.name == first && CLASS_KINDS.contains(&symbol.kind.as_str()))
    });
    if first_is_type {
        return (name.to_owned(), None);
    }
    let module_prefix = segments[..segments.len() - 2].join(".");
    let rest = segments[segments.len() - 2..].join(".");
    if file_module == module_prefix
        || index
            .module_files(&module_prefix)
            .iter()
            .any(|file| file == path)
    {
        return (rest, None);
    }
    (
        name.to_owned(),
        Some(format!(
            "Module '{module_prefix}' does not match the module of '{path}' ({file_module}), so the qualified reference '{name}' is not defined there."
        )),
    )
}

fn notes_mentions(note: Option<&str>, path: &str) -> bool {
    note.is_some_and(|text| text.contains(path))
}

fn module_qualified_candidate(
    index: &Index,
    name: &str,
    kind: RefKind,
) -> Option<(String, String)> {
    let segments: Vec<&str> = name.split('.').collect();
    if segments.len() < 2 {
        return None;
    }
    let mut candidates: Vec<(String, String)> = Vec::new();
    if kind == RefKind::Function {
        if segments.len() >= 3 {
            candidates.push((
                segments[..segments.len() - 2].join("."),
                segments[segments.len() - 2..].join("."),
            ));
        }
        candidates.push((
            segments[..segments.len() - 1].join("."),
            segments[segments.len() - 1..].join("."),
        ));
    } else if segments.len() >= 3 {
        candidates.push((
            segments[..segments.len() - 2].join("."),
            segments[segments.len() - 2..].join("."),
        ));
    }
    // Prefer the longest module path whose file exists (the most specific module).
    let mut sorted = candidates;
    sorted.sort_by_key(|(module, _)| usize::MAX - module.len());
    for (module, rest) in &sorted {
        if !index.module_files(module).is_empty() {
            return Some((module.clone(), rest.clone()));
        }
    }
    for (module, rest) in &sorted {
        if index.top_level_package_exists(module) {
            return Some((module.clone(), rest.clone()));
        }
    }
    None
}

fn found_files(definitions: &[DefinitionDetail]) -> Vec<String> {
    let mut files: Vec<String> = definitions
        .iter()
        .map(|definition| definition.file.clone())
        .collect();
    files.sort();
    files.dedup();
    files
}

fn details_from(definitions: &[DefinitionDetail]) -> Option<SymbolDetails> {
    let primary = definitions.first()?;
    let mut all = definitions.to_vec();
    all.sort_by(|a, b| {
        (a.file.as_str(), a.line, a.kind.as_str(), a.name.as_str()).cmp(&(
            b.file.as_str(),
            b.line,
            b.kind.as_str(),
            b.name.as_str(),
        ))
    });
    let primary = all.first().cloned().unwrap_or_else(|| primary.clone());
    Some(SymbolDetails {
        file: primary.file.clone(),
        line: primary.line,
        kind: primary.kind.clone(),
        parent: primary.parent.clone(),
        source: "symbols".to_owned(),
        definition_count: all.len(),
        definitions: all,
    })
}

fn scan_workspace(index: &Index, name: &str, kind: RefKind, dotted_cap: bool) -> MatchResult {
    let member = name.rsplit('.').next().unwrap_or(name);
    let owner = name.split('.').rev().nth(1).map(str::to_owned);
    let candidates: Vec<&FileInfo> = index
        .files
        .values()
        .filter(|file| {
            mentions_word(&file.text, member)
                || owner
                    .as_deref()
                    .is_some_and(|owner| mentions_word(&file.text, owner))
        })
        .collect();
    if dotted_cap && owner.is_some() && candidates.len() > MAX_OWNER_FILES {
        return MatchResult::undecided(format!(
            "'{name}' is mentioned in {} candidate files; only the first {MAX_OWNER_FILES} of {} \
             were checked, so the claim was NOT computed (valid=null).",
            candidates.len(),
            candidates.len()
        ));
    }
    let mut definitions = Vec::new();
    let mut found_notes = Vec::new();
    let mut found_extra = Vec::new();
    let mut undecided_notes = Vec::new();
    let mut absent_notes = Vec::new();
    let mut visited = BTreeSet::new();
    for file in &candidates {
        let result = match_in_file(index, &file.path, name, kind, 0, &mut visited);
        match result.verdict {
            Some(true) => {
                if let Some(note) = result.note {
                    found_notes.push(note);
                }
                definitions.extend(result.definitions);
            }
            Some(false) => {
                found_extra.extend(result.found_extra);
                if let Some(note) = result.note {
                    absent_notes.push(note);
                }
            }
            None => {
                if let Some(note) = result.note {
                    if owner.is_some() && !owner_matches_file(file, owner.as_deref().unwrap_or(""))
                    {
                        // A file mentioning only the member as an unrelated function still
                        // contributes its parse-error/candidate note only when it has an error.
                        if file.has_parse_error
                            || mentions_word(&file.text, owner.as_deref().unwrap_or(""))
                        {
                            undecided_notes.push(note);
                        }
                    } else {
                        undecided_notes.push(note);
                    }
                } else {
                    undecided_notes.push(format!(
                        "'{name}' in {} was not decided (valid=null).",
                        file.path
                    ));
                }
            }
        }
    }
    if !definitions.is_empty() {
        let note = if found_notes.is_empty() {
            None
        } else {
            Some(found_notes.join(" "))
        };
        return MatchResult::found(definitions, note);
    }
    // Unsearched file types that mention the member.
    let unsupported_ext = [
        ".vue", ".svelte", ".kt", ".kts", ".scala", ".swift", ".php", ".rb",
    ];
    for (path, text) in &index.other_texts {
        let lowered = path.to_ascii_lowercase();
        let Some(ext) = unsupported_ext.iter().find(|ext| lowered.ends_with(*ext)) else {
            continue;
        };
        if mentions_word(text, member) {
            return MatchResult::undecided(format!(
                "'{name}' may be defined in {path} ({ext}), a file type reference validation does \
                 not search, so absence is NOT computed (valid=null)."
            ));
        }
    }
    if !index.complete {
        return MatchResult::undecided(format!(
            "'{name}' was not found, but {}; absence is NOT computed (valid=null).",
            index
                .truncation_note
                .as_deref()
                .unwrap_or("the search was incomplete")
        ));
    }
    if !undecided_notes.is_empty() {
        let mut result = MatchResult::undecided(undecided_notes.join(" "));
        result.found_extra = found_extra;
        result.definitions.clear();
        return result;
    }
    let mut result = MatchResult::absent(absent_notes.first().cloned());
    result.found_extra = found_extra;
    // Dotted name with definitions of the member under another owner: report those files.
    if owner.is_some() {
        for file in &candidates {
            let has_member_def = file.symbols.iter().any(|symbol| symbol.name == member);
            if has_member_def {
                result.found_extra.push(file.path.clone());
            }
        }
        if result.note.is_none() {
            result.note = Some(format!(
                "No type '{}' is defined in the checked files, so no {} '{name}' is defined there.",
                owner.as_deref().unwrap_or(""),
                kind.noun()
            ));
        }
    }
    result
}

fn owner_matches_file(file: &FileInfo, owner: &str) -> bool {
    file.symbols
        .iter()
        .any(|symbol| symbol.name == owner && CLASS_KINDS.contains(&symbol.kind.as_str()))
}

fn outcome_from_match(
    result: MatchResult,
    index: &Index,
    located: Option<&str>,
    language: &str,
    member: &str,
) -> SymbolOutcome {
    let mut found_in = result.found_extra.clone();
    found_in.extend(result.definitions.iter().map(|d| d.file.clone()));
    found_in.sort();
    found_in.dedup();
    let in_file = located.map(|path| {
        result
            .definitions
            .iter()
            .any(|definition| definition.file == path)
            || result.found_extra.iter().any(|file| file == path)
            || index
                .files
                .get(path)
                .is_some_and(|file| file.symbols.iter().any(|symbol| symbol.name == member))
    });
    let details = if result.verdict == Some(true) {
        details_from(&result.definitions)
    } else {
        None
    };
    let mut note = result.note;
    if let Some(path) = located
        && result.verdict != Some(true)
        && !notes_mentions(note.as_deref(), path)
    {
        let suffix = format!(" The definition was not found in the claimed file '{path}'.");
        note = Some(note.map_or_else(
            || suffix.trim_start().to_owned(),
            |text| format!("{text}{suffix}"),
        ));
    }
    SymbolOutcome {
        valid: result.verdict,
        details,
        found_in,
        in_file,
        language_supported: true,
        resolution: "workspace_tree".to_owned(),
        searched_languages: if language.is_empty() {
            SEARCHED_LANGUAGES
                .iter()
                .map(|name| (*name).to_owned())
                .collect()
        } else {
            vec![language.to_owned()]
        },
        excluded_dirs: vendor_excluded_dirs(),
        note,
    }
}

#[allow(clippy::too_many_lines)]
fn validate_dotted_class_reference(
    index: &Index,
    class_name: &str,
    file_path: Option<&str>,
) -> Result<ClassReferenceReport, String> {
    let located = match file_path {
        Some(path) => Some(normalize_workspace_path(path)?),
        None => None,
    };
    let mut report = ClassReferenceReport {
        schema: CLASS_REFERENCE_SCHEMA.to_owned(),
        valid: None,
        class_name: class_name.to_owned(),
        found_in: Vec::new(),
        in_file: None,
        language_supported: true,
        module_resolution: None,
        module: None,
        name: None,
        module_search_roots: vec![String::new(), "src".to_owned()],
        details: None,
        resolution: "workspace_tree".to_owned(),
        searched_languages: SEARCHED_LANGUAGES
            .iter()
            .map(|lang| (*lang).to_owned())
            .collect(),
        excluded_dirs: vendor_excluded_dirs(),
        note: None,
        digest: String::new(),
    };
    if let Some(path) = &located
        && supported_file_language(path).is_none()
    {
        report.language_supported = false;
        report.searched_languages = vec![language_of_path(path).unwrap_or("python").to_owned()];
        report.note = Some(format!(
            "'{path}' is a file type reference validation cannot search (supported: .rs, .py, \
             .js, .ts, .go, .c, .cpp, .java, .cs); the claim was NOT computed (valid=null)."
        ));
        if let Ok(digest) = digest_value(&report) {
            report.digest = digest;
        }
        return Ok(report);
    }
    let Some((module, name)) = class_name.rsplit_once('.') else {
        return Err(format!("invalid dotted class name {class_name:?}"));
    };
    report.module = Some(module.to_owned());
    report.name = Some(name.to_owned());
    let module_files = index.module_files(module);
    if !module_files.is_empty() {
        report.module_resolution = Some("in_repo".to_owned());
        let mut definitions = Vec::new();
        let mut undecided_notes = Vec::new();
        let mut absent_notes = Vec::new();
        for module_file in &module_files {
            let mut visited = BTreeSet::new();
            let result = match_in_file(index, module_file, name, RefKind::Class, 0, &mut visited);
            match result.verdict {
                Some(true) => definitions.extend(result.definitions),
                Some(false) => {
                    if let Some(note) = result.note {
                        absent_notes.push(note);
                    }
                }
                None => {
                    if let Some(note) = result.note {
                        undecided_notes.push(note);
                    }
                }
            }
        }
        if !definitions.is_empty() {
            report.valid = Some(true);
            report.found_in = found_files(&definitions);
            report.details = details_from(&definitions);
            report.note = definitions
                .first()
                .map(|definition| {
                    if module_file_is_init(&module_files) && definition.file != module_files[0] {
                        format!(
                            "'{name}' is re-exported via '{}'; defined in {}",
                            module_files[0], definition.file
                        )
                    } else {
                        format!("module '{module}' defines '{name}'")
                    }
                })
                .or(None);
        } else if !undecided_notes.is_empty() {
            report.valid = None;
            report.note = Some(undecided_notes.join(" "));
        } else {
            report.valid = Some(false);
            report.note = absent_notes.first().cloned().or_else(|| {
                Some(format!(
                    "Module '{module}' resolves into this repository, and no Python class \
                     '{name}' is defined in its module file(s) {module_files:?}."
                ))
            });
        }
        return Ok(finalize_dotted_class_report(report, located.as_deref()));
    }
    if index.top_level_package_exists(module) {
        report.module_resolution = Some("in_repo".to_owned());
        report.valid = Some(false);
        report.note = Some(format!(
            "Module '{module}' resolves into this repository, and no module file exists at its \
             path; '{name}' is not defined there."
        ));
        return Ok(finalize_dotted_class_report(report, located.as_deref()));
    }
    // Fallback for a dotted nested/inherited class owner (e.g. `Outer.Inner`) when the first
    // segment is a type defined in the workspace. A decoy type elsewhere (e.g. `Path`) is never
    // matched for a module that is not in the repo.
    let first = module.split('.').next().unwrap_or(module);
    let owner_files: Vec<String> = index
        .files
        .values()
        .filter(|file| {
            file.symbols
                .iter()
                .any(|symbol| symbol.name == first && CLASS_KINDS.contains(&symbol.kind.as_str()))
        })
        .map(|file| file.path.clone())
        .collect();
    if owner_files.len() == 1 {
        report.module_resolution = Some("in_repo".to_owned());
        let mut visited = BTreeSet::new();
        let result = match_in_file(
            index,
            &owner_files[0],
            class_name,
            RefKind::Class,
            0,
            &mut visited,
        );
        report.valid = result.verdict;
        report.found_in = found_files(&result.definitions);
        report.details = details_from(&result.definitions);
        report.note = result.note;
        return Ok(finalize_dotted_class_report(report, located.as_deref()));
    }
    report.module_resolution = Some("external".to_owned());
    report.valid = None;
    report.note = Some(format!(
        "Module '{module}' is not in this repository (no module file under search roots ['', \
         'src']); it is stdlib or a dependency. Existence of '{name}' was NOT computed \
         (valid=null). The class was deliberately not searched repo-wide by its last segment."
    ));
    Ok(finalize_dotted_class_report(report, located.as_deref()))
}

fn finalize_dotted_class_report(
    mut report: ClassReferenceReport,
    located: Option<&str>,
) -> ClassReferenceReport {
    if let Some(path) = located {
        let in_found = report.found_in.iter().any(|file| file == path);
        report.in_file = report.valid.map(|_| in_found);
        if report.valid == Some(true) && !in_found {
            report.valid = Some(false);
            report.note = Some(format!(
                "The definition was found in {:?}, not in the claimed file '{path}'.",
                report.found_in
            ));
        }
        if let Some(language) = language_of_path(path) {
            report.searched_languages = vec![language.to_owned()];
        }
    }
    if let Ok(digest) = digest_value(&report) {
        report.digest = digest;
    }
    report
}

fn module_file_is_init(files: &[String]) -> bool {
    files
        .first()
        .is_some_and(|file| file.ends_with("/__init__.py") || file == "__init__.py")
}

/// Expose file path normalization for routes/tests.
///
/// # Errors
///
/// A message when the path is invalid.
pub fn normalize_reference_path(path: &str) -> Result<String, String> {
    normalize_workspace_path(path)
}

/// Truncate helper re-exported for notes (kept bounded).
#[must_use]
pub fn bounded(text: &str) -> String {
    truncate(text, 300)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intelligence::tests::tree_of;

    #[test]
    fn file_reference_distinguishes_missing_existing_directory_and_lines() {
        let tree = tree_of(&[
            ("src/a.py", "x = 1\ny = 2\n"),
            ("src/pkg/b.py", "z = 3\n"),
            ("docs/readme.md", "# hi\n"),
        ]);
        let found = validate_file_reference(&tree, "src/a.py", None, false).expect("file");
        assert_eq!(found.valid, Some(true));
        assert!(found.exists);
        assert_eq!(found.is_dir, Some(false));
        let missing = validate_file_reference(&tree, "src/zz.py", None, false).expect("file");
        assert_eq!(missing.valid, Some(false));
        assert!(!missing.exists);
        let line_ok = validate_file_reference(&tree, "src/a.py", Some(2), false).expect("file");
        assert_eq!(line_ok.valid, Some(true));
        assert_eq!(line_ok.line_count, Some(2));
        assert_eq!(line_ok.line_exists, Some(true));
        let line_bad = validate_file_reference(&tree, "src/a.py", Some(3), false).expect("file");
        assert_eq!(line_bad.valid, Some(false));
        assert_eq!(line_bad.line_exists, Some(false));
        let dir = validate_file_reference(&tree, "src/pkg", None, false).expect("file");
        assert_eq!(dir.valid, Some(false));
        assert_eq!(dir.is_dir, Some(true));
        let dir_allowed = validate_file_reference(&tree, "src/pkg", None, true).expect("file");
        assert_eq!(dir_allowed.valid, Some(true));
    }

    #[test]
    fn function_reference_is_tri_state_with_inheritance_and_blockers() {
        let tree = tree_of(&[
            (
                "app/base.py",
                "class Base:\n    def run(self):\n        pass\n\nclass Child(Base):\n    pass\n\nclass Ext(Exception):\n    pass\n",
            ),
            (
                "src/lib.rs",
                "pub struct Foo;\nimpl greet::Greet for Foo {}\n",
            ),
            (
                "src/greet.rs",
                "pub trait Greet {\n    fn hello(&self) {}\n}\n",
            ),
        ]);
        let found = validate_function_reference(&tree, "Child.run", None).expect("fn");
        assert_eq!(found.valid, Some(true));
        assert_eq!(found.found_in, vec!["app/base.py".to_owned()]);
        assert!(
            found
                .note
                .as_deref()
                .is_some_and(|note| note.contains("inherited from Base"))
        );
        let absent = validate_function_reference(&tree, "Child.stop", None).expect("fn");
        assert_eq!(absent.valid, Some(false));
        let external = validate_function_reference(&tree, "Ext.run", None).expect("fn");
        assert_eq!(external.valid, None);
        assert!(
            external
                .note
                .as_deref()
                .is_some_and(|note| note.contains("Exception"))
        );
        let inherited_rust =
            validate_function_reference(&tree, "Foo.hello", Some("src/lib.rs")).expect("fn");
        assert_eq!(inherited_rust.valid, Some(true));
        let absent_rust =
            validate_function_reference(&tree, "Foo.bye", Some("src/lib.rs")).expect("fn");
        assert_eq!(absent_rust.valid, None);
        assert!(
            absent_rust
                .note
                .as_deref()
                .is_some_and(|note| note.contains("impl"))
        );
    }

    #[test]
    fn class_reference_resolves_dotted_modules_without_tail_search() {
        let tree = tree_of(&[
            ("app/__init__.py", ""),
            ("app/models.py", "class User:\n    pass\n"),
            ("app/geometry.py", "class Path:\n    pass\n"),
            ("pkg/__init__.py", "from .models import Thing\n"),
            ("pkg/models.py", "class Thing:\n    pass\n"),
        ]);
        let found = validate_class_reference(&tree, "app.models.User", None).expect("cls");
        assert_eq!(found.valid, Some(true));
        assert_eq!(found.module_resolution.as_deref(), Some("in_repo"));
        let missing = validate_class_reference(&tree, "app.models.Ghost", None).expect("cls");
        assert_eq!(missing.valid, Some(false));
        let decoy = validate_class_reference(&tree, "pathlib.Path", None).expect("cls");
        assert_eq!(decoy.valid, None);
        assert_eq!(decoy.module_resolution.as_deref(), Some("external"));
        let reexport = validate_class_reference(&tree, "pkg.Thing", None).expect("cls");
        assert_eq!(reexport.valid, Some(true));
        assert!(
            reexport
                .note
                .as_deref()
                .is_some_and(|note| note.contains("re-exported via"))
        );
        let unsupported =
            validate_class_reference(&tree, "Thing", Some("web/app.rb")).expect("cls");
        assert_eq!(unsupported.valid, None);
        assert!(!unsupported.language_supported);
    }

    #[test]
    fn located_absent_symbol_notes_claimed_file_and_unsupported_types_abstain() {
        let tree = tree_of(&[
            ("src/a.py", "def target():\n    pass\n"),
            ("src/b.py", "x = 1\n"),
        ]);
        let miss = validate_function_reference(&tree, "target", Some("src/b.py")).expect("fn");
        assert_eq!(miss.valid, Some(false));
        assert_eq!(miss.in_file, Some(false));
        assert_eq!(miss.found_in, vec!["src/a.py".to_owned()]);
        let hit = validate_function_reference(&tree, "target", Some("src/a.py")).expect("fn");
        assert_eq!(hit.valid, Some(true));
        assert_eq!(hit.in_file, Some(true));
        let wrong_kind =
            validate_function_reference(&tree, "target", Some("src/a.py")).expect("fn");
        assert_eq!(wrong_kind.valid, Some(true));
    }

    #[test]
    fn macro_header_and_dynamic_blockers_are_null_not_false() {
        let tree = tree_of(&[
            ("src/gen.rs", "make_handler!(serve);\n"),
            ("inc/a.h", "Foo make(Bar);\n"),
            ("web/store.ts", "export class Store {}\nStore.size = 1;\n"),
        ]);
        let rust = validate_function_reference(&tree, "serve", Some("src/gen.rs")).expect("fn");
        assert_eq!(rust.valid, None);
        assert!(
            rust.note
                .as_deref()
                .is_some_and(|note| note.contains("macro"))
        );
        let header = validate_function_reference(&tree, "make", Some("inc/a.h")).expect("fn");
        assert_eq!(header.valid, None);
        assert!(
            header
                .note
                .as_deref()
                .is_some_and(|note| note.contains("header"))
        );
        let dynamic =
            validate_function_reference(&tree, "Store.size", Some("web/store.ts")).expect("fn");
        assert_eq!(dynamic.valid, None);
    }
}
