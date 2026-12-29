//! Static Python import classification and imported-symbol binding for code snippets.
//!
//! Deterministic over a workspace [`Tree`]: no execution, no network and no filesystem reads.
//! Every import is classified (`repo`, `stdlib`, `installed`, `declared_not_installed`,
//! `unresolved`, `unverifiable` or `not_checked`) and every `from M import N` carries a symbol
//! binding (`found`, `missing` or `unverifiable`). Missing evidence is never promoted to valid:
//! an unparseable module, an unreadable manifest or a standard-library module whose source is
//! not in the tree abstains instead of guessing.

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
use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use tree_sitter::{Language, Node, Parser};

use crate::workspace::Tree;

/// Classification of one import's module.
pub const IMPORT_STATUSES: &[&str] = &[
    "repo",
    "stdlib",
    "installed",
    "declared_not_installed",
    "unresolved",
    "unverifiable",
    "not_checked",
];

/// Binding verdict for the imported name of a `from M import N` statement.
pub const SYMBOL_STATUSES: &[&str] = &["found", "missing", "unverifiable"];

/// Whether a language name is Python (the only language with static import binding).
#[must_use]
pub fn is_python_language(language: &str) -> bool {
    let lowered = language.trim().to_ascii_lowercase();
    matches!(lowered.as_str(), "python" | "py" | "pyw")
}

/// One import found in a Python snippet with its classification and symbol binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportCheck {
    /// Module as written (`a.b`, `.relative` or `pkg`).
    pub module: String,
    /// Imported name for a `from` import; `None` for a plain `import`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// 1-based source line.
    pub line: u32,
    /// One of [`IMPORT_STATUSES`].
    pub status: String,
    /// One of [`SYMBOL_STATUSES`], when a `from M import N` binding was checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_status: Option<String>,
    /// Inside a `try/except ImportError`, `if TYPE_CHECKING:` or `suppress(ImportError)` guard.
    pub guarded: bool,
}

/// The import classification result for one Python snippet or file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportAnalysis {
    /// Imports in source order.
    pub imports: Vec<ImportCheck>,
    /// Labels of failing imports (`module.name` or `module`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unresolved_imports: Vec<String>,
    /// `workspace` when every absolute import was classified statically, else `not_computed`.
    pub import_resolution: String,
    /// Why resolution or symbol binding was not computed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_computed_reason: Option<String>,
    /// `valid`, `invalid` or `not_computed`.
    pub verdict: String,
    /// Whether this language has static import binding implemented (Python only).
    pub language_supported: bool,
}

impl ImportAnalysis {
    /// An abstention when the snippet language has no static import binding.
    #[must_use]
    pub fn unsupported_language(language: &str) -> Self {
        Self {
            imports: Vec::new(),
            unresolved_imports: Vec::new(),
            import_resolution: "not_computed".to_owned(),
            not_computed_reason: Some(format!(
                "import classification is implemented for Python only; {language} was not checked"
            )),
            verdict: "not_computed".to_owned(),
            language_supported: false,
        }
    }

    /// Analysis for a Python snippet that does not parse.
    #[must_use]
    pub fn syntax_error() -> Self {
        Self {
            imports: Vec::new(),
            unresolved_imports: Vec::new(),
            import_resolution: "not_computed".to_owned(),
            not_computed_reason: Some(
                "syntax error: imports cannot be read from a file that does not parse".to_owned(),
            ),
            verdict: "not_computed".to_owned(),
            language_supported: true,
        }
    }
}

/// Parse Python source into a tree-sitter tree, or `None` when a parser cannot be created.
#[must_use]
pub(crate) fn python_tree(code: &str) -> Option<tree_sitter::Tree> {
    let mut parser = Parser::new();
    let language = Language::new(tree_sitter_python::LANGUAGE);
    parser.set_language(&language).ok()?;
    parser.parse(code, None)
}

/// Whether Python source parsed with an error or missing node.
#[must_use]
pub(crate) fn python_has_parse_error(tree: &tree_sitter::Tree) -> bool {
    tree.root_node().has_error()
}

/// Classify every import in `code` statically against `tree` (when supplied).
///
/// `file_path` lets a caller with workspace context resolve relative imports against the file's
/// package; a snippet without it marks relative imports `unverifiable`.
#[must_use]
pub fn analyze_python_imports(
    code: &str,
    tree: Option<&Tree>,
    file_path: Option<&str>,
) -> ImportAnalysis {
    let Some(parsed) = python_tree(code) else {
        return ImportAnalysis::syntax_error();
    };
    if python_has_parse_error(&parsed) {
        return ImportAnalysis::syntax_error();
    }
    let mut imports = Vec::new();
    collect_imports(parsed.root_node(), code.as_bytes(), false, &mut imports);
    finish_imports(imports, tree, file_path)
}

fn finish_imports(
    mut imports: Vec<ImportCheck>,
    tree: Option<&Tree>,
    file_path: Option<&str>,
) -> ImportAnalysis {
    if imports.is_empty() {
        return ImportAnalysis {
            imports,
            unresolved_imports: Vec::new(),
            import_resolution: if tree.is_some() {
                "workspace".to_owned()
            } else {
                "not_computed".to_owned()
            },
            not_computed_reason: tree
                .is_none()
                .then(|| "no workspace supplied; imports were not checked".to_owned()),
            verdict: "valid".to_owned(),
            language_supported: true,
        };
    }
    let Some(tree) = tree else {
        for check in &mut imports {
            check.status = if check.module.starts_with('.') {
                "unverifiable".to_owned()
            } else {
                "not_checked".to_owned()
            };
            check.symbol_status = None;
        }
        return build_analysis(
            imports,
            "not_computed",
            Some("no workspace supplied; imports were not checked".to_owned()),
        );
    };

    let context = WorkspaceContext::new(tree);
    let mut checked_any_absolute = false;
    let mut only_relative = !imports.is_empty();
    for check in &mut imports {
        let raw_module = check.module.clone();
        let resolved_module = if raw_module.starts_with('.') {
            file_path.and_then(|path| absolute_relative_module(path, &raw_module))
        } else {
            Some(raw_module.clone())
        };
        let Some(module) = resolved_module else {
            "unverifiable".clone_into(&mut check.status);
            check.symbol_status = None;
            continue;
        };
        only_relative = false;
        checked_any_absolute = true;
        let (status, symbol_status) = classify_import(&context, &module, check.name.as_deref());
        check.status = status;
        check.symbol_status = symbol_status;
    }
    let resolution = if checked_any_absolute || !only_relative {
        "workspace"
    } else {
        "not_computed"
    };
    let reason = if resolution == "not_computed" {
        Some("only relative imports; the snippet has no package context".to_owned())
    } else {
        None
    };
    build_analysis(imports, resolution, reason)
}

fn build_analysis(
    imports: Vec<ImportCheck>,
    resolution: &str,
    mut reason: Option<String>,
) -> ImportAnalysis {
    let mut unresolved_imports = Vec::new();
    let mut failing = false;
    let mut unchecked = false;
    for check in &imports {
        let failed =
            check.status == "unresolved" || check.symbol_status.as_deref() == Some("missing");
        let not_checked = check.status == "not_checked" || check.status == "unverifiable";
        if !check.guarded && failed {
            failing = true;
            let label = match &check.name {
                Some(name) => format!("{}.{}", check.module, name),
                None => check.module.clone(),
            };
            unresolved_imports.push(label);
        }
        if !check.guarded && not_checked {
            unchecked = true;
        }
    }
    let verdict = if failing {
        "invalid".to_owned()
    } else if unchecked {
        "not_computed".to_owned()
    } else {
        "valid".to_owned()
    };
    if verdict == "not_computed" && reason.is_none() {
        reason = Some("some imports could not be checked".to_owned());
    }
    ImportAnalysis {
        imports,
        unresolved_imports,
        import_resolution: resolution.to_owned(),
        not_computed_reason: reason,
        verdict,
        language_supported: true,
    }
}

fn classify_import(
    context: &WorkspaceContext<'_>,
    module: &str,
    symbol: Option<&str>,
) -> (String, Option<String>) {
    let parts: Vec<&str> = module.split('.').filter(|part| !part.is_empty()).collect();
    let Some(top) = parts.first().copied() else {
        return ("unverifiable".to_owned(), None);
    };
    match context.repo_state(&parts) {
        RepoState::InRepo { source, namespace } => {
            let symbol_status = symbol.map(|name| {
                if name == "*" || context.module_has_submodule(&parts, name) {
                    "found".to_owned()
                } else if namespace {
                    "missing".to_owned()
                } else if let Some(path) = source.as_deref() {
                    context.symbol_in_file(path, name)
                } else {
                    "unverifiable".to_owned()
                }
            });
            ("repo".to_owned(), symbol_status)
        }
        RepoState::MissingSubmodule => (
            "unresolved".to_owned(),
            symbol.map(|_| "missing".to_owned()),
        ),
        RepoState::NotInRepo => {
            if is_python_stdlib(top) {
                let symbol_status = symbol.map(|name| {
                    if name == "*" {
                        "found".to_owned()
                    } else {
                        "unverifiable".to_owned()
                    }
                });
                return ("stdlib".to_owned(), symbol_status);
            }
            if context.top_in_site_packages(top) {
                let source = context.installed_source(module);
                return installed_or_repo_result(
                    context,
                    "installed",
                    &parts,
                    source.as_deref(),
                    symbol,
                );
            }
            if context.declared.contains(&normalize_package(top)) {
                return ("declared_not_installed".to_owned(), None);
            }
            if !context.declared_ok {
                return (
                    "unverifiable".to_owned(),
                    symbol.map(|_| "unverifiable".to_owned()),
                );
            }
            (
                "unresolved".to_owned(),
                symbol.map(|_| "missing".to_owned()),
            )
        }
    }
}

fn installed_or_repo_result(
    context: &WorkspaceContext<'_>,
    status: &str,
    parts: &[&str],
    source: Option<&str>,
    symbol: Option<&str>,
) -> (String, Option<String>) {
    let symbol_status = symbol.map(|name| {
        if name == "*" || context.module_has_submodule(parts, name) {
            "found".to_owned()
        } else if let Some(path) = source {
            context.symbol_in_file(path, name)
        } else {
            "unverifiable".to_owned()
        }
    });
    (status.to_owned(), symbol_status)
}

enum RepoState {
    InRepo {
        source: Option<String>,
        namespace: bool,
    },
    MissingSubmodule,
    NotInRepo,
}

struct WorkspaceContext<'a> {
    tree: &'a Tree,
    declared: BTreeSet<String>,
    declared_ok: bool,
}

impl<'a> WorkspaceContext<'a> {
    fn new(tree: &'a Tree) -> Self {
        let (declared, declared_ok) = declared_packages(tree);
        Self {
            tree,
            declared,
            declared_ok,
        }
    }

    fn repo_state(&self, parts: &[&str]) -> RepoState {
        let Some(top) = parts.first() else {
            return RepoState::NotInRepo;
        };
        if !self.top_in_repo(top) {
            return RepoState::NotInRepo;
        }
        let mut source: Option<String> = None;
        let mut namespace = false;
        for index in 1..=parts.len() {
            let rel = parts[..index].join("/");
            let file = self.module_file(&rel);
            let has_dir = self.namespace_dir(&rel);
            if file.is_none() && !has_dir {
                return RepoState::MissingSubmodule;
            }
            source = file;
            namespace = source.is_none();
        }
        if source.is_none() {
            namespace = true;
        }
        RepoState::InRepo { source, namespace }
    }

    fn top_in_repo(&self, top: &str) -> bool {
        self.module_file(top).is_some() || self.namespace_dir(top)
    }

    fn module_file(&self, rel: &str) -> Option<String> {
        for prefix in ["", "src/"] {
            for candidate in [
                format!("{prefix}{rel}.py"),
                format!("{prefix}{rel}/__init__.py"),
            ] {
                if self.tree.contains_key(&candidate) {
                    return Some(candidate);
                }
            }
        }
        None
    }

    fn namespace_dir(&self, rel: &str) -> bool {
        let needle_root = format!("{rel}/");
        let needle_src = format!("src/{rel}/");
        self.tree
            .keys()
            .any(|path| path.starts_with(&needle_root) || path.starts_with(&needle_src))
    }

    fn top_in_site_packages(&self, top: &str) -> bool {
        self.tree.keys().any(|path| {
            let Some(rest) = site_packages_rest(path) else {
                return false;
            };
            rest == top
                || rest.starts_with(&format!("{top}/"))
                || rest.starts_with(&format!("{top}."))
        })
    }

    fn installed_source(&self, module: &str) -> Option<String> {
        let rel = module.replace('.', "/");
        for path in self.tree.keys() {
            let Some(rest) = site_packages_rest(path) else {
                continue;
            };
            if rest == format!("{rel}.py") || rest == format!("{rel}/__init__.py") {
                return Some(path.clone());
            }
        }
        None
    }

    fn module_has_submodule(&self, parts: &[&str], name: &str) -> bool {
        let mut all = parts.to_vec();
        all.push(name);
        let rel = all.join("/");
        if self.module_file(&rel).is_some() {
            return true;
        }
        // Installed packages may have a submodule source in the tree as well.
        let installed_rel = format!("{rel}.py");
        let installed_init = format!("{rel}/__init__.py");
        self.tree.keys().any(|path| {
            site_packages_rest(path)
                .is_some_and(|rest| rest == installed_rel || rest == installed_init)
        })
    }

    fn symbol_in_file(&self, path: &str, name: &str) -> String {
        let Some(file) = self.tree.get(path) else {
            return "unverifiable".to_owned();
        };
        let Ok(text) = std::str::from_utf8(&file.data) else {
            return "unverifiable".to_owned();
        };
        let Some(bindings) = python_bindings(text) else {
            return "unverifiable".to_owned();
        };
        if bindings.names.contains(name) {
            "found".to_owned()
        } else if bindings.star || bindings.getattr || bindings.sysmodules {
            "unverifiable".to_owned()
        } else {
            "missing".to_owned()
        }
    }
}

fn site_packages_rest(path: &str) -> Option<&str> {
    for marker in ["site-packages/", "dist-packages/"] {
        if let Some(index) = path.find(marker) {
            return Some(&path[index + marker.len()..]);
        }
    }
    None
}

struct PythonBindings {
    names: BTreeSet<String>,
    star: bool,
    getattr: bool,
    sysmodules: bool,
}

static SYS_MODULES_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"sys\.modules\s*(\[|\.update|\.setdefault)").expect("sys.modules regex")
});
static TYPE_CHECKING_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*(?:typing\.)?TYPE_CHECKING\s*$").expect("TYPE_CHECKING"));
static SUPPRESS_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bsuppress\s*\(([^)]*)\)").expect("suppress regex"));
static FROM_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)^\s*from\s+([.\w]+)\s+import\s+(.*)$").expect("from import regex")
});
static IMPORT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)^\s*import\s+(.*)$").expect("import regex"));
static IDENT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z_][A-Za-z0-9_]*").expect("identifier regex"));

fn collect_imports(node: Node<'_>, source: &[u8], guarded: bool, out: &mut Vec<ImportCheck>) {
    match node.kind() {
        "import_statement" => {
            if let Ok(text) = node.utf8_text(source) {
                parse_import_statement(text, node, guarded, out);
            }
            return;
        }
        "import_from_statement" => {
            if let Ok(text) = node.utf8_text(source) {
                parse_from_statement(text, node, guarded, out);
            }
            return;
        }
        "try_statement" => {
            let body_guarded = guarded || try_guards_import(node, source);
            let mut visited_body = false;
            for index in 0..u32::try_from(node.named_child_count()).unwrap_or(u32::MAX) {
                let Some(child) = node.named_child(index) else {
                    continue;
                };
                let kind = child.kind();
                if kind == "block" && !visited_body {
                    visited_body = true;
                    collect_imports(child, source, body_guarded, out);
                } else {
                    collect_imports(child, source, guarded, out);
                }
            }
            return;
        }
        "if_statement" => {
            let checking = node
                .child_by_field_name("condition")
                .and_then(|condition| condition.utf8_text(source).ok())
                .and_then(|text| TYPE_CHECKING_RE.captures(text.trim()).map(|_| true))
                .unwrap_or(false);
            if let Some(consequence) = node.child_by_field_name("consequence") {
                collect_imports(consequence, source, guarded || checking, out);
            }
            if let Some(alternative) = node.child_by_field_name("alternative") {
                collect_imports(alternative, source, guarded, out);
            }
            return;
        }
        "with_statement" => {
            let suppresses = node
                .utf8_text(source)
                .is_ok_and(with_suppresses_import_error);
            for index in 0..u32::try_from(node.named_child_count()).unwrap_or(u32::MAX) {
                let Some(child) = node.named_child(index) else {
                    continue;
                };
                if child.kind() == "block" {
                    collect_imports(child, source, guarded || suppresses, out);
                } else {
                    collect_imports(child, source, guarded, out);
                }
            }
            return;
        }
        _ => {}
    }
    for index in 0..u32::try_from(node.named_child_count()).unwrap_or(u32::MAX) {
        let Some(child) = node.named_child(index) else {
            continue;
        };
        collect_imports(child, source, guarded, out);
    }
}

fn try_guards_import(node: Node<'_>, source: &[u8]) -> bool {
    for index in 0..u32::try_from(node.named_child_count()).unwrap_or(u32::MAX) {
        let Some(child) = node.named_child(index) else {
            continue;
        };
        if child.kind() == "except_clause" {
            let Ok(text) = child.utf8_text(source) else {
                continue;
            };
            if except_clause_guards(text) {
                return true;
            }
        }
    }
    false
}

fn except_clause_guards(text: &str) -> bool {
    let rest = text.trim().strip_prefix("except").unwrap_or("").trim();
    if rest.starts_with(':') || rest.is_empty() {
        return true;
    }
    let head = rest.split(" as ").next().unwrap_or(rest);
    let head = head.trim_end_matches(':').trim();
    head.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .any(|token| {
            matches!(
                token,
                "ImportError" | "ModuleNotFoundError" | "Exception" | "BaseException"
            )
        })
}

fn with_suppresses_import_error(text: &str) -> bool {
    SUPPRESS_RE.captures_iter(text).any(|capture| {
        capture.get(1).is_some_and(|args| {
            args.as_str()
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .any(|token| {
                    matches!(
                        token,
                        "ImportError" | "ModuleNotFoundError" | "Exception" | "BaseException"
                    )
                })
        })
    })
}

fn parse_import_statement(text: &str, node: Node<'_>, guarded: bool, out: &mut Vec<ImportCheck>) {
    let Some(captures) = IMPORT_RE.captures(text) else {
        return;
    };
    let Some(body) = captures.get(1) else {
        return;
    };
    let line = u32::try_from(node.start_position().row + 1).unwrap_or(u32::MAX);
    for item in body.as_str().split(',') {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let module = trimmed
            .split(" as ")
            .next()
            .unwrap_or(trimmed)
            .split_whitespace()
            .next()
            .unwrap_or("");
        if module.is_empty() {
            continue;
        }
        out.push(ImportCheck {
            module: module.to_owned(),
            name: None,
            line,
            status: "not_checked".to_owned(),
            symbol_status: None,
            guarded,
        });
    }
}

fn parse_from_statement(text: &str, node: Node<'_>, guarded: bool, out: &mut Vec<ImportCheck>) {
    let Some(captures) = FROM_RE.captures(text) else {
        return;
    };
    let Some(module_match) = captures.get(1) else {
        return;
    };
    let Some(body_match) = captures.get(2) else {
        return;
    };
    let module = module_match.as_str().to_owned();
    let line = u32::try_from(node.start_position().row + 1).unwrap_or(u32::MAX);
    let body = body_match
        .as_str()
        .trim()
        .trim_start_matches('(')
        .trim_end_matches(')')
        .replace("\\\n", " ");
    for item in body.split(',') {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let name = trimmed
            .split(" as ")
            .next()
            .unwrap_or(trimmed)
            .split_whitespace()
            .next()
            .unwrap_or("");
        if name.is_empty() {
            continue;
        }
        out.push(ImportCheck {
            module: module.clone(),
            name: Some(name.to_owned()),
            line,
            status: if module.starts_with('.') {
                "unverifiable".to_owned()
            } else {
                "not_checked".to_owned()
            },
            symbol_status: None,
            guarded,
        });
    }
}

fn absolute_relative_module(file_path: &str, raw_module: &str) -> Option<String> {
    let rest = raw_module.trim_start_matches('.');
    let level = raw_module.len() - rest.len();
    if level == 0 {
        return Some(raw_module.to_owned());
    }
    let mut package: Vec<&str> = file_path.split('/').collect();
    package.pop();
    let climb = level.saturating_sub(1);
    if climb > package.len() {
        return None;
    }
    package.truncate(package.len() - climb);
    if package.first().copied() == Some("src") {
        package.remove(0);
    }
    if package.is_empty() {
        return None;
    }
    let mut parts = package;
    if !rest.is_empty() {
        parts.extend(rest.split('.'));
    }
    Some(parts.join("."))
}

fn python_bindings(source: &str) -> Option<PythonBindings> {
    let parsed = python_tree(source)?;
    if python_has_parse_error(&parsed) {
        return None;
    }
    let mut names = BTreeSet::new();
    let mut star = false;
    walk_bindings(parsed.root_node(), source.as_bytes(), &mut names, &mut star);
    let getattr = names.contains("__getattr__");
    let sysmodules = SYS_MODULES_RE.is_match(source);
    Some(PythonBindings {
        names,
        star,
        getattr,
        sysmodules,
    })
}

#[allow(clippy::too_many_lines)] // reason: one per-language statement table.
fn walk_bindings(node: Node<'_>, source: &[u8], names: &mut BTreeSet<String>, star: &mut bool) {
    match node.kind() {
        "function_definition" | "async_function_definition" | "class_definition" => {
            if let Some(name) = node
                .child_by_field_name("name")
                .and_then(|name| name.utf8_text(source).ok())
            {
                names.insert(name.to_owned());
            }
            return;
        }
        "decorated_definition" => {
            for index in 0..u32::try_from(node.named_child_count()).unwrap_or(u32::MAX) {
                if let Some(child) = node.named_child(index)
                    && matches!(
                        child.kind(),
                        "function_definition" | "async_function_definition" | "class_definition"
                    )
                {
                    walk_bindings(child, source, names, star);
                }
            }
            return;
        }
        "lambda" => return,
        "import_statement" => {
            if let Ok(text) = node.utf8_text(source)
                && let Some(captures) = IMPORT_RE.captures(text)
                && let Some(body) = captures.get(1)
            {
                for item in body.as_str().split(',') {
                    let trimmed = item.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if let Some((_, alias)) = trimmed.split_once(" as ") {
                        let alias = alias.trim();
                        if !alias.is_empty() {
                            names.insert(alias.to_owned());
                        }
                    } else if let Some(first) = trimmed.split('.').next() {
                        names.insert(first.trim().to_owned());
                    }
                }
            }
            return;
        }
        "import_from_statement" => {
            if let Ok(text) = node.utf8_text(source)
                && let Some(captures) = FROM_RE.captures(text)
                && let Some(body_match) = captures.get(2)
            {
                let body = body_match
                    .as_str()
                    .trim()
                    .trim_start_matches('(')
                    .trim_end_matches(')')
                    .replace("\\\n", " ");
                for item in body.split(',') {
                    let trimmed = item.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let name = trimmed.split(" as ").next().unwrap_or(trimmed).trim();
                    if name == "*" {
                        *star = true;
                    } else if let Some((_, alias)) = trimmed.split_once(" as ") {
                        let alias = alias.trim();
                        if !alias.is_empty() {
                            names.insert(alias.to_owned());
                        }
                    } else if !name.is_empty() {
                        names.insert(name.to_owned());
                    }
                }
            }
            return;
        }
        "assignment" | "augmented_assignment" => {
            if let Some(left) = node.child_by_field_name("left")
                && let Ok(text) = left.utf8_text(source)
            {
                add_target_names(text, names);
            }
            for index in 0..u32::try_from(node.named_child_count()).unwrap_or(u32::MAX) {
                if let Some(child) = node.named_child(index)
                    && child.id() != node.child_by_field_name("left").map_or(0, |c| c.id())
                    && child.kind() != "identifier"
                {
                    walk_bindings(child, source, names, star);
                }
            }
            return;
        }
        "for_statement" => {
            if let Some(left) = node.child_by_field_name("left")
                && let Ok(text) = left.utf8_text(source)
            {
                add_target_names(text, names);
            }
            for index in 0..u32::try_from(node.named_child_count()).unwrap_or(u32::MAX) {
                if let Some(child) = node.named_child(index) {
                    walk_bindings(child, source, names, star);
                }
            }
            return;
        }
        "with_item" => {
            if let Ok(text) = node.utf8_text(source)
                && let Some((_, alias)) = text.split_once(" as ")
            {
                add_target_names(alias, names);
            }
        }
        "global_statement" => {
            if let Ok(text) = node.utf8_text(source) {
                for ident in IDENT_RE.find_iter(text) {
                    names.insert(ident.as_str().to_owned());
                }
            }
            return;
        }
        _ => {}
    }
    for index in 0..u32::try_from(node.named_child_count()).unwrap_or(u32::MAX) {
        let Some(child) = node.named_child(index) else {
            continue;
        };
        walk_bindings(child, source, names, star);
    }
}

fn add_target_names(text: &str, names: &mut BTreeSet<String>) {
    let bytes = text.as_bytes();
    for ident in IDENT_RE.find_iter(text) {
        let start = ident.start();
        let end = ident.end();
        let before = start
            .checked_sub(1)
            .and_then(|index| bytes.get(index))
            .copied();
        let after = bytes.get(end).copied();
        if before == Some(b'.') || after == Some(b'[') {
            continue;
        }
        names.insert(ident.as_str().to_owned());
    }
}

static DEP_NAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)").expect("dependency name regex")
});
static QUOTED_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""([^"]*)"|'([^']*)'"#).expect("quoted string regex"));
static INSTALL_REQUIRES_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)install_requires\s*=\s*\[(.*?)\]").expect("install_requires regex")
});

/// Whether a lowercase file name declares Python dependencies.
fn declares_python_packages(name: &str) -> bool {
    matches!(name, "pyproject.toml" | "setup.cfg" | "setup.py")
        || (name.starts_with("requirements")
            && std::path::Path::new(name)
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("txt")))
}

/// Whether binding Python imports may read the file at `path`: a module source or a
/// dependency declaration. Everything else it only looks up by path.
#[must_use]
pub fn may_read_for_python_imports(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    std::path::Path::new(&name)
        .extension()
        .is_some_and(|extension| extension == "py")
        || declares_python_packages(&name)
}

fn declared_packages(tree: &Tree) -> (BTreeSet<String>, bool) {
    let mut declared = BTreeSet::new();
    let mut ok = true;
    for (path, file) in tree {
        let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
        if declares_python_packages(&name) {
            let Ok(text) = std::str::from_utf8(&file.data) else {
                ok = false;
                continue;
            };
            if name == "pyproject.toml" {
                collect_pyproject_dependencies(text, &mut declared);
            } else if name.starts_with("requirements") {
                collect_requirements(text, &mut declared);
            } else if name == "setup.cfg" {
                collect_setup_cfg(text, &mut declared);
            } else {
                collect_setup_py(text, &mut declared);
            }
        }
    }
    (declared, ok)
}

fn add_declared(spec: &str, declared: &mut BTreeSet<String>) {
    let trimmed = spec.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || trimmed.starts_with('.')
        || trimmed.starts_with('/')
        || trimmed == "*"
    {
        return;
    }
    let Some(capture) = DEP_NAME_RE.captures(trimmed) else {
        return;
    };
    let Some(name) = capture.get(1) else {
        return;
    };
    declared.extend(import_names(name.as_str()));
}

fn collect_requirements(text: &str, declared: &mut BTreeSet<String>) {
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('-') || line.starts_with('.') {
            continue;
        }
        let line = line.split(';').next().unwrap_or(line).trim();
        add_declared(line, declared);
    }
}

fn collect_setup_cfg(text: &str, declared: &mut BTreeSet<String>) {
    let mut in_options = false;
    let mut in_requires = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('[') {
            in_options = line.eq_ignore_ascii_case("[options]");
            in_requires = false;
            continue;
        }
        if !in_options {
            continue;
        }
        if let Some(rest) = line.strip_prefix("install_requires") {
            let rest = rest.trim_start_matches([' ', '=']).trim();
            in_requires = true;
            if !rest.is_empty() {
                add_declared(rest, declared);
            }
            continue;
        }
        if in_requires {
            if raw.starts_with(char::is_whitespace) && !line.is_empty() {
                add_declared(line, declared);
            } else if !line.is_empty() {
                in_requires = false;
            }
        }
    }
}

fn collect_setup_py(text: &str, declared: &mut BTreeSet<String>) {
    for captures in INSTALL_REQUIRES_RE.captures_iter(text) {
        if let Some(body) = captures.get(1) {
            for quoted in QUOTED_RE.captures_iter(body.as_str()) {
                if let Some(value) = quoted.get(1).or_else(|| quoted.get(2)) {
                    add_declared(value.as_str(), declared);
                }
            }
        }
    }
}

fn collect_pyproject_dependencies(text: &str, declared: &mut BTreeSet<String>) {
    let mut section = String::new();
    let lines: Vec<&str> = text.lines().collect();
    let mut index = 0usize;
    while index < lines.len() {
        let line = lines[index].trim();
        if line.starts_with('[') && line.ends_with(']') {
            section = line.trim_matches(['[', ']']).trim().to_ascii_lowercase();
            index += 1;
            continue;
        }
        let dependency_section = section == "project"
            || section == "project.optional-dependencies"
            || section.starts_with("tool.poetry.dependencies")
            || section.starts_with("tool.poetry.group")
            || section.starts_with("tool.poetry.dev-dependencies");
        if dependency_section
            && !line.starts_with('#')
            && let Some(value) = line.split_once('=').map(|(_, value)| value.trim())
        {
            if value.starts_with('[') {
                let mut buffer = value.to_owned();
                while !buffer.contains(']') && index + 1 < lines.len() {
                    index += 1;
                    buffer.push('\n');
                    buffer.push_str(lines[index]);
                }
                for quoted in QUOTED_RE.captures_iter(&buffer) {
                    if let Some(item) = quoted.get(1).or_else(|| quoted.get(2)) {
                        add_declared(item.as_str(), declared);
                    }
                }
            } else if !value.is_empty()
                && !value.starts_with('{')
                && (section.contains("poetry.dependencies")
                    || section.contains("poetry.group")
                    || section.contains("dev-dependencies"))
            {
                let key = line.split_once('=').map_or("", |(key, _)| key.trim());
                if !key.eq_ignore_ascii_case("python") && !key.contains(' ') {
                    add_declared(key, declared);
                }
            }
        }
        index += 1;
    }
}

fn normalize_package(name: &str) -> String {
    name.trim().to_ascii_lowercase().replace(['-', '.'], "_")
}

fn import_names(package: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let normalized = normalize_package(package);
    let mut add = |candidate: String| {
        if !candidate.is_empty() {
            out.insert(candidate);
        }
    };
    add(normalized.clone());
    if let Some(alias) = distribution_alias(&normalized) {
        add(normalize_package(alias));
    }
    for prefix in ["python_", "py"] {
        if let Some(rest) = normalized.strip_prefix(prefix)
            && !rest.is_empty()
        {
            add(rest.to_owned());
        }
    }
    out
}

fn distribution_alias(name: &str) -> Option<&'static str> {
    Some(match name {
        "pyyaml" => "yaml",
        "pillow" => "pil",
        "beautifulsoup4" => "bs4",
        "scikit_learn" => "sklearn",
        "python_dateutil" => "dateutil",
        "opencv_python"
        | "opencv_python_headless"
        | "opencv_contrib_python"
        | "opencv_contrib_python_headless" => "cv2",
        "protobuf" => "google",
        "attrs" => "attr",
        "pyjwt" => "jwt",
        "psycopg_binary" => "psycopg",
        "psycopg2_binary" => "psycopg2",
        "typing_extensions" => "typing_extensions",
        "python_dotenv" => "dotenv",
        "pymupdf" => "fitz",
        "python_jose" => "jose",
        "python_multipart" => "multipart",
        _ => return None,
    })
}

/// Every Python standard-library top-level module name accepted as `stdlib`.
const PYTHON_STDLIB: &[&str] = &[
    "__future__",
    "_abc",
    "_codecs",
    "_collections",
    "_functools",
    "_io",
    "_locale",
    "_operator",
    "_signal",
    "_socket",
    "_sre",
    "_stat",
    "_string",
    "_symtable",
    "_thread",
    "_tokenize",
    "_tracemalloc",
    "_warnings",
    "_weakref",
    "abc",
    "aifc",
    "argparse",
    "array",
    "ast",
    "asynchat",
    "asyncio",
    "asyncore",
    "atexit",
    "audioop",
    "base64",
    "bdb",
    "binascii",
    "binhex",
    "bisect",
    "builtins",
    "bz2",
    "calendar",
    "cgi",
    "cgitb",
    "chunk",
    "cmath",
    "cmd",
    "code",
    "codecs",
    "codeop",
    "collections",
    "colorsys",
    "compileall",
    "concurrent",
    "configparser",
    "contextlib",
    "contextvars",
    "copy",
    "copyreg",
    "cProfile",
    "crypt",
    "csv",
    "ctypes",
    "curses",
    "dataclasses",
    "datetime",
    "dbm",
    "decimal",
    "difflib",
    "dis",
    "distutils",
    "doctest",
    "email",
    "encodings",
    "ensurepip",
    "enum",
    "errno",
    "faulthandler",
    "fcntl",
    "filecmp",
    "fileinput",
    "fnmatch",
    "formatter",
    "fractions",
    "ftplib",
    "functools",
    "gc",
    "genericpath",
    "getopt",
    "getpass",
    "gettext",
    "glob",
    "graphlib",
    "grp",
    "gzip",
    "hashlib",
    "heapq",
    "hmac",
    "html",
    "http",
    "idlelib",
    "imaplib",
    "imghdr",
    "imp",
    "importlib",
    "inspect",
    "io",
    "ipaddress",
    "itertools",
    "json",
    "keyword",
    "lib2to3",
    "linecache",
    "locale",
    "logging",
    "lzma",
    "mailbox",
    "mailcap",
    "marshal",
    "math",
    "mimetypes",
    "mmap",
    "modulefinder",
    "msilib",
    "msvcrt",
    "multiprocessing",
    "netrc",
    "nis",
    "nntplib",
    "numbers",
    "opcode",
    "operator",
    "optparse",
    "os",
    "ossaudiodev",
    "parser",
    "pathlib",
    "pdb",
    "pickle",
    "pickletools",
    "pipes",
    "pkgutil",
    "platform",
    "plistlib",
    "poplib",
    "posix",
    "posixpath",
    "pprint",
    "profile",
    "pstats",
    "pty",
    "pwd",
    "py_compile",
    "pyclbr",
    "pydoc",
    "queue",
    "quopri",
    "random",
    "re",
    "readline",
    "reprlib",
    "resource",
    "rlcompleter",
    "runpy",
    "sched",
    "secrets",
    "select",
    "selectors",
    "shelve",
    "shlex",
    "shutil",
    "signal",
    "site",
    "smtpd",
    "smtplib",
    "sndhdr",
    "socket",
    "socketserver",
    "spwd",
    "sqlite3",
    "ssl",
    "stat",
    "statistics",
    "string",
    "stringprep",
    "struct",
    "subprocess",
    "sunau",
    "symbol",
    "symtable",
    "sys",
    "sysconfig",
    "syslog",
    "tabnanny",
    "tarfile",
    "telnetlib",
    "tempfile",
    "termios",
    "test",
    "textwrap",
    "threading",
    "time",
    "timeit",
    "tkinter",
    "token",
    "tokenize",
    "tomllib",
    "trace",
    "traceback",
    "tracemalloc",
    "tty",
    "turtle",
    "turtledemo",
    "types",
    "typing",
    "unicodedata",
    "unittest",
    "urllib",
    "uu",
    "uuid",
    "venv",
    "warnings",
    "wave",
    "weakref",
    "webbrowser",
    "winreg",
    "winsound",
    "wsgiref",
    "xdrlib",
    "xml",
    "xmlrpc",
    "zipapp",
    "zipfile",
    "zipimport",
    "zlib",
    "zoneinfo",
];

/// Whether `top` is a Python standard-library module name.
#[must_use]
pub fn is_python_stdlib(top: &str) -> bool {
    PYTHON_STDLIB.contains(&top)
}

/// Whether the code has any import statement.
#[must_use]
pub fn python_has_imports(code: &str) -> Option<bool> {
    let parsed = python_tree(code)?;
    if python_has_parse_error(&parsed) {
        return None;
    }
    let mut found = false;
    has_imports_walk(parsed.root_node(), &mut found);
    Some(found)
}

fn has_imports_walk(node: Node<'_>, found: &mut bool) {
    if *found {
        return;
    }
    if matches!(node.kind(), "import_statement" | "import_from_statement") {
        *found = true;
        return;
    }
    for index in 0..u32::try_from(node.named_child_count()).unwrap_or(u32::MAX) {
        if let Some(child) = node.named_child(index) {
            has_imports_walk(child, found);
        }
    }
}

/// Split a relative import into an absolute module for a file path (testing helper/public use).
#[must_use]
pub fn resolved_relative_module(file_path: &str, raw_module: &str) -> Option<String> {
    absolute_relative_module(file_path, raw_module)
}

/// Resolve a raw Python module name (possibly relative) to an absolute dotted module name for
/// `importer_path`; `None` when a relative import has no usable package context.
#[must_use]
pub fn resolve_python_module_name(importer_path: Option<&str>, raw_module: &str) -> Option<String> {
    if raw_module.starts_with('.') {
        importer_path.and_then(|path| absolute_relative_module(path, raw_module))
    } else {
        Some(raw_module.to_owned())
    }
}

/// Classify one absolute Python module name (and optional imported symbol) against `tree`.
///
/// Returns the same `(status, symbol_status)` vocabulary as [`ImportCheck`]: status is one of
/// [`IMPORT_STATUSES`]; symbol status is `found`, `missing`, `unverifiable` or `None`.
#[must_use]
pub fn classify_python_import(
    tree: &Tree,
    module: &str,
    symbol: Option<&str>,
) -> (String, Option<String>) {
    let context = WorkspaceContext::new(tree);
    classify_import(&context, module, symbol)
}

/// The concrete workspace file a dotted Python module resolves to, when it is a repo file.
#[must_use]
pub fn python_module_file(tree: &Tree, module: &str) -> Option<String> {
    let parts: Vec<&str> = module.split('.').filter(|part| !part.is_empty()).collect();
    if parts.is_empty() {
        return None;
    }
    let context = WorkspaceContext::new(tree);
    match context.repo_state(&parts) {
        RepoState::InRepo { source, .. } => source,
        RepoState::MissingSubmodule | RepoState::NotInRepo => None,
    }
}

/// Workspace files a single Python import check resolves to (module, submodule and
/// `from . import` submodule candidates), bounded to concrete repo files.
#[must_use]
pub fn python_import_check_files(
    tree: &Tree,
    file_path: &str,
    module: &str,
    name: Option<&str>,
) -> BTreeSet<String> {
    let mut files = BTreeSet::new();
    let only_dots = !module.is_empty() && module.chars().all(|ch| ch == '.');
    let mut raws: Vec<String> = Vec::new();
    if only_dots {
        if let Some(name) = name {
            raws.push(format!("{module}{name}"));
        }
        raws.push(module.to_owned());
    } else {
        raws.push(module.to_owned());
        if let Some(name) = name {
            raws.push(format!("{module}.{name}"));
        }
    }
    for raw in raws {
        if let Some(resolved) = resolve_python_module_name(Some(file_path), &raw)
            && let Some(file) = python_module_file(tree, &resolved)
        {
            files.insert(file);
        }
    }
    files
}

/// Workspace files the import statements of one Python source file resolve to.
#[must_use]
pub fn python_import_files(tree: &Tree, file_path: &str, code: &str) -> BTreeSet<String> {
    let mut files = BTreeSet::new();
    let analysis = analyze_python_imports(code, Some(tree), Some(file_path));
    for check in &analysis.imports {
        files.extend(python_import_check_files(
            tree,
            file_path,
            &check.module,
            check.name.as_deref(),
        ));
    }
    files
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intelligence::tests::tree_of;

    #[test]
    fn classifies_repo_stdlib_declared_and_unresolved_imports() {
        let tree = tree_of(&[
            ("app/models.py", "class User:\n    pass\n"),
            ("app/__init__.py", "from .models import User\n"),
            (
                "pyproject.toml",
                "[project]\nname = \"x\"\ndependencies = [\"httpx>=0.1\"]\n",
            ),
        ]);
        let code = "import os\nimport httpx\nimport ghost_mod\nfrom app.models import User\nfrom app.models import Ghost\nfrom . import sibling\n";
        let analysis = analyze_python_imports(code, Some(&tree), None);
        let by_module = |module: &str| {
            analysis
                .imports
                .iter()
                .find(|check| check.module == module)
                .unwrap_or_else(|| panic!("missing {module}: {:?}", analysis.imports))
        };
        assert_eq!(by_module("os").status, "stdlib");
        assert_eq!(by_module("httpx").status, "declared_not_installed");
        assert_eq!(by_module("ghost_mod").status, "unresolved");
        assert_eq!(by_module("app.models").status, "repo");
        let ghost = analysis
            .imports
            .iter()
            .find(|check| check.name.as_deref() == Some("Ghost"))
            .expect("ghost symbol");
        assert_eq!(ghost.status, "repo");
        assert_eq!(ghost.symbol_status.as_deref(), Some("missing"));
        assert_eq!(by_module(".").status, "unverifiable");
        assert_eq!(analysis.verdict, "invalid");
        assert!(
            analysis
                .unresolved_imports
                .iter()
                .any(|label| label == "ghost_mod")
        );
        assert!(
            analysis
                .unresolved_imports
                .iter()
                .any(|label| label == "app.models.Ghost")
        );
    }

    #[test]
    fn without_a_workspace_imports_are_not_checked_and_never_pass() {
        let analysis = analyze_python_imports("import os\n", None, None);
        assert_eq!(analysis.import_resolution, "not_computed");
        assert_eq!(analysis.imports[0].status, "not_checked");
        assert_eq!(analysis.verdict, "not_computed");
        let no_imports = analyze_python_imports("x = 1\n", None, None);
        assert_eq!(no_imports.verdict, "valid");
        assert_eq!(no_imports.import_resolution, "not_computed");
    }

    #[test]
    fn guarded_imports_are_listed_but_never_invalidate() {
        let tree = tree_of(&[("app.py", "x = 1\n")]);
        let code = "try:\n    import missing_pkg\nexcept ImportError:\n    missing_pkg = None\n";
        let analysis = analyze_python_imports(code, Some(&tree), None);
        assert_eq!(analysis.imports[0].status, "unresolved");
        assert!(analysis.imports[0].guarded);
        assert_eq!(analysis.verdict, "valid");
    }

    #[test]
    fn relative_imports_resolve_against_a_file_path() {
        let tree = tree_of(&[
            ("src/pkg/__init__.py", ""),
            ("src/pkg/sub/mod.py", ""),
            ("src/pkg/other.py", "thing = 1\n"),
        ]);
        let analysis = analyze_python_imports(
            "from ..other import thing\n",
            Some(&tree),
            Some("src/pkg/sub/mod.py"),
        );
        assert_eq!(analysis.imports[0].status, "repo");
        assert_eq!(analysis.imports[0].symbol_status.as_deref(), Some("found"));
        assert_eq!(analysis.verdict, "valid");
    }
}
