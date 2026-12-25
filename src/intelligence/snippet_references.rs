//! Scope-aware reference resolution for Python snippets (`unresolved_reference`).
//!
//! Resolution order: snippet-local bindings (assignments, parameters, comprehension targets,
//! imports, definitions) → target-file module scope and its imports when `path` is set →
//! workspace symbols reachable through the snippet's or file's resolved imports (module-path
//! aware, never a global homonym set) → Python builtin names. Module-qualified receivers are
//! checked only when the receiver resolves statically to an imported module. Only `unresolved`
//! produces an issue, with at most three bounded edit-distance suggestions over same-kind
//! workspace symbols. Missing context never reports a clean result.

#![allow(
    clippy::similar_names,
    clippy::too_many_lines,
    clippy::option_if_let_else,
    clippy::single_match_else,
    clippy::manual_map
)] // reason: one bounded AST resolver and scope walker; splitting hides the resolution order.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

use tree_sitter::Node;

use crate::symbols::{self, Outline};
use crate::workspace::Tree;

use super::Scope as WorkspaceScope;
use super::snippet_binding;
use super::validation::{SnippetMode, SyntaxIssue};

/// The most unresolved-reference issues one snippet report lists.
pub const MAX_REFERENCE_ISSUES: usize = 200;
/// The most nearest-name suggestions one issue carries.
pub const MAX_SUGGESTIONS: usize = 3;
/// The farthest edit distance a suggestion may carry.
const MAX_SUGGESTION_DISTANCE: usize = 6;
/// The longest relative name considered for suggestions.
const MAX_SUGGESTION_NAME_CHARS: usize = 64;

/// The result of the scope-aware reference check for one Python snippet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferenceOutcome {
    /// `computed`, `unverified` or `not_computed`.
    pub status: String,
    /// Why the check abstained, when it did.
    pub reason: Option<String>,
    /// `unresolved_reference` issues in source order (bounded).
    pub issues: Vec<SyntaxIssue>,
    /// Whether more unresolved references existed than were listed.
    pub truncated: bool,
    /// Whether the workspace index (file/byte selection cap) was truncated.
    pub index_truncated: bool,
    /// References that resolved to imported external packages (never in the workspace).
    pub external_unverified: usize,
}

impl ReferenceOutcome {
    fn not_computed(reason: &str) -> Self {
        Self {
            status: "not_computed".to_owned(),
            reason: Some(reason.to_owned()),
            issues: Vec::new(),
            truncated: false,
            index_truncated: false,
            external_unverified: 0,
        }
    }

    fn unverified(reason: String) -> Self {
        Self {
            status: "unverified".to_owned(),
            reason: Some(reason),
            issues: Vec::new(),
            truncated: false,
            index_truncated: false,
            external_unverified: 0,
        }
    }
}

/// Resolve every reference in `code` against the snippet, the target file at `path`, and the
/// workspace `tree`; `mode` selects warning (`snippet`) or error (`file`) severity.
#[must_use]
pub fn check_python_references(
    code: &str,
    tree: &Tree,
    path: Option<&str>,
    mode: SnippetMode,
) -> ReferenceOutcome {
    let Some(parsed) = snippet_binding::python_tree(code) else {
        return ReferenceOutcome::not_computed(
            "python parser unavailable; references were not checked",
        );
    };
    if snippet_binding::python_has_parse_error(&parsed) {
        return ReferenceOutcome::not_computed(
            "syntax error: references cannot be read from code that does not parse",
        );
    }
    let file_scope = match path {
        Some(target) => match build_file_scope(tree, target) {
            FileScope::Absent => None,
            FileScope::Unreadable => {
                return ReferenceOutcome::unverified(format!(
                    "target file `{target}` could not be parsed; its module scope was not read"
                ));
            }
            FileScope::Parsed(scope) => Some(scope),
        },
        None => None,
    };

    let source = code.as_bytes();
    let mut module_scope = Scope::default();
    collect_bindings(parsed.root_node(), source, &mut module_scope);
    let mut scopes = Scopes::new(module_scope);
    let mut references = Vec::new();
    walk_node(parsed.root_node(), source, &mut scopes, &mut references);

    let mut unresolved = Vec::new();
    let mut external_unverified = 0usize;
    for reference in &references {
        match reference.kind {
            RefKind::Attribute => {
                match resolve_attribute(reference, &scopes, file_scope.as_ref(), path, tree) {
                    AttributeResolution::Resolved | AttributeResolution::Skip => {}
                    AttributeResolution::External => external_unverified += 1,
                    AttributeResolution::Unresolved => unresolved.push(reference),
                }
            }
            RefKind::Call | RefKind::Name => {
                match resolve_name(
                    &reference.name,
                    reference.scope,
                    &scopes,
                    file_scope.as_ref(),
                    path,
                    tree,
                ) {
                    Resolution::ResolvedInSnippet
                    | Resolution::ResolvedInFile
                    | Resolution::ResolvedInWorkspaceImport
                    | Resolution::Builtin => {}
                    Resolution::ImportExternalUnverified => external_unverified += 1,
                    Resolution::Unresolved => unresolved.push(reference),
                }
            }
        }
    }

    let selection = WorkspaceScope::default().select_reported(tree);
    let (selected_files, index_truncated, index_reason) = match &selection {
        Ok(selection) => (
            Some(&selection.files),
            selection.truncated,
            selection.reason.clone(),
        ),
        Err(_) => (None, false, None),
    };

    let mut issues = Vec::new();
    let mut truncated = false;
    let mut symbol_index: Option<Vec<SymbolCandidate>> = None;
    for reference in unresolved {
        if issues.len() >= MAX_REFERENCE_ISSUES {
            truncated = true;
            break;
        }
        let candidates = symbol_index.get_or_insert_with(|| match selected_files {
            Some(files) => workspace_symbols(files),
            None => Vec::new(),
        });
        let suggestions =
            suggestions_for(&reference.name, reference.kind, path, candidates.as_slice());
        let severity = match mode {
            SnippetMode::Snippet => "warning",
            SnippetMode::File => "error",
        };
        let name = reference.name.as_str();
        let message = match reference.base.as_deref() {
            Some(base) => format!("unresolved reference `{base}.{name}`"),
            None => format!("unresolved reference `{name}`"),
        };
        let name_len = u32::try_from(reference.name.chars().count()).unwrap_or(u32::MAX);
        issues.push(SyntaxIssue {
            kind: severity.to_owned(),
            node_kind: "unresolved_reference".to_owned(),
            line: reference.line,
            column: reference.column,
            end_line: reference.line,
            end_column: reference.column.saturating_add(name_len),
            message,
            rule: Some("unresolved_reference".to_owned()),
            severity: Some(severity.to_owned()),
            path: path.map(str::to_owned),
            name: Some(reference.name.clone()),
            reference_kind: Some(reference.kind.as_str().to_owned()),
            module: None,
            suggestion: suggestions.first().cloned(),
            suggestions,
            symbol: None,
            reason: None,
            confidence: None,
        });
    }

    let (status, reason) = if let Some(reason) = index_reason {
        ("unverified".to_owned(), Some(reason))
    } else if issues.is_empty() && external_unverified > 0 {
        (
            "unverified".to_owned(),
            Some(format!(
                "{external_unverified} reference(s) resolve through imports outside the workspace and could not be verified"
            )),
        )
    } else {
        ("computed".to_owned(), None)
    };
    ReferenceOutcome {
        status,
        reason,
        issues,
        truncated,
        index_truncated,
        external_unverified,
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Scope model
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct ImportedBinding {
    /// Module as written (relative dots kept) or the effective module for a plain import.
    raw_module: String,
    /// Imported name for `from M import N`; `None` for a plain `import`.
    symbol: Option<String>,
}

#[derive(Debug, Default, Clone)]
struct Scope {
    names: BTreeSet<String>,
    imports: BTreeMap<String, ImportedBinding>,
    stars: Vec<String>,
    /// Classes defined in this scope, mapped to their known member names.
    classes: BTreeMap<String, BTreeSet<String>>,
    /// Locally bound names inferred to be instances of a class defined in scope.
    instances: BTreeMap<String, String>,
}

/// Nested scope frames held in an arena, so a reference created inside a function can be
/// resolved against the scope chain that applied when it was pushed (frames are never popped
/// from the arena, only from the active stack).
#[derive(Debug, Default)]
struct Scopes {
    frames: Vec<(Option<usize>, Scope)>,
    stack: Vec<usize>,
}

impl Scopes {
    fn new(root: Scope) -> Self {
        Self {
            frames: vec![(None, root)],
            stack: vec![0],
        }
    }

    fn push(&mut self, scope: Scope) {
        let parent = self.stack.last().copied();
        self.frames.push((parent, scope));
        self.stack.push(self.frames.len() - 1);
    }

    fn pop(&mut self) {
        if self.stack.len() > 1 {
            self.stack.pop();
        }
    }

    fn current(&self) -> usize {
        self.stack.last().copied().unwrap_or(0)
    }

    /// The scope chain from outermost to innermost for `scope`.
    fn chain(&self, scope: usize) -> Vec<&Scope> {
        let mut chain = Vec::new();
        let mut cursor = Some(scope);
        while let Some(id) = cursor {
            let (parent, frame) = &self.frames[id];
            chain.push(frame);
            cursor = *parent;
        }
        chain.reverse();
        chain
    }
}

enum FileScope {
    Absent,
    Unreadable,
    Parsed(Scope),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefKind {
    Call,
    Name,
    Attribute,
}

impl RefKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Call => "call",
            Self::Name => "name",
            Self::Attribute => "attribute",
        }
    }
}

#[derive(Debug, Clone)]
struct RawReference {
    name: String,
    base: Option<String>,
    kind: RefKind,
    line: u32,
    column: u32,
    /// Innermost scope frame active when the reference was pushed.
    scope: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Resolution {
    ResolvedInSnippet,
    ResolvedInFile,
    ResolvedInWorkspaceImport,
    Builtin,
    ImportExternalUnverified,
    Unresolved,
}

enum AttributeResolution {
    Resolved,
    External,
    Unresolved,
    Skip,
}

fn build_file_scope(tree: &Tree, path: &str) -> FileScope {
    let Some(file) = tree.get(path) else {
        return FileScope::Absent;
    };
    if file.symlink {
        return FileScope::Unreadable;
    }
    let Ok(text) = std::str::from_utf8(&file.data) else {
        return FileScope::Unreadable;
    };
    if text.as_bytes().contains(&0) {
        return FileScope::Unreadable;
    }
    let Some(parsed) = snippet_binding::python_tree(text) else {
        return FileScope::Unreadable;
    };
    if snippet_binding::python_has_parse_error(&parsed) {
        return FileScope::Unreadable;
    }
    let mut scope = Scope::default();
    collect_bindings(parsed.root_node(), text.as_bytes(), &mut scope);
    FileScope::Parsed(scope)
}

fn resolve_name(
    name: &str,
    scope_id: usize,
    scopes: &Scopes,
    file_scope: Option<&Scope>,
    base_path: Option<&str>,
    tree: &Tree,
) -> Resolution {
    for scope in scopes.chain(scope_id).into_iter().rev() {
        if let Some(binding) = scope.imports.get(name) {
            return resolve_binding(tree, base_path, binding);
        }
        if scope.names.contains(name) {
            return Resolution::ResolvedInSnippet;
        }
    }
    if let Some(file_scope) = file_scope {
        if let Some(binding) = file_scope.imports.get(name) {
            return resolve_binding(tree, base_path, binding);
        }
        if file_scope.names.contains(name) {
            return Resolution::ResolvedInFile;
        }
    }
    let mut star_maybe_external = false;
    for scope in scopes.chain(scope_id).into_iter().chain(file_scope) {
        for raw in &scope.stars {
            let Some(module) = snippet_binding::resolve_python_module_name(base_path, raw) else {
                star_maybe_external = true;
                continue;
            };
            let (status, symbol_status) =
                snippet_binding::classify_python_import(tree, &module, Some(name));
            match (status.as_str(), symbol_status.as_deref()) {
                ("repo", Some("found")) => return Resolution::ResolvedInWorkspaceImport,
                ("repo", Some("unverifiable") | None) => star_maybe_external = true,
                ("repo", _) => {}
                _ => star_maybe_external = true,
            }
        }
    }
    if is_python_builtin(name) {
        return Resolution::Builtin;
    }
    if star_maybe_external {
        return Resolution::ImportExternalUnverified;
    }
    Resolution::Unresolved
}

fn resolve_binding(tree: &Tree, base_path: Option<&str>, binding: &ImportedBinding) -> Resolution {
    if let Some(symbol) = binding.symbol.as_deref() {
        if is_dots(&binding.raw_module) {
            let raw_module = binding.raw_module.as_str();
            let combined_raw = format!("{raw_module}{symbol}");
            if let Some(combined) =
                snippet_binding::resolve_python_module_name(base_path, &combined_raw)
                && snippet_binding::classify_python_import(tree, &combined, None).0 == "repo"
            {
                return Resolution::ResolvedInWorkspaceImport;
            }
        }
        let Some(module) =
            snippet_binding::resolve_python_module_name(base_path, &binding.raw_module)
        else {
            return Resolution::ImportExternalUnverified;
        };
        let (status, symbol_status) =
            snippet_binding::classify_python_import(tree, &module, Some(symbol));
        return map_import_result(&status, symbol_status.as_deref());
    }
    let Some(module) = snippet_binding::resolve_python_module_name(base_path, &binding.raw_module)
    else {
        return Resolution::ImportExternalUnverified;
    };
    let (status, symbol_status) = snippet_binding::classify_python_import(tree, &module, None);
    map_import_result(&status, symbol_status.as_deref())
}

fn map_import_result(status: &str, symbol_status: Option<&str>) -> Resolution {
    if status == "repo" {
        match symbol_status {
            Some("missing") => Resolution::Unresolved,
            Some("found") | None => Resolution::ResolvedInWorkspaceImport,
            Some(_) => Resolution::ImportExternalUnverified,
        }
    } else {
        Resolution::ImportExternalUnverified
    }
}

enum ReceiverBinding<'a> {
    Import(&'a ImportedBinding),
    InScopeClass(&'a BTreeSet<String>),
    InstanceOf(&'a BTreeSet<String>),
    Local,
    Missing,
}

fn resolve_attribute(
    reference: &RawReference,
    scopes: &Scopes,
    file_scope: Option<&Scope>,
    base_path: Option<&str>,
    tree: &Tree,
) -> AttributeResolution {
    let Some(base) = reference.base.as_deref() else {
        return AttributeResolution::Skip;
    };
    let binding = match find_receiver(base, scopes, reference.scope, file_scope) {
        ReceiverBinding::Import(binding) => binding,
        ReceiverBinding::InScopeClass(members) | ReceiverBinding::InstanceOf(members) => {
            let resolved = members.contains(reference.name.as_str());
            return if resolved {
                AttributeResolution::Resolved
            } else {
                AttributeResolution::Skip
            };
        }
        ReceiverBinding::Local | ReceiverBinding::Missing => {
            // An unresolved bare receiver was already reported as its own reference; an
            // in-scope local without a statically known class member set is not an
            // unresolved attribute.
            return AttributeResolution::Skip;
        }
    };
    let Some(module_abs) = binding_module_abs(tree, base_path, binding) else {
        return AttributeResolution::Skip;
    };
    let (module_status, _) = snippet_binding::classify_python_import(tree, &module_abs, None);
    if module_status != "repo" {
        return AttributeResolution::External;
    }
    let (_, symbol_status) =
        snippet_binding::classify_python_import(tree, &module_abs, Some(reference.name.as_str()));
    match symbol_status.as_deref() {
        Some("found") | None => AttributeResolution::Resolved,
        Some("missing") => {
            let attribute = reference.name.as_str();
            let submodule = format!("{module_abs}.{attribute}");
            if snippet_binding::classify_python_import(tree, &submodule, None).0 == "repo" {
                AttributeResolution::Resolved
            } else {
                AttributeResolution::Unresolved
            }
        }
        Some(_) => AttributeResolution::External,
    }
}

fn find_receiver<'a>(
    name: &str,
    scopes: &'a Scopes,
    scope_id: usize,
    file_scope: Option<&'a Scope>,
) -> ReceiverBinding<'a> {
    for scope in scopes.chain(scope_id).into_iter().rev() {
        if let Some(binding) = scope.imports.get(name) {
            return ReceiverBinding::Import(binding);
        }
        if let Some(members) = scope.classes.get(name) {
            return ReceiverBinding::InScopeClass(members);
        }
        if let Some(class_name) = scope.instances.get(name)
            && let Some(members) =
                find_class_members(class_name.as_str(), scopes, scope_id, file_scope)
        {
            return ReceiverBinding::InstanceOf(members);
        }
        if scope.names.contains(name) {
            return ReceiverBinding::Local;
        }
    }
    if let Some(file_scope) = file_scope {
        if let Some(binding) = file_scope.imports.get(name) {
            return ReceiverBinding::Import(binding);
        }
        if let Some(members) = file_scope.classes.get(name) {
            return ReceiverBinding::InScopeClass(members);
        }
        if let Some(class_name) = file_scope.instances.get(name)
            && let Some(members) =
                find_class_members(class_name.as_str(), scopes, scope_id, Some(file_scope))
        {
            return ReceiverBinding::InstanceOf(members);
        }
        if file_scope.names.contains(name) {
            return ReceiverBinding::Local;
        }
    }
    ReceiverBinding::Missing
}

fn find_class_members<'a>(
    class_name: &str,
    scopes: &'a Scopes,
    scope_id: usize,
    file_scope: Option<&'a Scope>,
) -> Option<&'a BTreeSet<String>> {
    for scope in scopes.chain(scope_id).into_iter().rev() {
        if let Some(members) = scope.classes.get(class_name) {
            return Some(members);
        }
    }
    file_scope.and_then(|scope| scope.classes.get(class_name))
}

fn binding_module_abs(
    tree: &Tree,
    base_path: Option<&str>,
    binding: &ImportedBinding,
) -> Option<String> {
    match binding.symbol.as_deref() {
        Some(symbol) if is_dots(&binding.raw_module) => {
            let raw_module = binding.raw_module.as_str();
            let combined_raw = format!("{raw_module}{symbol}");
            if let Some(combined) =
                snippet_binding::resolve_python_module_name(base_path, &combined_raw)
                && snippet_binding::classify_python_import(tree, &combined, None).0 == "repo"
            {
                return Some(combined);
            }
            let package =
                snippet_binding::resolve_python_module_name(base_path, &binding.raw_module)?;
            let candidate = format!("{package}.{symbol}");
            (snippet_binding::classify_python_import(tree, &candidate, None).0 == "repo")
                .then_some(candidate)
        }
        Some(symbol) => {
            let module =
                snippet_binding::resolve_python_module_name(base_path, &binding.raw_module)?;
            let candidate = format!("{module}.{symbol}");
            (snippet_binding::classify_python_import(tree, &candidate, None).0 == "repo")
                .then_some(candidate)
        }
        None => snippet_binding::resolve_python_module_name(base_path, &binding.raw_module),
    }
}

fn is_dots(module: &str) -> bool {
    !module.is_empty() && module.chars().all(|ch| ch == '.')
}

// ─────────────────────────────────────────────────────────────────────────────
// AST binding collection
// ─────────────────────────────────────────────────────────────────────────────

fn named_children(node: Node<'_>) -> Vec<Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor).collect()
}

fn field_text(node: Node<'_>, source: &[u8], field: &str) -> Option<String> {
    node.child_by_field_name(field)
        .and_then(|child| child.utf8_text(source).ok())
        .map(|text| text.trim().to_owned())
}

fn collect_bindings(node: Node<'_>, source: &[u8], scope: &mut Scope) {
    match node.kind() {
        "function_definition" | "async_function_definition" => {
            if let Some(name) = field_text(node, source, "name") {
                scope.names.insert(name);
            }
        }
        "class_definition" => collect_class_bindings(node, source, scope),
        "decorated_definition" => {
            for child in named_children(node) {
                if child.kind() != "decorator" {
                    collect_bindings(child, source, scope);
                }
            }
        }
        "lambda"
        | "list_comprehension"
        | "set_comprehension"
        | "dictionary_comprehension"
        | "generator_expression" => {}
        "import_statement" => collect_import_statement(node, source, scope),
        "import_from_statement" => collect_import_from_statement(node, source, scope),
        "assignment" | "augmented_assignment" => {
            let left = node.child_by_field_name("left");
            if let Some(left) = left {
                bind_target(left, source, scope);
                record_instance_binding(node, left, source, scope);
            }
            let left_id = left.map(|node| node.id());
            for child in named_children(node) {
                if Some(child.id()) != left_id {
                    collect_bindings(child, source, scope);
                }
            }
        }
        "for_statement" => {
            let left = node
                .child_by_field_name("left")
                .or_else(|| node.child_by_field_name("pattern"));
            if let Some(left) = left {
                bind_target(left, source, scope);
            }
            let left_id = left.map(|node| node.id());
            for child in named_children(node) {
                if Some(child.id()) != left_id {
                    collect_bindings(child, source, scope);
                }
            }
        }
        "with_item" => {
            let children = named_children(node);
            let alias = node.child_by_field_name("alias").or_else(|| {
                if children.len() >= 2 {
                    children.last().copied()
                } else {
                    None
                }
            });
            if let Some(alias) = alias {
                bind_target(alias, source, scope);
            }
            let value = node
                .child_by_field_name("value")
                .or_else(|| children.first().copied());
            if let Some(value) = value {
                collect_bindings(value, source, scope);
            }
        }
        "except_clause" => {
            if let Ok(text) = node.utf8_text(source)
                && let Some(name) = except_alias(text)
            {
                scope.names.insert(name);
            }
            for child in named_children(node) {
                if child.kind() == "identifier" || child.kind() == "as_pattern" {
                    continue;
                }
                collect_bindings(child, source, scope);
            }
        }
        "as_pattern" => {
            for child in named_children(node) {
                if child.kind() == "as_pattern_target" {
                    bind_target(child, source, scope);
                } else {
                    collect_bindings(child, source, scope);
                }
            }
        }
        "named_expression" => {
            if let Some(name_node) = node.child_by_field_name("name")
                && let Ok(text) = name_node.utf8_text(source)
            {
                scope.names.insert(text.trim().to_owned());
            }
            if let Some(value) = node.child_by_field_name("value") {
                collect_bindings(value, source, scope);
            }
        }
        "global_statement" | "nonlocal_statement" => {
            if let Ok(text) = node.utf8_text(source) {
                for token in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
                    if !token.is_empty() && token != "global" && token != "nonlocal" {
                        scope.names.insert(token.to_owned());
                    }
                }
            }
        }
        "case_clause" => {
            for child in named_children(node) {
                if is_case_pattern(child) {
                    collect_pattern_bindings(child, source, scope);
                } else {
                    collect_bindings(child, source, scope);
                }
            }
        }
        _ => {
            for child in named_children(node) {
                collect_bindings(child, source, scope);
            }
        }
    }
}

fn collect_class_bindings(node: Node<'_>, source: &[u8], scope: &mut Scope) {
    let Some(name) = field_text(node, source, "name") else {
        return;
    };
    let mut members = BTreeSet::new();
    let body = node.child_by_field_name("body").or_else(|| {
        named_children(node)
            .into_iter()
            .find(|child| child.kind() == "block")
    });
    if let Some(body) = body {
        collect_class_members(body, source, &mut members);
    }
    scope.classes.insert(name.clone(), members);
    scope.names.insert(name);
}

fn collect_class_members(node: Node<'_>, source: &[u8], members: &mut BTreeSet<String>) {
    match node.kind() {
        "function_definition" | "async_function_definition" | "class_definition" => {
            if let Some(name) = field_text(node, source, "name") {
                members.insert(name);
            }
        }
        "decorated_definition" => {
            for child in named_children(node) {
                if child.kind() != "decorator" {
                    collect_class_members(child, source, members);
                }
            }
        }
        "assignment" | "augmented_assignment" => {
            if let Some(left) = node.child_by_field_name("left") {
                collect_target_names(left, source, members);
            }
        }
        _ => {
            for child in named_children(node) {
                collect_class_members(child, source, members);
            }
        }
    }
}

fn collect_target_names(node: Node<'_>, source: &[u8], names: &mut BTreeSet<String>) {
    match node.kind() {
        "identifier" => {
            if let Ok(text) = node.utf8_text(source) {
                let name = text.trim();
                if !name.is_empty() {
                    names.insert(name.to_owned());
                }
            }
        }
        "attribute" | "subscript" | "integer" | "string" | "float" | "true" | "false" | "none" => {}
        _ => {
            for child in named_children(node) {
                collect_target_names(child, source, names);
            }
        }
    }
}

fn record_instance_binding(node: Node<'_>, left: Node<'_>, source: &[u8], scope: &mut Scope) {
    if left.kind() != "identifier" {
        return;
    }
    let Ok(variable) = left.utf8_text(source) else {
        return;
    };
    let variable = variable.trim();
    if variable.is_empty() {
        return;
    }
    let class_name =
        constructor_call_name(node, source).or_else(|| annotation_type_name(node, source));
    if let Some(class_name) = class_name {
        scope.instances.insert(variable.to_owned(), class_name);
    }
}

fn constructor_call_name(node: Node<'_>, source: &[u8]) -> Option<String> {
    let right = node.child_by_field_name("right")?;
    if right.kind() != "call" {
        return None;
    }
    let function = right.child_by_field_name("function")?;
    if function.kind() != "identifier" {
        return None;
    }
    let text = function.utf8_text(source).ok()?.trim();
    if text.is_empty() {
        return None;
    }
    Some(text.to_owned())
}

fn annotation_type_name(node: Node<'_>, source: &[u8]) -> Option<String> {
    let type_node = node.child_by_field_name("type")?;
    let text = type_node.utf8_text(source).ok()?.trim();
    let base = text.rsplit('.').next().unwrap_or(text).trim();
    if base.is_empty()
        || !base
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
    {
        return None;
    }
    Some(base.to_owned())
}

fn collect_import_statement(node: Node<'_>, source: &[u8], scope: &mut Scope) {
    let Ok(text) = node.utf8_text(source) else {
        return;
    };
    let body = text.trim().strip_prefix("import ").unwrap_or("").trim();
    for item in split_top_level_commas(body) {
        let trimmed = item.split('#').next().unwrap_or(item).trim();
        if trimmed.is_empty() {
            continue;
        }
        let (module, local) = match trimmed.split_once(" as ") {
            Some((module, alias)) => (module.trim().to_owned(), alias.trim().to_owned()),
            None => {
                let first = trimmed.split_whitespace().next().unwrap_or("");
                let top = first.split('.').next().unwrap_or("");
                (top.to_owned(), top.to_owned())
            }
        };
        if local.is_empty() {
            continue;
        }
        scope.names.insert(local.clone());
        scope.imports.insert(
            local,
            ImportedBinding {
                raw_module: module,
                symbol: None,
            },
        );
    }
}

fn collect_import_from_statement(node: Node<'_>, source: &[u8], scope: &mut Scope) {
    let Ok(text) = node.utf8_text(source) else {
        return;
    };
    let trimmed = text.trim();
    let Some(rest) = trimmed.strip_prefix("from ") else {
        return;
    };
    let Some((module_part, body_part)) = rest.split_once(" import ") else {
        return;
    };
    let module = module_part.trim().to_owned();
    if module.is_empty() {
        return;
    }
    let mut body = body_part.trim();
    if let Some(stripped) = body.strip_prefix('(') {
        body = stripped.strip_suffix(')').unwrap_or(stripped);
    }
    let flattened = body.replace("\\\n", " ");
    let cleaned = flattened
        .lines()
        .map(|line| line.split('#').next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join(" ");
    for item in split_top_level_commas(&cleaned) {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let (name, alias) = match item.split_once(" as ") {
            Some((name, alias)) => (name.trim(), Some(alias.trim())),
            None => (item, None),
        };
        if name == "*" {
            scope.stars.push(module.clone());
            continue;
        }
        let local = alias
            .filter(|value| !value.is_empty())
            .unwrap_or(name)
            .to_owned();
        if local.is_empty() {
            continue;
        }
        scope.names.insert(local.clone());
        scope.imports.insert(
            local,
            ImportedBinding {
                raw_module: module.clone(),
                symbol: Some(name.to_owned()),
            },
        );
    }
}

fn split_top_level_commas(text: &str) -> Vec<&str> {
    let mut items = Vec::new();
    let mut depth = 0u32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut start = 0usize;
    for (index, ch) in text.char_indices() {
        if let Some(active) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == active {
                quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' => quote = Some(ch),
            '(' | '[' | '{' => depth = depth.saturating_add(1),
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                items.push(&text[start..index]);
                start = index + ch.len_utf8();
            }
            _ => {}
        }
    }
    items.push(&text[start..]);
    items
}

fn bind_target(node: Node<'_>, source: &[u8], scope: &mut Scope) {
    match node.kind() {
        "identifier" => {
            if let Ok(text) = node.utf8_text(source) {
                let name = text.trim();
                if !name.is_empty() {
                    scope.names.insert(name.to_owned());
                }
            }
        }
        "as_pattern_target" => {
            if let Ok(text) = node.utf8_text(source) {
                let name = text.trim();
                if !name.is_empty()
                    && name
                        .chars()
                        .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
                {
                    scope.names.insert(name.to_owned());
                } else {
                    for child in named_children(node) {
                        bind_target(child, source, scope);
                    }
                }
            }
        }
        "attribute" | "subscript" | "integer" | "string" | "float" | "true" | "false" | "none" => {}
        _ => {
            for child in named_children(node) {
                bind_target(child, source, scope);
            }
        }
    }
}

fn is_case_pattern(node: Node<'_>) -> bool {
    !matches!(node.kind(), "if_clause" | "block")
}

fn collect_pattern_bindings(node: Node<'_>, source: &[u8], scope: &mut Scope) {
    match node.kind() {
        "identifier" => bind_target(node, source, scope),
        "attribute" | "dotted_name" | "string" | "integer" | "float" | "true" | "false"
        | "none" => {}
        "class_pattern" => {
            for (index, child) in named_children(node).into_iter().enumerate() {
                if index > 0 {
                    collect_pattern_bindings(child, source, scope);
                }
            }
        }
        _ => {
            for child in named_children(node) {
                collect_pattern_bindings(child, source, scope);
            }
        }
    }
}

fn except_alias(text: &str) -> Option<String> {
    let first_line = text.lines().next().unwrap_or(text);
    let (_, alias) = first_line.rsplit_once(" as ")?;
    let name = alias
        .trim()
        .trim_end_matches(':')
        .split_whitespace()
        .next()?
        .trim_end_matches(':');
    if !name.is_empty()
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
    {
        Some(name.to_owned())
    } else {
        None
    }
}

fn collect_parameter_bindings(parameters: Node<'_>, source: &[u8], scope: &mut Scope) {
    for child in named_children(parameters) {
        match child.kind() {
            "identifier" => bind_target(child, source, scope),
            "default_parameter" | "typed_default_parameter" => {
                if let Some(name) = child
                    .child_by_field_name("name")
                    .or_else(|| named_children(child).first().copied())
                {
                    bind_target(name, source, scope);
                }
            }
            "typed_parameter" => {
                if let Some(first) = named_children(child).first().copied() {
                    bind_target(first, source, scope);
                }
            }
            "list_splat_pattern" | "dictionary_splat_pattern" => {
                bind_target(child, source, scope);
            }
            _ => {}
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// AST reference walk
// ─────────────────────────────────────────────────────────────────────────────

fn push_reference(
    node: Node<'_>,
    source: &[u8],
    kind: RefKind,
    base: Option<String>,
    scopes: &Scopes,
    refs: &mut Vec<RawReference>,
) {
    let Ok(text) = node.utf8_text(source) else {
        return;
    };
    let name = text.trim();
    if name.is_empty() {
        return;
    }
    let start = node.start_position();
    refs.push(RawReference {
        name: name.to_owned(),
        base,
        kind,
        line: u32::try_from(start.row)
            .unwrap_or(u32::MAX)
            .saturating_add(1),
        column: u32::try_from(start.column)
            .unwrap_or(u32::MAX)
            .saturating_add(1),
        scope: scopes.current(),
    });
}

fn walk_node(node: Node<'_>, source: &[u8], scopes: &mut Scopes, refs: &mut Vec<RawReference>) {
    match node.kind() {
        "function_definition" | "async_function_definition" => {
            walk_function(node, source, scopes, refs);
        }
        "class_definition" => walk_class(node, source, scopes, refs),
        "decorated_definition" => {
            for child in named_children(node) {
                if child.kind() == "decorator" {
                    for inner in named_children(child) {
                        walk_node(inner, source, scopes, refs);
                    }
                } else {
                    walk_node(child, source, scopes, refs);
                }
            }
        }
        "lambda" => walk_lambda(node, source, scopes, refs),
        "import_statement"
        | "import_from_statement"
        | "for_in_clause"
        | "parameters"
        | "global_statement"
        | "nonlocal_statement"
        | "comment" => {}
        "assignment" => {
            if let Some(type_node) = node.child_by_field_name("type") {
                walk_node(type_node, source, scopes, refs);
            }
            if let Some(left) = node.child_by_field_name("left") {
                walk_target_reads(left, source, scopes, refs);
            }
            if let Some(right) = node.child_by_field_name("right") {
                walk_node(right, source, scopes, refs);
            }
        }
        "augmented_assignment" => {
            if let Some(left) = node.child_by_field_name("left") {
                walk_target_reads(left, source, scopes, refs);
            }
            if let Some(right) = node.child_by_field_name("right") {
                walk_node(right, source, scopes, refs);
            }
        }
        "named_expression" | "keyword_argument" => {
            if let Some(value) = node.child_by_field_name("value") {
                walk_node(value, source, scopes, refs);
            }
        }
        "for_statement" => {
            if let Some(right) = node.child_by_field_name("right") {
                walk_node(right, source, scopes, refs);
            }
            let left_id = node.child_by_field_name("left").map(|node| node.id());
            let right_id = node.child_by_field_name("right").map(|node| node.id());
            for child in named_children(node) {
                if Some(child.id()) != left_id && Some(child.id()) != right_id {
                    walk_node(child, source, scopes, refs);
                }
            }
        }
        "list_comprehension"
        | "set_comprehension"
        | "dictionary_comprehension"
        | "generator_expression" => walk_comprehension(node, source, scopes, refs),
        "with_item" => {
            let value = node
                .child_by_field_name("value")
                .or_else(|| named_children(node).first().copied());
            if let Some(value) = value {
                walk_node(value, source, scopes, refs);
            }
        }
        "except_clause" => {
            let alias_id = node.child_by_field_name("alias").map(|node| node.id());
            for child in named_children(node) {
                if Some(child.id()) != alias_id {
                    walk_node(child, source, scopes, refs);
                }
            }
        }
        "call" => walk_call(node, source, scopes, refs),
        "attribute" => walk_attribute(node, source, scopes, refs),
        "identifier" => push_reference(node, source, RefKind::Name, None, scopes, refs),
        "as_pattern" => {
            for child in named_children(node) {
                if child.kind() != "as_pattern_target" {
                    walk_node(child, source, scopes, refs);
                }
            }
        }
        "case_clause" => {
            for child in named_children(node) {
                if !is_case_pattern(child) {
                    walk_node(child, source, scopes, refs);
                }
            }
        }
        _ => {
            for child in named_children(node) {
                walk_node(child, source, scopes, refs);
            }
        }
    }
}

fn walk_target_reads(
    node: Node<'_>,
    source: &[u8],
    scopes: &mut Scopes,
    refs: &mut Vec<RawReference>,
) {
    match node.kind() {
        "identifier" => {}
        "attribute" => {
            if let Some(object) = node.child_by_field_name("object") {
                walk_node(object, source, scopes, refs);
            }
        }
        "subscript" => {
            if let Some(value) = node.child_by_field_name("value") {
                walk_node(value, source, scopes, refs);
            }
            if let Some(subscript) = node.child_by_field_name("subscript") {
                walk_node(subscript, source, scopes, refs);
            }
        }
        _ => {
            for child in named_children(node) {
                walk_target_reads(child, source, scopes, refs);
            }
        }
    }
}

fn walk_function(node: Node<'_>, source: &[u8], scopes: &mut Scopes, refs: &mut Vec<RawReference>) {
    let children = named_children(node);
    let parameters = node.child_by_field_name("parameters").or_else(|| {
        children
            .iter()
            .copied()
            .find(|child| child.kind() == "parameters")
    });
    if let Some(parameters) = parameters {
        walk_parameter_expressions(parameters, source, scopes, refs);
    }
    if let Some(return_type) = node.child_by_field_name("return_type") {
        walk_node(return_type, source, scopes, refs);
    }
    let body = node.child_by_field_name("body").or_else(|| {
        children
            .iter()
            .copied()
            .find(|child| child.kind() == "block")
    });
    let mut child_scope = Scope::default();
    if let Some(parameters) = parameters {
        collect_parameter_bindings(parameters, source, &mut child_scope);
    }
    if let Some(body) = body {
        collect_bindings(body, source, &mut child_scope);
    }
    scopes.push(child_scope);
    if let Some(body) = body {
        for child in named_children(body) {
            walk_node(child, source, scopes, refs);
        }
    }
    scopes.pop();
}

fn walk_class(node: Node<'_>, source: &[u8], scopes: &mut Scopes, refs: &mut Vec<RawReference>) {
    let children = named_children(node);
    let superclasses = node.child_by_field_name("superclasses").or_else(|| {
        children
            .iter()
            .copied()
            .find(|child| child.kind() == "argument_list")
    });
    if let Some(superclasses) = superclasses {
        for child in named_children(superclasses) {
            walk_node(child, source, scopes, refs);
        }
    }
    let body = node.child_by_field_name("body").or_else(|| {
        children
            .iter()
            .copied()
            .find(|child| child.kind() == "block")
    });
    let mut child_scope = Scope::default();
    if let Some(body) = body {
        collect_bindings(body, source, &mut child_scope);
    }
    scopes.push(child_scope);
    if let Some(body) = body {
        for child in named_children(body) {
            walk_node(child, source, scopes, refs);
        }
    }
    scopes.pop();
}

fn walk_lambda(node: Node<'_>, source: &[u8], scopes: &mut Scopes, refs: &mut Vec<RawReference>) {
    let children = named_children(node);
    let parameters = node.child_by_field_name("parameters").or_else(|| {
        children
            .iter()
            .copied()
            .find(|child| child.kind() == "lambda_parameters" || child.kind() == "parameters")
    });
    if let Some(parameters) = parameters {
        walk_parameter_expressions(parameters, source, scopes, refs);
    }
    let mut child_scope = Scope::default();
    if let Some(parameters) = parameters {
        collect_parameter_bindings(parameters, source, &mut child_scope);
    }
    scopes.push(child_scope);
    if let Some(body) = node.child_by_field_name("body") {
        walk_node(body, source, scopes, refs);
    }
    scopes.pop();
}

fn walk_parameter_expressions(
    parameters: Node<'_>,
    source: &[u8],
    scopes: &mut Scopes,
    refs: &mut Vec<RawReference>,
) {
    for child in named_children(parameters) {
        match child.kind() {
            "default_parameter" => {
                if let Some(value) = child.child_by_field_name("value") {
                    walk_node(value, source, scopes, refs);
                }
            }
            "typed_default_parameter" => {
                if let Some(type_node) = child.child_by_field_name("type") {
                    walk_node(type_node, source, scopes, refs);
                }
                if let Some(value) = child.child_by_field_name("value") {
                    walk_node(value, source, scopes, refs);
                }
            }
            "typed_parameter" => {
                for (index, inner) in named_children(child).into_iter().enumerate() {
                    if index > 0 {
                        walk_node(inner, source, scopes, refs);
                    }
                }
            }
            _ => {}
        }
    }
}

fn walk_comprehension(
    node: Node<'_>,
    source: &[u8],
    scopes: &mut Scopes,
    refs: &mut Vec<RawReference>,
) {
    let children = named_children(node);
    let mut child_scope = Scope::default();
    for child in &children {
        if child.kind() == "for_in_clause"
            && let Some(left) = child.child_by_field_name("left")
        {
            bind_target(left, source, &mut child_scope);
        }
    }
    scopes.push(child_scope);
    for child in children {
        match child.kind() {
            "for_in_clause" => {
                let left_id = child.child_by_field_name("left").map(|node| node.id());
                for inner in named_children(child) {
                    if Some(inner.id()) != left_id {
                        walk_node(inner, source, scopes, refs);
                    }
                }
            }
            "if_clause" => {
                for inner in named_children(child) {
                    walk_node(inner, source, scopes, refs);
                }
            }
            _ => walk_node(child, source, scopes, refs),
        }
    }
    scopes.pop();
}

fn walk_call(node: Node<'_>, source: &[u8], scopes: &mut Scopes, refs: &mut Vec<RawReference>) {
    if let Some(function) = node.child_by_field_name("function") {
        match function.kind() {
            "identifier" => push_reference(function, source, RefKind::Call, None, scopes, refs),
            "attribute" => walk_attribute(function, source, scopes, refs),
            _ => walk_node(function, source, scopes, refs),
        }
    }
    if let Some(arguments) = node.child_by_field_name("arguments") {
        if arguments.kind() == "generator_expression" {
            walk_node(arguments, source, scopes, refs);
        } else {
            for child in named_children(arguments) {
                walk_node(child, source, scopes, refs);
            }
        }
    }
}

fn walk_attribute(
    node: Node<'_>,
    source: &[u8],
    scopes: &mut Scopes,
    refs: &mut Vec<RawReference>,
) {
    let Some(object) = node.child_by_field_name("object") else {
        return;
    };
    let attribute = node.child_by_field_name("attribute");
    if object.kind() == "identifier" {
        push_reference(object, source, RefKind::Name, None, scopes, refs);
        if let Some(attribute) = attribute
            && attribute.kind() == "identifier"
            && let Ok(base_text) = object.utf8_text(source)
        {
            push_reference(
                attribute,
                source,
                RefKind::Attribute,
                Some(base_text.trim().to_owned()),
                scopes,
                refs,
            );
        }
    } else {
        walk_node(object, source, scopes, refs);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Suggestions
// ─────────────────────────────────────────────────────────────────────────────

struct SymbolCandidate {
    name: String,
    kind: String,
    path: String,
}

fn workspace_symbols(selected: &BTreeMap<&str, &str>) -> Vec<SymbolCandidate> {
    let mut candidates = Vec::new();
    for (&path, &text) in selected {
        if !symbols::supports_path(path) {
            continue;
        }
        let mut outline = Outline::default();
        symbols::parse_file(path, text, &mut outline);
        for symbol in outline.symbols {
            candidates.push(SymbolCandidate {
                name: symbol.name,
                kind: symbol.kind,
                path: path.to_owned(),
            });
        }
    }
    candidates
}

fn kind_allows(reference: RefKind, symbol_kind: &str) -> bool {
    match reference {
        RefKind::Call => matches!(symbol_kind, "function" | "method" | "class"),
        RefKind::Name | RefKind::Attribute => true,
    }
}

fn suggestions_for(
    name: &str,
    kind: RefKind,
    target_path: Option<&str>,
    candidates: &[SymbolCandidate],
) -> Vec<String> {
    if name.chars().count() > MAX_SUGGESTION_NAME_CHARS {
        return Vec::new();
    }
    let threshold = (name.chars().count() / 2).clamp(2, MAX_SUGGESTION_DISTANCE);
    let target_dir = target_path.and_then(parent_dir);
    let mut best: BTreeMap<String, (usize, u8, String)> = BTreeMap::new();
    for candidate in candidates {
        if !kind_allows(kind, &candidate.kind) {
            continue;
        }
        let Some(distance) = edit_distance(name, &candidate.name, threshold) else {
            continue;
        };
        let same_dir = match (target_dir, parent_dir(&candidate.path)) {
            (Some(left), Some(right)) => left == right,
            _ => false,
        };
        let rank = u8::from(!same_dir);
        let entry = (distance, rank, candidate.path.clone());
        match best.entry(candidate.name.clone()) {
            Entry::Occupied(mut occupied) => {
                if entry < *occupied.get() {
                    occupied.insert(entry);
                }
            }
            Entry::Vacant(vacant) => {
                vacant.insert(entry);
            }
        }
    }
    let mut ordered: Vec<(usize, u8, String, String)> = best
        .into_iter()
        .map(|(name, (distance, rank, path))| (distance, rank, name, path))
        .collect();
    ordered.sort();
    ordered
        .into_iter()
        .take(MAX_SUGGESTIONS)
        .map(|(_, _, name, _)| name)
        .collect()
}

fn parent_dir(path: &str) -> Option<&str> {
    path.rsplit_once('/').map(|(dir, _)| dir)
}

fn edit_distance(left: &str, right: &str, threshold: usize) -> Option<usize> {
    let left: Vec<char> = left.chars().collect();
    let right: Vec<char> = right.chars().collect();
    if left.len().abs_diff(right.len()) > threshold {
        return None;
    }
    let mut previous: Vec<usize> = (0..=right.len()).collect();
    let mut current = vec![0usize; right.len() + 1];
    for (left_index, left_char) in left.iter().enumerate() {
        current[0] = left_index + 1;
        let mut row_min = current[0];
        for (right_index, right_char) in right.iter().enumerate() {
            let cost = usize::from(left_char != right_char);
            let deletion = previous[right_index + 1] + 1;
            let insertion = current[right_index] + 1;
            let substitution = previous[right_index] + cost;
            current[right_index + 1] = deletion.min(insertion).min(substitution);
            row_min = row_min.min(current[right_index + 1]);
        }
        if row_min > threshold {
            return None;
        }
        std::mem::swap(&mut previous, &mut current);
    }
    let distance = previous[right.len()];
    (distance <= threshold).then_some(distance)
}

const PYTHON_BUILTINS: &[&str] = &[
    "__builtins__",
    "__file__",
    "__import__",
    "__name__",
    "__package__",
    "abs",
    "all",
    "any",
    "ascii",
    "bin",
    "bool",
    "breakpoint",
    "bytearray",
    "bytes",
    "callable",
    "chr",
    "classmethod",
    "compile",
    "complex",
    "delattr",
    "dict",
    "dir",
    "divmod",
    "enumerate",
    "eval",
    "exec",
    "filter",
    "float",
    "format",
    "frozenset",
    "getattr",
    "globals",
    "hasattr",
    "hash",
    "help",
    "hex",
    "id",
    "input",
    "int",
    "isinstance",
    "issubclass",
    "iter",
    "len",
    "list",
    "locals",
    "map",
    "max",
    "memoryview",
    "min",
    "next",
    "object",
    "oct",
    "open",
    "ord",
    "pow",
    "print",
    "property",
    "range",
    "repr",
    "reversed",
    "round",
    "set",
    "setattr",
    "slice",
    "sorted",
    "staticmethod",
    "str",
    "sum",
    "super",
    "tuple",
    "type",
    "vars",
    "zip",
    "AssertionError",
    "AttributeError",
    "BaseException",
    "EOFError",
    "Exception",
    "FileNotFoundError",
    "FloatingPointError",
    "GeneratorExit",
    "ImportError",
    "IndentationError",
    "IndexError",
    "KeyError",
    "KeyboardInterrupt",
    "LookupError",
    "MemoryError",
    "ModuleNotFoundError",
    "NameError",
    "NotImplemented",
    "NotImplementedError",
    "OSError",
    "OverflowError",
    "PermissionError",
    "RecursionError",
    "RuntimeError",
    "StopAsyncIteration",
    "StopIteration",
    "SyntaxError",
    "SystemExit",
    "TimeoutError",
    "TypeError",
    "UnboundLocalError",
    "UnicodeDecodeError",
    "UnicodeEncodeError",
    "UnicodeError",
    "ValueError",
    "ZeroDivisionError",
    "DeprecationWarning",
    "Ellipsis",
    "RuntimeWarning",
    "UserWarning",
    "Warning",
];

fn is_python_builtin(name: &str) -> bool {
    PYTHON_BUILTINS.contains(&name)
}
