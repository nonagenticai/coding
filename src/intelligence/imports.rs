//! Deterministic multi-language internal import resolution over a selected workspace.
//!
//! The resolver turns each raw import statement into resolved workspace files, an explicit
//! unresolved-internal issue, or an external (ignored) import. It covers:
//!
//! - JavaScript/TypeScript: relative specifiers, `tsconfig`/`jsconfig` `paths` and `baseUrl`
//!   (following a relative `extends`), workspace packages from every `package.json` (`exports`,
//!   `module`, `main`, `types`, `src/index`, subpaths), and existing non-code files as leaves;
//! - Go: the module path from each `go.mod` to every non-test `.go` file in the package directory;
//! - Rust: `crate`/`self`/`super`, child modules, workspace crate names, `use` groups and globs;
//! - Java: declared packages, class-of-longest-prefix resolution and package wildcards;
//! - C#: declared namespaces (block and file-scoped), `using`/`global using`/`using static`/
//!   `using A = X.Y;`, relative directives and fully-qualified internal references;
//! - dynamic imports: a literal `import('x')`/`require('x')` resolves as an edge; a non-literal
//!   one is an explicit `dynamic_import` issue so rules over that importer are `not_computed`
//!   rather than silently passing.
//!
//! External imports (stdlib and third-party packages) return no outcome and never make a rule
//! `not_computed`. An import that names an internal package but resolves to no file is an
//! `unresolved_internal` issue, for the same reason a non-literal dynamic import is.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::truncate;

/// Longest specifier text kept on one resolution issue.
const MAX_ISSUE_SPECIFIER_BYTES: usize = 300;
/// Longest reason text kept on one resolution issue.
const MAX_ISSUE_REASON_BYTES: usize = 500;
/// How far a relative `extends` chain in a `tsconfig`/`jsconfig` is followed.
const TSCONFIG_EXTENDS_DEPTH: usize = 5;

/// One import whose target could not be resolved deterministically.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ImportResolutionIssue {
    /// Workspace-relative file containing the import.
    pub path: String,
    /// 1-based line when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    /// Bounded raw specifier or statement.
    pub specifier: String,
    /// `dynamic_import`, `unresolved_internal`, `multiple_namespaces` or `global_using`.
    pub kind: String,
    /// Human-readable bounded reason.
    pub reason: String,
}

/// One resolved import outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportOutcome {
    /// The import resolved to one internal workspace file.
    File { target: String, line: Option<u32> },
    /// The import could not be resolved deterministically.
    Issue(ImportResolutionIssue),
}

#[derive(Debug, Clone, Default)]
struct TsConfig {
    base_url: Option<String>,
    paths: BTreeMap<String, Vec<String>>,
    paths_base: String,
}

#[derive(Debug, Clone)]
struct WorkspacePackage {
    dir: String,
    exports: Option<Value>,
    module: Option<String>,
    main: Option<String>,
    types: Option<String>,
    typings: Option<String>,
}

static GO_MODULE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?m)^\s*module\s+"?([^\s"]+)"?"#).expect("go module regex"));
static GO_QUOTED_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""([^"]+)""#).expect("go import regex"));
static JS_SPEC_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?m)(?:from\s*['"]([^'"]+)['"]|^\s*import\s*['"]([^'"]+)['"]|require\s*\(\s*['"]([^'"]+)['"]\s*\))"#,
    )
    .expect("js import regex")
});
static JS_CALL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(import|require)\s*\(").expect("js call regex"));
static PY_CALL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(import_module|__import__)\s*\(").expect("python dynamic import regex")
});
static JAVA_IMPORT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*import\s+(static\s+)?([\w.]+?)(\.\*)?\s*;").expect("java import regex")
});
static JAVA_PACKAGE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*package\s+([A-Za-z_][\w.]*)\s*;").expect("java package regex")
});
static CS_USING_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^\s*(global\s+)?using\s+(static\s+)?(?:(\w+)\s*=\s*)?(?:global::)?([A-Za-z_][\w.]*)\s*(?:<[^;]*>)?\s*;",
    )
    .expect("csharp using regex")
});
static CS_NAMESPACE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(\s*)namespace\s+([A-Za-z_][\w.]*)\s*(?:[;{]|$)").expect("csharp namespace regex")
});
static CS_FQ_NAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:^|[^A-Za-z0-9_.])(global::)?([A-Za-z_][A-Za-z0-9_]*(?:\s*\.\s*[A-Za-z_][A-Za-z0-9_]*)+)",
    )
    .expect("csharp fq regex")
});
static TRAILING_COMMA_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r",(\s*[}\]])").expect("jsonc comma regex"));

const JS_EXTENSIONS: &[&str] = &["ts", "tsx", "js", "jsx", "mts", "cts", "mjs", "cjs"];

fn dir_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

fn base_of(path: &str) -> &str {
    path.rsplit_once('/').map_or(path, |(_, base)| base)
}

fn extension_of(path: &str) -> String {
    path.rsplit_once('.')
        .map_or(String::new(), |(_, ext)| ext.to_ascii_lowercase())
}

fn is_js_ts(path: &str) -> bool {
    matches!(
        extension_of(path).as_str(),
        "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts"
    )
}

fn squash(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Join `rel` onto `base`, normalizing `.`/`..`; `None` when it escapes the workspace root.
fn join_normalized(base: &str, rel: &str) -> Option<String> {
    let mut parts: Vec<&str> = base.split('/').filter(|part| !part.is_empty()).collect();
    for component in rel.split('/') {
        match component {
            "." | "" => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    Some(parts.join("/"))
}

fn line_of_offset(text: &str, offset: usize) -> u32 {
    let prefix = text.get(..offset).unwrap_or("");
    u32::try_from(prefix.bytes().filter(|byte| *byte == b'\n').count() + 1).unwrap_or(u32::MAX)
}

fn approx_line(text: &str, needle: &str) -> Option<u32> {
    let target = squash(needle);
    let target = target.trim_end_matches(';');
    if target.is_empty() {
        return None;
    }
    let probe: String = target.chars().take(60).collect();
    for (index, line) in text.lines().enumerate() {
        if squash(line).contains(&probe) {
            return Some(u32::try_from(index + 1).unwrap_or(u32::MAX));
        }
    }
    None
}

#[allow(clippy::needless_pass_by_value)] // reason: callers build one formatted reason message.
fn issue(
    importer: &str,
    line: Option<u32>,
    specifier: &str,
    kind: &str,
    reason: String,
) -> ImportOutcome {
    ImportOutcome::Issue(ImportResolutionIssue {
        path: importer.to_owned(),
        line,
        specifier: truncate(specifier, MAX_ISSUE_SPECIFIER_BYTES),
        kind: kind.to_owned(),
        reason: truncate(&reason, MAX_ISSUE_REASON_BYTES),
    })
}

fn unresolved_internal(importer: &str, line: Option<u32>, specifier: &str) -> ImportOutcome {
    issue(
        importer,
        line,
        specifier,
        "unresolved_internal",
        format!("unresolved internal import '{specifier}' in {importer}"),
    )
}

fn strip_jsonc(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut index = 0usize;
    let mut in_string = false;
    while index < chars.len() {
        let ch = chars[index];
        if in_string {
            out.push(ch);
            if ch == '\\' {
                if let Some(next) = chars.get(index + 1) {
                    out.push(*next);
                    index += 2;
                    continue;
                }
            } else if ch == '"' {
                in_string = false;
            }
            index += 1;
            continue;
        }
        if ch == '"' {
            in_string = true;
            out.push(ch);
            index += 1;
            continue;
        }
        if ch == '/' && chars.get(index + 1) == Some(&'/') {
            while index < chars.len() && chars[index] != '\n' {
                index += 1;
            }
            continue;
        }
        if ch == '/' && chars.get(index + 1) == Some(&'*') {
            index += 2;
            while index + 1 < chars.len() && !(chars[index] == '*' && chars[index + 1] == '/') {
                index += 1;
            }
            index = (index + 2).min(chars.len());
            continue;
        }
        out.push(ch);
        index += 1;
    }
    TRAILING_COMMA_RE.replace_all(&out, "$1").into_owned()
}

fn parse_jsonc(text: &str) -> Option<Value> {
    serde_json::from_str(&strip_jsonc(text)).ok()
}

fn match_paths_key(key: &str, spec: &str) -> Option<String> {
    let Some((prefix, suffix)) = key.split_once('*') else {
        return (spec == key).then(String::new);
    };
    if spec.len() < prefix.len() + suffix.len() {
        return None;
    }
    if spec.starts_with(prefix) && spec.ends_with(suffix) {
        Some(spec[prefix.len()..spec.len() - suffix.len()].to_owned())
    } else {
        None
    }
}

fn flatten_exports(value: &Value) -> Vec<String> {
    match value {
        Value::String(text) => vec![text.clone()],
        Value::Array(items) => items.iter().flat_map(flatten_exports).collect(),
        Value::Object(map) => map.values().flat_map(flatten_exports).collect(),
        _ => Vec::new(),
    }
}

fn export_targets(exports: Option<&Value>, subpath: &str) -> Vec<String> {
    let Some(exports) = exports else {
        return Vec::new();
    };
    match exports {
        Value::Object(map) if map.keys().any(|key| key.starts_with('.')) => {
            if let Some(value) = map.get(subpath) {
                return flatten_exports(value);
            }
            let mut out = Vec::new();
            for (key, value) in map {
                if !key.contains('*') {
                    continue;
                }
                if let Some(capture) = match_paths_key(key, subpath) {
                    for target in flatten_exports(value) {
                        out.push(target.replace('*', &capture));
                    }
                }
            }
            out
        }
        _ => {
            if subpath == "." {
                flatten_exports(exports)
            } else {
                Vec::new()
            }
        }
    }
}

fn rust_expand(tree: &str) -> Vec<String> {
    let tree = tree.trim();
    if tree.is_empty() {
        return Vec::new();
    }
    let Some(brace) = tree.find('{') else {
        let path = tree
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_end_matches("::*");
        let path = path.strip_suffix("::").unwrap_or(path);
        return if path.is_empty() {
            Vec::new()
        } else {
            vec![path.to_owned()]
        };
    };
    let prefix = tree[..brace].trim();
    let prefix = prefix.strip_suffix("::").unwrap_or(prefix);
    let Some(close) = tree.rfind('}') else {
        return Vec::new();
    };
    let inner = &tree[brace + 1..close];
    let mut items = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (index, ch) in inner.char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                items.push(&inner[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    items.push(&inner[start..]);
    let mut out = Vec::new();
    for item in items {
        for path in rust_expand(item) {
            if path == "self" || path.is_empty() {
                if !prefix.is_empty() {
                    out.push(prefix.to_owned());
                }
            } else if prefix.is_empty() {
                out.push(path);
            } else {
                out.push(format!("{prefix}::{path}"));
            }
        }
    }
    out
}

fn rust_crate_root(file: &str) -> String {
    let parts: Vec<&str> = file.split('/').collect();
    let dirs = &parts[..parts.len().saturating_sub(1)];
    if let Some(index) = dirs.iter().rposition(|part| *part == "src") {
        dirs[..=index].join("/")
    } else {
        dirs.join("/")
    }
}

fn rust_self_dir(file: &str) -> String {
    let directory = dir_of(file);
    let base = base_of(file);
    if matches!(base, "mod.rs" | "lib.rs" | "main.rs") {
        return directory.to_owned();
    }
    let stem = base.strip_suffix(".rs").unwrap_or(base);
    join_normalized(directory, stem).unwrap_or_else(|| directory.to_owned())
}

fn rust_module_file(directory: &str, crate_root: &str, files: &BTreeSet<&str>) -> Option<String> {
    let mut candidates = Vec::new();
    if !directory.is_empty() {
        candidates.push(format!("{directory}.rs"));
        candidates.push(format!("{directory}/mod.rs"));
    }
    if directory == crate_root {
        candidates.push(join_normalized(directory, "lib.rs").unwrap_or_default());
        candidates.push(join_normalized(directory, "main.rs").unwrap_or_default());
    }
    candidates
        .into_iter()
        .find(|candidate| files.contains(candidate.as_str()))
}

fn parse_quoted_literal(tail: &str) -> Option<(String, usize, char)> {
    let mut start = 0usize;
    // Python string prefixes: r/u/b/f (an f-string is never a literal module name).
    let bytes = tail.as_bytes();
    if matches!(bytes.first(), Some(b'r' | b'u' | b'b')) {
        start = 1;
    }
    let rest0 = tail.get(start..)?;
    let quote = rest0.chars().next()?;
    if quote != '\'' && quote != '"' {
        return None;
    }
    let rest = &rest0[quote.len_utf8()..];
    let mut out = String::new();
    let mut iter = rest.char_indices();
    while let Some((index, ch)) = iter.next() {
        if ch == '\\' {
            if let Some((_, next)) = iter.next() {
                out.push(next);
            }
            continue;
        }
        if ch == quote {
            let consumed = start + quote.len_utf8() + index + ch.len_utf8();
            return Some((out, consumed, quote));
        }
        if ch == '\n' {
            return None;
        }
        out.push(ch);
    }
    None
}

#[allow(clippy::too_many_lines)] // reason: one explicit lexer state machine for C# strings and comments.
fn blank_csharp_noise(text: &str) -> String {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        Normal,
        String,
        Verbatim,
        Char,
        LineComment,
        BlockComment,
    }
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut state = State::Normal;
    let mut index = 0usize;
    while index < chars.len() {
        let ch = chars[index];
        let next = chars.get(index + 1).copied();
        match state {
            State::Normal => {
                if ch == '/' && next == Some('/') {
                    state = State::LineComment;
                    out.push_str("  ");
                    index += 2;
                    continue;
                }
                if ch == '/' && next == Some('*') {
                    state = State::BlockComment;
                    out.push_str("  ");
                    index += 2;
                    continue;
                }
                if ch == '@' && next == Some('"') {
                    state = State::Verbatim;
                    out.push_str("  ");
                    index += 2;
                    continue;
                }
                if ch == '"' {
                    state = State::String;
                    out.push(' ');
                    index += 1;
                    continue;
                }
                if ch == '\'' {
                    state = State::Char;
                    out.push(' ');
                    index += 1;
                    continue;
                }
                out.push(ch);
                index += 1;
            }
            State::String => {
                if ch == '\\' {
                    out.push(' ');
                    if index + 1 < chars.len() {
                        out.push(' ');
                        index += 2;
                        continue;
                    }
                } else if ch == '"' {
                    state = State::Normal;
                } else if ch == '\n' {
                    state = State::Normal;
                    out.push('\n');
                    index += 1;
                    continue;
                }
                out.push(' ');
                index += 1;
            }
            State::Verbatim => {
                if ch == '"' && next == Some('"') {
                    out.push_str("  ");
                    index += 2;
                    continue;
                }
                if ch == '"' {
                    state = State::Normal;
                    out.push(' ');
                    index += 1;
                    continue;
                }
                if ch == '\n' {
                    out.push('\n');
                } else {
                    out.push(' ');
                }
                index += 1;
            }
            State::Char => {
                if ch == '\\' {
                    out.push(' ');
                    if index + 1 < chars.len() {
                        out.push(' ');
                        index += 2;
                        continue;
                    }
                } else if ch == '\'' {
                    state = State::Normal;
                } else if ch == '\n' {
                    state = State::Normal;
                    out.push('\n');
                    index += 1;
                    continue;
                }
                out.push(' ');
                index += 1;
            }
            State::LineComment => {
                if ch == '\n' {
                    state = State::Normal;
                    out.push('\n');
                } else {
                    out.push(' ');
                }
                index += 1;
            }
            State::BlockComment => {
                if ch == '*' && next == Some('/') {
                    state = State::Normal;
                    out.push_str("  ");
                    index += 2;
                    continue;
                }
                if ch == '\n' {
                    out.push('\n');
                } else {
                    out.push(' ');
                }
                index += 1;
            }
        }
    }
    out
}

/// Multi-language resolver indexed over one selected workspace snapshot.
pub struct Resolver<'a> {
    selected: &'a BTreeMap<&'a str, &'a str>,
    files: BTreeSet<&'a str>,
    go_modules: BTreeMap<String, String>,
    rust_crates: BTreeMap<String, String>,
    ts_configs: BTreeMap<String, TsConfig>,
    packages: BTreeMap<String, WorkspacePackage>,
    java_packages: BTreeMap<String, Vec<&'a str>>,
    cs_namespaces: BTreeMap<String, Vec<&'a str>>,
    cs_declarations: BTreeMap<&'a str, Vec<(u32, String)>>,
    cs_multi: Vec<&'a str>,
    cs_nested: BTreeSet<String>,
    cs_usings: BTreeMap<&'a str, Vec<(u32, String)>>,
    cs_spaces: BTreeSet<String>,
}

impl<'a> Resolver<'a> {
    /// Index one selected workspace snapshot (path -> text).
    #[must_use]
    #[allow(clippy::too_many_lines)] // reason: one indexing pass over configs and declarations.
    pub fn new(selected: &'a BTreeMap<&'a str, &'a str>) -> Self {
        let files: BTreeSet<&'a str> = selected.keys().copied().collect();
        let mut resolver = Self {
            selected,
            files,
            go_modules: BTreeMap::new(),
            rust_crates: BTreeMap::new(),
            ts_configs: BTreeMap::new(),
            packages: BTreeMap::new(),
            java_packages: BTreeMap::new(),
            cs_namespaces: BTreeMap::new(),
            cs_declarations: BTreeMap::new(),
            cs_multi: Vec::new(),
            cs_nested: BTreeSet::new(),
            cs_usings: BTreeMap::new(),
            cs_spaces: BTreeSet::new(),
        };
        for (&path, &text) in selected {
            let base = base_of(path);
            match base {
                "Cargo.toml" => {
                    if let Ok(value) = toml::from_str::<toml::Value>(text) {
                        let src = join_normalized(dir_of(path), "src").unwrap_or_default();
                        for section in ["package", "lib"] {
                            if let Some(name) = value
                                .get(section)
                                .and_then(|table| table.get("name"))
                                .and_then(toml::Value::as_str)
                                && !name.is_empty()
                            {
                                resolver
                                    .rust_crates
                                    .insert(name.replace('-', "_"), src.clone());
                            }
                        }
                    }
                }
                "go.mod" => {
                    if let Some(capture) = GO_MODULE_RE.captures(text)
                        && let Some(module) = capture.get(1)
                    {
                        resolver
                            .go_modules
                            .insert(dir_of(path).to_owned(), module.as_str().to_owned());
                    }
                }
                "tsconfig.json" | "jsconfig.json" => {
                    let directory = dir_of(path).to_owned();
                    let prefer = base == "tsconfig.json";
                    if (prefer || !resolver.ts_configs.contains_key(&directory))
                        && let Some(config) = resolver.load_ts_config(path)
                    {
                        resolver.ts_configs.insert(directory, config);
                    }
                }
                "package.json" => {
                    if let Ok(data) = serde_json::from_str::<Value>(text)
                        && let Some(name) = data.get("name").and_then(Value::as_str)
                        && !name.is_empty()
                    {
                        let package = WorkspacePackage {
                            dir: dir_of(path).to_owned(),
                            exports: data.get("exports").cloned(),
                            module: data
                                .get("module")
                                .and_then(Value::as_str)
                                .map(str::to_owned),
                            main: data.get("main").and_then(Value::as_str).map(str::to_owned),
                            types: data.get("types").and_then(Value::as_str).map(str::to_owned),
                            typings: data
                                .get("typings")
                                .and_then(Value::as_str)
                                .map(str::to_owned),
                        };
                        resolver.packages.entry(name.to_owned()).or_insert(package);
                    }
                }
                _ => {}
            }
            if extension_of(path) == "java"
                && let Some(capture) = JAVA_PACKAGE_RE.captures(text)
                && let Some(package) = capture.get(1)
            {
                resolver
                    .java_packages
                    .entry(package.as_str().to_owned())
                    .or_default()
                    .push(path);
            }
            if extension_of(path) == "cs" {
                resolver.index_csharp(path, text);
            }
        }
        // Inferred Rust crates: `<dir>/src/lib.rs` / `main.rs` without a Cargo.toml entry.
        for path in &resolver.files {
            let base = base_of(path);
            if matches!(base, "lib.rs" | "main.rs") {
                let src_dir = dir_of(path);
                if base_of(src_dir) == "src" {
                    let crate_dir = dir_of(src_dir);
                    if !crate_dir.is_empty() {
                        let name = base_of(crate_dir).replace('-', "_");
                        resolver
                            .rust_crates
                            .entry(name)
                            .or_insert_with(|| src_dir.to_owned());
                    }
                }
            }
        }
        // The root package.json is skipped when the root owns no JS/TS source of its own.
        let package_dirs: Vec<String> = resolver
            .packages
            .values()
            .filter(|package| !package.dir.is_empty())
            .map(|package| package.dir.clone())
            .collect();
        let root_owns_source = resolver.files.iter().any(|path| {
            is_js_ts(path)
                && !package_dirs.iter().any(|directory| {
                    path.len() > directory.len()
                        && path.starts_with(directory.as_str())
                        && path.as_bytes()[directory.len()] == b'/'
                })
        });
        if !root_owns_source {
            resolver
                .packages
                .retain(|_, package| !package.dir.is_empty());
        }
        resolver.cs_spaces = resolver
            .cs_namespaces
            .keys()
            .flat_map(|name| {
                let parts: Vec<&str> = name.split('.').collect();
                (1..=parts.len()).map(move |k| parts[..k].join("."))
            })
            .collect();
        resolver
    }

    #[allow(clippy::too_many_lines)] // reason: one tsconfig parse plus relative extends chain.
    fn load_ts_config(&self, path: &str) -> Option<TsConfig> {
        let mut chain: Vec<(String, Value)> = Vec::new();
        let mut current = Some(path.to_owned());
        while let Some(config_path) = current.take() {
            if chain.len() >= TSCONFIG_EXTENDS_DEPTH {
                break;
            }
            let text = self.selected.get(config_path.as_str())?;
            let data = parse_jsonc(text)?;
            if !data.is_object() {
                return None;
            }
            let extends_target = data
                .get("extends")
                .and_then(Value::as_str)
                .filter(|extends| extends.starts_with('.'))
                .and_then(|extends| {
                    let joined = join_normalized(dir_of(&config_path), extends)?;
                    Some(
                        if joined
                            .rsplit_once('.')
                            .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("json"))
                        {
                            joined
                        } else {
                            format!("{joined}.json")
                        },
                    )
                });
            chain.push((config_path, data));
            current = extends_target;
        }
        let mut config = TsConfig {
            paths_base: dir_of(path).to_owned(),
            ..TsConfig::default()
        };
        for (config_path, data) in chain.iter().rev() {
            let Some(options) = data.get("compilerOptions").and_then(Value::as_object) else {
                continue;
            };
            let directory = dir_of(config_path);
            let base_url = options.get("baseUrl").and_then(Value::as_str);
            if let Some(base_url) = base_url {
                config.base_url = join_normalized(directory, base_url);
                config.paths_base = config.base_url.clone().unwrap_or_default();
            }
            if let Some(paths) = options.get("paths").and_then(Value::as_object) {
                config.paths = paths
                    .iter()
                    .filter_map(|(key, value)| {
                        let targets = value.as_array()?;
                        let list: Vec<String> = targets
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect();
                        Some((key.clone(), list))
                    })
                    .collect();
                if base_url.is_none() {
                    config.paths_base = config
                        .base_url
                        .clone()
                        .unwrap_or_else(|| directory.to_owned());
                }
            }
        }
        Some(config)
    }

    fn index_csharp(&mut self, path: &'a str, text: &'a str) {
        let mut declarations: Vec<(u32, String)> = Vec::new();
        let mut outer: Option<String> = None;
        for (index, line) in text.lines().enumerate() {
            let line_no = u32::try_from(index + 1).unwrap_or(u32::MAX);
            if let Some(capture) = CS_USING_RE.captures(line) {
                let global = capture.get(1).is_some();
                let is_static = capture.get(2).is_some();
                let alias = capture.get(3).is_some();
                if !global
                    && !is_static
                    && !alias
                    && let Some(name) = capture.get(4)
                {
                    self.cs_usings
                        .entry(path)
                        .or_default()
                        .push((line_no, name.as_str().to_owned()));
                }
            }
            let Some(capture) = CS_NAMESPACE_RE.captures(line) else {
                continue;
            };
            let indent = capture.get(1).map_or("", |m| m.as_str());
            let Some(name) = capture.get(2) else {
                continue;
            };
            let name = name.as_str();
            let mut names = vec![name.to_owned()];
            if indent.is_empty() {
                outer = Some(name.to_owned());
            } else if let Some(outer_name) = &outer {
                names.push(format!("{outer_name}.{name}"));
            }
            declarations.push((line_no, name.to_owned()));
            for declared in names {
                let files = self.cs_namespaces.entry(declared).or_default();
                if !files.contains(&path) {
                    files.push(path);
                }
            }
        }
        if !declarations.is_empty() {
            if declarations.len() > 1 {
                names_with_nesting(&declarations, &mut self.cs_nested);
            }
            self.cs_declarations.insert(path, declarations);
        }
        if self
            .cs_declarations
            .get(path)
            .is_some_and(|decls| decls.len() > 1)
        {
            self.cs_multi.push(path);
        }
    }

    fn source(&self, path: &str) -> &'a str {
        self.selected.get(path).copied().unwrap_or("")
    }

    /// Resolve every raw import statement from `importer`.
    #[must_use]
    pub fn resolve(&self, importer: &str, raw: &str) -> Vec<ImportOutcome> {
        match extension_of(importer).as_str() {
            "rs" => self.resolve_rust(importer, raw),
            "py" => self.resolve_python_raw(importer, raw),
            "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts" => {
                self.resolve_js_raw(importer, raw)
            }
            "go" => self.resolve_go_raw(importer, raw),
            "java" => self.resolve_java_raw(importer, raw),
            "cs" => self.resolve_cs_raw(importer, raw),
            "c" | "h" | "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" => {
                self.resolve_cpp_raw(importer, raw)
            }
            _ => Vec::new(),
        }
    }

    /// Non-literal dynamic imports in `text` (and literal dynamic import edges).
    #[must_use]
    pub fn dynamic_imports(&self, importer: &str, text: &str) -> Vec<ImportOutcome> {
        let ext = extension_of(importer);
        let mut out = Vec::new();
        if matches!(
            ext.as_str(),
            "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts"
        ) {
            for capture in JS_CALL_RE.captures_iter(text) {
                let Some(full) = capture.get(0) else {
                    continue;
                };
                let start = full.start();
                if let Some(previous) = text[..start].chars().last()
                    && (previous.is_ascii_alphanumeric()
                        || previous == '_'
                        || previous == '$'
                        || previous == '.')
                {
                    continue;
                }
                let line = line_of_offset(text, start);
                let rest = &text[full.end()..];
                let mut offset = 0usize;
                loop {
                    let trimmed = rest[offset..].trim_start();
                    offset = rest.len() - trimmed.len();
                    if trimmed.starts_with("/*")
                        && let Some(end) = trimmed[2..].find("*/")
                    {
                        offset += 2 + end + 2;
                        continue;
                    }
                    break;
                }
                let tail = &rest[offset..];
                let literal = parse_quoted_literal(tail).and_then(|(spec, consumed, quote)| {
                    if quote == '`' {
                        return None;
                    }
                    let after = tail[consumed..].trim_start();
                    (after.starts_with(',') || after.starts_with(')')).then_some(spec)
                });
                match literal {
                    Some(spec) => out.extend(self.resolve_js_spec(importer, &spec, Some(line))),
                    None => out.push(issue(
                        importer,
                        Some(line),
                        tail.chars().take(80).collect::<String>().as_str(),
                        "dynamic_import",
                        format!("non-literal dynamic import in {importer}:{line}"),
                    )),
                }
            }
        } else if ext == "py" {
            for capture in PY_CALL_RE.captures_iter(text) {
                let Some(full) = capture.get(0) else {
                    continue;
                };
                let start = full.start();
                let line = line_of_offset(text, start);
                let tail = text[full.end()..].trim_start();
                let literal = parse_quoted_literal(tail).and_then(|(spec, consumed, _)| {
                    let after = tail[consumed..].trim_start();
                    (after.starts_with(')') || after.starts_with(',')).then_some(spec)
                });
                match literal {
                    Some(module) => {
                        if let Some(outcome) =
                            self.resolve_python_module(importer, &module, Some(line))
                        {
                            out.push(outcome);
                        }
                    }
                    None => out.push(issue(
                        importer,
                        Some(line),
                        tail.chars().take(80).collect::<String>().as_str(),
                        "dynamic_import",
                        format!("non-literal dynamic import in {importer}:{line}"),
                    )),
                }
            }
        }
        out
    }

    /// Fully-qualified internal type references (C#) drawn from `text`.
    #[must_use]
    pub fn fq_references(&self, importer: &str, text: &str) -> Vec<ImportOutcome> {
        if extension_of(importer) != "cs" || self.cs_namespaces.is_empty() {
            return Vec::new();
        }
        let cleaned = blank_csharp_noise(text);
        let mut out = Vec::new();
        for (index, line) in cleaned.lines().enumerate() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("using ")
                || trimmed.starts_with("global using ")
                || trimmed.starts_with("namespace ")
                || trimmed.starts_with("package ")
            {
                continue;
            }
            let line_no = u32::try_from(index + 1).unwrap_or(u32::MAX);
            for capture in CS_FQ_NAME_RE.captures_iter(line) {
                let Some(name_match) = capture.get(2) else {
                    continue;
                };
                let raw_name = name_match.as_str();
                let name: String = raw_name.chars().filter(|ch| !ch.is_whitespace()).collect();
                let absolute = capture.get(1).is_some();
                out.extend(self.resolve_cs_fq(importer, line_no, &name, absolute));
            }
        }
        out
    }

    /// Structural issues not tied to one import statement (multi-namespace C# files).
    #[must_use]
    pub fn structural_issues(&self) -> Vec<ImportResolutionIssue> {
        let mut out = Vec::new();
        for path in &self.cs_multi {
            let line = self
                .cs_declarations
                .get(*path)
                .and_then(|decls| decls.first().map(|(line, _)| *line));
            out.push(ImportResolutionIssue {
                path: (*path).to_owned(),
                line,
                specifier: "namespace".to_owned(),
                kind: "multiple_namespaces".to_owned(),
                reason: format!(
                    "file {path} declares more than one C# namespace; nesting is not modelled"
                ),
            });
        }
        out.sort();
        out
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Rust
    // ─────────────────────────────────────────────────────────────────────────

    fn resolve_rust(&self, importer: &str, raw: &str) -> Vec<ImportOutcome> {
        let trimmed = raw.trim();
        let Some(position) = trimmed.find("use ") else {
            return Vec::new();
        };
        let prefix = &trimmed[..position];
        if !prefix.trim().is_empty()
            && !prefix.starts_with("pub")
            && !prefix.starts_with("pub(")
            && !prefix.starts_with("async")
        {
            // `extern crate` and anything that is not a `use` declaration.
            return Vec::new();
        }
        let rest = &trimmed[position + 4..];
        let rest = rest.split("//").next().unwrap_or(rest).trim();
        let tree = rest.trim_end_matches(';').trim();
        if tree.is_empty() {
            return Vec::new();
        }
        if tree.matches('{').count() != tree.matches('}').count() {
            let line = approx_line(self.source(importer), tree);
            return vec![issue(
                importer,
                line,
                tree,
                "unresolved_internal",
                format!("unclosed rust use statement in {importer}"),
            )];
        }
        let mut out = Vec::new();
        for path in rust_expand(tree) {
            let line = approx_line(self.source(importer), &path);
            if let Some(target) = self.rust_resolve(importer, &path) {
                out.push(ImportOutcome::File { target, line });
            } else if self.rust_is_internal(importer, &path) {
                out.push(unresolved_internal(importer, line, &path));
            }
        }
        out
    }

    fn rust_resolve(&self, importer: &str, path: &str) -> Option<String> {
        let parts: Vec<&str> = path
            .split("::")
            .filter(|segment| !segment.is_empty() && *segment != "*")
            .collect();
        if parts.is_empty() {
            return None;
        }
        let crate_root = rust_crate_root(importer);
        let head = parts[0];
        let (base, rest): (String, Vec<&str>) = if head == "crate" {
            (crate_root.clone(), parts[1..].to_vec())
        } else if head == "self" || head == "super" {
            let mut base = rust_self_dir(importer);
            let mut rest = parts.as_slice();
            while let Some(first) = rest.first().copied() {
                if first == "super" {
                    if base == crate_root || !base.starts_with(&crate_root) {
                        return None;
                    }
                    let parent = dir_of(&base).to_owned();
                    base = parent;
                    rest = &rest[1..];
                } else if first == "self" {
                    rest = &rest[1..];
                } else {
                    break;
                }
            }
            (base, rest.to_vec())
        } else {
            let self_dir = rust_self_dir(importer);
            let child = join_normalized(&self_dir, head).unwrap_or_default();
            let child_hit = !child.is_empty()
                && (self.files.contains(format!("{child}.rs").as_str())
                    || self.files.contains(format!("{child}/mod.rs").as_str()));
            if child_hit {
                (self_dir, parts.clone())
            } else {
                let Some(crate_root) = self.rust_crates.get(head) else {
                    return None;
                };
                (crate_root.clone(), parts[1..].to_vec())
            }
        };
        for take in (1..=rest.len()).rev() {
            let mut rel_parts: Vec<&str> = Vec::with_capacity(rest.len() + 1);
            if !base.is_empty() {
                rel_parts.push(&base);
            }
            rel_parts.extend_from_slice(&rest[..take]);
            let rel = rel_parts.join("/");
            if let Some(hit) = self.find_rust_file(&rel) {
                return Some(hit);
            }
        }
        let root_for_module: &str = if head == "crate" || head == "self" || head == "super" {
            &crate_root
        } else {
            self.rust_crates
                .get(head)
                .map_or(&crate_root, String::as_str)
        };
        rust_module_file(&base, root_for_module, &self.files)
    }

    fn find_rust_file(&self, rel: &str) -> Option<String> {
        let module = format!("{rel}.rs");
        if self.files.contains(module.as_str()) {
            return Some(module);
        }
        let mod_rs = format!("{rel}/mod.rs");
        self.files.contains(mod_rs.as_str()).then_some(mod_rs)
    }

    fn rust_is_internal(&self, importer: &str, path: &str) -> bool {
        let Some(head) = path
            .split("::")
            .find(|segment| !segment.is_empty() && *segment != "*")
        else {
            return false;
        };
        if matches!(head, "crate" | "self" | "super") || self.rust_crates.contains_key(head) {
            return true;
        }
        let self_dir = rust_self_dir(importer);
        let child = join_normalized(&self_dir, head).unwrap_or_default();
        !child.is_empty()
            && (self.files.contains(format!("{child}.rs").as_str())
                || self.files.contains(format!("{child}/mod.rs").as_str()))
    }

    // ─────────────────────────────────────────────────────────────────────────
    // JavaScript / TypeScript
    // ─────────────────────────────────────────────────────────────────────────

    fn resolve_js_raw(&self, importer: &str, raw: &str) -> Vec<ImportOutcome> {
        let Some(capture) = JS_SPEC_RE.captures(raw) else {
            return Vec::new();
        };
        let spec = capture
            .get(1)
            .or_else(|| capture.get(2))
            .or_else(|| capture.get(3))
            .map_or("", |m| m.as_str());
        if spec.is_empty() {
            return Vec::new();
        }
        let line = approx_line(self.source(importer), spec);
        self.resolve_js_spec(importer, spec, line)
    }

    fn resolve_js_spec(&self, importer: &str, spec: &str, line: Option<u32>) -> Vec<ImportOutcome> {
        let bare = spec.split(['?', '#']).next().unwrap_or(spec);
        if spec.starts_with('.') {
            let base_dir = dir_of(importer);
            let Some(target_path) = join_normalized(base_dir, bare) else {
                return vec![unresolved_internal(importer, line, spec)];
            };
            return match self.resolve_js_target(&target_path) {
                Some(target) => vec![ImportOutcome::File { target, line }],
                None => vec![unresolved_internal(importer, line, spec)],
            };
        }
        if spec.starts_with('#') {
            return vec![issue(
                importer,
                line,
                spec,
                "unresolved_internal",
                format!(
                    "unresolved subpath import: '{spec}' in {importer} (package.json imports are not resolved)"
                ),
            )];
        }
        if let Some(config_dir) = self.nearest_ts_config(importer)
            && let Some(config) = self.ts_configs.get(&config_dir)
        {
            let mut matches: Vec<(&str, String)> = config
                .paths
                .keys()
                .filter_map(|key| match_paths_key(key, spec).map(|capture| (key.as_str(), capture)))
                .collect();
            if !matches.is_empty() && matches.iter().all(|(key, _)| *key == "*") {
                if let Some(targets) = config.paths.get("*") {
                    for target in targets {
                        let replaced = target.replace('*', bare);
                        if let Some(path) = join_normalized(&config.paths_base, &replaced)
                            && let Some(hit) = self.resolve_js_target(&path)
                        {
                            return vec![ImportOutcome::File { target: hit, line }];
                        }
                    }
                }
                matches.clear();
            }
            if !matches.is_empty() {
                matches.sort_by(|left, right| {
                    let left_prefix = left.0.find('*').unwrap_or(left.0.len());
                    let right_prefix = right.0.find('*').unwrap_or(right.0.len());
                    right_prefix
                        .cmp(&left_prefix)
                        .then_with(|| left.0.cmp(right.0))
                });
                let (key, capture) = matches[0].clone();
                let capture = capture.split(['?', '#']).next().unwrap_or(capture.as_str());
                if let Some(targets) = config.paths.get(key) {
                    for target in targets {
                        let replaced = target.replacen('*', capture, 1);
                        if let Some(path) = join_normalized(&config.paths_base, &replaced)
                            && let Some(hit) = self.resolve_js_target(&path)
                        {
                            return vec![ImportOutcome::File { target: hit, line }];
                        }
                    }
                }
                return vec![issue(
                    importer,
                    line,
                    spec,
                    "unresolved_internal",
                    format!(
                        "unresolved alias: '{spec}' in {importer} matches the paths key '{key}' of {}/tsconfig/jsconfig but resolves to no file",
                        if config_dir.is_empty() {
                            "."
                        } else {
                            &config_dir
                        }
                    ),
                )];
            }
            if let Some(base_url) = &config.base_url
                && let Some(path) = join_normalized(base_url, bare)
                && let Some(hit) = self.resolve_js_target(&path)
            {
                return vec![ImportOutcome::File { target: hit, line }];
            }
        }
        self.resolve_js_package(importer, spec, line)
    }

    fn resolve_js_package(
        &self,
        importer: &str,
        spec: &str,
        line: Option<u32>,
    ) -> Vec<ImportOutcome> {
        let mut owners: Vec<&str> = self
            .packages
            .keys()
            .filter(|name| spec == name.as_str() || spec.starts_with(&format!("{name}/")))
            .map(String::as_str)
            .collect();
        if owners.is_empty() {
            return Vec::new();
        }
        owners.sort_by(|left, right| right.len().cmp(&left.len()).then_with(|| left.cmp(right)));
        let name = owners[0];
        let Some(package) = self.packages.get(name) else {
            return Vec::new();
        };
        let sub = spec
            .strip_prefix(name)
            .unwrap_or("")
            .trim_start_matches('/')
            .split(['?', '#'])
            .next()
            .unwrap_or("");
        let mut candidates: Vec<String> = Vec::new();
        if sub.is_empty() {
            candidates.extend(export_targets(package.exports.as_ref(), "."));
            for value in [
                &package.module,
                &package.main,
                &package.types,
                &package.typings,
            ]
            .into_iter()
            .flatten()
            {
                candidates.push(value.clone());
            }
            candidates.push("src/index".to_owned());
            candidates.push("index".to_owned());
        } else {
            candidates.extend(export_targets(
                package.exports.as_ref(),
                &format!("./{sub}"),
            ));
            candidates.push(sub.to_owned());
            candidates.push(format!("src/{sub}"));
        }
        for candidate in candidates {
            if let Some(path) = join_normalized(&package.dir, &candidate)
                && let Some(hit) = self.resolve_js_target(&path)
            {
                return vec![ImportOutcome::File { target: hit, line }];
            }
        }
        vec![issue(
            importer,
            line,
            spec,
            "unresolved_internal",
            format!(
                "unresolved workspace package import: '{spec}' in {importer} names the workspace package '{name}' but resolves to no file"
            ),
        )]
    }

    fn resolve_js_target(&self, path: &str) -> Option<String> {
        let mut candidates: Vec<String> = Vec::new();
        if !path.is_empty() && path != ".." && !path.starts_with("../") {
            candidates.push(path.to_owned());
            let (stem, ext) = match path.rsplit_once('.') {
                Some((stem, ext)) => (stem, ext),
                None => (path, ""),
            };
            if matches!(ext, "js" | "jsx" | "mjs" | "cjs") {
                for replacement in ["ts", "tsx", "mts", "cts"] {
                    candidates.push(format!("{stem}.{replacement}"));
                }
            }
            for ext in JS_EXTENSIONS {
                candidates.push(format!("{path}.{ext}"));
            }
            for ext in JS_EXTENSIONS {
                candidates.push(format!("{path}/index.{ext}"));
            }
        }
        candidates
            .into_iter()
            .find(|candidate| self.files.contains(candidate.as_str()))
    }

    fn nearest_ts_config(&self, importer: &str) -> Option<String> {
        let mut current = Some(dir_of(importer).to_owned());
        while let Some(directory) = current {
            if self.ts_configs.contains_key(&directory) {
                return Some(directory);
            }
            current = if directory.is_empty() {
                None
            } else {
                Some(dir_of(&directory).to_owned())
            };
        }
        None
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Python
    // ─────────────────────────────────────────────────────────────────────────

    fn resolve_python_raw(&self, importer: &str, raw: &str) -> Vec<ImportOutcome> {
        let trimmed = raw.trim();
        let module = if let Some(rest) = trimmed.strip_prefix("from ") {
            rest.split_whitespace().next().unwrap_or("")
        } else {
            let Some(rest) = trimmed.strip_prefix("import ") else {
                return Vec::new();
            };
            rest.split([',', ' ']).next().unwrap_or("")
        };
        if module.is_empty() || module.starts_with('.') {
            if module.starts_with('.') {
                let line = approx_line(self.source(importer), module);
                return vec![unresolved_internal(importer, line, module)];
            }
            return Vec::new();
        }
        let line = approx_line(self.source(importer), module);
        self.resolve_python_module(importer, module, line)
            .into_iter()
            .collect()
    }

    fn resolve_python_module(
        &self,
        importer: &str,
        module: &str,
        line: Option<u32>,
    ) -> Option<ImportOutcome> {
        if module.starts_with('.') {
            return Some(unresolved_internal(importer, line, module));
        }
        let relative = module.replace('.', "/");
        let py = format!("{relative}.py");
        let init = format!("{relative}/__init__.py");
        let hit = self
            .files
            .iter()
            .find(|file| file.ends_with(&py) || file.ends_with(&init))
            .map(|file| (*file).to_owned());
        if let Some(target) = hit {
            return Some(ImportOutcome::File { target, line });
        }
        let first = module.split('.').next().unwrap_or(module);
        let top_py = format!("{first}.py");
        let top_init = format!("{first}/__init__.py");
        let possibly_internal = self.files.iter().any(|file| {
            file.ends_with(&top_py)
                || file.ends_with(&top_init)
                || file.split('/').any(|segment| segment == first)
        });
        possibly_internal.then(|| unresolved_internal(importer, line, module))
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Go
    // ─────────────────────────────────────────────────────────────────────────

    fn resolve_go_raw(&self, importer: &str, raw: &str) -> Vec<ImportOutcome> {
        let text = self.source(importer);
        let mut out = Vec::new();
        for capture in GO_QUOTED_RE.captures_iter(raw) {
            let Some(spec_match) = capture.get(1) else {
                continue;
            };
            let spec = spec_match.as_str();
            let line = approx_line(text, spec);
            let owners: Vec<(&str, &str)> = self
                .go_modules
                .iter()
                .filter(|(_, module)| {
                    spec == module.as_str() || spec.starts_with(&format!("{module}/"))
                })
                .map(|(dir, module)| (dir.as_str(), module.as_str()))
                .collect();
            let Some((module_dir, module)) = owners.into_iter().max_by_key(|(_, m)| m.len()) else {
                continue;
            };
            let rest = spec
                .strip_prefix(module)
                .unwrap_or("")
                .trim_start_matches('/');
            let package_dir = join_normalized(module_dir, rest).unwrap_or_default();
            let package_files: Vec<String> = self
                .files
                .iter()
                .filter(|file| {
                    extension_of(file) == "go"
                        && !file.to_ascii_lowercase().ends_with("_test.go")
                        && dir_of(file) == package_dir.as_str()
                })
                .map(|file| (*file).to_owned())
                .collect();
            if package_files.is_empty() {
                out.push(issue(
                    importer,
                    line,
                    spec,
                    "unresolved_internal",
                    format!(
                        "unresolved Go package: '{spec}' in {importer} is inside module '{module}' but '{}' has no non-test .go file",
                        if package_dir.is_empty() { "." } else { &package_dir }
                    ),
                ));
            } else {
                for target in package_files {
                    out.push(ImportOutcome::File { target, line });
                }
            }
        }
        out
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Java
    // ─────────────────────────────────────────────────────────────────────────

    fn resolve_java_raw(&self, importer: &str, raw: &str) -> Vec<ImportOutcome> {
        let Some(capture) = JAVA_IMPORT_RE.captures(raw) else {
            return Vec::new();
        };
        let is_static = capture.get(1).is_some();
        let Some(module_match) = capture.get(2) else {
            return Vec::new();
        };
        let module = module_match.as_str();
        let star = capture.get(3).is_some();
        let raw_spec = format!("{module}{}", if star { ".*" } else { "" });
        let line = approx_line(self.source(importer), module);
        if star && !is_static {
            let files = self.java_package_files(module);
            if !files.is_empty() {
                return files
                    .into_iter()
                    .map(|target| ImportOutcome::File { target, line })
                    .collect();
            }
        }
        if let Some(target) = self.resolve_java(module) {
            return vec![ImportOutcome::File { target, line }];
        }
        if self.java_is_internal(module) {
            vec![unresolved_internal(importer, line, &raw_spec)]
        } else {
            Vec::new()
        }
    }

    fn resolve_java(&self, module: &str) -> Option<String> {
        let parts: Vec<&str> = module.split('.').collect();
        for k in (1..=parts.len()).rev() {
            let package = parts[..k - 1].join(".");
            let cls = parts[k - 1];
            let class_file = format!("{cls}.java");
            let mut declared: Vec<&str> =
                self.java_packages
                    .get(&package)
                    .map_or(Vec::new(), |files| {
                        files
                            .iter()
                            .copied()
                            .filter(|file| base_of(file) == class_file.as_str())
                            .collect()
                    });
            if declared.is_empty() {
                let suffix = format!("{}.java", parts[..k].join("/"));
                declared = self
                    .files
                    .iter()
                    .copied()
                    .filter(|file| {
                        *file == suffix.as_str()
                            || file
                                .strip_suffix(&suffix)
                                .is_some_and(|prefix| prefix.ends_with('/'))
                    })
                    .collect();
            }
            if declared.len() == 1 {
                return Some(declared[0].to_owned());
            }
        }
        None
    }

    fn java_package_files(&self, package: &str) -> Vec<String> {
        if let Some(declared) = self.java_packages.get(package) {
            let mut files: Vec<String> = declared.iter().map(|file| (*file).to_owned()).collect();
            files.sort();
            return files;
        }
        let rel = package.replace('.', "/");
        let mut files: Vec<String> = self
            .files
            .iter()
            .filter(|file| {
                extension_of(file) == "java"
                    && (dir_of(file) == rel.as_str() || dir_of(file).ends_with(&format!("/{rel}")))
            })
            .map(|file| (*file).to_owned())
            .collect();
        files.sort();
        files
    }

    fn java_is_internal(&self, module: &str) -> bool {
        let head: String = module.split('.').take(2).collect::<Vec<_>>().join(".");
        self.java_packages
            .keys()
            .any(|package| *package == head || package.starts_with(&format!("{head}.")))
    }

    // ─────────────────────────────────────────────────────────────────────────
    // C#
    // ─────────────────────────────────────────────────────────────────────────

    fn resolve_cs_raw(&self, importer: &str, raw: &str) -> Vec<ImportOutcome> {
        let Some(capture) = CS_USING_RE.captures(raw) else {
            return Vec::new();
        };
        let global = capture.get(1).is_some();
        let is_static = capture.get(2).is_some();
        let alias = capture.get(3).is_some();
        let Some(name_match) = capture.get(4) else {
            return Vec::new();
        };
        let name = name_match.as_str();
        let line = approx_line(self.source(importer), raw);
        self.cs_edges(importer, line, global, is_static, alias, name)
    }

    fn cs_edges(
        &self,
        importer: &str,
        line: Option<u32>,
        global: bool,
        is_static: bool,
        alias: bool,
        name: &str,
    ) -> Vec<ImportOutcome> {
        if global
            && (self.cs_namespaces.contains_key(name)
                || self.cs_is_internal(name)
                || self
                    .cs_namespaces
                    .keys()
                    .any(|namespace| namespace.starts_with(&format!("{name}."))))
        {
            return vec![issue(
                importer,
                line,
                name,
                "global_using",
                format!(
                    "global using of internal namespace '{name}' in {importer} applies project-wide, which is not modelled"
                ),
            )];
        }
        if !is_static
            && !alias
            && let Some(relative) = self.cs_relative_edges(importer, line, name)
        {
            return relative;
        }
        if let Some(files) = self.cs_namespaces.get(name) {
            let mut sorted: Vec<String> = files.iter().map(|file| (*file).to_owned()).collect();
            sorted.sort();
            sorted.dedup();
            return sorted
                .into_iter()
                .map(|target| ImportOutcome::File { target, line })
                .collect();
        }
        if is_static || alias {
            let parts: Vec<&str> = name.split('.').collect();
            for k in (1..parts.len()).rev() {
                let prefix = parts[..k].join(".");
                if let Some(files) = self.cs_namespaces.get(&prefix) {
                    let mut sorted: Vec<String> =
                        files.iter().map(|file| (*file).to_owned()).collect();
                    sorted.sort();
                    sorted.dedup();
                    let named_file = format!("{}.cs", parts[k]);
                    let named: Vec<String> = sorted
                        .iter()
                        .filter(|file| base_of(file) == named_file.as_str())
                        .cloned()
                        .collect();
                    let chosen = if named.len() == 1 { named } else { sorted };
                    return chosen
                        .into_iter()
                        .map(|target| ImportOutcome::File { target, line })
                        .collect();
                }
            }
        }
        if self
            .cs_namespaces
            .keys()
            .any(|namespace| namespace.starts_with(&format!("{name}.")))
        {
            return Vec::new();
        }
        if self.cs_is_internal(name) {
            vec![unresolved_internal(importer, line, name)]
        } else {
            Vec::new()
        }
    }

    fn cs_relative_edges(
        &self,
        importer: &str,
        line: Option<u32>,
        name: &str,
    ) -> Option<Vec<ImportOutcome>> {
        let line = line?;
        let declarations = self.cs_declarations.get(importer)?;
        let enclosing: Vec<&str> = declarations
            .iter()
            .filter(|(decl_line, _)| *decl_line < line)
            .map(|(_, name)| name.as_str())
            .collect();
        let namespace = enclosing.last()?;
        let parts: Vec<&str> = namespace.split('.').collect();
        for k in (1..=parts.len()).rev() {
            let candidate = format!("{}.{name}", parts[..k].join("."));
            if let Some(files) = self.cs_namespaces.get(&candidate) {
                let mut sorted: Vec<String> = files.iter().map(|file| (*file).to_owned()).collect();
                sorted.sort();
                sorted.dedup();
                return Some(
                    sorted
                        .into_iter()
                        .map(|target| ImportOutcome::File {
                            target,
                            line: Some(line),
                        })
                        .collect(),
                );
            }
            if self
                .cs_namespaces
                .keys()
                .any(|namespace| namespace.starts_with(&format!("{candidate}.")))
                || self.cs_nested.contains(&candidate)
            {
                return Some(vec![issue(
                    importer,
                    Some(line),
                    name,
                    "unresolved_internal",
                    format!(
                        "unresolved internal import '{name} (relative: {candidate})' in {importer}"
                    ),
                )]);
            }
        }
        None
    }

    fn cs_is_internal(&self, namespace: &str) -> bool {
        let head: String = namespace.split('.').take(2).collect::<Vec<_>>().join(".");
        if self
            .cs_namespaces
            .keys()
            .any(|declared| *declared == head || declared.starts_with(&format!("{head}.")))
        {
            return true;
        }
        self.cs_nested
            .iter()
            .any(|nested| nested == namespace || nested.starts_with(&format!("{namespace}.")))
    }

    fn cs_levels(&self, importer: &str, line: u32) -> Vec<String> {
        let enclosing = self.cs_declarations.get(importer).and_then(|declarations| {
            declarations
                .iter()
                .filter(|(decl_line, _)| *decl_line <= line)
                .map(|(_, name)| name.as_str())
                .next_back()
        });
        let mut levels: Vec<String> = Vec::new();
        if let Some(namespace) = enclosing {
            let parts: Vec<&str> = namespace.split('.').collect();
            for k in (1..=parts.len()).rev() {
                levels.push(parts[..k].join("."));
            }
        }
        levels.push(String::new());
        levels
    }

    fn cs_bindings(&self, importer: &str, line: u32, name: &str, absolute: bool) -> Vec<String> {
        let first = name.split('.').next().unwrap_or(name);
        let levels = if absolute {
            vec![String::new()]
        } else {
            self.cs_levels(importer, line)
        };
        for level in &levels {
            let candidate = qualify(level, first);
            if self.cs_spaces.contains(&candidate) {
                return vec![qualify(level, name)];
            }
        }
        if absolute {
            return Vec::new();
        }
        let mut found = Vec::new();
        if let Some(usings) = self.cs_usings.get(importer) {
            for (using_line, using) in usings {
                let levels = self.cs_levels(importer, *using_line);
                let resolved = levels
                    .iter()
                    .filter(|level| !level.is_empty())
                    .map(|level| qualify(level, using))
                    .find(|candidate| self.cs_spaces.contains(candidate))
                    .unwrap_or_else(|| using.clone());
                let candidate = qualify(&resolved, name);
                if self.cs_spaces.contains(&qualify(&resolved, first))
                    && !found.contains(&candidate)
                {
                    found.push(candidate);
                }
            }
        }
        found
    }

    fn resolve_cs_fq(
        &self,
        importer: &str,
        line: u32,
        name: &str,
        absolute: bool,
    ) -> Vec<ImportOutcome> {
        let bindings = self.cs_bindings(importer, line, name, absolute);
        let mut resolved: Vec<(String, String)> = Vec::new();
        for full in bindings {
            if let Some(prefix) = self.fq_declared_prefix(&full) {
                resolved.push((full, prefix));
            }
        }
        if resolved.len() > 1 {
            let names: Vec<&str> = resolved.iter().map(|(full, _)| full.as_str()).collect();
            return vec![issue(
                importer,
                Some(line),
                &format!("fq:{name}"),
                "unresolved_internal",
                format!(
                    "fq:{name} ({importer}:{line}) is ambiguous through the file's usings: {}",
                    names.join(", ")
                ),
            )];
        }
        let Some((full, prefix)) = resolved.into_iter().next() else {
            return Vec::new();
        };
        let own = self
            .cs_declarations
            .get(importer)
            .is_some_and(|declarations| {
                declarations.iter().any(|(_, declared)| declared == &prefix)
            });
        if own {
            return Vec::new();
        }
        let Some(files) = self.cs_namespaces.get(&prefix) else {
            return Vec::new();
        };
        let mut targets: Vec<String> = files.iter().map(|file| (*file).to_owned()).collect();
        targets.sort();
        targets.dedup();
        let class = full
            .strip_prefix(&prefix)
            .unwrap_or("")
            .trim_start_matches('.')
            .split('.')
            .next()
            .unwrap_or("");
        let named_file = format!("{class}.cs");
        let named: Vec<String> = targets
            .iter()
            .filter(|file| base_of(file) == named_file.as_str())
            .cloned()
            .collect();
        let chosen = if named.len() == 1 { named } else { targets };
        chosen
            .into_iter()
            .map(|target| ImportOutcome::File {
                target,
                line: Some(line),
            })
            .collect()
    }

    fn fq_declared_prefix(&self, name: &str) -> Option<String> {
        let parts: Vec<&str> = name.split('.').collect();
        for k in (1..parts.len()).rev() {
            let prefix = parts[..k].join(".");
            if self.cs_namespaces.contains_key(&prefix)
                && parts[k].chars().next().is_some_and(char::is_uppercase)
            {
                return Some(prefix);
            }
        }
        None
    }

    // ─────────────────────────────────────────────────────────────────────────
    // C / C++
    // ─────────────────────────────────────────────────────────────────────────

    fn resolve_cpp_raw(&self, importer: &str, raw: &str) -> Vec<ImportOutcome> {
        static C_INCLUDE_RE: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r#"#include\s+"([^"]+)""#).expect("c include regex"));
        let Some(capture) = C_INCLUDE_RE.captures(raw) else {
            return Vec::new();
        };
        let Some(include_match) = capture.get(1) else {
            return Vec::new();
        };
        let include = include_match.as_str();
        let line = approx_line(self.source(importer), include);
        let base_dir = dir_of(importer);
        if let Some(relative) = join_normalized(base_dir, include)
            && self.files.contains(relative.as_str())
        {
            return vec![ImportOutcome::File {
                target: relative,
                line,
            }];
        }
        if let Some(hit) = self.files.iter().find(|file| {
            *file == &include
                || file
                    .strip_suffix(include)
                    .is_some_and(|prefix| prefix.ends_with('/'))
        }) {
            return vec![ImportOutcome::File {
                target: (*hit).to_owned(),
                line,
            }];
        }
        Vec::new()
    }
}

fn qualify(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}.{name}")
    }
}

fn names_with_nesting(declarations: &[(u32, String)], nested: &mut BTreeSet<String>) {
    let names: Vec<&str> = declarations.iter().map(|(_, name)| name.as_str()).collect();
    for start in 0..names.len() {
        for end in (start + 2)..=names.len() {
            nested.insert(names[start..end].join("."));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn selected<'a>(files: &[(&'a str, &'a str)]) -> BTreeMap<&'a str, &'a str> {
        files.iter().copied().collect()
    }

    #[test]
    fn rust_expands_groups_self_and_globs() {
        let mut paths = rust_expand("crate::a::{self, b::c, d as e}");
        paths.sort();
        assert_eq!(paths, vec!["crate::a", "crate::a::b::c", "crate::a::d"]);
        assert_eq!(rust_expand("crate::a::*"), vec!["crate::a"]);
    }

    #[test]
    fn jsonc_strips_comments_and_trailing_commas() {
        let value = parse_jsonc("{\n// comment\n\"a\": [1,2,], /* x */\n}").expect("jsonc");
        assert_eq!(value["a"], serde_json::json!([1, 2]));
    }

    #[test]
    #[allow(clippy::assert_is_empty)] // reason: the empty outcome vector is the assertion.
    fn external_imports_produce_no_outcome() {
        let map = selected(&[("src/lib.rs", ""), ("src/app.ts", "")]);
        let resolver = Resolver::new(&map);
        assert!(
            resolver
                .resolve("src/lib.rs", "use std::collections::BTreeMap;")
                .is_empty()
        );
        assert!(
            resolver
                .resolve("src/app.ts", "import x from 'react';")
                .is_empty()
        );
    }
}
