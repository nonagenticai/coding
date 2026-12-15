//! Code-structure outline over workspace text: definitions (functions, methods, types, classes)
//! and imports for Rust and Python files, parsed with tree-sitter.
//!
//! This is the navigation half of the agent surface: `search` finds text, `symbols` names the
//! definitions in a file (or a subtree of a workspace) with line ranges and their one-line
//! signature, so an agent can jump straight to the right lines with `/read`.

use serde::{Deserialize, Serialize};
use tree_sitter::{Language, Node, Parser};
use utoipa::ToSchema;

/// The most symbols one request returns across all files.
pub const MAX_SYMBOLS: usize = 2_000;
/// The most symbols one file contributes.
pub const MAX_SYMBOLS_PER_FILE: usize = 1_000;
/// The most import entries one request returns across all files.
pub const MAX_IMPORTS: usize = 1_000;
/// The longest import entry one file carries.
pub const MAX_IMPORT_BYTES: usize = 500;
/// The longest signature line a symbol carries.
pub const MAX_SIGNATURE_BYTES: usize = 200;
/// The most files one request parses.
pub const MAX_FILES: usize = 2_000;

/// One definition found in a file.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct Symbol {
    pub name: String,
    /// `function`, `method`, `struct`, `enum`, `trait`, `impl`, `const`, `static`, `type`,
    /// `mod`, `class`, `macro`.
    pub kind: String,
    pub path: String,
    pub start_line: u32,
    pub end_line: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    pub signature: String,
}

/// The imports of one file, as written in the source (one entry per import statement).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct FileImports {
    pub path: String,
    pub imports: Vec<String>,
}

/// The outline result for a set of files.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, Default)]
pub struct Outline {
    pub symbols: Vec<Symbol>,
    pub imports: Vec<FileImports>,
    pub files_parsed: u64,
    pub files_skipped: u64,
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lang {
    Rust,
    Python,
}

fn language_for(path: &str) -> Option<Lang> {
    let ext = path.rsplit_once('.').map(|(_, ext)| ext)?;
    if ext.eq_ignore_ascii_case("rs") {
        Some(Lang::Rust)
    } else if ext.eq_ignore_ascii_case("py") {
        Some(Lang::Python)
    } else {
        None
    }
}

fn ts_language(lang: Lang) -> Language {
    match lang {
        Lang::Rust => Language::new(tree_sitter_rust::LANGUAGE),
        Lang::Python => Language::new(tree_sitter_python::LANGUAGE),
    }
}

/// Whether a path is one this outline understands.
#[must_use]
pub fn supports_path(path: &str) -> bool {
    language_for(path).is_some()
}

/// Total import entries carried by an outline, across every file.
fn import_total(outline: &Outline) -> usize {
    outline.imports.iter().map(|file| file.imports.len()).sum()
}

/// Parse one file and append its symbols and imports to `outline`, respecting the aggregate
/// symbol/import caps.
///
/// `truncated` is set when a per-file or aggregate cap is reached. A file whose language is
/// unsupported is skipped (counted in `files_skipped`).
pub fn parse_file(path: &str, text: &str, outline: &mut Outline) {
    let Some(lang) = language_for(path) else {
        outline.files_skipped += 1;
        return;
    };
    let mut parser = Parser::new();
    let language = ts_language(lang);
    if parser.set_language(&language).is_err() {
        outline.files_skipped += 1;
        return;
    }
    let Some(tree) = parser.parse(text, None) else {
        outline.files_skipped += 1;
        return;
    };
    outline.files_parsed += 1;
    let mut ctx = Walk {
        source: text.as_bytes(),
        path,
        lang,
        imports: Vec::new(),
        symbols: Vec::new(),
        symbol_base: outline.symbols.len(),
        import_base: import_total(outline),
        truncated: false,
    };
    walk(tree.root_node(), &mut ctx, None);
    outline.symbols.append(&mut ctx.symbols);
    outline.truncated |= ctx.truncated;
    if !ctx.imports.is_empty() {
        outline.imports.push(FileImports {
            path: path.to_owned(),
            imports: ctx.imports,
        });
    }
}

struct Walk<'a> {
    source: &'a [u8],
    path: &'a str,
    lang: Lang,
    imports: Vec<String>,
    symbols: Vec<Symbol>,
    symbol_base: usize,
    import_base: usize,
    truncated: bool,
}

#[allow(clippy::too_many_lines)] // reason: one per-language dispatch; splitting hides the node table.
fn walk(node: Node<'_>, ctx: &mut Walk<'_>, parent: Option<&str>) {
    if ctx.truncated {
        return;
    }
    let kind = node.kind();
    let mut next_parent: Option<String> = parent.map(str::to_owned);
    let mut container = false;

    match ctx.lang {
        Lang::Rust => match kind {
            "function_item" => {
                let name = ctx
                    .field(node, "name")
                    .unwrap_or_else(|| "<anonymous>".to_owned());
                let symbol_kind = if parent.is_some() {
                    "method"
                } else {
                    "function"
                };
                ctx.push(node, &name, symbol_kind, parent);
            }
            "struct_item" => ctx.push_named(node, "struct", parent),
            "enum_item" => ctx.push_named(node, "enum", parent),
            "trait_item" => ctx.push_named(node, "trait", parent),
            "const_item" => ctx.push_named(node, "const", parent),
            "static_item" => ctx.push_named(node, "static", parent),
            "type_item" => ctx.push_named(node, "type", parent),
            "mod_item" => ctx.push_named(node, "mod", parent),
            "macro_definition" => ctx.push_named(node, "macro", parent),
            "impl_item" => {
                let target = ctx
                    .field(node, "type")
                    .or_else(|| ctx.first_line(node))
                    .unwrap_or_else(|| "<impl>".to_owned());
                let title = truncate_line(&format!("impl {target}"), MAX_SIGNATURE_BYTES);
                ctx.push(node, &title, "impl", parent);
                next_parent = Some(title);
                container = true;
            }
            "use_declaration" | "extern_crate_declaration" => {
                if let Ok(text) = node.utf8_text(ctx.source) {
                    ctx.push_import(text);
                }
            }
            _ => {}
        },
        Lang::Python => match kind {
            "function_definition" | "async_function_definition" => {
                let name = ctx
                    .field(node, "name")
                    .unwrap_or_else(|| "<anonymous>".to_owned());
                let symbol_kind = if parent.is_some() {
                    "method"
                } else {
                    "function"
                };
                ctx.push(node, &name, symbol_kind, parent);
            }
            "class_definition" => {
                let name = ctx
                    .field(node, "name")
                    .unwrap_or_else(|| "<anonymous>".to_owned());
                ctx.push(node, &name, "class", parent);
                let qualified = match parent {
                    Some(prefix) => format!("{prefix}.{name}"),
                    None => name,
                };
                next_parent = Some(qualified);
                container = true;
            }
            "import_statement" | "import_from_statement" => {
                if let Ok(text) = node.utf8_text(ctx.source) {
                    ctx.push_import(text);
                }
            }
            _ => {}
        },
    }

    // Containers (impl blocks, classes) pass themselves as the parent; every other node passes
    // the parent through. Function bodies are not descended into: nested definitions are not
    // part of the file's outline.
    let is_function = matches!(
        kind,
        "function_definition" | "async_function_definition" | "function_item"
    );
    if !is_function || container {
        for index in 0..node.named_child_count() {
            if let Some(child) = node.named_child(index) {
                walk(child, ctx, next_parent.as_deref());
            }
        }
    }
}

impl Walk<'_> {
    fn field(&self, node: Node<'_>, field: &str) -> Option<String> {
        field_text(node, self.source, field)
    }

    fn first_line(&self, node: Node<'_>) -> Option<String> {
        first_line(node, self.source)
    }

    fn push_named(&mut self, node: Node<'_>, kind: &str, parent: Option<&str>) {
        let name = self
            .field(node, "name")
            .unwrap_or_else(|| "<anonymous>".to_owned());
        self.push(node, &name, kind, parent);
    }

    fn push(&mut self, node: Node<'_>, name: &str, kind: &str, parent: Option<&str>) {
        if self.symbols.len() >= MAX_SYMBOLS_PER_FILE
            || self.symbol_base.saturating_add(self.symbols.len()) >= MAX_SYMBOLS
        {
            self.truncated = true;
            return;
        }
        let signature = self.first_line(node).map_or_else(String::new, |line| {
            truncate_line(&line, MAX_SIGNATURE_BYTES)
        });
        self.symbols.push(Symbol {
            name: name.to_owned(),
            kind: kind.to_owned(),
            path: self.path.to_owned(),
            start_line: u32::try_from(node.start_position().row + 1).unwrap_or(u32::MAX),
            end_line: u32::try_from(node.end_position().row + 1).unwrap_or(u32::MAX),
            parent: parent.map(str::to_owned),
            signature,
        });
    }

    fn push_import(&mut self, text: &str) {
        if self.import_base.saturating_add(self.imports.len()) >= MAX_IMPORTS {
            self.truncated = true;
            return;
        }
        let collapsed = collapse(text);
        self.imports
            .push(truncate_line(&collapsed, MAX_IMPORT_BYTES));
    }
}

fn field_text(node: Node<'_>, source: &[u8], field: &str) -> Option<String> {
    let child = node.child_by_field_name(field)?;
    let text = node_text(child, source)?;
    Some(collapse(text))
}

fn node_text<'a>(node: Node<'_>, source: &'a [u8]) -> Option<&'a str> {
    node.utf8_text(source).ok()
}

fn first_line(node: Node<'_>, source: &[u8]) -> Option<String> {
    let text = node_text(node, source)?;
    Some(text.lines().next().unwrap_or_default().trim().to_owned())
}

fn collapse(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn truncate_line(line: &str, limit: usize) -> String {
    if line.len() <= limit {
        return line.to_owned();
    }
    let mut cut = limit;
    while cut > 0 && !line.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}…", &line[..cut])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rust_outline_lists_definitions_methods_and_imports() {
        let source = "use std::collections::BTreeMap;\n\npub struct Foo {\n    x: i32,\n}\n\nimpl Foo {\n    pub fn new() -> Self {\n        Self { x: 1 }\n    }\n}\n\npub fn helper(a: i32) -> i32 {\n    a + 1\n}\n";
        let mut outline = Outline::default();
        parse_file("src/lib.rs", source, &mut outline);
        assert_eq!(outline.files_parsed, 1);
        let names: Vec<(&str, &str)> = outline
            .symbols
            .iter()
            .map(|symbol| (symbol.name.as_str(), symbol.kind.as_str()))
            .collect();
        assert_eq!(
            names,
            vec![
                ("Foo", "struct"),
                ("impl Foo", "impl"),
                ("new", "method"),
                ("helper", "function")
            ]
        );
        let helper = outline
            .symbols
            .iter()
            .find(|symbol| symbol.name == "helper")
            .unwrap();
        assert_eq!(helper.start_line, 13);
        assert_eq!(helper.end_line, 15);
        assert_eq!(helper.signature, "pub fn helper(a: i32) -> i32 {");
        assert_eq!(
            outline.imports[0].imports,
            vec!["use std::collections::BTreeMap;"]
        );
    }

    #[test]
    fn python_outline_lists_classes_methods_functions_and_imports() {
        let source = "import os\nfrom typing import List\n\nclass Greeter:\n    def hello(self) -> str:\n        return 'hi'\n\ndef top(x: int) -> int:\n    return x\n";
        let mut outline = Outline::default();
        parse_file("app.py", source, &mut outline);
        let names: Vec<(&str, &str, Option<&str>)> = outline
            .symbols
            .iter()
            .map(|symbol| {
                (
                    symbol.name.as_str(),
                    symbol.kind.as_str(),
                    symbol.parent.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            names,
            vec![
                ("Greeter", "class", None),
                ("hello", "method", Some("Greeter")),
                ("top", "function", None)
            ]
        );
        assert_eq!(outline.imports[0].imports.len(), 2);
    }

    #[test]
    fn unsupported_and_malformed_input_is_bounded() {
        let mut outline = Outline::default();
        parse_file("data.json", "{}", &mut outline);
        assert_eq!(outline.files_skipped, 1);
        assert_eq!(outline.symbols.len(), 0);
        assert!(!supports_path("README.md"));
        assert!(supports_path("x.rs"));
        assert!(supports_path("x.py"));
        // Malformed Python still parses as a best-effort tree; it never panics.
        parse_file("broken.py", "def (:\n class", &mut outline);
        assert_eq!(outline.files_parsed, 1);
    }

    #[test]
    fn symbols_and_imports_are_bounded_across_files() {
        use std::fmt::Write as _;

        // Aggregate symbol cap across files: three files of 800 -> 2,000 total.
        let mut aggregate = Outline::default();
        for file in 0..3 {
            let mut source = String::new();
            for index in 0..800 {
                let _ = writeln!(source, "def f_{file}_{index}():\n    pass");
            }
            parse_file(&format!("m{file}.py"), &source, &mut aggregate);
        }
        assert_eq!(aggregate.symbols.len(), MAX_SYMBOLS);
        assert!(aggregate.truncated);

        // Per-file symbol cap: one file of 1,200 -> 1,000.
        let mut per_file = Outline::default();
        let mut source = String::new();
        for index in 0..1_200 {
            let _ = writeln!(source, "def g_{index}():\n    pass");
        }
        parse_file("big.py", &source, &mut per_file);
        assert_eq!(per_file.symbols.len(), MAX_SYMBOLS_PER_FILE);
        assert!(per_file.truncated);

        // Import cap across files.
        let mut imports = Outline::default();
        let mut source = String::new();
        for index in 0..1_200 {
            let _ = writeln!(source, "import mod_{index}");
        }
        parse_file("imports.py", &source, &mut imports);
        assert_eq!(import_total(&imports), MAX_IMPORTS);
        assert!(imports.truncated);
    }
}
