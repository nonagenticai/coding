//! Code-structure outline over workspace text: definitions (functions, methods, types, classes)
//! and imports for Rust, Python, JavaScript/TypeScript, Go, C/C++, Java and C# files, parsed with
//! tree-sitter.
//!
//! This is the navigation half of the agent surface: `search` finds text, `symbols` names the
//! definitions in a file (or a subtree of a workspace) with line ranges and their one-line
//! signature, so an agent can jump straight to the right lines with `/read`.
//!
//! Caps are **aggregate** across every file of one request: at most [`MAX_SYMBOLS`] symbols,
//! [`MAX_IMPORTS`] imports and [`MAX_FILES`] files, with `truncated` set when a cap was reached.
//! A path no parser understands is reported in `unsupported` with its language name — never
//! silently dropped as an empty outline.

use serde::{Deserialize, Serialize};
use tree_sitter::{Language, Node, Parser};
use utoipa::ToSchema;

/// The most symbols one request returns (aggregate across all files).
pub const MAX_SYMBOLS: usize = 2_000;
/// The most symbols one file contributes.
pub const MAX_SYMBOLS_PER_FILE: usize = 1_000;
/// The most import statements one request returns (aggregate across all files).
pub const MAX_IMPORTS: usize = 2_000;
/// The longest import entry one file carries.
pub const MAX_IMPORT_BYTES: usize = 500;
/// The longest signature line a symbol carries.
pub const MAX_SIGNATURE_BYTES: usize = 200;
/// The most files one request parses.
pub const MAX_FILES: usize = 2_000;
/// The most unsupported-file names one request reports.
pub const MAX_UNSUPPORTED: usize = 200;

/// One definition found in a file.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct Symbol {
    pub name: String,
    /// `function`, `method`, `struct`, `enum`, `trait`, `impl`, `const`, `static`, `type`,
    /// `mod`, `class`, `interface`, `namespace`, `union`, `var`, `macro`.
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

/// A workspace file whose language this outline has no parser for.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct UnsupportedFile {
    pub path: String,
    /// The language the file's extension names, e.g. `Markdown`, `Ruby` or `unknown (.xyz)`.
    pub language: String,
}

/// The outline result for a set of files.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, Default)]
pub struct Outline {
    pub symbols: Vec<Symbol>,
    pub imports: Vec<FileImports>,
    /// Files whose language has no symbol parser; named rather than silently skipped.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unsupported: Vec<UnsupportedFile>,
    pub files_parsed: u64,
    pub files_skipped: u64,
    pub truncated: bool,
}

/// One function's bounded complexity metric.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct FunctionMetric {
    pub path: String,
    pub name: String,
    pub kind: String,
    pub start_line: u32,
    pub end_line: u32,
    pub lines: u32,
    /// Cyclomatic complexity: 1 plus the number of branch points in the function.
    pub complexity: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lang {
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

impl Lang {
    fn name(self) -> &'static str {
        match self {
            Self::Rust => "Rust",
            Self::Python => "Python",
            Self::JavaScript => "JavaScript",
            Self::TypeScript => "TypeScript",
            Self::Tsx => "TSX",
            Self::Go => "Go",
            Self::C => "C",
            Self::Cpp => "C++",
            Self::Java => "Java",
            Self::CSharp => "C#",
        }
    }
}

fn language_for(path: &str) -> Option<Lang> {
    let ext = path.rsplit_once('.').map(|(_, ext)| ext)?;
    let ext = ext.to_ascii_lowercase();
    Some(match ext.as_str() {
        "rs" => Lang::Rust,
        "py" => Lang::Python,
        "js" | "jsx" | "mjs" | "cjs" => Lang::JavaScript,
        "ts" | "mts" | "cts" => Lang::TypeScript,
        "tsx" => Lang::Tsx,
        "go" => Lang::Go,
        "c" | "h" => Lang::C,
        "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" => Lang::Cpp,
        "java" => Lang::Java,
        "cs" => Lang::CSharp,
        _ => return None,
    })
}

fn ts_language(lang: Lang) -> Language {
    match lang {
        Lang::Rust => Language::new(tree_sitter_rust::LANGUAGE),
        Lang::Python => Language::new(tree_sitter_python::LANGUAGE),
        Lang::JavaScript => Language::new(tree_sitter_javascript::LANGUAGE),
        Lang::TypeScript => Language::new(tree_sitter_typescript::LANGUAGE_TYPESCRIPT),
        Lang::Tsx => Language::new(tree_sitter_typescript::LANGUAGE_TSX),
        Lang::Go => Language::new(tree_sitter_go::LANGUAGE),
        Lang::C => Language::new(tree_sitter_c::LANGUAGE),
        Lang::Cpp => Language::new(tree_sitter_cpp::LANGUAGE),
        Lang::Java => Language::new(tree_sitter_java::LANGUAGE),
        Lang::CSharp => Language::new(tree_sitter_c_sharp::LANGUAGE),
    }
}

/// Whether a path is one this outline understands.
#[must_use]
pub fn supports_path(path: &str) -> bool {
    language_for(path).is_some()
}

/// Lowercase file extensions the tree-sitter parsers and duplication tokenizer support.
pub const SUPPORTED_EXTENSIONS: &[&str] = &[
    "rs", "py", "js", "jsx", "mjs", "cjs", "ts", "mts", "cts", "tsx", "go", "c", "h", "cc", "cpp",
    "cxx", "hpp", "hh", "hxx", "java", "cs", "svelte", "sql",
];

/// The supported source-file extensions for report `unsupported_extensions` accounting.
#[must_use]
pub fn supported_extensions() -> &'static [&'static str] {
    SUPPORTED_EXTENSIONS
}

/// Whether an extension (with or without a leading dot, any case) is supported.
#[must_use]
pub fn is_supported_extension(extension: &str) -> bool {
    let lowered = extension.trim_start_matches('.').to_ascii_lowercase();
    SUPPORTED_EXTENSIONS.contains(&lowered.as_str())
}

/// Lowercase file extension of a path (`None` when the file name has no extension).
#[must_use]
pub fn file_extension(path: &str) -> Option<String> {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let (_, extension) = name.rsplit_once('.')?;
    if extension.is_empty() {
        return None;
    }
    Some(extension.to_ascii_lowercase())
}

/// The language name for a path: the supported language's canonical name, or the name its
/// extension implies for an unsupported file.
#[must_use]
pub fn language_name(path: &str) -> String {
    if let Some(lang) = language_for(path) {
        return lang.name().to_owned();
    }
    let ext = path
        .rsplit_once('.')
        .map_or_else(String::default, |(_, ext)| ext.to_ascii_lowercase());
    match ext.as_str() {
        "md" | "markdown" => "Markdown".to_owned(),
        "json" => "JSON".to_owned(),
        "jsonl" => "JSON Lines".to_owned(),
        "yaml" | "yml" => "YAML".to_owned(),
        "toml" => "TOML".to_owned(),
        "xml" => "XML".to_owned(),
        "html" | "htm" => "HTML".to_owned(),
        "css" | "scss" | "sass" | "less" => "CSS".to_owned(),
        "svelte" => "Svelte".to_owned(),
        "sh" | "bash" | "zsh" | "fish" => "Shell".to_owned(),
        "rb" => "Ruby".to_owned(),
        "kt" | "kts" => "Kotlin".to_owned(),
        "php" => "PHP".to_owned(),
        "swift" => "Swift".to_owned(),
        "scala" => "Scala".to_owned(),
        "lua" => "Lua".to_owned(),
        "dart" => "Dart".to_owned(),
        "sql" => "SQL".to_owned(),
        "proto" => "Protocol Buffers".to_owned(),
        "tf" | "hcl" => "HCL".to_owned(),
        "" if !path.contains('.') => "Unknown".to_owned(),
        "txt" => "Text".to_owned(),
        other => format!("unknown (.{other})"),
    }
}

/// Parse one file and append its symbols and imports to `outline`, stopping at the aggregate
/// [`MAX_SYMBOLS`]/[`MAX_IMPORTS`] caps.
///
/// `truncated` is set when a cap is reached. A file whose language is unsupported is counted in
/// `files_skipped` and named in `outline.unsupported`.
pub fn parse_file(path: &str, text: &str, outline: &mut Outline) {
    parse_file_with_caps(
        path,
        text,
        outline,
        MAX_SYMBOLS,
        MAX_SYMBOLS_PER_FILE,
        MAX_IMPORTS,
    );
}

/// Parse one file and append every symbol and import to `outline`, applying no aggregate or
/// per-file caps.
///
/// Exhaustive duplication discovery uses this so no symbol in a file is cut by
/// [`MAX_SYMBOLS`]/[`MAX_SYMBOLS_PER_FILE`]/[`MAX_IMPORTS`].
pub fn parse_file_complete(path: &str, text: &str, outline: &mut Outline) {
    parse_file_with_caps(path, text, outline, usize::MAX, usize::MAX, usize::MAX);
}

#[allow(clippy::too_many_lines)] // reason: per-language node tables read clearer together.
fn parse_file_with_caps(
    path: &str,
    text: &str,
    outline: &mut Outline,
    symbol_cap: usize,
    per_file_symbol_cap: usize,
    import_cap: usize,
) {
    let Some(lang) = language_for(path) else {
        outline.files_skipped += 1;
        note_unsupported(outline, path);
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
    let max_symbols = symbol_cap
        .saturating_sub(outline.symbols.len())
        .min(per_file_symbol_cap);
    let max_imports = import_cap.saturating_sub(import_count(outline));
    let mut ctx = Walk {
        source: text.as_bytes(),
        path,
        lang,
        imports: Vec::new(),
        symbols: Vec::new(),
        max_symbols,
        max_imports,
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

fn import_count(outline: &Outline) -> usize {
    outline.imports.iter().map(|file| file.imports.len()).sum()
}

fn note_unsupported(outline: &mut Outline, path: &str) {
    if outline.unsupported.len() >= MAX_UNSUPPORTED {
        outline.truncated = true;
        return;
    }
    let language = language_name(path);
    if outline
        .unsupported
        .iter()
        .any(|entry| entry.path == path && entry.language == language)
    {
        return;
    }
    outline.unsupported.push(UnsupportedFile {
        path: path.to_owned(),
        language,
    });
}

struct Walk<'a> {
    source: &'a [u8],
    path: &'a str,
    lang: Lang,
    imports: Vec<String>,
    symbols: Vec<Symbol>,
    max_symbols: usize,
    max_imports: usize,
    truncated: bool,
}

#[allow(clippy::too_many_lines)] // reason: one per-language dispatch; splitting hides the node table.
fn walk(node: Node<'_>, ctx: &mut Walk<'_>, parent: Option<&str>) {
    if ctx.truncated && ctx.symbols.len() >= ctx.max_symbols && ctx.imports.len() >= ctx.max_imports
    {
        return;
    }
    let kind = node.kind();
    let mut next_parent: Option<String> = parent.map(str::to_owned);
    let mut skip_children = false;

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
                skip_children = true;
            }
            "struct_item" => ctx.push_named(node, "struct", parent),
            "enum_item" => ctx.push_named(node, "enum", parent),
            "trait_item" => {
                let name = ctx
                    .field(node, "name")
                    .unwrap_or_else(|| "<anonymous>".to_owned());
                ctx.push(node, &name, "trait", parent);
                next_parent = Some(qualified(parent, &name));
            }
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
                let title = truncate_signature(&format!("impl {target}"));
                ctx.push(node, &title, "impl", parent);
                next_parent = Some(title);
            }
            "use_declaration" | "extern_crate_declaration" => ctx.push_import(node),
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
                skip_children = true;
            }
            "class_definition" => {
                let name = ctx
                    .field(node, "name")
                    .unwrap_or_else(|| "<anonymous>".to_owned());
                ctx.push(node, &name, "class", parent);
                next_parent = Some(qualified(parent, &name));
            }
            "import_statement" | "import_from_statement" => ctx.push_import(node),
            _ => {}
        },
        Lang::JavaScript | Lang::TypeScript | Lang::Tsx => match kind {
            "class_declaration" | "abstract_class_declaration" => {
                let name = ctx
                    .field(node, "name")
                    .unwrap_or_else(|| "<anonymous>".to_owned());
                ctx.push(node, &name, "class", parent);
                next_parent = Some(qualified(parent, &name));
            }
            "function_declaration" | "generator_function_declaration" => {
                let name = ctx
                    .field(node, "name")
                    .unwrap_or_else(|| "<anonymous>".to_owned());
                let symbol_kind = if parent.is_some() {
                    "method"
                } else {
                    "function"
                };
                ctx.push(node, &name, symbol_kind, parent);
                skip_children = true;
            }
            "method_definition" => {
                let name = ctx
                    .field(node, "name")
                    .unwrap_or_else(|| "<anonymous>".to_owned());
                ctx.push(node, &name, "method", parent);
                skip_children = true;
            }
            "variable_declarator" => {
                if let Some(value) = node.child_by_field_name("value")
                    && matches!(
                        value.kind(),
                        "arrow_function"
                            | "function_expression"
                            | "function"
                            | "generator_function"
                    )
                {
                    let name = ctx
                        .field(node, "name")
                        .unwrap_or_else(|| "<anonymous>".to_owned());
                    ctx.push(value, &name, "function", parent);
                    skip_children = true;
                }
            }
            "interface_declaration" => ctx.push_named(node, "interface", parent),
            "type_alias_declaration" => ctx.push_named(node, "type", parent),
            "enum_declaration" => ctx.push_named(node, "enum", parent),
            "import_statement" => ctx.push_import(node),
            "export_statement" if node.child_by_field_name("source").is_some() => {
                ctx.push_import(node);
            }
            _ => {}
        },
        Lang::Go => match kind {
            "function_declaration" => {
                let name = ctx
                    .field(node, "name")
                    .unwrap_or_else(|| "<anonymous>".to_owned());
                let base = parent.map(str::to_owned);
                ctx.push(node, &name, "function", base.as_deref());
                skip_children = true;
            }
            "method_declaration" => {
                let name = ctx
                    .field(node, "name")
                    .unwrap_or_else(|| "<anonymous>".to_owned());
                let receiver = go_receiver(ctx, node);
                ctx.push(node, &name, "method", receiver.as_deref());
                skip_children = true;
            }
            "type_spec" => {
                let name = ctx
                    .field(node, "name")
                    .unwrap_or_else(|| "<anonymous>".to_owned());
                let symbol_kind = match node.child_by_field_name("type").map(|node| node.kind()) {
                    Some("struct_type") => "struct",
                    Some("interface_type") => "interface",
                    _ => "type",
                };
                ctx.push(node, &name, symbol_kind, parent);
            }
            "const_spec" => ctx.push_named(node, "const", parent),
            "var_spec" => ctx.push_named(node, "var", parent),
            "import_declaration" => ctx.push_import(node),
            _ => {}
        },
        Lang::C | Lang::Cpp => match kind {
            "function_definition" => {
                let name = node
                    .child_by_field_name("declarator")
                    .and_then(|declarator| c_declarator_name(declarator, ctx.source))
                    .unwrap_or_else(|| "<anonymous>".to_owned());
                // A function inside a C++ class/struct is a method; one inside a namespace is
                // still a free function with the namespace as its parent.
                let symbol_kind = if ctx.lang == Lang::Cpp && inside_class(node) {
                    "method"
                } else {
                    "function"
                };
                ctx.push(node, &name, symbol_kind, parent);
                skip_children = true;
            }
            "struct_specifier" | "class_specifier" | "union_specifier" | "enum_specifier" => {
                if let Some(name) = ctx.field(node, "name") {
                    ctx.push(node, &name, aggregate_kind(kind), parent);
                    if ctx.lang == Lang::Cpp && kind != "enum_specifier" {
                        next_parent = Some(qualified(parent, &name));
                    }
                }
            }
            "field_declaration" => {
                if ctx.lang == Lang::Cpp
                    && inside_class(node)
                    && let Some(declarator) = node.child_by_field_name("declarator")
                    && is_function_declarator(declarator)
                {
                    let name = c_declarator_name(declarator, ctx.source)
                        .unwrap_or_else(|| "<anonymous>".to_owned());
                    ctx.push(node, &name, "method", parent);
                    skip_children = true;
                }
            }
            "namespace_definition" => {
                let name = ctx
                    .field(node, "name")
                    .unwrap_or_else(|| "<anonymous>".to_owned());
                ctx.push(node, &name, "namespace", parent);
                next_parent = Some(qualified(parent, &name));
            }
            "type_definition" => {
                let name = node
                    .child_by_field_name("declarator")
                    .and_then(|declarator| c_declarator_name(declarator, ctx.source))
                    .unwrap_or_else(|| "<anonymous>".to_owned());
                ctx.push(node, &name, "type", parent);
                skip_children = true;
            }
            "preproc_include" | "using_declaration" => ctx.push_import(node),
            _ => {}
        },
        Lang::Java => match kind {
            "class_declaration" | "record_declaration" => {
                let name = ctx
                    .field(node, "name")
                    .unwrap_or_else(|| "<anonymous>".to_owned());
                ctx.push(node, &name, "class", parent);
                next_parent = Some(qualified(parent, &name));
            }
            "interface_declaration" => {
                let name = ctx
                    .field(node, "name")
                    .unwrap_or_else(|| "<anonymous>".to_owned());
                ctx.push(node, &name, "interface", parent);
                next_parent = Some(qualified(parent, &name));
            }
            "enum_declaration" => {
                let name = ctx
                    .field(node, "name")
                    .unwrap_or_else(|| "<anonymous>".to_owned());
                ctx.push(node, &name, "enum", parent);
                next_parent = Some(qualified(parent, &name));
            }
            "method_declaration"
            | "constructor_declaration"
            | "compact_constructor_declaration" => {
                let name = ctx
                    .field(node, "name")
                    .unwrap_or_else(|| "<anonymous>".to_owned());
                let symbol_kind = if parent.is_some() {
                    "method"
                } else {
                    "function"
                };
                ctx.push(node, &name, symbol_kind, parent);
                skip_children = true;
            }
            "field_declaration" | "constant_declaration" => {
                ctx.push_declarators(node, "field", parent);
                skip_children = true;
            }
            "package_declaration" | "import_declaration" => ctx.push_import(node),
            _ => {}
        },
        Lang::CSharp => match kind {
            "namespace_declaration" | "file_scoped_namespace_declaration" => {
                let name = ctx
                    .field(node, "name")
                    .unwrap_or_else(|| "<anonymous>".to_owned());
                ctx.push(node, &name, "namespace", parent);
                next_parent = Some(qualified(parent, &name));
            }
            "class_declaration" | "record_declaration" => {
                let name = ctx
                    .field(node, "name")
                    .unwrap_or_else(|| "<anonymous>".to_owned());
                ctx.push(node, &name, "class", parent);
                next_parent = Some(qualified(parent, &name));
            }
            "struct_declaration" => {
                let name = ctx
                    .field(node, "name")
                    .unwrap_or_else(|| "<anonymous>".to_owned());
                ctx.push(node, &name, "struct", parent);
                next_parent = Some(qualified(parent, &name));
            }
            "interface_declaration" => {
                let name = ctx
                    .field(node, "name")
                    .unwrap_or_else(|| "<anonymous>".to_owned());
                ctx.push(node, &name, "interface", parent);
                next_parent = Some(qualified(parent, &name));
            }
            "enum_declaration" => {
                let name = ctx
                    .field(node, "name")
                    .unwrap_or_else(|| "<anonymous>".to_owned());
                ctx.push(node, &name, "enum", parent);
                next_parent = Some(qualified(parent, &name));
            }
            "method_declaration"
            | "constructor_declaration"
            | "destructor_declaration"
            | "operator_declaration"
            | "conversion_operator_declaration" => {
                let name = ctx
                    .field(node, "name")
                    .unwrap_or_else(|| "<anonymous>".to_owned());
                let symbol_kind = if parent.is_some() {
                    "method"
                } else {
                    "function"
                };
                ctx.push(node, &name, symbol_kind, parent);
                skip_children = true;
            }
            "local_function_statement" => {
                let name = ctx
                    .field(node, "name")
                    .unwrap_or_else(|| "<anonymous>".to_owned());
                ctx.push(node, &name, "function", parent);
                skip_children = true;
            }
            "property_declaration" => {
                let name = ctx
                    .field(node, "name")
                    .unwrap_or_else(|| "<anonymous>".to_owned());
                ctx.push(node, &name, "property", parent);
                skip_children = true;
            }
            "field_declaration" | "event_field_declaration" => {
                ctx.push_declarators(node, "field", parent);
                skip_children = true;
            }
            "delegate_declaration" => ctx.push_named(node, "delegate", parent),
            "event_declaration" => ctx.push_named(node, "event", parent),
            "using_directive" => ctx.push_import(node),
            _ => {}
        },
    }
    if skip_children {
        return;
    }
    let mut sibling_parent = next_parent;
    for index in 0..u32::try_from(node.named_child_count()).unwrap_or(u32::MAX) {
        let Some(child) = node.named_child(index) else {
            continue;
        };
        let child_kind = child.kind();
        walk(child, ctx, sibling_parent.as_deref());
        // A C# file-scoped namespace (`namespace X;`) owns every declaration that follows it in
        // the same scope, even though the grammar puts them beside it rather than inside it.
        if ctx.lang == Lang::CSharp
            && child_kind == "file_scoped_namespace_declaration"
            && let Some(name) = field_text(child, ctx.source, "name")
        {
            let base = sibling_parent.take();
            sibling_parent = Some(qualified(base.as_deref(), &name));
        }
    }
}

fn aggregate_kind(node_kind: &str) -> &'static str {
    match node_kind {
        "struct_specifier" => "struct",
        "class_specifier" => "class",
        "union_specifier" => "union",
        "enum_specifier" => "enum",
        _ => "type",
    }
}

fn qualified(parent: Option<&str>, name: &str) -> String {
    match parent {
        Some(prefix) => format!("{prefix}.{name}"),
        None => name.to_owned(),
    }
}

fn go_receiver(ctx: &Walk<'_>, node: Node<'_>) -> Option<String> {
    let receiver = node.child_by_field_name("receiver")?;
    let text = node_text(receiver, ctx.source)?;
    let inner = text.trim().trim_start_matches('(').trim_end_matches(')');
    let token = inner.split_whitespace().last()?;
    let name = token.trim_start_matches('*').trim_start_matches('&');
    (!name.is_empty()).then(|| name.to_owned())
}

/// Walk a C/C++ declarator chain down to its identifier.
fn c_declarator_name(node: Node<'_>, source: &[u8]) -> Option<String> {
    let mut current = node;
    for _ in 0..32 {
        match current.kind() {
            "identifier" | "field_identifier" | "type_identifier" | "destructor_name"
            | "operator_name" => {
                return node_text(current, source).map(collapse);
            }
            "qualified_identifier" => {
                let name = current
                    .child_by_field_name("name")
                    .and_then(|name| node_text(name, source))
                    .or_else(|| node_text(current, source))?;
                return Some(collapse(name));
            }
            _ => {
                let next = current.child_by_field_name("declarator").or_else(|| {
                    (current.named_child_count() == 1)
                        .then(|| current.named_child(0))
                        .flatten()
                })?;
                current = next;
            }
        }
    }
    None
}

/// Whether a C++ function is lexically inside a class/struct/union body (a method) rather
/// than a namespace or the file scope.
fn inside_class(node: Node<'_>) -> bool {
    let mut current = node.parent();
    let mut depth = 0;
    while let Some(ancestor) = current {
        if matches!(
            ancestor.kind(),
            "class_specifier" | "struct_specifier" | "union_specifier"
        ) {
            return true;
        }
        depth += 1;
        if depth > 64 {
            return false;
        }
        current = ancestor.parent();
    }
    false
}

fn is_function_declarator(node: Node<'_>) -> bool {
    let mut current = Some(node);
    let mut depth = 0;
    while let Some(node) = current {
        if node.kind() == "function_declarator" {
            return true;
        }
        depth += 1;
        if depth > 32 {
            return false;
        }
        current = node.child_by_field_name("declarator");
    }
    false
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

    /// Java/C# field and constant declarations name their variables inside a
    /// `variable_declarator` rather than a `name` field on the declaration itself; a single
    /// declaration can carry several declarators.
    fn push_declarators(&mut self, node: Node<'_>, kind: &str, parent: Option<&str>) {
        let names = declarator_names(node, self.source);
        if names.is_empty() {
            self.push_named(node, kind, parent);
            return;
        }
        for name in names {
            self.push(node, &name, kind, parent);
        }
    }

    fn push_import(&mut self, node: Node<'_>) {
        if self.imports.len() >= self.max_imports {
            self.truncated = true;
            return;
        }
        if let Ok(text) = node.utf8_text(self.source) {
            let collapsed = collapse(text);
            self.imports
                .push(truncate_line(&collapsed, MAX_IMPORT_BYTES));
        }
    }

    fn push(&mut self, node: Node<'_>, name: &str, kind: &str, parent: Option<&str>) {
        if self.symbols.len() >= self.max_symbols {
            self.truncated = true;
            return;
        }
        let signature = self
            .first_line(node)
            .map_or_else(String::new, |line| truncate_signature(&line));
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
}

fn declarator_names(node: Node<'_>, source: &[u8]) -> Vec<String> {
    let mut names = Vec::new();
    for index in 0..u32::try_from(node.named_child_count()).unwrap_or(u32::MAX) {
        let Some(child) = node.named_child(index) else {
            continue;
        };
        match child.kind() {
            "variable_declarator" => {
                if let Some(name) = field_text(child, source, "name") {
                    names.push(name);
                }
            }
            "variable_declaration" => {
                for inner in 0..u32::try_from(child.named_child_count()).unwrap_or(u32::MAX) {
                    let Some(declarator) = child.named_child(inner) else {
                        continue;
                    };
                    if declarator.kind() == "variable_declarator"
                        && let Some(name) = field_text(declarator, source, "name")
                    {
                        names.push(name);
                    }
                }
            }
            _ => {}
        }
    }
    names
}

fn is_function_node(lang: Lang, kind: &str) -> bool {
    match lang {
        Lang::Rust => kind == "function_item",
        Lang::Python => kind == "function_definition" || kind == "async_function_definition",
        Lang::JavaScript | Lang::TypeScript | Lang::Tsx => matches!(
            kind,
            "function_declaration"
                | "generator_function_declaration"
                | "method_definition"
                | "arrow_function"
                | "function_expression"
                | "function"
                | "generator_function"
        ),
        Lang::Go => kind == "function_declaration" || kind == "method_declaration",
        Lang::C | Lang::Cpp => kind == "function_definition",
        Lang::Java => matches!(
            kind,
            "method_declaration" | "constructor_declaration" | "compact_constructor_declaration"
        ),
        Lang::CSharp => matches!(
            kind,
            "method_declaration"
                | "constructor_declaration"
                | "destructor_declaration"
                | "local_function_statement"
        ),
    }
}

fn is_branch(lang: Lang, node: Node<'_>, source: &[u8]) -> bool {
    let kind = node.kind();
    let logical = matches!(
        (lang, kind),
        (
            Lang::Rust
                | Lang::JavaScript
                | Lang::TypeScript
                | Lang::Tsx
                | Lang::Go
                | Lang::C
                | Lang::Cpp
                | Lang::Java
                | Lang::CSharp,
            "binary_expression"
        )
    ) && operator_is_logical(node, source);
    if logical {
        return true;
    }
    match lang {
        Lang::Rust => matches!(
            kind,
            "if_expression"
                | "match_arm"
                | "while_expression"
                | "loop_expression"
                | "for_expression"
                | "try_expression"
        ),
        Lang::Python => {
            kind == "boolean_operator"
                || matches!(
                    kind,
                    "if_statement"
                        | "for_statement"
                        | "while_statement"
                        | "except_clause"
                        | "conditional_expression"
                        | "case_clause"
                )
        }
        Lang::JavaScript | Lang::TypeScript | Lang::Tsx => matches!(
            kind,
            "if_statement"
                | "for_statement"
                | "for_in_statement"
                | "while_statement"
                | "do_statement"
                | "switch_case"
                | "catch_clause"
                | "ternary_expression"
                | "conditional_expression"
        ),
        Lang::Go => matches!(
            kind,
            "if_statement"
                | "for_statement"
                | "expression_case"
                | "type_case"
                | "communication_case"
                | "select_statement"
        ),
        Lang::C | Lang::Cpp => matches!(
            kind,
            "if_statement"
                | "for_statement"
                | "while_statement"
                | "do_statement"
                | "case_statement"
                | "catch_clause"
                | "conditional_expression"
        ),
        Lang::Java => matches!(
            kind,
            "if_statement"
                | "for_statement"
                | "enhanced_for_statement"
                | "while_statement"
                | "do_statement"
                | "switch_expression"
                | "switch_label"
                | "catch_clause"
                | "ternary_expression"
        ),
        Lang::CSharp => matches!(
            kind,
            "if_statement"
                | "for_statement"
                | "while_statement"
                | "do_statement"
                | "switch_statement"
                | "switch_section"
                | "switch_expression"
                | "switch_expression_arm"
                | "catch_clause"
                | "conditional_expression"
        ),
    }
}

fn operator_is_logical(node: Node<'_>, source: &[u8]) -> bool {
    let operator = node
        .child_by_field_name("operator")
        .and_then(|operator| node_text(operator, source))
        .or_else(|| node_text(node, source).and_then(first_token));
    matches!(operator, Some("&&" | "||" | "and" | "or"))
}

fn first_token(text: &str) -> Option<&str> {
    text.split_whitespace()
        .find(|token| matches!(*token, "&&" | "||" | "and" | "or" | "&" | "|"))
}

fn branch_count(node: Node<'_>, lang: Lang, source: &[u8]) -> u32 {
    let mut count: u32 = 0;
    for index in 0..u32::try_from(node.named_child_count()).unwrap_or(u32::MAX) {
        let Some(child) = node.named_child(index) else {
            continue;
        };
        if is_function_node(lang, child.kind()) {
            continue;
        }
        if is_branch(lang, child, source) {
            count = count.saturating_add(1);
        }
        count = count.saturating_add(branch_count(child, lang, source));
    }
    count
}

fn function_name(lang: Lang, node: Node<'_>, source: &[u8]) -> String {
    if let Some(name) = field_text(node, source, "name") {
        return name;
    }
    if matches!(lang, Lang::C | Lang::Cpp)
        && let Some(declarator) = node.child_by_field_name("declarator")
        && let Some(name) = c_declarator_name(declarator, source)
    {
        return name;
    }
    if matches!(lang, Lang::JavaScript | Lang::TypeScript | Lang::Tsx)
        && matches!(
            node.kind(),
            "arrow_function" | "function_expression" | "function"
        )
        && let Some(parent) = node.parent()
        && parent.kind() == "variable_declarator"
        && let Some(name) = field_text(parent, source, "name")
    {
        return name;
    }
    "<anonymous>".to_owned()
}

#[allow(clippy::match_same_arms)]
fn function_kind(lang: Lang, node: Node<'_>) -> &'static str {
    let parent = node.parent().map(|parent| parent.kind());
    match (lang, node.kind()) {
        (Lang::JavaScript | Lang::TypeScript | Lang::Tsx, "method_definition")
        | (Lang::Go, "method_declaration") => "method",
        (Lang::Rust, "function_item") if matches!(parent, Some("impl_item" | "trait_item")) => {
            "method"
        }
        (Lang::Python, "function_definition" | "async_function_definition")
            if matches!(parent, Some("class_definition")) =>
        {
            "method"
        }
        (
            Lang::Java,
            "method_declaration" | "constructor_declaration" | "compact_constructor_declaration",
        )
        | (
            Lang::CSharp,
            "method_declaration"
            | "constructor_declaration"
            | "destructor_declaration"
            | "operator_declaration"
            | "conversion_operator_declaration",
        ) => "method",
        _ => "function",
    }
}

/// One AST statement block (a statement or a short window of consecutive statements) offered
/// to the duplication engine at sub-symbol granularity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatementBlock {
    /// 1-based first line of the block.
    pub start_line: u32,
    /// 1-based last line of the block.
    pub end_line: u32,
    /// Enclosing function, method or container name when known.
    pub enclosing_symbol: Option<String>,
}

/// Maximum number of consecutive statements in one block window.
pub const MAX_BLOCK_STATEMENTS: usize = 3;

/// Extract bounded AST statement blocks for block-level duplication.
///
/// Blocks come from three AST scopes: function/method bodies (sliding windows of up to
/// [`MAX_BLOCK_STATEMENTS`] consecutive statements, plus long single statements), class/container
/// bodies (windows of member declarations and long single declarations) and module/top-level
/// statements (excluding imports and declarations handled elsewhere). Comments, `pass` and
/// import statements are skipped. Returns `(blocks, truncated)`; `truncated` is true when the
/// per-file `limit` cut the list.
#[must_use]
pub fn statement_blocks(path: &str, text: &str, limit: usize) -> (Vec<StatementBlock>, bool) {
    if limit == 0 {
        return (Vec::new(), false);
    }
    let Some(lang) = language_for(path) else {
        return (Vec::new(), false);
    };
    let mut parser = Parser::new();
    if parser.set_language(&ts_language(lang)).is_err() {
        return (Vec::new(), false);
    }
    let Some(tree) = parser.parse(text, None) else {
        return (Vec::new(), false);
    };
    let source = text.as_bytes();
    let mut blocks = Vec::new();
    let mut truncated = false;
    let mut seen = std::collections::BTreeSet::new();
    collect_statement_blocks(
        tree.root_node(),
        lang,
        source,
        limit,
        &mut blocks,
        &mut truncated,
        &mut seen,
        true,
    );
    (blocks, truncated)
}

#[allow(clippy::too_many_arguments)] // reason: one traversal carries the parser state, cap and dedupe set.
fn collect_statement_blocks(
    node: Node<'_>,
    lang: Lang,
    source: &[u8],
    limit: usize,
    blocks: &mut Vec<StatementBlock>,
    truncated: &mut bool,
    seen: &mut std::collections::BTreeSet<(u32, u32)>,
    is_root: bool,
) {
    if blocks.len() >= limit {
        *truncated = true;
        return;
    }
    let kind = node.kind();
    if is_function_node(lang, kind) {
        let name = function_name(lang, node, source);
        let enclosing = (!name.is_empty() && name != "<anonymous>").then_some(name.as_str());
        let body = node
            .child_by_field_name("body")
            .or_else(|| node.child(node.child_count().saturating_sub(1)));
        if let Some(body) = body {
            emit_block_windows(lang, body, enclosing, limit, blocks, truncated, seen);
            for index in 0..u32::try_from(body.named_child_count()).unwrap_or(u32::MAX) {
                if blocks.len() >= limit {
                    *truncated = true;
                    break;
                }
                if let Some(child) = body.named_child(index) {
                    collect_statement_blocks(
                        child, lang, source, limit, blocks, truncated, seen, false,
                    );
                }
            }
        }
        return;
    }
    if is_container_node(lang, kind) {
        let name = field_text(node, source, "name")
            .or_else(|| Some(function_name(lang, node, source)))
            .filter(|name| !name.is_empty() && name != "<anonymous>");
        let body = container_body(node);
        if let Some(body) = body {
            emit_block_windows(lang, body, name.as_deref(), limit, blocks, truncated, seen);
        }
        for index in 0..u32::try_from(node.named_child_count()).unwrap_or(u32::MAX) {
            if blocks.len() >= limit {
                *truncated = true;
                break;
            }
            let Some(child) = node.named_child(index) else {
                continue;
            };
            if let Some(body) = body
                && child.id() == body.id()
            {
                for inner in 0..u32::try_from(body.named_child_count()).unwrap_or(u32::MAX) {
                    if blocks.len() >= limit {
                        *truncated = true;
                        break;
                    }
                    if let Some(grandchild) = body.named_child(inner) {
                        collect_statement_blocks(
                            grandchild, lang, source, limit, blocks, truncated, seen, false,
                        );
                    }
                }
                continue;
            }
            collect_statement_blocks(child, lang, source, limit, blocks, truncated, seen, false);
        }
        return;
    }
    if is_root || is_module_root(lang, kind) {
        emit_block_windows(lang, node, None, limit, blocks, truncated, seen);
    }
    for index in 0..u32::try_from(node.named_child_count()).unwrap_or(u32::MAX) {
        if blocks.len() >= limit {
            *truncated = true;
            break;
        }
        if let Some(child) = node.named_child(index) {
            collect_statement_blocks(child, lang, source, limit, blocks, truncated, seen, false);
        }
    }
}

fn is_module_root(lang: Lang, kind: &str) -> bool {
    match lang {
        Lang::Rust | Lang::Go => kind == "source_file",
        Lang::Python => kind == "module",
        Lang::JavaScript | Lang::TypeScript | Lang::Tsx | Lang::Java => kind == "program",
        Lang::C | Lang::Cpp => kind == "translation_unit",
        Lang::CSharp => kind == "compilation_unit",
    }
}

fn is_container_node(lang: Lang, kind: &str) -> bool {
    match lang {
        Lang::Rust => matches!(
            kind,
            "impl_item" | "struct_item" | "enum_item" | "trait_item" | "mod_item"
        ),
        Lang::Python => kind == "class_definition",
        Lang::JavaScript | Lang::TypeScript | Lang::Tsx => matches!(
            kind,
            "class_declaration"
                | "abstract_class_declaration"
                | "interface_declaration"
                | "enum_declaration"
        ),
        Lang::Go => matches!(kind, "struct_type" | "interface_type"),
        Lang::C | Lang::Cpp => matches!(
            kind,
            "struct_specifier"
                | "class_specifier"
                | "union_specifier"
                | "enum_specifier"
                | "namespace_definition"
        ),
        Lang::Java => matches!(
            kind,
            "class_declaration"
                | "interface_declaration"
                | "enum_declaration"
                | "record_declaration"
        ),
        Lang::CSharp => matches!(
            kind,
            "class_declaration"
                | "struct_declaration"
                | "interface_declaration"
                | "enum_declaration"
                | "namespace_declaration"
                | "file_scoped_namespace_declaration"
        ),
    }
}

fn container_body(node: Node<'_>) -> Option<Node<'_>> {
    if let Some(body) = node.child_by_field_name("body") {
        return Some(body);
    }
    // Class-like nodes whose body is a `_body`/`declaration_list` child.
    for index in 0..u32::try_from(node.named_child_count()).unwrap_or(u32::MAX) {
        let Some(child) = node.named_child(index) else {
            continue;
        };
        if matches!(
            child.kind(),
            "declaration_list"
                | "class_body"
                | "field_declaration_list"
                | "interface_body"
                | "enum_body"
                | "enum_body_declarations"
                | "struct_body"
        ) {
            return Some(child);
        }
    }
    None
}

fn block_statement(lang: Lang, node: Node<'_>) -> bool {
    if is_function_node(lang, node.kind()) || is_container_node(lang, node.kind()) {
        return false;
    }
    !matches!(
        node.kind(),
        "comment"
            | "line_comment"
            | "block_comment"
            | "decorated_definition"
            | "pass_statement"
            | "import_statement"
            | "import_from_statement"
            | "import_declaration"
            | "use_declaration"
            | "extern_crate_declaration"
            | "preproc_include"
            | "package_declaration"
            | "export_statement"
    )
}

fn emit_block_windows(
    lang: Lang,
    scope: Node<'_>,
    enclosing: Option<&str>,
    limit: usize,
    blocks: &mut Vec<StatementBlock>,
    truncated: &mut bool,
    seen: &mut std::collections::BTreeSet<(u32, u32)>,
) {
    // A block window may only span statements that are adjacent siblings in the tree. Functions,
    // containers and imports break a run; otherwise a window from the first to the last
    // statement would swallow whole definitions in between (the module docstring-to-last-
    // declaration span case). Comments and `pass` stay inside a run without joining it.
    let mut runs: Vec<Vec<Node<'_>>> = Vec::new();
    let mut current: Vec<Node<'_>> = Vec::new();
    for index in 0..u32::try_from(scope.named_child_count()).unwrap_or(u32::MAX) {
        let Some(child) = scope.named_child(index) else {
            continue;
        };
        if block_statement(lang, child) {
            current.push(child);
            continue;
        }
        let transparent = matches!(
            child.kind(),
            "comment" | "line_comment" | "block_comment" | "pass_statement"
        );
        if !transparent && !current.is_empty() {
            runs.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        runs.push(current);
    }
    if runs.iter().all(Vec::is_empty) {
        return;
    }
    let span = |node: Node<'_>| -> (u32, u32) {
        (
            u32::try_from(node.start_position().row + 1).unwrap_or(u32::MAX),
            u32::try_from(node.end_position().row + 1).unwrap_or(u32::MAX),
        )
    };
    let mut push = |start: u32, end: u32| {
        if blocks.len() >= limit {
            *truncated = true;
            return;
        }
        if end < start || !seen.insert((start, end)) {
            return;
        }
        blocks.push(StatementBlock {
            start_line: start,
            end_line: end,
            enclosing_symbol: enclosing.map(str::to_owned),
        });
    };
    for statements in &runs {
        // Long single statements (mapping declarations, loops, with-bodies) are blocks on
        // their own.
        for statement in statements {
            let (start, end) = span(*statement);
            if end.saturating_sub(start).saturating_add(1) >= 3 {
                push(start, end);
            }
        }
        // Windows of up to MAX_BLOCK_STATEMENTS consecutive statements cover small blocks
        // (setup sequences, field runs, short top-level blocks).
        if statements.len() > 1 {
            for window in statements.windows(MAX_BLOCK_STATEMENTS) {
                let start = span(window[0]).0;
                let end = span(*window.last().expect("non-empty window")).1;
                push(start, end);
            }
        }
    }
}

/// Per-function complexity metrics for one file, bounded at `limit` functions.
///
/// The same tree-sitter parse rules as [`parse_file`] are used: a function's metric is its
/// line span and cyclomatic complexity (1 + branch points in its body, nested functions
/// excluded).
#[must_use]
pub fn function_metrics(path: &str, text: &str, limit: usize) -> Vec<FunctionMetric> {
    if limit == 0 {
        return Vec::new();
    }
    let Some(lang) = language_for(path) else {
        return Vec::new();
    };
    let mut parser = Parser::new();
    if parser.set_language(&ts_language(lang)).is_err() {
        return Vec::new();
    }
    let Some(tree) = parser.parse(text, None) else {
        return Vec::new();
    };
    let source = text.as_bytes();
    let mut metrics = Vec::new();
    collect_metrics(tree.root_node(), lang, source, path, limit, &mut metrics);
    metrics
}

fn collect_metrics(
    node: Node<'_>,
    lang: Lang,
    source: &[u8],
    path: &str,
    limit: usize,
    metrics: &mut Vec<FunctionMetric>,
) {
    if metrics.len() >= limit {
        return;
    }
    if is_function_node(lang, node.kind()) {
        let start_line = u32::try_from(node.start_position().row + 1).unwrap_or(u32::MAX);
        let end_line = u32::try_from(node.end_position().row + 1).unwrap_or(u32::MAX);
        metrics.push(FunctionMetric {
            path: path.to_owned(),
            name: function_name(lang, node, source),
            kind: function_kind(lang, node).to_owned(),
            start_line,
            end_line,
            lines: end_line.saturating_sub(start_line).saturating_add(1),
            complexity: 1u32.saturating_add(branch_count(node, lang, source)),
        });
        return;
    }
    for index in 0..u32::try_from(node.named_child_count()).unwrap_or(u32::MAX) {
        if metrics.len() >= limit {
            return;
        }
        if let Some(child) = node.named_child(index) {
            collect_metrics(child, lang, source, path, limit, metrics);
        }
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

fn truncate_signature(line: &str) -> String {
    truncate_line(line, MAX_SIGNATURE_BYTES)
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

/// The most lines a Python definition header (multi-line signature) is scanned for.
const MAX_SIGNATURE_HEADER_LINES: usize = 200;

/// The Python definition header of the symbol starting at `start_line`, through the
/// terminating `:` at bracket depth zero, and its inclusive 1-based end line.
///
/// Comments after `#`, quotes and nested brackets are respected so a colon in an annotation,
/// default value or slice does not end the header early.
#[must_use]
pub fn python_signature_header(lines: &[&str], start_line: u32) -> Option<(String, u32)> {
    let start = usize::try_from(start_line).ok()?.checked_sub(1)?;
    let mut header = String::new();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (offset, line) in lines
        .iter()
        .skip(start)
        .enumerate()
        .take(MAX_SIGNATURE_HEADER_LINES)
    {
        let mut ended = false;
        for ch in line.chars() {
            if let Some(active) = quote {
                header.push(ch);
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == active {
                    quote = None;
                }
                continue;
            }
            if ch == '#' {
                break;
            }
            if ch == '\'' || ch == '"' {
                quote = Some(ch);
                header.push(ch);
                continue;
            }
            if depth == 0 && ch == ':' {
                header.push(ch);
                ended = true;
                break;
            }
            match ch {
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => depth -= 1,
                _ => {}
            }
            header.push(ch);
        }
        if ended {
            let end_line = start_line.saturating_add(u32::try_from(offset).unwrap_or(u32::MAX));
            return Some((header, end_line));
        }
        header.push('\n');
    }
    None
}

/// The inclusive 1-based end line of the Python definition header starting at `start_line`.
#[must_use]
pub fn python_signature_end_line(lines: &[&str], start_line: u32) -> Option<u32> {
    python_signature_header(lines, start_line).map(|(_, end_line)| end_line)
}

/// Parsed parameter and return tokens of a Python function or class signature line.
///
/// Compared by the snippet file-mode symbol diff so signature changes past the 200-byte
/// `Symbol.signature` truncation are still detected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureTokens {
    /// Definition name.
    pub name: String,
    /// Normalized parameter (or class base) tokens, in source order.
    pub parameters: Vec<String>,
    /// Normalized return annotation, when the signature line carries one.
    pub returns: Option<String>,
}

/// Extract parameter and return tokens from a Python `def` or `class` definition header
/// (single-line or multi-line); `None` when the header is not comparable.
#[must_use]
pub fn signature_tokens(first_line: &str) -> Option<SignatureTokens> {
    let cleaned = first_line
        .lines()
        .map(strip_python_comment)
        .collect::<Vec<_>>()
        .join("\n");
    let line = cleaned.trim();
    if let Some(rest) = line.strip_prefix("class ") {
        return class_signature_tokens(rest);
    }
    let rest = line
        .strip_prefix("async def ")
        .or_else(|| line.strip_prefix("def "))?;
    function_signature_tokens(rest)
}

/// Extract parameter and return tokens from the full Python `def` or `class` header starting
/// at `start_line`, including multi-line signatures.
#[must_use]
pub fn signature_tokens_from_lines(lines: &[&str], start_line: u32) -> Option<SignatureTokens> {
    let (header, _) = python_signature_header(lines, start_line)?;
    signature_tokens(&header)
}

fn class_signature_tokens(rest: &str) -> Option<SignatureTokens> {
    let Some(open) = rest.find('(') else {
        let name = valid_identifier(rest.trim_end_matches(':').trim())?;
        return Some(SignatureTokens {
            name,
            parameters: Vec::new(),
            returns: None,
        });
    };
    let close = find_matching_paren(rest, open)?;
    let after = rest[close + 1..].trim();
    if !after.starts_with(':') {
        return None;
    }
    let name = valid_identifier(rest[..open].trim())?;
    Some(SignatureTokens {
        name,
        parameters: split_signature_tokens(&rest[open + 1..close]),
        returns: None,
    })
}

fn function_signature_tokens(rest: &str) -> Option<SignatureTokens> {
    let open = rest.find('(')?;
    let close = find_matching_paren(rest, open)?;
    let name = valid_identifier(rest[..open].trim())?;
    let parameters = split_signature_tokens(&rest[open + 1..close]);
    let after = rest[close + 1..].trim();
    let returns = if let Some(annotation) = after.strip_prefix("->") {
        let token = annotation.trim().trim_end_matches(':').trim();
        if token.is_empty() {
            None
        } else {
            Some(normalize_signature_token(token))
        }
    } else {
        if !after.starts_with(':') {
            return None;
        }
        None
    };
    Some(SignatureTokens {
        name,
        parameters,
        returns,
    })
}

fn valid_identifier(name: &str) -> Option<String> {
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

fn strip_python_comment(line: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (index, ch) in line.char_indices() {
        if let Some(active) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == active {
                quote = None;
            }
        } else if ch == '\'' || ch == '"' {
            quote = Some(ch);
        } else if ch == '#' {
            return &line[..index];
        }
    }
    line
}

fn find_matching_paren(text: &str, open: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (index, ch) in text.char_indices() {
        if index < open {
            continue;
        }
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
            '(' => depth = depth.saturating_add(1),
            ')' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(index);
                }
            }
            _ => {}
        }
    }
    None
}

fn split_signature_tokens(inside: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut depth = 0u32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut start = 0usize;
    for (index, ch) in inside.char_indices() {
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
                push_signature_token(&inside[start..index], &mut tokens);
                start = index + ch.len_utf8();
            }
            _ => {}
        }
    }
    push_signature_token(&inside[start..], &mut tokens);
    tokens
}

fn push_signature_token(raw: &str, tokens: &mut Vec<String>) {
    let token = normalize_signature_token(raw);
    if !token.is_empty() {
        tokens.push(token);
    }
}

fn normalize_signature_token(raw: &str) -> String {
    let mut out = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for ch in raw.trim().chars() {
        if let Some(active) = quote {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == active {
                quote = None;
            }
            continue;
        }
        if ch == '\'' || ch == '"' {
            quote = Some(ch);
            out.push(ch);
        } else if !ch.is_whitespace() {
            out.push(ch);
        }
    }
    out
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
    fn javascript_and_typescript_outline_definitions_and_imports() {
        let js = "import x from './x';\nexport function greet(name) {\n  return name;\n}\nclass Box {\n  get() { return 1; }\n}\nconst arrow = (a) => a + 1;\n";
        let mut outline = Outline::default();
        parse_file("web/app.js", js, &mut outline);
        let names: Vec<(&str, &str)> = outline
            .symbols
            .iter()
            .map(|symbol| (symbol.name.as_str(), symbol.kind.as_str()))
            .collect();
        assert!(names.contains(&("greet", "function")), "{names:?}");
        assert!(names.contains(&("Box", "class")), "{names:?}");
        assert!(names.contains(&("get", "method")), "{names:?}");
        assert!(names.contains(&("arrow", "function")), "{names:?}");
        assert_eq!(outline.imports[0].imports.len(), 1);

        let ts = "import { A } from './a';\ninterface Shape {\n  area(): number;\n}\ntype Flag = boolean;\nenum Color { Red }\nexport class Circle implements Shape {\n  area(): number { return 1; }\n}\n";
        let mut outline = Outline::default();
        parse_file("web/app.ts", ts, &mut outline);
        let names: Vec<(&str, &str)> = outline
            .symbols
            .iter()
            .map(|symbol| (symbol.name.as_str(), symbol.kind.as_str()))
            .collect();
        assert!(names.contains(&("Shape", "interface")), "{names:?}");
        assert!(names.contains(&("Flag", "type")), "{names:?}");
        assert!(names.contains(&("Color", "enum")), "{names:?}");
        assert!(names.contains(&("Circle", "class")), "{names:?}");
        assert!(names.contains(&("area", "method")), "{names:?}");
    }

    #[test]
    fn go_outline_lists_functions_methods_types_and_imports() {
        let source = "package main\n\nimport (\n\t\"fmt\"\n)\n\ntype Server struct {\n\taddr string\n}\n\nfunc New() *Server {\n\treturn &Server{}\n}\n\nfunc (s *Server) Run() error {\n\tfmt.Println(s.addr)\n\treturn nil\n}\n";
        let mut outline = Outline::default();
        parse_file("cmd/main.go", source, &mut outline);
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
        assert!(names.contains(&("Server", "struct", None)), "{names:?}");
        assert!(names.contains(&("New", "function", None)), "{names:?}");
        assert!(
            names.contains(&("Run", "method", Some("Server"))),
            "{names:?}"
        );
        assert_eq!(outline.imports[0].imports.len(), 1);
        assert!(outline.imports[0].imports[0].contains("fmt"));
    }

    #[test]
    fn c_and_cpp_outline_functions_types_imports_and_methods() {
        let c = "#include <stdio.h>\n\nstruct Point {\n  int x;\n};\n\nint add(int a, int b) {\n  if (a > b) {\n    return a;\n  }\n  return a + b;\n}\n";
        let mut outline = Outline::default();
        parse_file("src/math.c", c, &mut outline);
        let names: Vec<(&str, &str)> = outline
            .symbols
            .iter()
            .map(|symbol| (symbol.name.as_str(), symbol.kind.as_str()))
            .collect();
        assert!(names.contains(&("Point", "struct")), "{names:?}");
        assert!(names.contains(&("add", "function")), "{names:?}");
        assert_eq!(outline.imports[0].imports.len(), 1);

        let cpp = "#include <vector>\nnamespace app {\nclass Greeter {\npublic:\n  int greet(int x) { return x; }\n};\nint helper(int x) {\n  return x + 1;\n}\n}\n";
        let mut outline = Outline::default();
        parse_file("src/greet.cpp", cpp, &mut outline);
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
        assert!(names.contains(&("app", "namespace", None)), "{names:?}");
        assert!(
            names.contains(&("Greeter", "class", Some("app"))),
            "{names:?}"
        );
        assert!(
            names
                .iter()
                .any(|(name, kind, _)| *name == "helper" && *kind == "function"),
            "{names:?}"
        );
        assert_eq!(outline.imports[0].imports.len(), 1);
    }

    #[test]
    fn java_outline_lists_classes_methods_fields_and_imports() {
        let source = "package com.example;\nimport java.util.List;\n\npublic class Greeter {\n    private final int count = 1;\n    public Greeter() {}\n    public String greet(String name) {\n        if (name == null || name.isEmpty()) {\n            return \"hi\";\n        }\n        return \"hi \" + name;\n    }\n}\n";
        let mut outline = Outline::default();
        parse_file("src/Greeter.java", source, &mut outline);
        assert_eq!(outline.files_parsed, 1);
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
        assert!(names.contains(&("Greeter", "class", None)), "{names:?}");
        assert!(
            names.contains(&("count", "field", Some("Greeter"))),
            "{names:?}"
        );
        assert!(
            names.contains(&("greet", "method", Some("Greeter"))),
            "{names:?}"
        );
        let imports = &outline.imports[0].imports;
        assert!(
            imports
                .iter()
                .any(|line| line.contains("package com.example;")),
            "{imports:?}"
        );
        assert!(
            imports
                .iter()
                .any(|line| line.contains("import java.util.List;")),
            "{imports:?}"
        );
        assert!(supports_path("Greeter.java"));
    }

    #[test]
    fn csharp_outline_lists_types_members_and_usings() {
        let source = "using System;\nusing System.Collections.Generic;\n\nnamespace Demo.App;\n\npublic interface IGreeter {\n    string Greet(string name);\n}\n\npublic enum Kind { A, B }\n\npublic class Greeter : IGreeter {\n    private int count = 1;\n    public string Name { get; set; }\n    public string Greet(string name) {\n        if (name == null || name.Length == 0) {\n            return \"hi\";\n        }\n        return name;\n    }\n}\n";
        let mut outline = Outline::default();
        parse_file("src/Greeter.cs", source, &mut outline);
        assert_eq!(outline.files_parsed, 1);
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
        assert!(
            names.contains(&("Demo.App", "namespace", None)),
            "{names:?}"
        );
        assert!(
            names.contains(&("IGreeter", "interface", Some("Demo.App"))),
            "{names:?}"
        );
        assert!(
            names.contains(&("Kind", "enum", Some("Demo.App"))),
            "{names:?}"
        );
        assert!(
            names.contains(&("Greeter", "class", Some("Demo.App"))),
            "{names:?}"
        );
        assert!(
            names.contains(&("count", "field", Some("Demo.App.Greeter"))),
            "{names:?}"
        );
        assert!(
            names.contains(&("Name", "property", Some("Demo.App.Greeter"))),
            "{names:?}"
        );
        assert!(
            names.contains(&("Greet", "method", Some("Demo.App.Greeter"))),
            "{names:?}"
        );
        let imports = &outline.imports[0].imports;
        assert!(
            imports.iter().any(|line| line.contains("using System;")),
            "{imports:?}"
        );
        assert!(supports_path("Greeter.cs"));
    }

    #[test]
    fn symbol_and_import_caps_are_aggregate_across_files() {
        use std::fmt::Write as _;
        let mut outline = Outline::default();
        let source = "pub fn a() {}\npub fn b() {}\n";
        // Per-file cap first, then the aggregate cap across files, then a file past it.
        let filler = (0..MAX_SYMBOLS_PER_FILE).fold(String::new(), |mut out, index| {
            let _ = writeln!(out, "pub fn f{index}() {{}}");
            out
        });
        parse_file("src/fill.rs", &filler, &mut outline);
        assert_eq!(outline.symbols.len(), MAX_SYMBOLS_PER_FILE);
        assert!(!outline.truncated);
        parse_file("src/fill2.rs", &filler, &mut outline);
        assert_eq!(outline.symbols.len(), MAX_SYMBOLS);
        assert!(!outline.truncated);
        parse_file("src/more.rs", source, &mut outline);
        assert_eq!(outline.symbols.len(), MAX_SYMBOLS);
        assert!(outline.truncated, "the aggregate cap must mark truncation");

        // Import cap across two files.
        let mut outline = Outline::default();
        let imports = "use a::b;\n".repeat(MAX_IMPORTS);
        parse_file("src/one.rs", &imports, &mut outline);
        parse_file("src/two.rs", "use c::d;\n", &mut outline);
        let total: usize = outline.imports.iter().map(|file| file.imports.len()).sum();
        assert_eq!(total, MAX_IMPORTS);
        assert!(outline.truncated);
    }

    #[test]
    fn unsupported_languages_name_themselves() {
        let mut outline = Outline::default();
        parse_file("README.md", "# hi\n", &mut outline);
        assert_eq!(outline.files_skipped, 1);
        assert_eq!(outline.symbols.len(), 0);
        assert_eq!(outline.unsupported.len(), 1);
        assert_eq!(outline.unsupported[0].language, "Markdown");
        parse_file("app.rb", "def x; end\n", &mut outline);
        assert_eq!(outline.unsupported[1].language, "Ruby");
        assert!(!supports_path("README.md"));
        assert!(supports_path("x.rs"));
        assert!(supports_path("x.py"));
        assert!(supports_path("x.ts"));
        assert!(supports_path("x.go"));
        assert!(supports_path("x.cpp"));
        // Malformed Python still parses as a best-effort tree; it never panics.
        parse_file("broken.py", "def (:\n class", &mut outline);
        assert_eq!(outline.files_parsed, 1);
    }

    #[test]
    fn complexity_counts_branches_and_is_bounded() {
        let source = "fn simple() -> i32 { 1 }\nfn branchy(x: i32) -> i32 {\n    if x > 0 && x < 10 {\n        x\n    } else {\n        for _ in 0..x {\n            let _ = x;\n        }\n        0\n    }\n}\n";
        let metrics = function_metrics("src/lib.rs", source, 10);
        assert_eq!(metrics.len(), 2);
        let branchy = metrics
            .iter()
            .find(|metric| metric.name == "branchy")
            .unwrap();
        assert!(branchy.complexity >= 4, "{branchy:?}");
        assert!(branchy.lines >= 8);
        let bounded = function_metrics("src/lib.rs", source, 1);
        assert_eq!(bounded.len(), 1);
        // Python/JS/Go/C all yield metrics through the same parser layer.
        for (path, text, name) in [
            (
                "a.py",
                "def f(x):\n    if x:\n        return 1\n    return 0\n",
                "f",
            ),
            (
                "a.ts",
                "function f(x) { if (x) { return 1; } return 0; }\n",
                "f",
            ),
            (
                "a.go",
                "package main\nfunc f(x int) int {\n if x > 0 { return 1 }\n return 0\n}\n",
                "f",
            ),
            (
                "a.c",
                "int f(int x) {\n if (x > 0) { return 1; }\n return 0;\n}\n",
                "f",
            ),
            (
                "App.java",
                "class App {\n int f(int x) {\n  if (x > 0) { return 1; }\n  return 0;\n }\n}\n",
                "f",
            ),
            (
                "App.cs",
                "class App {\n int F(int x) {\n  if (x > 0) { return 1; }\n  return 0;\n }\n}\n",
                "F",
            ),
        ] {
            let metrics = function_metrics(path, text, 10);
            assert!(
                metrics
                    .iter()
                    .any(|metric| metric.name == name && metric.complexity >= 2),
                "{path}: {metrics:?}"
            );
        }
    }

    #[test]
    fn statement_block_windows_never_span_skipped_definitions() {
        // Docstring, one assignment, a class, a function, another assignment: a window over
        // the two assignments must not run from line 1 to the last line through the class and
        // function definitions.
        let source = "\"\"\"doc\nline two\nline three\n\"\"\"\n\nX = 1\n\n\nclass Big:\n    def method(self):\n        return 1\n\n\ndef helper():\n    return 2\n\n\nY = 2\n";
        let (blocks, truncated) = statement_blocks("app.py", source, 100);
        assert!(!truncated);
        assert!(!blocks.is_empty(), "{blocks:?}");
        for block in &blocks {
            let spans_definition = block.start_line <= 9 && block.end_line >= 15;
            assert!(!spans_definition, "window swallows definitions: {block:?}");
        }
        // A decorated definition is a barrier, not a statement block.
        let decorated =
            "@decorator\ndef target():\n    a = 1\n    b = 2\n    c = 3\n    return a + b + c\n";
        let (blocks, _) = statement_blocks("app.py", decorated, 100);
        assert!(
            blocks.iter().all(|block| block.start_line >= 2),
            "decorator leaked into a block: {blocks:?}"
        );
    }

    #[test]
    fn supported_extension_helpers_report_unsupported_languages() {
        assert!(supported_extensions().contains(&"rs"));
        assert!(supported_extensions().contains(&"tsx"));
        assert!(supported_extensions().contains(&"svelte"));
        assert!(supported_extensions().contains(&"sql"));
        assert!(is_supported_extension(".py"));
        assert!(is_supported_extension("JAVA"));
        assert!(is_supported_extension("SVELTE"));
        assert!(is_supported_extension("sql"));
        assert!(supported_extensions().contains(&"svelte"));
        assert_eq!(language_name("src/App.svelte"), "Svelte");
        assert!(!is_supported_extension("html"));
        assert!(!is_supported_extension("rb"));
        assert_eq!(file_extension("src/lib.rs").as_deref(), Some("rs"));
        assert_eq!(file_extension("src\\App.TSX").as_deref(), Some("tsx"));
        assert_eq!(file_extension("index.html").as_deref(), Some("html"));
        assert_eq!(file_extension("Makefile"), None);
        assert_eq!(file_extension("dir/.hidden"), Some("hidden".to_owned()));
    }
}
