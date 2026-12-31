//! Deterministic multi-language code-graph extraction over a selected set of workspace files.
//!
//! Facts are extracted with tree-sitter (through [`crate::symbols`]) for definitions and imports,
//! plus bounded, deterministic regex rules for API routes, SQL tables, manifest dependencies,
//! call references, inheritance and Gherkin scenarios. Every edge carries a confidence; nothing
//! here executes code or touches the network.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;

use crate::symbols::{self, Outline};
use crate::workspace::Tree;

use super::imports::{ImportOutcome, ImportResolutionIssue, Resolver};
use super::{
    Confidence, EdgeKind, GRAPH_SCHEMA, Graph, GraphEdge, GraphNode, MAX_CALL_CANDIDATES,
    MAX_CALLS_PER_SYMBOL, MAX_GRAPH_EDGES, NodeKind, normalize_id, seal, traceability, truncate,
    verify_tags,
};

/// The most import-resolution issues one graph keeps before marking it truncated.
const MAX_IMPORT_ISSUES: usize = 2_000;

/// A manifest file that establishes a component/module root directory.
const MANIFEST_FILES: &[&str] = &[
    "Cargo.toml",
    "pyproject.toml",
    "package.json",
    "go.mod",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "CMakeLists.txt",
];

static RUST_ROUTE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"\.route\(\s*"([^"]+)"\s*,\s*(get|post|put|delete|patch|head|options)\(\s*([A-Za-z_][A-Za-z0-9_:]*)"#,
    )
    .expect("rust route regex")
});
static RUST_ACTIX_ATTR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"#\[(get|post|put|delete|patch)\(\s*"([^"]+)"\s*\)\]"#).expect("rust attr regex")
});
static RUST_FN_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)").expect("fn regex"));
static PY_ROUTE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"@[A-Za-z_][A-Za-z0-9_]*\.(get|post|put|delete|patch|route)\(\s*["']([^"']+)["']"#)
        .expect("python route regex")
});
static PY_DEF: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)").expect("def"));
static JS_ROUTE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"\b(?:app|router|server|fastify)\.(get|post|put|delete|patch)\(\s*['"]([^'"]+)['"]\s*,\s*(?:async\s+)?([A-Za-z_$][A-Za-z0-9_$]*)"#,
    )
    .expect("js route regex")
});
static GO_ROUTE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"\.(GET|POST|PUT|DELETE|PATCH|Any|HandleFunc|Handle)\(\s*"([^"]+)"\s*,\s*(?:[A-Za-z_][A-Za-z0-9_]*\.)?([A-Za-z_][A-Za-z0-9_]*)"#,
    )
    .expect("go route regex")
});
static JAVA_ROUTE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"@(Get|Post|Put|Delete|Patch|Request)Mapping\(\s*(?:value\s*=\s*|path\s*=\s*)?"([^"]+)""#,
    )
    .expect("java route regex")
});
static JAVA_METHOD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:public|protected|private)?\s*(?:static\s+)?[\w<>\[\],\s.]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
        .expect("java method regex")
});
static CSHARP_ROUTE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\[Http(Get|Post|Put|Delete|Patch)\(\s*"([^"]+)"\s*\)\]"#)
        .expect("csharp route regex")
});
static CSHARP_METHOD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:public|internal|protected|private)?\s*(?:static\s+|async\s+)*[\w<>\[\],.?]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
        .expect("csharp method regex")
});
static CREATE_TABLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)create\s+table\s+(?:if\s+not\s+exists\s+)?([A-Za-z_][A-Za-z0-9_.]*)")
        .expect("sql table regex")
});
static CALL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"([A-Za-z_][A-Za-z0-9_]*)\s*\(").expect("call regex"));
static RUST_IMPL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"impl\s+(?:<[^>]*>\s+)?([A-Za-z_][A-Za-z0-9_:]*)\s+for\s+([A-Za-z_][A-Za-z0-9_:]*)")
        .expect("impl regex")
});
static CLASS_EXTENDS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"class\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(([^)]*)\)|extends\s+([A-Za-z_][A-Za-z0-9_]*)|\s*:\s*([A-Za-z_][A-Za-z0-9_,\s]*))")
        .expect("class extends regex")
});

/// The most tests one scenario links to by their tags.
const MAX_TAGGED_TESTS: usize = 100;

const KEYWORDS: &[&str] = &[
    "if",
    "else",
    "for",
    "while",
    "loop",
    "match",
    "switch",
    "return",
    "fn",
    "function",
    "def",
    "class",
    "struct",
    "enum",
    "impl",
    "trait",
    "interface",
    "new",
    "sizeof",
    "assert",
    "assert_eq",
    "assert_ne",
    "println",
    "print",
    "format",
    "super",
    "self",
    "Self",
    "crate",
    "import",
    "from",
    "let",
    "const",
    "static",
    "pub",
    "use",
    "mod",
    "async",
    "await",
    "move",
    "except",
    "catch",
    "with",
    "yield",
    "raise",
    "throw",
    "typeof",
    "instanceof",
    "in",
    "of",
    "void",
    "int",
    "long",
    "char",
    "bool",
    "float",
    "double",
    "var",
    "val",
    "require",
    "main",
    "ok",
    "err",
    "serde",
    "Option",
    "Some",
    "None",
    "Result",
    "Ok",
    "Err",
    "vec",
    "String",
];

/// One SQL column parsed from a `CREATE TABLE` body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlColumn {
    pub name: String,
    pub type_hint: String,
}

/// One SQL table parsed from a migration file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlTable {
    pub name: String,
    pub columns: Vec<SqlColumn>,
    pub path: String,
    pub line: u32,
}

struct Parsed<'a> {
    path: &'a str,
    text: &'a str,
    outline: Outline,
}

struct SymbolSpan {
    node_id: String,
    path: String,
    name: String,
    start_line: u32,
    end_line: u32,
}

type EdgeRow = (
    String,
    String,
    EdgeKind,
    Confidence,
    Option<String>,
    Option<u32>,
);
type RouteRow = (String, String, String, &'static str, String, u32);

struct Builder {
    nodes: BTreeMap<String, GraphNode>,
    edges: BTreeSet<EdgeRow>,
    truncated: bool,
}

impl Builder {
    fn new() -> Self {
        Self {
            nodes: BTreeMap::new(),
            edges: BTreeSet::new(),
            truncated: false,
        }
    }

    fn insert_node(&mut self, node: GraphNode) {
        self.nodes.entry(node.id.clone()).or_insert(node);
    }

    fn edge(
        &mut self,
        from: &str,
        to: &str,
        kind: EdgeKind,
        confidence: Confidence,
        path: Option<&str>,
        line: Option<u32>,
    ) {
        if from == to || self.edges.len() >= MAX_GRAPH_EDGES {
            if self.edges.len() >= MAX_GRAPH_EDGES {
                self.truncated = true;
            }
            return;
        }
        self.edges.insert((
            from.to_owned(),
            to.to_owned(),
            kind,
            confidence,
            path.map(str::to_owned),
            line,
        ));
    }

    fn has_node(&self, id: &str) -> bool {
        self.nodes.contains_key(id)
    }

    fn unique_symbol_id(&mut self, base: String) -> String {
        if !self.has_node(&base) {
            return base;
        }
        for suffix in 2..=1_000u32 {
            let candidate = format!("{base}#{suffix}");
            if !self.has_node(&candidate) {
                return candidate;
            }
        }
        format!("{base}#extra")
    }
}

/// Build the code graph from `tree` with the already selected files (`selected`).
#[allow(clippy::too_many_lines)] // reason: one extraction pass over every node/edge family.
pub(crate) fn build(_tree: &Tree, selected: &BTreeMap<&str, &str>) -> Graph {
    let mut builder = Builder::new();
    let manifests = collect_manifests(selected);
    let mut parsed: Vec<Parsed<'_>> = Vec::new();
    let mut files_parsed: u64 = 0;
    let mut files_skipped: u64 = 0;
    let mut unsupported = Vec::new();

    for (path, text) in selected {
        let module = module_root(path, &manifests);
        let language = symbols::language_name(path);
        let module_id = format!("module:{}", if module.is_empty() { "." } else { &module });
        builder.insert_node(GraphNode {
            id: module_id.clone(),
            kind: NodeKind::Module,
            name: if module.is_empty() {
                "(root)".to_owned()
            } else {
                module.clone()
            },
            qualified: None,
            path: Some(if module.is_empty() {
                String::new()
            } else {
                module.clone()
            }),
            language: None,
            start_line: None,
            end_line: None,
            signature: None,
            attrs: BTreeMap::new(),
        });
        let file_id = format!("file:{path}");
        builder.insert_node(GraphNode {
            id: file_id.clone(),
            kind: NodeKind::File,
            name: path.rsplit('/').next().unwrap_or(path).to_owned(),
            qualified: None,
            path: Some((*path).to_owned()),
            language: Some(language.clone()),
            start_line: None,
            end_line: None,
            signature: None,
            attrs: BTreeMap::new(),
        });
        builder.edge(
            &module_id,
            &file_id,
            EdgeKind::Contains,
            Confidence::Resolved,
            Some(path),
            None,
        );

        let extension = path
            .rsplit_once('.')
            .map_or("", |(_, ext)| ext)
            .to_ascii_lowercase();
        if extension == "feature" {
            files_parsed += 1;
            continue;
        }
        if extension == "sql" {
            files_parsed += 1;
            for table in parse_sql_tables(path, text) {
                let id = format!("table:{}", table.name);
                let mut attrs = BTreeMap::new();
                attrs.insert("columns".to_owned(), table.columns.len().to_string());
                builder.insert_node(GraphNode {
                    id,
                    kind: NodeKind::DataEntity,
                    name: table.name.clone(),
                    qualified: None,
                    path: Some(path.to_string()),
                    language: Some("SQL".to_owned()),
                    start_line: Some(table.line),
                    end_line: None,
                    signature: None,
                    attrs,
                });
            }
            continue;
        }
        if symbols::supports_path(path) {
            let mut outline = Outline::default();
            symbols::parse_file(path, text, &mut outline);
            if outline.files_parsed == 0 {
                files_skipped += 1;
            } else {
                files_parsed += 1;
            }
            for missing in &outline.unsupported {
                if unsupported.len() < symbols::MAX_UNSUPPORTED {
                    unsupported.push(missing.clone());
                }
            }
            parsed.push(Parsed {
                path,
                text,
                outline,
            });
        } else {
            files_skipped += 1;
            if unsupported.len() < symbols::MAX_UNSUPPORTED {
                unsupported.push(symbols::UnsupportedFile {
                    path: (*path).to_owned(),
                    language,
                });
            }
        }
    }

    let mut spans: Vec<SymbolSpan> = Vec::new();
    let mut routes: Vec<RouteRow> = Vec::new();

    for file in &parsed {
        let file_id = format!("file:{}", file.path);
        for symbol in &file.outline.symbols {
            let qualified = symbol.parent.as_ref().map_or_else(
                || symbol.name.clone(),
                |parent| format!("{parent}.{}", symbol.name),
            );
            let is_test = is_test_symbol(file.path, &symbol.name);
            let kind = if is_test {
                NodeKind::Test
            } else {
                NodeKind::Symbol
            };
            let prefix = if is_test { "test" } else { "symbol" };
            let base = format!("{prefix}:{}#{qualified}:{}", file.path, symbol.kind);
            let id = builder.unique_symbol_id(base);
            let mut attrs = BTreeMap::new();
            attrs.insert("symbol_kind".to_owned(), symbol.kind.clone());
            if let Some(parent) = &symbol.parent {
                attrs.insert("parent".to_owned(), truncate(parent, 200));
            }
            builder.insert_node(GraphNode {
                id: id.clone(),
                kind,
                name: symbol.name.clone(),
                qualified: Some(qualified.clone()),
                path: Some(file.path.to_owned()),
                language: Some(symbols::language_name(file.path)),
                start_line: Some(symbol.start_line),
                end_line: Some(symbol.end_line),
                signature: Some(truncate(&symbol.signature, 200)),
                attrs,
            });
            builder.edge(
                &file_id,
                &id,
                EdgeKind::Contains,
                Confidence::Resolved,
                Some(file.path),
                Some(symbol.start_line),
            );
            spans.push(SymbolSpan {
                node_id: id,
                path: file.path.to_owned(),
                name: symbol.name.clone(),
                start_line: symbol.start_line,
                end_line: symbol.end_line,
            });
        }
        for hit in extract_routes(file.path, file.text) {
            let id = format!("route:{}:{}", hit.method, hit.route);
            let mut attrs = BTreeMap::new();
            attrs.insert("method".to_owned(), hit.method.clone());
            attrs.insert("route".to_owned(), hit.route.clone());
            attrs.insert("framework".to_owned(), hit.framework.to_owned());
            if let Some(handler) = &hit.handler {
                attrs.insert("handler".to_owned(), handler.clone());
            }
            builder.insert_node(GraphNode {
                id: id.clone(),
                kind: NodeKind::Route,
                name: format!("{} {}", hit.method, hit.route),
                qualified: None,
                path: Some(file.path.to_owned()),
                language: Some(symbols::language_name(file.path)),
                start_line: Some(hit.line),
                end_line: None,
                signature: hit.handler.clone(),
                attrs,
            });
            if let Some(handler) = hit.handler {
                routes.push((
                    id,
                    handler,
                    file.path.to_owned(),
                    hit.framework,
                    hit.route,
                    hit.line,
                ));
            }
        }
    }

    // Route → handler edges (same file preferred, else unique name).
    let name_index = build_name_index(&builder);
    for (route_id, handler, path, _framework, _route, line) in routes {
        let simple = handler.rsplit("::").next().unwrap_or(&handler);
        if let Some(target) = pick_target(&name_index, simple, Some(&path)) {
            builder.edge(
                &route_id,
                &target,
                EdgeKind::RouteHandler,
                Confidence::Syntactic,
                Some(&path),
                Some(line),
            );
        }
    }

    // Manifest dependencies.
    for (path, text) in selected {
        let base = path.rsplit('/').next().unwrap_or(path);
        let deps = match base {
            "Cargo.toml" => parse_cargo_dependencies(text),
            "package.json" => parse_package_json_dependencies(text),
            "go.mod" => parse_go_mod_dependencies(text),
            "pyproject.toml" => parse_pyproject_dependencies(text),
            "pom.xml" => parse_pom_dependencies(text),
            other if other.ends_with(".csproj") => parse_csproj_dependencies(text),
            _ => Vec::new(),
        };
        let file_id = format!("file:{path}");
        for (ecosystem, name) in deps {
            let id = format!("dependency:{ecosystem}:{name}");
            let mut attrs = BTreeMap::new();
            attrs.insert("ecosystem".to_owned(), ecosystem.to_owned());
            builder.insert_node(GraphNode {
                id: id.clone(),
                kind: NodeKind::Dependency,
                name: name.clone(),
                qualified: None,
                path: Some((*path).to_owned()),
                language: None,
                start_line: None,
                end_line: None,
                signature: None,
                attrs,
            });
            builder.edge(
                &file_id,
                &id,
                EdgeKind::Uses,
                Confidence::Syntactic,
                Some(path),
                None,
            );
        }
    }

    // File → file import edges with explicit resolution issues for anything not resolved.
    let resolver = Resolver::new(selected);
    let mut import_issues: Vec<ImportResolutionIssue> = resolver.structural_issues();
    let mut seen_imports: BTreeSet<(String, String)> = BTreeSet::new();
    for file in &parsed {
        let from = format!("file:{}", file.path);
        let mut outcomes: Vec<ImportOutcome> = Vec::new();
        for entry in &file.outline.imports {
            if entry.path != file.path {
                continue;
            }
            for raw in &entry.imports {
                outcomes.extend(resolver.resolve(file.path, raw));
            }
        }
        outcomes.extend(resolver.dynamic_imports(file.path, file.text));
        outcomes.extend(resolver.fq_references(file.path, file.text));
        for outcome in outcomes {
            match outcome {
                ImportOutcome::File { target, line } => {
                    if target == file.path {
                        continue;
                    }
                    if seen_imports.insert((file.path.to_owned(), target.clone())) {
                        builder.edge(
                            &from,
                            &format!("file:{target}"),
                            EdgeKind::Imports,
                            Confidence::Syntactic,
                            Some(file.path),
                            line,
                        );
                    }
                }
                ImportOutcome::Issue(issue) => {
                    if import_issues.len() < MAX_IMPORT_ISSUES {
                        import_issues.push(issue);
                    } else {
                        builder.truncated = true;
                    }
                }
            }
        }
    }
    import_issues.sort();
    import_issues.dedup();
    if import_issues.len() > MAX_IMPORT_ISSUES {
        import_issues.truncate(MAX_IMPORT_ISSUES);
        builder.truncated = true;
    }

    // Call edges from symbol bodies.
    let lines_by_path: BTreeMap<&str, Vec<&str>> = parsed
        .iter()
        .map(|file| (file.path, file.text.lines().collect()))
        .collect();
    for span in &spans {
        let Some(lines) = lines_by_path.get(span.path.as_str()) else {
            continue;
        };
        let mut added = 0usize;
        let start = usize::try_from(span.start_line)
            .unwrap_or(1)
            .saturating_sub(1);
        let end = usize::try_from(span.end_line).unwrap_or(1).min(lines.len());
        'outer: for (offset, line) in lines[start..end].iter().enumerate() {
            let line_index = start + offset;
            for capture in CALL_RE.captures_iter(line) {
                let Some(ident) = capture.get(1) else {
                    continue;
                };
                let name = ident.as_str();
                if KEYWORDS.contains(&name) || name == span.name {
                    continue;
                }
                let Some(candidates) = name_index.get(name) else {
                    continue;
                };
                let same_file: Vec<&String> = candidates
                    .iter()
                    .filter(|id| id.contains(&format!("{}#", span.path)))
                    .collect();
                let targets: Vec<(&String, Confidence)> = if !same_file.is_empty() {
                    same_file
                        .into_iter()
                        .map(|id| (id, Confidence::Syntactic))
                        .collect()
                } else if candidates.len() == 1 {
                    vec![(&candidates[0], Confidence::Resolved)]
                } else if candidates.len() <= MAX_CALL_CANDIDATES {
                    candidates
                        .iter()
                        .map(|id| (id, Confidence::Candidate))
                        .collect()
                } else {
                    Vec::new()
                };
                for (target, confidence) in targets {
                    if target == &span.node_id {
                        continue;
                    }
                    let line_no = u32::try_from(line_index + 1).unwrap_or(u32::MAX);
                    builder.edge(
                        &span.node_id,
                        target,
                        EdgeKind::Calls,
                        confidence,
                        Some(&span.path),
                        Some(line_no),
                    );
                    added += 1;
                    if added >= MAX_CALLS_PER_SYMBOL {
                        break 'outer;
                    }
                }
            }
        }
    }

    // Inheritance / implementation edges from class and impl declarations.
    for file in &parsed {
        for capture in RUST_IMPL.captures_iter(file.text) {
            let (Some(trait_name), Some(type_name)) = (capture.get(1), capture.get(2)) else {
                continue;
            };
            let trait_simple = trait_name
                .as_str()
                .rsplit("::")
                .next()
                .unwrap_or(trait_name.as_str());
            let type_simple = type_name
                .as_str()
                .rsplit("::")
                .next()
                .unwrap_or(type_name.as_str());
            let Some(from) = pick_target(&name_index, type_simple, Some(file.path)) else {
                continue;
            };
            let Some(to) = pick_target(&name_index, trait_simple, None) else {
                continue;
            };
            let line = line_of_offset(file.text, capture.get(0).map_or(0, |m| m.start()));
            builder.edge(
                &from,
                &to,
                EdgeKind::Implements,
                Confidence::Syntactic,
                Some(file.path),
                Some(line),
            );
        }
        for capture in CLASS_EXTENDS.captures_iter(file.text) {
            let Some(class_name) = capture.get(1) else {
                continue;
            };
            let Some(from) = pick_target(&name_index, class_name.as_str(), Some(file.path)) else {
                continue;
            };
            let bases = capture
                .get(2)
                .or_else(|| capture.get(3))
                .or_else(|| capture.get(4))
                .map_or("", |m| m.as_str());
            for raw_base in bases.split(',') {
                let base = raw_base
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .split('.')
                    .next_back()
                    .unwrap_or("");
                if base.is_empty() {
                    continue;
                }
                let Some(to) = pick_target(&name_index, base, None) else {
                    continue;
                };
                let kind = if builder.nodes.get(&to).is_some_and(|node| {
                    node.attrs
                        .get("symbol_kind")
                        .is_some_and(|k| k == "interface" || k == "trait")
                }) {
                    EdgeKind::Implements
                } else {
                    EdgeKind::Extends
                };
                let line = line_of_offset(file.text, capture.get(0).map_or(0, |m| m.start()));
                builder.edge(
                    &from,
                    &to,
                    kind,
                    Confidence::Syntactic,
                    Some(file.path),
                    Some(line),
                );
            }
        }
    }

    // Gherkin scenario nodes and scenario → test verification edges, by the `@verify` tags the
    // tests carry and by the id in a test's name or path.
    let features = traceability::parse_features(selected);
    let wanted: BTreeSet<&str> = features
        .iter()
        .flat_map(|feature| &feature.scenarios)
        .flat_map(|scenario| verify_ids(&scenario.tags))
        .collect();
    let carriers = verify_tags::carriers(&wanted, selected, builder.nodes.values());
    let mut tagged_calls: Vec<GraphNode> = Vec::new();
    for feature in &features {
        for scenario in &feature.scenarios {
            let slug = scenario
                .verify
                .clone()
                .unwrap_or_else(|| super::normalize_id(&scenario.name));
            let id = format!("scenario:{}#{slug}:{}", scenario.path, scenario.line);
            let mut attrs = BTreeMap::new();
            attrs.insert("feature".to_owned(), truncate(&scenario.feature, 200));
            if let Some(verify) = &scenario.verify {
                attrs.insert("verify".to_owned(), verify.clone());
            }
            if !scenario.tags.is_empty() {
                attrs.insert("tags".to_owned(), scenario.tags.join(","));
            }
            attrs.insert("steps".to_owned(), scenario.steps.len().to_string());
            builder.insert_node(GraphNode {
                id: id.clone(),
                kind: NodeKind::Scenario,
                name: scenario.name.clone(),
                qualified: None,
                path: Some(scenario.path.clone()),
                language: Some("Gherkin".to_owned()),
                start_line: Some(scenario.line),
                end_line: None,
                signature: None,
                attrs,
            });
            let mut linked: BTreeSet<String> = BTreeSet::new();
            if let Some(verify) = &scenario.verify {
                let needle = normalize_id(verify);
                if !needle.is_empty() {
                    let targets: Vec<String> = builder
                        .nodes
                        .values()
                        .filter(|node| node.kind == NodeKind::Test)
                        .filter(|node| {
                            let haystack = normalize_id(&format!(
                                "{} {} {}",
                                node.name,
                                node.qualified.as_deref().unwrap_or(""),
                                node.path.as_deref().unwrap_or("")
                            ));
                            haystack.contains(&needle)
                        })
                        .map(|node| node.id.clone())
                        .take(20)
                        .collect();
                    for target in targets {
                        builder.edge(
                            &id,
                            &target,
                            EdgeKind::Verifies,
                            Confidence::Syntactic,
                            Some(&scenario.path),
                            Some(scenario.line),
                        );
                        linked.insert(target);
                    }
                }
            }
            for carrier in verify_ids(&scenario.tags)
                .filter_map(|id| carriers.get(id))
                .flatten()
                .take(MAX_TAGGED_TESTS)
            {
                if !linked.insert(carrier.node_id.clone()) {
                    continue;
                }
                builder.edge(
                    &id,
                    &carrier.node_id,
                    EdgeKind::Verifies,
                    carrier.confidence,
                    Some(&scenario.path),
                    Some(scenario.line),
                );
                tagged_calls.extend(carrier.node.clone());
            }
        }
    }
    // Added last, so their titles take no part in the matching by name.
    for call in tagged_calls {
        if let Some(path) = call.path.as_deref() {
            builder.edge(
                &format!("file:{path}"),
                &call.id,
                EdgeKind::Contains,
                Confidence::Resolved,
                Some(path),
                call.start_line,
            );
        }
        builder.insert_node(call);
    }

    let nodes: Vec<GraphNode> = builder.nodes.into_values().collect();
    let edges: Vec<GraphEdge> = builder
        .edges
        .into_iter()
        .map(|(from, to, kind, confidence, path, line)| GraphEdge {
            from,
            to,
            kind,
            confidence,
            path,
            line,
        })
        .collect();
    seal(Graph {
        schema: GRAPH_SCHEMA.to_owned(),
        nodes,
        edges,
        files_parsed,
        files_skipped,
        truncated: builder.truncated,
        unsupported,
        import_issues,
        digest: String::new(),
    })
}

/// The ids of the `@verify` tags among `tags`.
fn verify_ids(tags: &[String]) -> impl Iterator<Item = &str> {
    tags.iter().filter_map(|tag| tag.strip_prefix("@verify="))
}

fn build_name_index(builder: &Builder) -> BTreeMap<String, Vec<String>> {
    let mut index: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for node in builder.nodes.values() {
        if matches!(node.kind, NodeKind::Symbol | NodeKind::Test) {
            index
                .entry(node.name.clone())
                .or_default()
                .push(node.id.clone());
        }
    }
    for ids in index.values_mut() {
        ids.sort();
    }
    index
}

fn pick_target(
    index: &BTreeMap<String, Vec<String>>,
    name: &str,
    same_path: Option<&str>,
) -> Option<String> {
    let candidates = index.get(name)?;
    if let Some(path) = same_path
        && let Some(local) = candidates
            .iter()
            .find(|id| id.contains(&format!("{path}#")))
    {
        return Some(local.clone());
    }
    candidates.first().cloned()
}

fn collect_manifests(selected: &BTreeMap<&str, &str>) -> BTreeSet<String> {
    let mut dirs = BTreeSet::new();
    for path in selected.keys() {
        let base = path.rsplit('/').next().unwrap_or(path);
        let is_manifest = MANIFEST_FILES.contains(&base)
            || super::has_extension(base, "csproj")
            || super::has_extension(base, "sln");
        if !is_manifest {
            continue;
        }
        let dir = path.rsplit_once('/').map_or("", |(dir, _)| dir);
        dirs.insert(dir.to_owned());
    }
    dirs
}

fn module_root(path: &str, manifests: &BTreeSet<String>) -> String {
    let mut best: Option<String> = None;
    let mut current = path.rsplit_once('/').map(|(dir, _)| dir.to_owned());
    while let Some(dir) = current {
        if manifests.contains(&dir) {
            best = Some(dir.clone());
            break;
        }
        current = if dir.is_empty() {
            None
        } else {
            Some(
                dir.rsplit_once('/')
                    .map_or(String::new(), |(parent, _)| parent.to_owned()),
            )
        };
    }
    if let Some(dir) = best {
        return dir;
    }
    // No manifest ancestor: the first directory is the component boundary.
    path.split_once('/')
        .map_or(String::new(), |(first, _)| first.to_owned())
}

fn is_test_symbol(path: &str, name: &str) -> bool {
    let lower_path = path.to_ascii_lowercase();
    let lower_name = name.to_ascii_lowercase();
    let path_says_test = lower_path
        .split('/')
        .any(|segment| segment == "tests" || segment == "test")
        || lower_path.rsplit('/').next().is_some_and(|file| {
            file.starts_with("test_")
                || file.contains("_test.")
                || file.contains(".test.")
                || file.contains(".spec.")
        });
    path_says_test
        || lower_name.starts_with("test_")
        || lower_name == "test"
        || name.starts_with("Test")
}

struct RouteHit {
    method: String,
    route: String,
    handler: Option<String>,
    line: u32,
    framework: &'static str,
}

#[allow(clippy::too_many_lines)] // reason: one closed table per language reads clearer together.
fn extract_routes(path: &str, text: &str) -> Vec<RouteHit> {
    let extension = path
        .rsplit_once('.')
        .map_or("", |(_, ext)| ext)
        .to_ascii_lowercase();
    let mut hits: Vec<RouteHit> = Vec::new();
    let mut push =
        |method: &str, route: &str, handler: Option<String>, line: u32, framework: &'static str| {
            if !route.starts_with('/') {
                return;
            }
            hits.push(RouteHit {
                method: method.to_ascii_uppercase(),
                route: truncate(route, 300),
                handler: handler.map(|h| truncate(&h, 120)),
                line,
                framework,
            });
        };
    match extension.as_str() {
        "rs" => {
            for capture in RUST_ROUTE.captures_iter(text) {
                let method = capture.get(2).map_or("", |m| m.as_str());
                let route = capture.get(1).map_or("", |m| m.as_str());
                let handler = capture.get(3).map(|m| m.as_str().to_owned());
                push(
                    method,
                    route,
                    handler,
                    line_of_offset(text, capture.get(0).map_or(0, |m| m.start())),
                    "axum",
                );
            }
            for capture in RUST_ACTIX_ATTR.captures_iter(text) {
                let method = capture.get(1).map_or("", |m| m.as_str());
                let route = capture.get(2).map_or("", |m| m.as_str());
                let rest = &text[capture.get(0).map_or(0, |m| m.end())..];
                let handler = RUST_FN_NAME
                    .captures(rest)
                    .and_then(|c| c.get(1))
                    .map(|m| m.as_str().to_owned());
                push(
                    method,
                    route,
                    handler,
                    line_of_offset(text, capture.get(0).map_or(0, |m| m.start())),
                    "actix",
                );
            }
        }
        "py" => {
            let lines: Vec<&str> = text.lines().collect();
            for (index, line) in lines.iter().enumerate() {
                let Some(capture) = PY_ROUTE.captures(line) else {
                    continue;
                };
                let mut method = capture
                    .get(1)
                    .map_or("GET", |m| m.as_str())
                    .to_ascii_uppercase();
                if method == "ROUTE" {
                    method = String::from(if line.to_ascii_lowercase().contains("post") {
                        "POST"
                    } else {
                        "GET"
                    });
                }
                let route = capture.get(2).map_or("", |m| m.as_str());
                let handler = lines.iter().skip(index + 1).take(6).find_map(|candidate| {
                    PY_DEF
                        .captures(candidate)
                        .and_then(|c| c.get(1))
                        .map(|m| m.as_str().to_owned())
                });
                push(
                    &method,
                    route,
                    handler,
                    u32::try_from(index + 1).unwrap_or(u32::MAX),
                    "fastapi/flask",
                );
            }
        }
        "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts" => {
            for capture in JS_ROUTE.captures_iter(text) {
                let method = capture.get(1).map_or("GET", |m| m.as_str());
                let route = capture.get(2).map_or("", |m| m.as_str());
                let handler = capture.get(3).map(|m| m.as_str().to_owned());
                push(
                    method,
                    route,
                    handler,
                    line_of_offset(text, capture.get(0).map_or(0, |m| m.start())),
                    "express/fastify",
                );
            }
        }
        "go" => {
            for capture in GO_ROUTE.captures_iter(text) {
                let raw_method = capture.get(1).map_or("ANY", |m| m.as_str());
                let method = match raw_method {
                    "HandleFunc" | "Handle" | "Any" => "ANY",
                    other => other,
                };
                let route = capture.get(2).map_or("", |m| m.as_str());
                let handler = capture.get(3).map(|m| m.as_str().to_owned());
                push(
                    method,
                    route,
                    handler,
                    line_of_offset(text, capture.get(0).map_or(0, |m| m.start())),
                    "net/http|gin|chi|echo",
                );
            }
        }
        "java" => {
            for capture in JAVA_ROUTE.captures_iter(text) {
                let raw_method = capture.get(1).map_or("GET", |m| m.as_str());
                let method = match raw_method {
                    "Request" => "ANY",
                    other => other,
                };
                let route = capture.get(2).map_or("", |m| m.as_str());
                let rest = &text[capture.get(0).map_or(0, |m| m.end())..];
                let handler = JAVA_METHOD
                    .captures(rest)
                    .and_then(|c| c.get(1))
                    .map(|m| m.as_str().to_owned());
                push(
                    method,
                    route,
                    handler,
                    line_of_offset(text, capture.get(0).map_or(0, |m| m.start())),
                    "spring",
                );
            }
        }
        "cs" => {
            for capture in CSHARP_ROUTE.captures_iter(text) {
                let method = capture.get(1).map_or("GET", |m| m.as_str());
                let route = capture.get(2).map_or("", |m| m.as_str());
                let rest = &text[capture.get(0).map_or(0, |m| m.end())..];
                let handler = CSHARP_METHOD
                    .captures(rest)
                    .and_then(|c| c.get(1))
                    .map(|m| m.as_str().to_owned());
                push(
                    method,
                    route,
                    handler,
                    line_of_offset(text, capture.get(0).map_or(0, |m| m.start())),
                    "aspnet",
                );
            }
        }
        _ => {}
    }
    // Deduplicate by (method, route), keeping the first occurrence.
    let mut seen = BTreeSet::new();
    hits.retain(|hit| seen.insert((hit.method.clone(), hit.route.clone())));
    hits
}

fn line_of_offset(text: &str, offset: usize) -> u32 {
    let prefix = text.get(..offset).unwrap_or("");
    u32::try_from(prefix.bytes().filter(|byte| *byte == b'\n').count() + 1).unwrap_or(u32::MAX)
}

/// Parse SQL tables and columns from one `.sql` file.
#[must_use]
pub fn parse_sql_tables(path: &str, text: &str) -> Vec<SqlTable> {
    let mut tables = Vec::new();
    let bytes = text.as_bytes();
    for capture in CREATE_TABLE.captures_iter(text) {
        let Some(name) = capture.get(1) else {
            continue;
        };
        let start = capture.get(0).map_or(0, |m| m.start());
        let line = line_of_offset(text, start);
        let mut columns = Vec::new();
        if let Some(open_rel) = text[start..].find('(') {
            let open = start + open_rel;
            let mut depth = 0usize;
            let mut close = open;
            let mut index = open;
            while index < bytes.len() {
                match bytes[index] {
                    b'(' => depth += 1,
                    b')' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            close = index;
                            break;
                        }
                    }
                    _ => {}
                }
                index += 1;
            }
            if close > open {
                let body = &text[open + 1..close];
                for entry in body.split(',') {
                    let trimmed = entry.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let mut words = trimmed.split_whitespace();
                    let Some(column) = words.next() else {
                        continue;
                    };
                    let lower = column.to_ascii_lowercase();
                    if matches!(
                        lower.as_str(),
                        "primary" | "foreign" | "unique" | "constraint" | "check" | "index" | "key"
                    ) {
                        continue;
                    }
                    let type_hint = words
                        .next()
                        .unwrap_or("")
                        .trim_end_matches(',')
                        .to_ascii_uppercase();
                    columns.push(SqlColumn {
                        name: column.trim_matches('"').to_owned(),
                        type_hint: truncate(&type_hint, 60),
                    });
                    if columns.len() >= 200 {
                        break;
                    }
                }
            }
        }
        tables.push(SqlTable {
            name: name.as_str().to_owned(),
            columns,
            path: path.to_owned(),
            line,
        });
    }
    tables
}

fn parse_cargo_dependencies(text: &str) -> Vec<(&'static str, String)> {
    let Ok(value) = toml::from_str::<toml::Value>(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for table in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(node) = value.get(table).and_then(toml::Value::as_table) {
            for key in node.keys() {
                out.push(("cargo", key.clone()));
            }
        }
    }
    if let Some(node) = value
        .get("workspace")
        .and_then(|workspace| workspace.get("dependencies"))
        .and_then(toml::Value::as_table)
    {
        for key in node.keys() {
            out.push(("cargo", key.clone()));
        }
    }
    out.sort();
    out.dedup();
    out
}

fn parse_package_json_dependencies(text: &str) -> Vec<(&'static str, String)> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for table in ["dependencies", "devDependencies", "peerDependencies"] {
        if let Some(map) = value.get(table).and_then(serde_json::Value::as_object) {
            for key in map.keys() {
                out.push(("npm", key.clone()));
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn parse_go_mod_dependencies(text: &str) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    let mut in_block = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("require (") {
            in_block = true;
            continue;
        }
        if in_block && trimmed == ")" {
            in_block = false;
            continue;
        }
        let body = if in_block {
            Some(trimmed)
        } else {
            trimmed.strip_prefix("require ")
        };
        if let Some(body) = body {
            let Some(name) = body.split_whitespace().next() else {
                continue;
            };
            if name.contains('/') || name.contains('.') {
                out.push(("go", name.to_owned()));
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn parse_pyproject_dependencies(text: &str) -> Vec<(&'static str, String)> {
    let Ok(value) = toml::from_str::<toml::Value>(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(list) = value
        .get("project")
        .and_then(|project| project.get("dependencies"))
        .and_then(toml::Value::as_array)
    {
        for item in list {
            if let Some(spec) = item.as_str() {
                let name = spec
                    .split(['=', '<', '>', '~', '!', '[', ';', ' '])
                    .next()
                    .unwrap_or("");
                if !name.is_empty() {
                    out.push(("pypi", name.to_ascii_lowercase()));
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn parse_pom_dependencies(text: &str) -> Vec<(&'static str, String)> {
    let regex = Regex::new(r"<artifactId>\s*([A-Za-z0-9_.-]+)\s*</artifactId>").ok();
    let Some(regex) = regex else {
        return Vec::new();
    };
    let mut out: Vec<(&'static str, String)> = regex
        .captures_iter(text)
        .filter_map(|c| c.get(1).map(|m| ("maven", m.as_str().to_owned())))
        .collect();
    out.sort();
    out.dedup();
    out
}

fn parse_csproj_dependencies(text: &str) -> Vec<(&'static str, String)> {
    let regex = Regex::new(r#"<PackageReference\s+Include="([^"]+)"#).ok();
    let Some(regex) = regex else {
        return Vec::new();
    };
    let mut out: Vec<(&'static str, String)> = regex
        .captures_iter(text)
        .filter_map(|c| c.get(1).map(|m| ("nuget", m.as_str().to_owned())))
        .collect();
    out.sort();
    out.dedup();
    out
}

#[allow(clippy::too_many_lines)] // reason: one closed table per importer language.
pub(crate) fn resolve_import(importer: &str, raw: &str, files: &BTreeSet<&str>) -> Option<String> {
    let extension = importer
        .rsplit_once('.')
        .map_or("", |(_, ext)| ext)
        .to_ascii_lowercase();
    match extension.as_str() {
        "rs" => {
            let text = raw.trim();
            let rest = text.strip_prefix("use ")?;
            let path_part = rest
                .split(';')
                .next()
                .unwrap_or(rest)
                .split('{')
                .next()
                .unwrap_or(rest)
                .trim();
            let segments: Vec<&str> = path_part
                .split("::")
                .filter(|segment| {
                    !matches!(
                        *segment,
                        "crate" | "self" | "super" | "std" | "core" | "alloc"
                    ) && !segment.is_empty()
                })
                .collect();
            if segments.is_empty() {
                return None;
            }
            for take in (1..=segments.len().min(3)).rev() {
                let candidate = segments[..take].join("/");
                if let Some(hit) = files.iter().find(|file| {
                    file.ends_with(&format!("{candidate}.rs"))
                        || file.ends_with(&format!("{candidate}/mod.rs"))
                }) {
                    return Some((*hit).to_owned());
                }
            }
            None
        }
        "py" => {
            let trimmed = raw.trim();
            let module = if let Some(rest) = trimmed.strip_prefix("from ") {
                rest.split_whitespace().next().unwrap_or("")
            } else {
                trimmed
                    .strip_prefix("import ")?
                    .split([',', ' '])
                    .next()
                    .unwrap_or("")
            };
            if module.starts_with('.') || module.is_empty() {
                return None;
            }
            let relative = module.replace('.', "/");
            files
                .iter()
                .find(|file| {
                    file.ends_with(&format!("{relative}.py"))
                        || file.ends_with(&format!("{relative}/__init__.py"))
                })
                .map(|file| (*file).to_owned())
        }
        "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts" => {
            let regex = Regex::new(r#"['"]([^'"]+)['"]"#).ok()?;
            let spec = regex.captures(raw)?.get(1)?.as_str();
            if !spec.starts_with('.') {
                return None;
            }
            let base_dir = importer.rsplit_once('/').map_or("", |(dir, _)| dir);
            let mut parts: Vec<&str> = base_dir.split('/').filter(|p| !p.is_empty()).collect();
            for component in spec.split('/') {
                match component {
                    "." | "" => {}
                    ".." => {
                        parts.pop();
                    }
                    other => parts.push(other),
                }
            }
            let stem = parts.join("/");
            for candidate in [
                stem.clone(),
                format!("{stem}.ts"),
                format!("{stem}.tsx"),
                format!("{stem}.js"),
                format!("{stem}.jsx"),
                format!("{stem}/index.ts"),
                format!("{stem}/index.tsx"),
                format!("{stem}/index.js"),
            ] {
                if files.contains(candidate.as_str()) {
                    return Some(candidate);
                }
            }
            None
        }
        "go" => {
            let regex = Regex::new(r#""([^"]+)""#).ok()?;
            let package = regex.captures(raw)?.get(1)?.as_str();
            if !package.contains('.') {
                return None;
            }
            files
                .iter()
                .find(|file| {
                    file.rsplit_once('.')
                        .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("go"))
                        && file.rsplit_once('/').is_some_and(|(dir, _)| {
                            package.ends_with(dir) || dir.ends_with(package)
                        })
                })
                .map(|file| (*file).to_owned())
        }
        "c" | "h" | "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" => {
            let regex = Regex::new(r#"#include\s+"([^"]+)""#).ok()?;
            let include = regex.captures(raw)?.get(1)?.as_str();
            let base_dir = importer.rsplit_once('/').map_or("", |(dir, _)| dir);
            let relative = if base_dir.is_empty() {
                include.to_owned()
            } else {
                format!("{base_dir}/{include}")
            };
            if files.contains(relative.as_str()) {
                return Some(relative);
            }
            files
                .iter()
                .find(|file| file.ends_with(&format!("/{include}")) || *file == &include)
                .map(|file| (*file).to_owned())
        }
        "java" => {
            let rest = raw.trim().strip_prefix("import ")?.trim_end_matches(';');
            let relative = rest.replace('.', "/");
            files
                .iter()
                .find(|file| file.ends_with(&format!("{relative}.java")))
                .map(|file| (*file).to_owned())
        }
        "cs" => {
            let rest = raw.trim().strip_prefix("using ")?.trim_end_matches(';');
            let relative = rest.replace('.', "/");
            files
                .iter()
                .find(|file| {
                    file.to_ascii_lowercase()
                        .ends_with(&format!("{}.cs", relative.to_ascii_lowercase()))
                })
                .map(|file| (*file).to_owned())
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intelligence::tests::tree_of;
    use crate::intelligence::{Scope, build_graph};

    fn sample_files() -> Vec<(&'static str, &'static str)> {
        vec![
            (
                "crates/svc/Cargo.toml",
                "[package]\nname = \"svc\"\n\n[dependencies]\nserde = \"1\"\naxum = \"0.8\"\n",
            ),
            (
                "crates/svc/src/main.rs",
                "use crate::handlers::run;\n\npub fn main() {\n    println!(\"hi\");\n}\n",
            ),
            (
                "crates/svc/src/handlers.rs",
                "use crate::main;\n\npub fn run() {\n    helper();\n}\n\nfn helper() {}\n",
            ),
            (
                "crates/svc/src/routes.rs",
                "pub fn router() -> axum::Router {\n    axum::Router::new().route(\"/api/items\", get(list_items))\n}\n\npub fn list_items() {}\n",
            ),
            (
                "py/svc/pyproject.toml",
                "[project]\nname = \"py-svc\"\ndependencies = [\"fastapi>=0.1\"]\n",
            ),
            (
                "py/svc/app.py",
                "import os\nfrom app import helper\n\n@app.get(\"/health\")\ndef health():\n    return helper()\n\ndef helper():\n    return {\"ok\": True}\n",
            ),
            (
                "specs/verify.feature",
                "Feature: sample\n\n  @verify=CI1.1\n  Scenario: graph works\n    Given a tree\n    When graph runs\n    Then nodes exist\n",
            ),
            (
                "tests/test_graph.py",
                "def test_ci11_graph():\n    assert True\n",
            ),
            (
                "migrations/0001.sql",
                "CREATE TABLE items (\n  id uuid PRIMARY KEY,\n  name text NOT NULL\n);\n",
            ),
        ]
    }

    #[test]
    fn graph_extracts_nodes_and_edges() {
        let tree = tree_of(&sample_files());
        let graph = build_graph(&tree, &Scope::default()).expect("graph");
        assert_eq!(graph.schema, "coding.graph/1");
        assert_ne!(graph.digest, "");
        let kinds: BTreeSet<&str> = graph.nodes.iter().map(|n| n.kind.as_str()).collect();
        for expected in [
            "file",
            "module",
            "symbol",
            "test",
            "route",
            "scenario",
            "data_entity",
            "dependency",
        ] {
            assert!(
                kinds.contains(expected),
                "missing node kind {expected}: {kinds:?}"
            );
        }
        assert!(graph.edges.iter().any(|e| e.kind == EdgeKind::RouteHandler));
        assert!(graph.edges.iter().any(|e| e.kind == EdgeKind::Verifies));
        assert!(graph.edges.iter().any(|e| e.kind == EdgeKind::Imports));
        assert!(graph.edges.iter().any(|e| e.kind == EdgeKind::Calls));
        assert!(
            graph
                .nodes
                .iter()
                .any(|n| n.name == "items" && n.kind == NodeKind::DataEntity)
        );
        assert!(
            graph
                .nodes
                .iter()
                .any(|n| n.name == "/api/items" || n.name.contains("/api/items"))
        );
        assert!(graph.nodes.iter().any(|n| n.name.contains("/health")));
    }

    #[test]
    fn graph_is_deterministic() {
        let tree = tree_of(&sample_files());
        let first = build_graph(&tree, &Scope::default()).expect("graph");
        let second = build_graph(&tree, &Scope::default()).expect("graph");
        assert_eq!(first.digest, second.digest);
        assert_eq!(first, second);
    }
}
