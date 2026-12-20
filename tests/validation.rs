//! Validation, architecture-rule and extended-analysis tests: pure workspace-source checks over
//! in-memory trees plus HTTP tests for the database-free snippet routes and the static `OpenAPI`,
//! catalog and fixture contracts. No database is needed.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Map, Value, json};
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;

use coding::action_catalog;
use coding::intelligence::analyses::AnalysisKind;
use coding::intelligence::analysis_ext::{self, DocsFormat};
use coding::intelligence::rules::{self, RuleSpec};
use coding::intelligence::stats;
use coding::intelligence::validation;
use coding::intelligence::{Scope, architecture_document, build_graph, graph_document};
use coding::workspace::{Tree, TreeFile};
use coding::{AppState, app, openapi};

const VALID_RS: &str = include_str!("fixtures/analysis/valid.rs");
const BROKEN_RS: &str = include_str!("fixtures/analysis/broken.rs");
const VALID_PY: &str = include_str!("fixtures/analysis/valid.py");
const BROKEN_MULTILINE_PY: &str = include_str!("fixtures/analysis/broken_multiline.py");
const VALID_GO: &str = include_str!("fixtures/analysis/valid.go");
const SCHEMA_SQL: &str = include_str!("fixtures/analysis/schema.sql");
const ARCHITECTURE_JSON: &str = include_str!("fixtures/analysis/architecture.json");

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

fn state() -> AppState {
    let pool = PgPoolOptions::new()
        .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
        .expect("lazy pool");
    AppState {
        pool,
        default_tenant: None,
        source_repos: Vec::new(),
        output_repos: Vec::new(),
        github_app: None,
        create_orgs: Vec::new(),
        github_admin_repos: Vec::new(),
        mcp_http: None,
    }
}

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    serde_json::from_slice(&bytes).expect("json body")
}

async fn post_secret_free(
    path: &str,
    tenant: Option<&str>,
    body: Value,
) -> axum::response::Response {
    let mut builder = Request::post(path).header("content-type", "application/json");
    if let Some(tenant) = tenant {
        builder = builder.header("x-tenant-id", tenant);
    }
    app(state())
        .oneshot(builder.body(Body::from(body.to_string())).expect("request"))
        .await
        .expect("response")
}

// ─────────────────────────────────────────────────────────────────────────────
// Parser fixtures and pure workspace-source checks
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn syntax_validation_fixtures_distinguish_valid_and_broken_files() {
    let tree = tree_of(&[
        ("src/valid.rs", VALID_RS),
        ("src/broken.rs", BROKEN_RS),
        ("app/valid.py", VALID_PY),
        ("app/broken.py", BROKEN_MULTILINE_PY),
        ("main.go", VALID_GO),
    ]);
    let valid = validation::validate_workspace_path(&tree, "src/valid.rs", None, None);
    assert!(valid.valid, "{:?}", valid.issues);
    assert_eq!(valid.status, "valid");
    let broken = validation::validate_workspace_path(&tree, "src/broken.rs", None, None);
    assert!(!broken.valid);
    assert_eq!(broken.status, "parse_error");
    assert_ne!(
        broken.issues,
        [] as [coding::intelligence::validation::SyntaxIssue; 0]
    );
    let py_ok = validation::validate_workspace_path(&tree, "app/valid.py", None, None);
    assert!(py_ok.valid);
    let py_bad = validation::validate_workspace_path(&tree, "app/broken.py", None, None);
    assert!(!py_bad.valid);
    assert_eq!(py_bad.status, "parse_error");
    let go = validation::validate_workspace_path(&tree, "main.go", None, None);
    assert!(go.valid);
}

#[test]
fn symbol_validation_slices_function_and_class_spans() {
    let tree = tree_of(&[("src/valid.rs", VALID_RS)]);
    let function = validation::validate_workspace_path(
        &tree,
        "src/valid.rs",
        Some("make_item"),
        Some("function"),
    );
    assert!(function.valid, "{:?}", function.issues);
    assert_eq!(function.status, "valid");
    assert!(function.end_line >= function.start_line);
    let class =
        validation::validate_workspace_path(&tree, "src/valid.rs", Some("Item"), Some("class"));
    assert!(class.valid);
    let missing = validation::validate_workspace_path(&tree, "src/valid.rs", Some("nope"), None);
    assert!(!missing.valid);
    assert_eq!(missing.status, "symbol_not_found");
}

#[test]
fn snippet_fixtures_report_parse_failure_and_honest_status_for_multiline_python() {
    let good = validation::validate_snippet("python", VALID_PY);
    assert!(good.valid);
    let bad = validation::validate_snippet("python", BROKEN_MULTILINE_PY);
    assert!(!bad.valid);
    assert_eq!(bad.status, "parse_error");
    assert!(bad.issues.iter().any(|issue| issue.line >= 1));
    let go = validation::validate_snippet("go", VALID_GO);
    assert!(go.valid);
    let unknown = validation::validate_snippet("ruby", "def x; end\n");
    assert!(!unknown.valid);
    assert_eq!(unknown.status, "unsupported_language");
}

#[test]
fn references_and_consistency_over_workspace_source() {
    let tree = tree_of(&[
        (
            "src/lib.rs",
            "use crate::nowhere::thing;\npub fn dup() {}\npub fn dup() {}\npub fn call() { mystery(); }\n",
        ),
        (
            "src/app.rs",
            "pub fn setup() { axum::Router::new().route(\"/api/x\", get(missing_handler)); }\n",
        ),
        ("README.md", "# not parsed\n"),
    ]);
    let references = validation::check_references(&tree, None, &Scope::default()).expect("refs");
    assert_eq!(references.schema, validation::REFERENCES_SCHEMA);
    assert!(references.imports_unresolved >= 1);
    assert!(
        references
            .unresolved_calls
            .iter()
            .any(|call| call.name == "mystery")
    );
    let report = validation::consistency(&tree, &Scope::default()).expect("consistency");
    assert_eq!(report.schema, validation::CONSISTENCY_SCHEMA);
    let check = |id: &str| {
        report
            .checks
            .iter()
            .find(|check| check.id == id)
            .unwrap_or_else(|| panic!("missing check {id}"))
    };
    assert_eq!(check("duplicate_symbol").status, "fail");
    assert_eq!(check("unresolved_import").status, "fail");
    assert!(check("unresolved_route_handler").issues_total >= 1);
    assert!(report.failed >= 3);
    assert_ne!(report.digest, "");
}

#[test]
fn architecture_rules_over_graph_and_config_are_reported_per_rule() {
    let tree = tree_of(&[
        ("a/Cargo.toml", "[package]\nname = \"a\"\n"),
        ("a/src/lib.rs", "use b::run;\npub fn alpha() { run(); }\n"),
        ("b/Cargo.toml", "[package]\nname = \"b\"\n"),
        ("b/src/lib.rs", "use a::alpha;\npub fn run() { alpha(); }\n"),
        (".coding/architecture.json", ARCHITECTURE_JSON),
    ]);
    let scope = Scope::default();
    let graph = build_graph(&tree, &scope).expect("graph");
    let rules_spec = vec![
        RuleSpec {
            name: Some("no-b-to-a".to_owned()),
            kind: "no_import".to_owned(),
            from: vec!["b".to_owned()],
            forbid: vec!["a".to_owned()],
            layers: Vec::new(),
            max: None,
            unit: None,
        },
        RuleSpec {
            name: Some("cycles".to_owned()),
            kind: "no_cycles".to_owned(),
            from: Vec::new(),
            forbid: Vec::new(),
            layers: Vec::new(),
            max: None,
            unit: None,
        },
        RuleSpec {
            name: Some("fan".to_owned()),
            kind: "max_fan_out".to_owned(),
            from: Vec::new(),
            forbid: Vec::new(),
            layers: Vec::new(),
            max: Some(0),
            unit: None,
        },
        RuleSpec {
            name: Some("broken".to_owned()),
            kind: "layers".to_owned(),
            from: Vec::new(),
            forbid: Vec::new(),
            layers: Vec::new(),
            max: None,
            unit: None,
        },
    ];
    let report = rules::evaluate(&graph, &rules_spec);
    assert_eq!(report.rules.len(), 4);
    assert_eq!(report.rules[0].status, "fail");
    assert_ne!(
        report.rules[0].offending_edges,
        [] as [coding::intelligence::rules::RuleOffendingEdge; 0]
    );
    assert_eq!(report.rules[1].status, "fail");
    assert_ne!(
        report.rules[1].cycles,
        [] as [std::vec::Vec<std::string::String>; 0]
    );
    assert_eq!(report.rules[2].status, "fail");
    assert_eq!(report.rules[3].status, "not_computed");
    assert_eq!(report.not_computed, 1);
    assert!(report.rules[3].reason.is_some());

    let config_report =
        rules::architecture_rules_document(&tree, &scope, &[]).expect("config rules");
    assert_eq!(config_report.config_error, None);
    assert_eq!(config_report.rules.len(), 2);
    assert_eq!(config_report.rules[0].status, "fail");

    let bundle = architecture_document(&tree, &scope).expect("architecture");
    assert_eq!(bundle.schema, "coding.architecture/1");
    let bundle_rules = bundle.rules.expect("rules field is additive and populated");
    assert_eq!(bundle_rules.rules.len(), 2);
    assert_ne!(bundle.digest, "");
}

#[test]
#[allow(clippy::too_many_lines)] // reason: one multi-language resolution table across five families.
fn multilanguage_import_resolution_drives_rule_verdicts() {
    // JS/TS: tsconfig `paths` alias and a workspace package both resolve to internal files.
    let js_tree = tree_of(&[
        ("package.json", r#"{"name": "monorepo", "private": true}"#),
        ("apps/web/package.json", r#"{"name": "@app/web"}"#),
        (
            "apps/web/tsconfig.json",
            r#"{
                // comment
                "compilerOptions": {
                    "baseUrl": ".",
                    "paths": {"@/*": ["src/*"]},
                },
            }"#,
        ),
        ("apps/web/src/util.ts", "export const util = 1;\n"),
        (
            "apps/web/src/app.ts",
            "import { util } from \"@/util\";\nimport { lib } from \"@acme/lib\";\n",
        ),
        (
            "packages/lib/package.json",
            r#"{"name": "@acme/lib", "main": "src/index.ts"}"#,
        ),
        ("packages/lib/src/index.ts", "export const lib = 2;\n"),
    ]);
    let graph = build_graph(&js_tree, &Scope::default()).expect("js graph");
    let js_edges: Vec<(String, String)> = graph
        .edges
        .iter()
        .filter(|edge| edge.kind == coding::intelligence::EdgeKind::Imports)
        .map(|edge| (edge.from.clone(), edge.to.clone()))
        .collect();
    assert!(
        js_edges.contains(&(
            "file:apps/web/src/app.ts".to_owned(),
            "file:apps/web/src/util.ts".to_owned()
        )),
        "{js_edges:?}"
    );
    assert!(
        js_edges.contains(&(
            "file:apps/web/src/app.ts".to_owned(),
            "file:packages/lib/src/index.ts".to_owned()
        )),
        "{js_edges:?}"
    );
    let mut forbid = RuleSpec {
        name: Some("web-must-not-use-lib".to_owned()),
        kind: "no_import".to_owned(),
        from: vec!["apps/web".to_owned()],
        forbid: vec!["packages/lib".to_owned()],
        layers: Vec::new(),
        max: None,
        unit: None,
    };
    let report = rules::evaluate(&graph, &[forbid.clone()]);
    assert_eq!(report.rules[0].status, "fail", "{:?}", report.rules[0]);
    forbid.from = vec!["packages/lib".to_owned()];
    forbid.forbid = vec!["apps/web".to_owned()];
    let report = rules::evaluate(&graph, &[forbid]);
    assert_eq!(report.rules[0].status, "pass", "{:?}", report.rules[0]);

    // Go: a module-internal import resolves to every non-test .go file in the directory.
    let go_tree = tree_of(&[
        ("go.mod", "module example.com/app\n\ngo 1.23\n"),
        (
            "cmd/run/main.go",
            "package main\nimport \"example.com/app/internal/user\"\nfunc main() { _ = user.Name() }\n",
        ),
        (
            "internal/user/user.go",
            "package user\nfunc Name() string { return \"x\" }\n",
        ),
        (
            "internal/user/user_test.go",
            "package user\nimport \"testing\"\nfunc TestName(t *testing.T) {}\n",
        ),
    ]);
    let graph = build_graph(&go_tree, &Scope::default()).expect("go graph");
    let go_edges: Vec<(String, String)> = graph
        .edges
        .iter()
        .filter(|edge| edge.kind == coding::intelligence::EdgeKind::Imports)
        .map(|edge| (edge.from.clone(), edge.to.clone()))
        .collect();
    assert_eq!(
        go_edges,
        vec![(
            "file:cmd/run/main.go".to_owned(),
            "file:internal/user/user.go".to_owned()
        )]
    );

    // Java: package imports and wildcard imports resolve to the declared class file.
    let java_tree = tree_of(&[
        (
            "src/main/java/com/acme/App.java",
            "package com.acme;\nimport com.acme.util.Helper;\nimport com.acme.util.*;\npublic class App { void run() { Helper.go(); } }\n",
        ),
        (
            "src/main/java/com/acme/util/Helper.java",
            "package com.acme.util;\npublic class Helper { public static void go() {} }\n",
        ),
    ]);
    let graph = build_graph(&java_tree, &Scope::default()).expect("java graph");
    assert!(
        graph.edges.iter().any(|edge| {
            edge.kind == coding::intelligence::EdgeKind::Imports
                && edge.from == "file:src/main/java/com/acme/App.java"
                && edge.to == "file:src/main/java/com/acme/util/Helper.java"
        }),
        "{:?}",
        graph.edges
    );

    // C#: using directives and fully-qualified references resolve to the namespace file.
    let cs_tree = tree_of(&[
        (
            "Acme/App.cs",
            "namespace Acme.App\n{\n    using Acme.Infra;\n    public class App\n    {\n        public void Run() { Acme.Infra.Db.Open(); }\n    }\n}\n",
        ),
        (
            "Acme/Infra/Db.cs",
            "namespace Acme.Infra\n{\n    public class Db { public static void Open() {} }\n}\n",
        ),
    ]);
    let graph = build_graph(&cs_tree, &Scope::default()).expect("csharp graph");
    assert!(
        graph.edges.iter().any(|edge| {
            edge.kind == coding::intelligence::EdgeKind::Imports
                && edge.from == "file:Acme/App.cs"
                && edge.to == "file:Acme/Infra/Db.cs"
        }),
        "{:?}",
        graph.edges
    );

    // Non-literal dynamic imports and unresolved internal imports make a rule not_computed.
    let dynamic_tree = tree_of(&[
        ("web/package.json", r#"{"name": "web"}"#),
        (
            "web/src/dyn.ts",
            "export async function load(name: string) { return import(name); }\n",
        ),
        ("a/Cargo.toml", "[package]\nname = \"a\"\n"),
        (
            "a/src/domain/mod.rs",
            "use crate::missing::thing;\npub fn alpha() {}\n",
        ),
        ("b/Cargo.toml", "[package]\nname = \"b\"\n"),
        ("b/src/lib.rs", "pub fn beta() {}\n"),
    ]);
    let graph = build_graph(&dynamic_tree, &Scope::default()).expect("dynamic graph");
    assert!(
        graph
            .import_issues
            .iter()
            .any(|issue| issue.kind == "dynamic_import"
                && issue.path == "web/src/dyn.ts"
                && issue
                    .reason
                    .contains("non-literal dynamic import in web/src/dyn.ts")),
        "{:?}",
        graph.import_issues
    );
    assert!(
        graph
            .import_issues
            .iter()
            .any(|issue| issue.kind == "unresolved_internal" && issue.path == "a/src/domain/mod.rs"),
        "{:?}",
        graph.import_issues
    );
    let rule_spec = RuleSpec {
        name: Some("web-forbids-a".to_owned()),
        kind: "no_import".to_owned(),
        from: vec!["web".to_owned()],
        forbid: vec!["a".to_owned()],
        layers: Vec::new(),
        max: None,
        unit: None,
    };
    let report = rules::evaluate(&graph, &[rule_spec]);
    assert_eq!(
        report.rules[0].status, "not_computed",
        "{:?}",
        report.rules[0]
    );
    assert!(
        report.rules[0]
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("dynamic_import")),
        "{:?}",
        report.rules[0]
    );
    let rust_rule = RuleSpec {
        name: Some("a-forbids-b".to_owned()),
        kind: "no_import".to_owned(),
        from: vec!["a".to_owned()],
        forbid: vec!["b".to_owned()],
        layers: Vec::new(),
        max: None,
        unit: None,
    };
    let report = rules::evaluate(&graph, &[rust_rule]);
    assert_eq!(
        report.rules[0].status, "not_computed",
        "{:?}",
        report.rules[0]
    );
    assert!(
        report.rules[0]
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("unresolved_internal")),
        "{:?}",
        report.rules[0]
    );
}

#[test]
fn stats_and_extended_analyses_are_versioned_and_truncation_honest() {
    let tree = tree_of(&[
        ("Cargo.toml", "[package]\nname = \"svc\"\n"),
        (
            "src/main.rs",
            "pub struct Item { pub id: i64 }\npub fn main() { setup(); }\npub fn setup() { axum::Router::new().route(\"/api/items\", get(list)); }\npub fn list() { helper(); }\npub fn helper() {}\n",
        ),
        ("migrations/0001.sql", SCHEMA_SQL),
    ]);
    let scope = Scope::default();
    let graph = build_graph(&tree, &scope).expect("graph");
    let graph_stats = stats::compute(&graph);
    assert_eq!(graph_stats.schema, stats::STATS_SCHEMA);
    assert!(graph_stats.pagerank_approximate);
    assert!(graph_stats.pagerank_iterations <= stats::PAGERANK_ITERATIONS);
    assert!(graph_stats.top_fan_out.len() <= stats::MAX_RANKED_ENTRIES);

    let surface = analysis_ext::api_surface_document(&tree, &scope).expect("surface");
    assert_eq!(surface.schema, analysis_ext::API_SURFACE_SCHEMA);
    assert!(
        surface
            .routes
            .iter()
            .any(|route| route.route == "/api/items")
    );
    let models = analysis_ext::data_models_document(&tree, &scope).expect("models");
    assert_eq!(models.schema, analysis_ext::DATA_MODELS_SCHEMA);
    assert_eq!(models.tables.len(), 1);
    assert!(
        models
            .models
            .iter()
            .any(|model| model.name == "Item" && model.table.as_deref() == Some("items"))
    );
    let entrypoints = analysis_ext::entrypoints_document(&tree, &scope).expect("entrypoints");
    assert_eq!(entrypoints.schema, analysis_ext::ENTRYPOINTS_SCHEMA);
    assert!(
        entrypoints
            .entrypoints
            .iter()
            .any(|entry| entry.kind == "main")
    );
    let service = analysis_ext::service_graph_document(&tree, &scope).expect("service");
    assert_eq!(service.schema, analysis_ext::SERVICE_GRAPH_SCHEMA);
    let calls = analysis_ext::call_graph_document(&tree, &scope).expect("call graph");
    assert_eq!(calls.schema, analysis_ext::CALL_GRAPH_SCHEMA);
    assert_ne!(
        calls.edges,
        [] as [coding::intelligence::analysis_ext::CallEdge; 0]
    );
    let docs = analysis_ext::docs_document(&tree, &scope, DocsFormat::Markdown, Some("Svc"))
        .expect("docs");
    assert_eq!(docs.schema, analysis_ext::DOCS_SCHEMA);
    let markdown = docs.markdown.expect("markdown");
    assert!(markdown.contains("# Svc"));
    assert!(markdown.contains("GET /api/items"));
    assert!(markdown.contains("migrations/0001.sql:1"));
    let json_docs =
        analysis_ext::docs_document(&tree, &scope, DocsFormat::Json, None).expect("json docs");
    assert!(json_docs.json.is_some());
}

#[test]
fn graph_document_still_works_with_additive_rules_field_untouched() {
    let tree = tree_of(&[("src/lib.rs", "pub fn a() {}\npub fn b() { a(); }\n")]);
    let document =
        graph_document(&tree, &Scope::default(), &[AnalysisKind::Routes]).expect("graph doc");
    assert_eq!(document.graph.schema, "coding.graph/1");
    assert!(document.analyses.is_some());
}

// ─────────────────────────────────────────────────────────────────────────────
// HTTP: snippet validation (no database) + OpenAPI + catalog
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn snippet_routes_require_tenant_and_never_treat_parse_failure_as_pass() {
    let missing_tenant = post_secret_free(
        "/api/validation/snippet",
        None,
        json!({"language": "rust", "code": "fn main() {}"}),
    )
    .await;
    assert_eq!(missing_tenant.status(), StatusCode::UNAUTHORIZED);

    let valid = post_secret_free(
        "/api/validation/snippet",
        Some("tenant-a"),
        json!({"language": "rust", "code": "pub fn ok() -> i32 { 1 }\n"}),
    )
    .await;
    assert_eq!(valid.status(), StatusCode::OK);
    let body = body_json(valid).await;
    assert_eq!(body["schema"], validation::SNIPPET_SCHEMA);
    assert_eq!(body["valid"], true);
    assert_eq!(body["status"], "valid");

    let invalid = post_secret_free(
        "/api/validation/snippet",
        Some("tenant-a"),
        json!({"language": "rust", "code": BROKEN_RS}),
    )
    .await;
    assert_eq!(invalid.status(), StatusCode::OK);
    let body = body_json(invalid).await;
    assert_eq!(body["valid"], false);
    assert_eq!(body["status"], "parse_error");
    assert!(
        body["issues"]
            .as_array()
            .is_some_and(|items| !items.is_empty())
    );

    let unsupported = post_secret_free(
        "/api/validation/snippet",
        Some("tenant-a"),
        json!({"language": "cobol", "code": "DISPLAY 1"}),
    )
    .await;
    assert_eq!(unsupported.status(), StatusCode::OK);
    let body = body_json(unsupported).await;
    assert_eq!(body["valid"], false);
    assert_eq!(body["status"], "unsupported_language");

    let batch = post_secret_free(
        "/api/validation/snippets",
        Some("tenant-a"),
        json!({"snippets": [
            {"name": "good", "language": "python", "code": VALID_PY},
            {"name": "bad", "language": "python", "code": BROKEN_MULTILINE_PY}
        ]}),
    )
    .await;
    assert_eq!(batch.status(), StatusCode::OK);
    let body = body_json(batch).await;
    assert_eq!(body["schema"], validation::SNIPPETS_SCHEMA);
    assert_eq!(body["all_valid"], false);
    assert_eq!(body["results"][0]["report"]["valid"], true);
    assert_eq!(body["results"][1]["report"]["valid"], false);

    let too_many: Vec<Value> = (0..=validation::MAX_SNIPPETS)
        .map(|_| json!({"language": "rust", "code": "fn f() {}"}))
        .collect();
    let rejected = post_secret_free(
        "/api/validation/snippets",
        Some("tenant-a"),
        json!({"snippets": too_many}),
    )
    .await;
    assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
}

#[test]
fn openapi_documents_all_validation_and_analysis_routes() {
    let spec = serde_json::to_value(openapi()).expect("openapi json");
    for path in [
        "/api/validation/syntax",
        "/api/validation/snippet",
        "/api/validation/snippets",
        "/api/validation/references",
        "/api/validation/consistency",
        "/api/validation/architecture-rules",
        "/api/validation/stats",
        "/api/analysis/api-surface",
        "/api/analysis/data-models",
        "/api/analysis/entrypoints",
        "/api/analysis/service-graph",
        "/api/analysis/call-graph",
        "/api/analysis/docs",
    ] {
        assert!(
            spec["paths"][path]["post"].is_object(),
            "missing POST {path} in OpenAPI"
        );
    }
}

fn sample_values(values: &[(&str, Value)]) -> Map<String, Value> {
    let mut map = Map::new();
    for (key, value) in values {
        map.insert((*key).to_owned(), value.clone());
    }
    map
}

#[test]
#[allow(clippy::too_many_lines)] // reason: one table of catalog entries and request structs.
fn catalog_hunt_and_route_entries_build_the_real_requests() {
    let hunt = action_catalog::find("job.hunt").expect("job.hunt entry");
    let request = hunt
        .build_request(&sample_values(&[
            ("source", json!({"kind": "workspace", "id": "ws-1"})),
            ("mode", json!("hunt")),
            ("profile", json!("rust")),
            ("include", json!(["src/**"])),
            ("exclude", json!(["vendor/**"])),
            ("timeout_seconds", json!(120)),
            ("idempotency_key", json!("hunt-1")),
        ]))
        .expect("hunt request");
    assert_eq!(request.path, "/api/jobs");
    let parsed: coding::domain::CreateJobRequest =
        serde_json::from_value(request.body.clone()).expect("CreateJobRequest");
    assert_eq!(parsed.kind, coding::domain::JobKind::Hunt);
    let spec = parsed.input.hunt.expect("input.hunt");
    assert_eq!(spec.mode.as_deref(), Some("hunt"));
    assert_eq!(spec.profile.as_deref(), Some("rust"));
    assert_eq!(spec.include, vec!["src/**".to_owned()]);
    assert_eq!(spec.exclude, vec!["vendor/**".to_owned()]);
    assert_eq!(parsed.timeout_seconds, 120);
    assert_eq!(parsed.idempotency_key.as_deref(), Some("hunt-1"));

    let recheck = action_catalog::find("job.hunt_recheck").expect("job.hunt_recheck entry");
    let request = recheck
        .build_request(&sample_values(&[
            ("source", json!({"kind": "workspace", "id": "ws-1"})),
            (
                "baseline_job_id",
                json!("00000000-0000-4000-8000-000000000001"),
            ),
        ]))
        .expect("recheck request");
    let parsed: coding::domain::CreateJobRequest =
        serde_json::from_value(request.body).expect("CreateJobRequest");
    assert_eq!(parsed.kind, coding::domain::JobKind::Hunt);
    let spec = parsed.input.hunt.expect("input.hunt");
    assert_eq!(spec.mode.as_deref(), Some("recheck"));
    assert_eq!(
        spec.baseline_job_id.as_deref(),
        Some("00000000-0000-4000-8000-000000000001")
    );

    // Route entries produce bodies accepted by the real request structs.
    #[allow(clippy::type_complexity)] // reason: one table of route cases.
    let cases: [(&str, Vec<(&str, Value)>, fn(Value) -> bool); 9] = [
        (
            "validation.syntax",
            vec![("id", json!("ws")), ("path", json!("src/lib.rs"))],
            |body| {
                serde_json::from_value::<coding::routes::validation::SyntaxRequest>(body).is_ok()
            },
        ),
        (
            "validation.snippet",
            vec![("language", json!("rust")), ("code", json!("fn main() {}"))],
            |body| {
                serde_json::from_value::<coding::routes::validation::SnippetRequest>(body).is_ok()
            },
        ),
        (
            "validation.snippets",
            vec![(
                "snippets",
                json!(r#"[{"name":"a","language":"rust","code":"fn a() {}"}]"#),
            )],
            |body| {
                serde_json::from_value::<coding::routes::validation::SnippetsRequest>(body).is_ok()
            },
        ),
        (
            "validation.references",
            vec![("id", json!("ws")), ("path", json!("src/lib.rs"))],
            |body| {
                serde_json::from_value::<coding::routes::validation::ReferencesRequest>(body)
                    .is_ok()
            },
        ),
        (
            "validation.consistency",
            vec![("id", json!("ws"))],
            |body| serde_json::from_value::<coding::routes::validation::ScopeRequest>(body).is_ok(),
        ),
        (
            "validation.architecture_rules",
            vec![
                ("id", json!("ws")),
                ("rules", json!(r#"[{"kind":"no_cycles"}]"#)),
            ],
            |body| {
                serde_json::from_value::<coding::routes::validation::ArchitectureRulesRequest>(body)
                    .is_ok()
            },
        ),
        ("validation.stats", vec![("id", json!("ws"))], |body| {
            serde_json::from_value::<coding::routes::validation::ScopeRequest>(body).is_ok()
        }),
        (
            "analysis.docs",
            vec![
                ("id", json!("ws")),
                ("format", json!("json")),
                ("title", json!("Docs")),
            ],
            |body| serde_json::from_value::<coding::routes::validation::DocsRequest>(body).is_ok(),
        ),
        ("analysis.call_graph", vec![("id", json!("ws"))], |body| {
            serde_json::from_value::<coding::routes::validation::ScopeRequest>(body).is_ok()
        }),
    ];
    for (id, values, accepts) in cases {
        let entry = action_catalog::find(id).unwrap_or_else(|| panic!("missing {id}"));
        let request = entry
            .build_request(&sample_values(&values))
            .unwrap_or_else(|error| panic!("{id} builder failed: {error}"));
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, entry.endpoint.path);
        assert!(
            accepts(request.body.clone()),
            "{id} produced a body the request struct rejects: {}",
            request.body
        );
    }
}
