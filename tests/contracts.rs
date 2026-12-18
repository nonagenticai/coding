//! Unit and integration tests for the pure-Rust contract scanner (`coding.contracts/1`).
//!
//! Fixtures under `tests/fixtures/contracts/` are translated from
//! `nonagenticai/contract_scanner_service` with attribution comments; expected outcomes match
//! that reference service plus the stricter honesty rules (dynamic = WARN, parse error never a
//! pass, allowlist entry without a reason rejected, ratchet non-mutating).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use coding::contracts::graphql::{parse_document_for_test, validate_documents};
use coding::contracts::paths::{normalize_path, normalize_surface_path};
use coding::contracts::report::{MAX_CONTRACT_ITEMS, Report};
use coding::contracts::scan::LoadedTree;
use coding::contracts::ts;
use coding::contracts::{ContractMode, ContractSpec, scan, validate_spec};
use coding::domain::{JobInput, JobKind};
use coding::runner::result::{CheckStatus, MAX_CHECK_OUTPUT_BYTES, RunnerResult, Status};
use coding::runner::spec::{RunnerSpec, SpecError};

const DIRECT_FETCH: &str = include_str!("fixtures/contracts/direct_fetch.ts");
const APICLIENT: &str = include_str!("fixtures/contracts/apiclient_call.ts");
const FETCH_WITH_AUTH: &str = include_str!("fixtures/contracts/fetchwithauth_call.ts");
const SVELTE_COMPONENT: &str = include_str!("fixtures/contracts/svelte_component.svelte");
const GQL_DOCS: &str = include_str!("fixtures/contracts/gql_docs.ts");
const SUPERGRAPH_MIN: &str = include_str!("fixtures/contracts/supergraph_min.graphql");
const BACKEND_CLIENT: &str = include_str!("fixtures/contracts/backend/client.py");
const BACKEND_SCHEMAS: &str = include_str!("fixtures/contracts/backend/schemas.py");
const BACKEND_ROUTES: &str = include_str!("fixtures/contracts/backend/routes.py");
const DS_ROUTES: &str = include_str!("fixtures/contracts/dead_surface/routes.json");
const DS_ALLOWLIST: &str = include_str!("fixtures/contracts/dead_surface/allowlist.json");
const DS_BASELINE: &str = include_str!("fixtures/contracts/dead_surface/baseline.json");

fn tree(files: &[(&str, &str)]) -> LoadedTree {
    let mut map = BTreeMap::new();
    for (path, text) in files {
        map.insert((*path).to_owned(), (*text).to_owned());
    }
    LoadedTree::from_texts(map)
}

fn run_mode(mode: ContractMode, files: &[(&str, &str)]) -> Report {
    let tree = tree(files);
    scan::run_loaded(&tree, mode)
}

fn spec(mode: ContractMode) -> ContractSpec {
    ContractSpec {
        mode,
        paths: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Paths and normalization
// ---------------------------------------------------------------------------

#[test]
fn path_normalization_handles_braces_colons_trailing_slash_and_prefix() {
    assert_eq!(normalize_path("/api/items/{id}"), "/api/items/{param}");
    assert_eq!(normalize_path("/api/items/:id"), "/api/items/{param}");
    assert_eq!(normalize_path("/api/items/{id}/"), "/api/items/{param}");
    assert_eq!(normalize_path("/api/items/:id/"), "/api/items/{param}");
    assert_eq!(
        normalize_path("{base}/api/items?limit=5#frag"),
        "/api/items"
    );
    assert_eq!(
        normalize_surface_path("/api/items/{project_id}"),
        "/api/items/{*}"
    );
    assert_eq!(normalize_surface_path("/api/items/:id/"), "/api/items/{*}");
}

// ---------------------------------------------------------------------------
// check: passing contract and parser fixtures
// ---------------------------------------------------------------------------

#[test]
fn check_clean_contract_passes() {
    let client = r#"
class FooClient:
    async def create(self):
        return await self._request("POST", "/api/foo", json={"name": "test", "description": "ok"})
"#;
    let report = run_mode(
        ContractMode::Check,
        &[
            ("backend/client.py", client),
            ("backend/schemas.py", BACKEND_SCHEMAS),
            ("backend/routes.py", BACKEND_ROUTES),
        ],
    );
    assert_eq!(report.schema, "coding.contracts/1");
    assert_eq!(report.mode, "check");
    assert!(report.is_passed(), "clean contract must pass: {report:#?}");
    assert!(report.violations.is_empty(), "{:#?}", report.violations);
    assert!(report.warnings.is_empty(), "{:#?}", report.warnings);
    assert_eq!(
        report.parse_errors,
        [] as [coding::contracts::report::ParseError; 0]
    );
    assert_eq!(report.summary.service_routes, 2);
    assert!(report.summary.client_calls >= 1);
}

#[test]
fn check_fixture_client_missing_required_field_fails_with_both_locations() {
    let report = run_mode(
        ContractMode::Check,
        &[
            ("backend/client.py", BACKEND_CLIENT),
            ("backend/schemas.py", BACKEND_SCHEMAS),
            ("backend/routes.py", BACKEND_ROUTES),
        ],
    );
    assert_eq!(report.status, "failed");
    let violation = report
        .violations
        .iter()
        .find(|v| v.kind == "request_field")
        .expect("missing description field");
    assert!(
        violation.message.contains("description"),
        "{}",
        violation.message
    );
    assert_eq!(violation.root_cause, "missing_field");
    assert_eq!(violation.method.as_deref(), Some("POST"));
    assert_eq!(violation.normalized_path.as_deref(), Some("/api/foo"));
    let client = violation.client.as_ref().expect("client location");
    assert!(client.file.ends_with("client.py"));
    assert!(client.line.unwrap_or(0) >= 1);
    let server = violation.server.as_ref().expect("server model location");
    assert_eq!(server.model.as_deref(), Some("FooRequest"));
    assert!(server.file.ends_with("schemas.py"));
    assert_ne!(violation.suggestion, "");
}

#[test]
fn check_wrong_method_reports_fail_with_server_route_location() {
    let client = r#"
class C:
    async def create(self):
        return await self._request("POST", "/api/foo")
"#;
    let routes = r#"
from fastapi import APIRouter
router = APIRouter(prefix="/api")
@router.get("/foo")
async def get_foo(): pass
"#;
    let report = run_mode(
        ContractMode::Check,
        &[("client.py", client), ("routes.py", routes)],
    );
    let violation = report
        .violations
        .iter()
        .find(|v| v.kind == "http_method")
        .expect("http method violation");
    assert_eq!(violation.root_cause, "wrong_method");
    assert!(violation.message.contains("GET"), "{}", violation.message);
    assert!(
        violation.suggestion.contains("GET"),
        "{}",
        violation.suggestion
    );
    assert!(violation.server.is_some(), "route location required");
    assert!(violation.client.is_some(), "client location required");
}

#[test]
fn check_wrong_path_suggests_closest_route_and_root_cause() {
    let client = r#"
class BazClient:
    async def create(self):
        return await self._request("POST", "/api/baz/generate")
"#;
    let routes = r#"
from fastapi import APIRouter
router = APIRouter(prefix="/api")
@router.post("/baz/export/generate")
async def generate(): pass
"#;
    let report = run_mode(
        ContractMode::Check,
        &[("client.py", client), ("routes.py", routes)],
    );
    let violation = report
        .violations
        .iter()
        .find(|v| v.kind == "route_path")
        .expect("route path violation");
    assert_ne!(violation.root_cause, "");
    assert_ne!(violation.suggestion, "");
    assert_eq!(
        violation.closest_route.as_deref(),
        Some("/api/baz/export/generate")
    );
    assert!(violation.server.is_some(), "closest route location present");
    assert_eq!(
        violation.normalized_path.as_deref(),
        Some("/api/baz/generate")
    );
}

#[test]
fn check_missing_query_param_and_status_warning() {
    let client = r#"
class C:
    async def search(self):
        return await self._client.get("/api/search")
"#;
    let routes = r#"
from fastapi import APIRouter, Query
router = APIRouter(prefix="/api")
@router.get("/search", status_code=418)
async def search(q: str = Query(...)): pass
"#;
    let report = run_mode(
        ContractMode::Check,
        &[("client.py", client), ("routes.py", routes)],
    );
    let query = report
        .violations
        .iter()
        .find(|v| v.kind == "query_param")
        .expect("required query parameter violation");
    assert_eq!(query.root_cause, "missing_query_param");
    assert!(query.message.contains("'q'"), "{}", query.message);
    assert!(query.server.is_some());
    let status = report
        .warnings
        .iter()
        .find(|v| v.kind == "status_code")
        .expect("non-200 status warning");
    assert_eq!(status.severity, "WARN");
    assert_eq!(status.root_cause, "status_code_mismatch");
    assert_eq!(report.status, "failed");
    assert_eq!(report.summary.violations, report.violations.len());
}

#[test]
fn check_response_field_read_is_checked_against_response_model() {
    let client = r#"
class C:
    async def get(self, item_id):
        result = await self._request("GET", f"/api/foo/{item_id}")
        return result["nope"]
"#;
    let routes = r#"
from fastapi import APIRouter
router = APIRouter(prefix="/api")
@router.get("/foo/{id}", response_model=FooResponse)
async def get(id: str): pass
"#;
    let report = run_mode(
        ContractMode::Check,
        &[
            ("client.py", client),
            ("routes.py", routes),
            ("schemas.py", BACKEND_SCHEMAS),
        ],
    );
    let violation = report
        .violations
        .iter()
        .find(|v| v.kind == "response_field")
        .expect("unknown response field");
    assert_eq!(violation.root_cause, "unknown_response_field");
    assert!(violation.message.contains("nope"), "{}", violation.message);
    assert_eq!(
        violation.server.as_ref().and_then(|s| s.model.as_deref()),
        Some("FooResponse")
    );
}

#[test]
fn check_path_normalization_matches_colon_and_braces_with_prefix_and_trailing_slash() {
    let main = r#"
from fastapi import FastAPI
from routers.items import router as items_router
app = FastAPI()
app.include_router(items_router, prefix="/api")
"#;
    let routes = r#"
from fastapi import APIRouter
router = APIRouter(prefix="/items")
@router.get("/:item_id")
async def get_item(item_id: str): pass
"#;
    let client = r#"
class C:
    async def get(self, item_id):
        return await self._request("GET", f"/api/items/{item_id}/")
"#;
    let report = run_mode(
        ContractMode::Check,
        &[
            ("svc/src/main.py", main),
            ("svc/src/routers/items.py", routes),
            ("client.py", client),
        ],
    );
    assert!(
        report.is_passed(),
        "prefix + colon/brace + trailing slash must normalize: {report:#?}"
    );
    assert_eq!(report.summary.service_routes, 1);
}

#[test]
fn check_ts_fixture_parsers_match_reference_outcomes() {
    let direct = ts::parse_clients(DIRECT_FETCH, "direct_fetch.ts");
    assert_eq!(direct.calls.len(), 1);
    let call = &direct.calls[0];
    assert_eq!(call.method, "POST");
    assert_eq!(call.path, "/api/export/projects/{projectId}/render");
    assert!(call.payload_fields.contains(&"format".to_owned()));
    assert!(call.payload_fields.contains(&"scope".to_owned()));
    assert!(call.payload_fields.contains(&"options".to_owned()));
    assert!(!call.payload_opaque);
    assert!(call.dynamic);

    let api = ts::parse_clients(APICLIENT, "apiclient_call.ts");
    assert_eq!(api.calls.len(), 2);
    let post = api.calls.iter().find(|c| c.method == "POST").expect("POST");
    assert_eq!(post.path, "/api/projects");
    assert!(post.payload_fields.contains(&"name".to_owned()));
    assert!(post.payload_fields.contains(&"status".to_owned()));
    let get = api.calls.iter().find(|c| c.method == "GET").expect("GET");
    assert_eq!(get.path, "/api/projects");
    assert_eq!(get.payload_fields, [] as [std::string::String; 0]);

    let auth = ts::parse_clients(FETCH_WITH_AUTH, "fetchwithauth_call.ts");
    assert_eq!(auth.calls.len(), 1);
    assert!(auth.calls[0].payload_opaque);
    assert_eq!(auth.calls[0].payload_fields, [] as [std::string::String; 0]);

    let svelte = ts::parse_clients(SVELTE_COMPONENT, "svelte_component.svelte");
    assert_eq!(svelte.calls.len(), 1);
    assert_eq!(svelte.calls[0].method, "POST");
    assert_eq!(svelte.calls[0].path, "/api/clients");
    assert!(svelte.calls[0].payload_fields.contains(&"name".to_owned()));
    assert!(svelte.calls[0].payload_fields.contains(&"email".to_owned()));

    let query = ts::parse_clients(
        "await fetch(`/api/share-links/resolve?slug=${slug}&v=${v}`, { method: 'GET' });",
        "q.ts",
    );
    assert_eq!(query.calls.len(), 1);
    assert_eq!(query.calls[0].path, "/api/share-links/resolve");
    assert_eq!(query.calls[0].query_params, vec!["slug", "v"]);
}

#[test]
fn check_ts_dynamic_path_missing_route_is_warn_not_fail() {
    let ts_file = r"
export async function go(id: string) {
  return fetch(`/api/dynamic/${id}/thing`, { method: 'GET' });
}
";
    let routes = r#"
from fastapi import APIRouter
router = APIRouter(prefix="/api")
@router.get("/known")
async def known(): pass
"#;
    let report = run_mode(
        ContractMode::Check,
        &[("app.ts", ts_file), ("routes.py", routes)],
    );
    assert!(report.violations.is_empty(), "{:#?}", report.violations);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.kind == "route_path_dynamic"),
        "{:#?}",
        report.warnings
    );
    assert!(report.summary.opaque_calls >= 1);
}

#[test]
fn check_dynamic_python_path_and_unresolved_prefix_are_warn_not_fail() {
    let client = r#"
class C:
    async def dynamic(self, x):
        return await self._request("GET", f"/api/dynamic/{x}")
    async def prefix(self):
        return await self._request("GET", f"{config.other_service}/api/items")
"#;
    let routes = r#"
from fastapi import APIRouter
router = APIRouter(prefix="/api")
@router.get("/items")
async def items(): pass
"#;
    let report = run_mode(
        ContractMode::Check,
        &[("client.py", client), ("routes.py", routes)],
    );
    assert!(report.violations.is_empty(), "{:#?}", report.violations);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.kind == "route_path_dynamic"),
        "{:#?}",
        report.warnings
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.kind == "route_path_unattributed"),
        "{:#?}",
        report.warnings
    );
    assert!(report.summary.opaque_calls >= 2);
    assert_ne!(report.status, "failed");
}

#[test]
fn check_parse_failure_is_reported_and_never_a_pass() {
    let bad_python = r#"
from fastapi import APIRouter
router = APIRouter(prefix="/api")
def broken(
@router.post("/foo")
async def create(): pass
"#;
    let report = run_mode(
        ContractMode::Check,
        &[("routes.py", bad_python), ("client.py", BACKEND_CLIENT)],
    );
    assert_eq!(report.status, "failed");
    assert!(!report.is_passed());
    assert_ne!(
        report.parse_errors,
        [] as [coding::contracts::report::ParseError; 0]
    );
    assert!(
        report
            .violations
            .iter()
            .any(|v| v.kind == "python3_syntax" && v.root_cause == "syntax_error")
    );

    let bad_ts = "export function broken( {\n";
    let report = run_mode(
        ContractMode::Check,
        &[("broken.ts", bad_ts), ("routes.py", BACKEND_ROUTES)],
    );
    assert_eq!(report.status, "failed");
    assert!(report.parse_errors.iter().any(|e| e.kind == "typescript"));
    assert!(!report.is_passed());
}

#[test]
fn check_openapi_spec_is_consumed() {
    let openapi = r##"
{
  "openapi": "3.0.0",
  "info": {"title": "items"},
  "paths": {
    "/api/items": {
      "post": {
        "operationId": "createItem",
        "requestBody": {
          "content": {
            "application/json": {"schema": {"$ref": "#/components/schemas/ItemIn"}}
          }
        },
        "responses": {"201": {"description": "created"}}
      }
    }
  },
  "components": {
    "schemas": {
      "ItemIn": {
        "type": "object",
        "required": ["name"],
        "properties": {"name": {"type": "string"}}
      }
    }
  }
}
"##;
    let client = r#"
class C:
    async def create(self):
        return await self._request("POST", "/api/items", json={"name": "x"})
"#;
    let report = run_mode(
        ContractMode::Check,
        &[("openapi.json", openapi), ("client.py", client)],
    );
    assert!(report.is_passed(), "{report:#?}");
    assert_eq!(report.summary.service_routes, 1);
    assert!(report.summary.schema_models >= 1);
}

// ---------------------------------------------------------------------------
// dead_surface
// ---------------------------------------------------------------------------

fn dead_surface_tree(extra: &[(&str, &str)]) -> LoadedTree {
    let mut files: Vec<(&str, &str)> = vec![
        ("contracts/routes.json", DS_ROUTES),
        ("contracts/dead_surface_allowlist.json", DS_ALLOWLIST),
        ("contracts/dead_surface_baseline.json", DS_BASELINE),
        (
            "services/python_client.py",
            r#"
class CoreClient:
    async def list_projects(self):
        return await self._request("GET", "/api/projects")
"#,
        ),
        (
            "frontend/src/api/projects.ts",
            r"
export async function createProject() {
  return fetch('/api/projects', { method: 'POST', body: JSON.stringify({ name: 'x' }) });
}
",
        ),
        (
            "xapi/src/resolvers/stats.ts",
            r"
const coreClient = clients.core as CoreClient;
export const graphs = async () => coreClient.GET('/api/graphql-only');
",
        ),
        (
            "xapi/supergraph.graphql",
            r#"
type Query {
  Corews_stats: CoreJSON
    @httpOperation(
      subgraph: "Core"
      path: "/ws/stats"
      httpMethod: GET
    )
}
"#,
        ),
    ];
    files.extend_from_slice(extra);
    tree(&files)
}

#[test]
fn dead_surface_classifies_consumed_allowlisted_dead_and_supergraph_only() {
    let loaded = dead_surface_tree(&[]);
    let report = scan::run_loaded(&loaded, ContractMode::DeadSurface);
    assert_eq!(report.mode, "dead_surface");
    assert!(report.is_passed(), "ratchet flat must pass: {report:#?}");
    let by_path = |path: &str, method: &str| {
        report
            .routes
            .iter()
            .find(|r| r.path == path && r.method == method)
            .unwrap_or_else(|| panic!("route {method} {path} missing"))
    };
    let get_projects = by_path("/api/projects", "GET");
    assert_eq!(get_projects.classification, "consumed");
    assert_eq!(get_projects.attributing_axes, vec!["python"]);
    let post_projects = by_path("/api/projects", "POST");
    assert_eq!(post_projects.classification, "consumed");
    assert_eq!(post_projects.attributing_axes, vec!["frontend"]);
    let graphql_only = by_path("/api/graphql-only", "GET");
    assert_eq!(graphql_only.classification, "consumed");
    assert_eq!(graphql_only.attributing_axes, vec!["graphql"]);
    let webhook = by_path("/api/invoices/webhook/{provider}", "GET");
    assert_eq!(webhook.classification, "allowlisted");
    assert!(webhook.allowlist_reason.is_some());
    let orphan = by_path("/api/orphan", "GET");
    assert_eq!(orphan.classification, "dead");
    let stats = by_path("/ws/stats", "GET");
    assert_eq!(stats.classification, "dead");
    assert!(stats.supergraph_only);
    assert_eq!(stats.consumer_axes, vec!["supergraph"]);
    assert_eq!(stats.attributing_axes, [] as [std::string::String; 0]);
    let health = by_path("/health", "GET");
    assert_eq!(health.classification, "allowlisted");
    assert!(
        health
            .allowlist_reason
            .as_deref()
            .is_some_and(|r| r.contains("infra"))
    );
    assert_eq!(report.summary.declared_routes, 7);
    assert_eq!(report.summary.consumed, 3);
    assert_eq!(report.summary.allowlisted, 2);
    assert_eq!(report.summary.dead, 2);
    assert_eq!(report.summary.supergraph_only, 1);
    let allowlist = report.allowlist.as_ref().expect("allowlist report");
    assert!(allowlist.valid);
    assert_eq!(allowlist.entries, 1);
    let ratchet = report.ratchet.as_ref().expect("ratchet report");
    assert!(ratchet.present);
    assert!(ratchet.passed);
    assert_eq!(ratchet.baseline_total_dead, Some(2));
    assert_eq!(ratchet.total_delta, Some(0));
}

#[test]
fn dead_surface_allowlist_without_reason_is_flagged_and_not_applied() {
    let allowlist = r#"{
      "entries": [
        {"service": "specra-core", "method": "GET", "path": "/api/invoices/webhook/{provider}", "reason": "   "},
        {"service": "specra-core", "method": "GET", "path": "/api/orphan"}
      ]
    }"#;
    let mut loaded = dead_surface_tree(&[]);
    loaded.texts.insert(
        "contracts/dead_surface_allowlist.json".to_owned(),
        allowlist.to_owned(),
    );
    let report = scan::run_loaded(&loaded, ContractMode::DeadSurface);
    let allowlist_report = report.allowlist.as_ref().expect("allowlist");
    assert!(!allowlist_report.valid);
    assert_eq!(allowlist_report.entries, 0);
    assert_eq!(allowlist_report.issues.len(), 2);
    assert!(
        report
            .violations
            .iter()
            .any(|v| v.kind == "allowlist_invalid"
                && v.severity == "FAIL"
                && v.root_cause == "allowlist_invalid"),
        "{:#?}",
        report.violations
    );
    assert_eq!(report.status, "failed");
    let webhook = report
        .routes
        .iter()
        .find(|r| r.path == "/api/invoices/webhook/{provider}")
        .expect("webhook route");
    assert_eq!(webhook.classification, "dead");
}

#[test]
fn dead_surface_ratchet_fails_when_dead_count_rises_and_does_not_mutate_baseline() {
    let baseline = r#"{"total_dead": 1, "per_service": {"specra-core": 1}}"#;
    let mut loaded = dead_surface_tree(&[]);
    loaded.texts.insert(
        "contracts/dead_surface_baseline.json".to_owned(),
        baseline.to_owned(),
    );
    let report = scan::run_loaded(&loaded, ContractMode::DeadSurface);
    let ratchet = report.ratchet.as_ref().expect("ratchet");
    assert!(!ratchet.passed);
    assert_eq!(ratchet.baseline_total_dead, Some(1));
    assert_eq!(ratchet.current_total_dead, 2);
    assert_eq!(ratchet.total_delta, Some(1));
    assert!(
        ratchet.failures.iter().any(|f| f.contains("ROSE")),
        "{:#?}",
        ratchet.failures
    );
    assert!(
        report
            .violations
            .iter()
            .any(|v| v.kind == "ratchet_regression" && v.severity == "FAIL")
    );
    assert_eq!(report.status, "failed");
    assert_eq!(
        loaded
            .texts
            .get("contracts/dead_surface_baseline.json")
            .map(String::as_str),
        Some(baseline)
    );
}

#[test]
fn dead_surface_per_service_ratchet_and_supergraph_alone_never_consumes() {
    let baseline = r#"{"total_dead": 2, "per_service": {"specra-core": 1, "specra-other": 1}}"#;
    let routes = r#"{
      "services": {
        "specra-core": [{"method": "GET", "path": "/api/projects"}],
        "specra-other": [{"method": "GET", "path": "/api/orphan"}]
      }
    }"#;
    let mut loaded = tree(&[
        ("routes.json", routes),
        (
            "python_client.py",
            r#"
class C:
    async def list(self):
        return await self._request("GET", "/api/projects")
"#,
        ),
    ]);
    loaded
        .texts
        .insert("dead_surface_baseline.json".to_owned(), baseline.to_owned());
    let report = scan::run_loaded(&loaded, ContractMode::DeadSurface);
    let ratchet = report.ratchet.as_ref().expect("ratchet");
    // Total is flat (2 -> 1 actually) but the per-service check reports the current counts.
    assert_eq!(ratchet.current_total_dead, 1);
    assert!(
        ratchet
            .per_service
            .iter()
            .any(|row| row.service == "specra-other" && row.current == 1)
    );
    assert!(ratchet.passed);
}

// ---------------------------------------------------------------------------
// flow
// ---------------------------------------------------------------------------

#[test]
fn flow_checks_missing_required_optional_and_type_mismatch() {
    let producer = r#"
from pydantic import BaseModel
from enum import StrEnum

class PageType(StrEnum):
    HOME = "home"

class PageAnalysisResponse(BaseModel):
    url: str
    title: str
    items: str
    page_type: PageType

class CompilationResultResponse(BaseModel):
    output_path: str
"#;
    let consumer = r#"
from pydantic import BaseModel

class PageInput(BaseModel):
    url: str
    title: str
    label: str
    note: str = "default"
    items: list[str]
    page_type: str

class UploadRequest(BaseModel):
    file_source: str
"#;
    let config = r#"{
      "flows": [
        {
          "name": "analyze -> narrative",
          "producer_service": "analysis_service",
          "consumer_service": "content_service",
          "edges": [
            {
              "producer_model": "PageAnalysisResponse",
              "consumer_model": "PageInput",
              "label": "analyze.pages[] -> narrative.AnalysisInput.pages[]"
            },
            {
              "producer_model": "CompilationResultResponse",
              "consumer_model": "UploadRequest",
              "label": "compile.result -> upload.file_source",
              "forwarded_fields": ["file_source"],
              "field_map": {"file_source": "output_path"}
            }
          ]
        }
      ]
    }"#;
    let report = run_mode(
        ContractMode::Flow,
        &[
            ("analysis_service/src/schemas.py", producer),
            ("content_service/src/schemas.py", consumer),
            ("contracts/flow.json", config),
        ],
    );
    assert_eq!(report.mode, "flow");
    assert_eq!(report.summary.flows, 1);
    assert_eq!(report.summary.edges, 2);
    let fails = &report.violations;
    let missing_label = fails
        .iter()
        .find(|v| v.kind == "flow" && v.message.contains("'label'"))
        .expect("missing required field label");
    assert_eq!(missing_label.severity, "FAIL");
    assert_eq!(missing_label.root_cause, "flow_field_missing");
    assert!(missing_label.client.is_some() && missing_label.server.is_some());
    let type_mismatch = fails
        .iter()
        .find(|v| v.kind == "flow_type" && v.message.contains("'items'"))
        .expect("items type mismatch");
    assert_eq!(type_mismatch.root_cause, "flow_type_mismatch");
    assert_eq!(type_mismatch.severity, "FAIL");
    // optional missing -> WARN
    assert!(
        report
            .warnings
            .iter()
            .any(|v| v.kind == "flow" && v.message.contains("'note'") && v.severity == "WARN"),
        "{:#?}",
        report.warnings
    );
    // enum -> str WARN
    assert!(
        report
            .warnings
            .iter()
            .any(|v| v.kind == "flow_type" && v.message.contains("page_type")),
        "{:#?}",
        report.warnings
    );
    // field_map edge passes cleanly.
    assert!(
        !report
            .violations
            .iter()
            .any(|v| v.message.contains("file_source")),
        "{:#?}",
        report.violations
    );
    assert!(!report.is_passed());
}

#[test]
fn flow_without_declaration_is_incomplete_not_pass() {
    let report = run_mode(
        ContractMode::Flow,
        &[("analysis_service/src/schemas.py", BACKEND_SCHEMAS)],
    );
    assert_eq!(report.status, "incomplete");
    assert!(!report.is_passed());
}

// ---------------------------------------------------------------------------
// graphql
// ---------------------------------------------------------------------------

#[test]
fn graphql_valid_operation_passes() {
    let doc = r"mutation CreateRoom($roomId: ID!, $input: RoomInput!) {
      createRoom(roomId: $roomId, input: $input) {
        id
        name
      }
    }";
    let check = validate_documents(
        SUPERGRAPH_MIN,
        &[coding::contracts::types::GqlDocument {
            name: "CREATE_ROOM".to_owned(),
            text: doc.to_owned(),
            file: "fixture.ts".to_owned(),
            line: 1,
        }],
    );
    assert!(check.degraded.is_none(), "{:?}", check.degraded);
    assert!(check.violations.is_empty(), "{:#?}", check.violations);
    assert_eq!(
        check.parse_errors,
        [] as [(std::string::String, u32, std::string::String); 0]
    );
    assert!(check.schema_types >= 5);
}

#[test]
fn graphql_unknown_field_is_flagged() {
    let doc = "mutation CreateRoom($roomId: ID!, $input: RoomInput!) { createRoom(roomId: $roomId, input: $input) { id not_a_real_field } }";
    let check = validate_documents(
        SUPERGRAPH_MIN,
        &[coding::contracts::types::GqlDocument {
            name: "CREATE_ROOM_BAD".to_owned(),
            text: doc.to_owned(),
            file: "fixture.ts".to_owned(),
            line: 1,
        }],
    );
    let violation = check
        .violations
        .iter()
        .find(|v| v.message.contains("not_a_real_field"))
        .expect("unknown field violation");
    assert_eq!(violation.kind, "gql_schema");
    assert_eq!(violation.severity, "FAIL");
    assert_eq!(violation.root_cause, "unknown_response_field");
}

#[test]
fn graphql_variable_type_mismatch_is_flagged() {
    let doc = "mutation CreateRoom($roomId: String!, $input: RoomInput!) { createRoom(roomId: $roomId, input: $input) { id } }";
    let check = validate_documents(
        SUPERGRAPH_MIN,
        &[coding::contracts::types::GqlDocument {
            name: "CREATE_ROOM_BADTYPE".to_owned(),
            text: doc.to_owned(),
            file: "fixture.ts".to_owned(),
            line: 1,
        }],
    );
    let violation = check
        .violations
        .iter()
        .find(|v| v.message.contains("used in position expecting type"))
        .expect("variable type mismatch");
    assert_eq!(violation.root_cause, "flow_type_mismatch");
    assert!(violation.message.contains("String") && violation.message.contains("ID"));
}

#[test]
fn graphql_parse_error_is_flagged_as_syntax_and_not_a_pass() {
    let doc = "mutation CreateRoom $roomId: ID!) { createRoom(roomId: $roomId) }";
    let check = validate_documents(
        SUPERGRAPH_MIN,
        &[coding::contracts::types::GqlDocument {
            name: "BROKEN".to_owned(),
            text: doc.to_owned(),
            file: "fixture.ts".to_owned(),
            line: 1,
        }],
    );
    assert!(
        check
            .violations
            .iter()
            .any(|v| v.root_cause == "syntax_error"),
        "{:#?}",
        check.violations
    );
    assert_ne!(
        check.parse_errors,
        [] as [(std::string::String, u32, std::string::String); 0]
    );

    let report = run_mode(
        ContractMode::Graphql,
        &[
            ("schema.graphql", SUPERGRAPH_MIN),
            (
                "broken.ts",
                "export const BROKEN = gql`mutation CreateRoom $roomId: ID!) { createRoom(roomId: $roomId) }`;",
            ),
        ],
    );
    assert_eq!(report.status, "failed");
    assert_ne!(
        report.parse_errors,
        [] as [coding::contracts::report::ParseError; 0]
    );
    assert!(!report.is_passed());
}

#[test]
fn graphql_mode_valid_and_unknown_field_and_gql_extraction() {
    let docs = ts::parse_gql_documents(GQL_DOCS, "gql_docs.ts");
    let names: Vec<&str> = docs.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(
        names,
        vec!["CREATE_CLIENT", "LIST_CLIENTS", "DELETE_CLIENT"]
    );
    assert_eq!(
        coding::contracts::graphql::parse_sdl_for_test(SUPERGRAPH_MIN).expect("schema parses"),
        4
    );
    assert_eq!(
        parse_document_for_test("query Q { rooms(projectId: \"1\") { id } }")
            .expect("document parses"),
        1
    );

    let valid_ts = r"
export const CREATE_ROOM = gql`
  mutation CreateRoom($roomId: ID!, $input: RoomInput!) {
    createRoom(roomId: $roomId, input: $input) { id name }
  }
`;
";
    let report = run_mode(
        ContractMode::Graphql,
        &[("schema.graphql", SUPERGRAPH_MIN), ("docs.ts", valid_ts)],
    );
    assert!(report.is_passed(), "{report:#?}");
    assert_eq!(report.summary.gql_documents, 1);
    assert!(report.summary.schema_types >= 5);

    let bad_ts = valid_ts.replace("name", "not_a_real_field");
    let report = run_mode(
        ContractMode::Graphql,
        &[("schema.graphql", SUPERGRAPH_MIN), ("docs.ts", &bad_ts)],
    );
    assert_eq!(report.status, "failed");
    assert!(
        report
            .violations
            .iter()
            .any(|v| v.message.contains("not_a_real_field"))
    );
}

#[test]
fn graphql_degraded_schema_is_not_a_pass() {
    let bad_schema = "type Query { rooms( }";
    let report = run_mode(
        ContractMode::Graphql,
        &[
            ("schema.graphql", bad_schema),
            ("docs.ts", "export const Q = gql`query { rooms }`;"),
        ],
    );
    assert_eq!(report.status, "failed");
    assert!(report.violations.iter().any(
        |v| v.kind == "gql_schema_unavailable" && v.root_cause == "graphql_schema_unavailable"
    ));
    assert_ne!(
        report.parse_errors,
        [] as [coding::contracts::report::ParseError; 0]
    );
}

// ---------------------------------------------------------------------------
// spec validation, catalog and runner integration
// ---------------------------------------------------------------------------

#[test]
fn contract_spec_validation_and_runner_spec_seam() {
    assert!(validate_spec(&spec(ContractMode::Check)).is_ok());
    let bad = ContractSpec {
        mode: ContractMode::Check,
        paths: vec!["../escape".to_owned()],
    };
    assert!(validate_spec(&bad).is_err());

    let good_spec = r#"{"job_id":"j","kind":"contract","input":{"source":{"kind":"inline","files":[{"path":"a.py","text":"x"}]},"contract":{"mode":"check","paths":["a.py"]}}}"#;
    let parsed = RunnerSpec::from_json(good_spec).expect("valid contract spec");
    assert_eq!(parsed.kind, JobKind::Contract);
    assert!(parsed.input.contract.is_some());

    let bad_paths = r#"{"job_id":"j","kind":"contract","input":{"source":{"kind":"inline","files":[{"path":"a.py","text":"x"}]},"contract":{"mode":"check","paths":["../x"]}}}"#;
    assert!(matches!(
        RunnerSpec::from_json(bad_paths),
        Err(SpecError::Invalid(_))
    ));

    let missing = r#"{"job_id":"j","kind":"contract","input":{"source":{"kind":"inline","files":[{"path":"a.py","text":"x"}]}}}"#;
    assert!(matches!(
        RunnerSpec::from_json(missing),
        Err(SpecError::Invalid(_))
    ));
}

#[test]
fn action_catalog_has_one_entry_per_contract_mode() {
    use coding::action_catalog;
    use serde_json::{Map, Value, json};
    for mode in ContractMode::all() {
        let mode_str = mode.as_str();
        let id = format!("contract.{mode_str}");
        let entry = action_catalog::find(&id).unwrap_or_else(|| panic!("{id} missing"));
        assert_eq!(entry.group, action_catalog::ActionGroup::Contracts);
        assert_eq!(
            entry.binding,
            action_catalog::ActionBinding::Job(JobKind::Contract)
        );
        assert!(entry.requires_source);
        assert_eq!(entry.endpoint.method, "POST");
        assert_eq!(entry.endpoint.path, "/api/jobs");
        let mut fields = Map::new();
        fields.insert(
            "source".to_owned(),
            json!({"kind":"inline","files":[{"path":"a.py","text":"x"}]}),
        );
        fields.insert("paths".to_owned(), json!(["src"]));
        let built = entry.build_request(&fields).expect("builds request");
        assert_eq!(built.method, "POST");
        assert_eq!(built.path, "/api/jobs");
        assert_eq!(built.body["kind"], Value::String("contract".to_owned()));
        assert_eq!(
            built.body["input"]["contract"]["mode"],
            Value::String(mode.as_str().to_owned())
        );
        assert_eq!(built.body["input"]["contract"]["paths"], json!(["src"]));
    }
    let entry = action_catalog::find("contract.check").expect("contract.check");
    let mut wrong_mode = Map::new();
    wrong_mode.insert(
        "source".to_owned(),
        json!({"kind":"inline","files":[{"path":"a.py","text":"x"}]}),
    );
    wrong_mode.insert("mode".to_owned(), json!("graphql"));
    assert!(entry.build_request(&wrong_mode).is_err());
}

#[test]
fn action_catalog_has_contract_scan_and_capabilities_route_entries() {
    use coding::action_catalog::{self, ActionBinding, ExecutionTarget};
    use serde_json::{Map, Value, json};

    let scan = action_catalog::find("contract.scan").expect("contract.scan");
    assert_eq!(scan.group, action_catalog::ActionGroup::Contracts);
    assert_eq!(scan.target, ExecutionTarget::Job);
    assert_eq!(
        scan.binding,
        ActionBinding::Route {
            method: "POST",
            path: "/api/contracts/scan",
        }
    );
    assert_eq!(scan.endpoint.method, "POST");
    assert_eq!(scan.endpoint.path, "/api/contracts/scan");
    assert!(scan.requires_source);
    let mut fields = Map::new();
    fields.insert(
        "source".to_owned(),
        json!({"kind":"inline","files":[{"path":"a.py","text":"x"}]}),
    );
    fields.insert("mode".to_owned(), json!("flow"));
    fields.insert("paths".to_owned(), json!(["backend"]));
    fields.insert("timeout_seconds".to_owned(), json!(300));
    let built = scan.build_request(&fields).expect("builds scan request");
    assert_eq!(built.method, "POST");
    assert_eq!(built.path, "/api/contracts/scan");
    assert_eq!(built.body["mode"], json!("flow"));
    assert_eq!(built.body["paths"], json!(["backend"]));
    assert_eq!(built.body["timeout_seconds"], json!(300));
    assert_eq!(built.body["source"]["kind"], json!("inline"));
    // A mode is required and a path escape is refused by the builder.
    let mut missing_mode = fields.clone();
    missing_mode.remove("mode");
    assert!(scan.build_request(&missing_mode).is_err());
    let mut escaped = fields.clone();
    escaped.insert("paths".to_owned(), json!(["../escape"]));
    assert!(scan.build_request(&escaped).is_err());

    let capabilities =
        action_catalog::find("contract.capabilities").expect("contract.capabilities");
    assert_eq!(capabilities.group, action_catalog::ActionGroup::Contracts);
    assert_eq!(
        capabilities.binding,
        ActionBinding::Route {
            method: "POST",
            path: "/api/contracts/capabilities",
        }
    );
    assert_eq!(capabilities.endpoint.path, "/api/contracts/capabilities");
    assert_eq!(
        capabilities.fields,
        Vec::<coding::action_catalog::FieldDescriptor>::new()
    );
    let built = capabilities
        .build_request(&Map::new())
        .expect("builds capabilities request");
    assert_eq!(built.method, "POST");
    assert_eq!(built.path, "/api/contracts/capabilities");
    assert_eq!(built.body, Value::Object(Map::new()));
}

#[tokio::test]
async fn runner_executes_contract_in_process_and_returns_report_json() {
    let dir = std::env::temp_dir().join(format!(
        "coding-contract-runner-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(dir.join("backend")).expect("temp dir");
    std::fs::write(dir.join("backend/client.py"), BACKEND_CLIENT).expect("write client");
    std::fs::write(dir.join("backend/schemas.py"), BACKEND_SCHEMAS).expect("write schema");
    std::fs::write(dir.join("backend/routes.py"), BACKEND_ROUTES).expect("write routes");
    let result = coding::runner::contracts::execute(
        &spec(ContractMode::Check),
        &[(None, dir.clone())],
        RunnerResult::new(Status::Succeeded, ""),
    );
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(result.status, Status::Failed);
    assert!(
        result.summary.contains("contract check"),
        "{}",
        result.summary
    );
    let check = result.checks.first().expect("contract check");
    assert_eq!(check.name, "contract.check");
    assert_eq!(check.status, coding::runner::result::CheckStatus::Failed);
    let findings = check.findings.as_ref().expect("findings");
    assert!(findings.count >= 1);
    // The typed report document is on the result's dedicated field.
    let contracts = result.contracts.as_ref().expect("typed contract report");
    assert_eq!(contracts.schema, "coding.contracts/1");
    assert_eq!(contracts.mode, "check");
    assert_eq!(contracts.status, "failed");
    assert!(contracts.summary.client_calls >= 1);
    assert_ne!(
        contracts.violations,
        [] as [coding::contracts::report::Violation; 0]
    );
    // Serialized with the rest of the runner result under `contracts`.
    let result_json = serde_json::to_value(&result).expect("serialize result");
    assert_eq!(result_json["contracts"]["schema"], "coding.contracts/1");
    assert_eq!(result_json["contracts"]["mode"], "check");
    assert_eq!(result_json["contracts"]["status"], "failed");
    assert!(
        result_json["contracts"]["violations"]
            .as_array()
            .is_some_and(|items| !items.is_empty())
    );
    // The check keeps the bounded report JSON on output_tail for older consumers.
    let report_json: serde_json::Value =
        serde_json::from_str(check.output_tail.as_deref().expect("report json"))
            .expect("valid report json");
    assert_eq!(report_json["schema"], "coding.contracts/1");
    assert_eq!(report_json["mode"], "check");
    assert_eq!(report_json["status"], "failed");
    assert!(report_json["summary"]["client_calls"].as_u64().unwrap_or(0) >= 1);
    assert!(
        report_json["violations"]
            .as_array()
            .is_some_and(|items| !items.is_empty())
    );

    // A clean tree passes end to end.
    let clean_dir = std::env::temp_dir().join(format!(
        "coding-contract-clean-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&clean_dir).expect("temp dir");
    std::fs::write(
        clean_dir.join("client.py"),
        "class C:\n    async def create(self):\n        return await self._request(\"POST\", \"/api/foo\", json={\"name\": \"x\", \"description\": \"y\"})\n",
    )
    .expect("write client");
    std::fs::write(clean_dir.join("schemas.py"), BACKEND_SCHEMAS).expect("write schema");
    std::fs::write(clean_dir.join("routes.py"), BACKEND_ROUTES).expect("write routes");
    let result = coding::runner::contracts::execute(
        &spec(ContractMode::Check),
        &[(None, clean_dir.clone())],
        RunnerResult::new(Status::Succeeded, ""),
    );
    let _ = std::fs::remove_dir_all(&clean_dir);
    assert_eq!(result.status, Status::Succeeded, "{result:?}");
    assert_eq!(
        result.checks[0].status,
        coding::runner::result::CheckStatus::Passed
    );
    let clean_contracts = result.contracts.as_ref().expect("typed contract report");
    assert_eq!(clean_contracts.schema, "coding.contracts/1");
    assert_eq!(clean_contracts.status, "passed");
    assert_eq!(
        clean_contracts.violations,
        [] as [coding::contracts::report::Violation; 0]
    );
}

#[test]
fn a_non_contract_runner_result_omits_the_contracts_field() {
    let result = RunnerResult::new(Status::Succeeded, "1 of 1 checks passed");
    let value = serde_json::to_value(&result).expect("serialize result");
    assert!(value.get("contracts").is_none());
    assert_eq!(coding::contracts::CONTRACT_SCHEMA, "coding.contracts/1");
}

#[test]
fn openapi_documents_the_contract_report_schema() {
    let spec = serde_json::to_value(coding::openapi()).expect("openapi json");
    let schemas = spec["components"]["schemas"]
        .as_object()
        .expect("component schemas");
    for name in [
        "ContractReport",
        "ContractSummary",
        "ContractViolation",
        "ContractLocation",
        "ContractRouteOutcome",
        "ContractRatchetReport",
    ] {
        assert!(
            schemas.get(name).is_some_and(serde_json::Value::is_object),
            "missing contract schema {name} in OpenAPI: {}",
            schemas.keys().cloned().collect::<Vec<_>>().join(", ")
        );
    }
    let report = &schemas["ContractReport"];
    assert_eq!(report["properties"]["schema"]["type"], "string");
    assert!(report["properties"]["violations"].is_object());
    assert!(report["properties"]["summary"].is_object());
    assert!(
        report["properties"]["summary"]
            .get("$ref")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|reference| reference.contains("ContractSummary")),
        "{report}"
    );
}

#[test]
fn dead_surface_scan_run_on_disk_is_non_mutating() {
    let dir = std::env::temp_dir().join(format!(
        "coding-dead-surface-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(dir.join("contracts")).expect("temp dir");
    std::fs::write(dir.join("contracts/routes.json"), DS_ROUTES).expect("routes");
    std::fs::write(
        dir.join("contracts/dead_surface_allowlist.json"),
        DS_ALLOWLIST,
    )
    .expect("allowlist");
    std::fs::write(
        dir.join("contracts/dead_surface_baseline.json"),
        DS_BASELINE,
    )
    .expect("baseline");
    let report = scan::run(&dir, &spec(ContractMode::DeadSurface));
    let after = std::fs::read_to_string(dir.join("contracts/dead_surface_baseline.json"))
        .expect("baseline still readable");
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(after, DS_BASELINE);
    let ratchet = report.ratchet.as_ref().expect("ratchet");
    assert!(ratchet.present);
    // No client/resolver files exist in this minimal tree, so only the allowlisted route and
    // /health are excluded; the other five declared routes count as dead.
    assert_eq!(ratchet.current_total_dead, 5);
    assert!(!ratchet.passed);
}

#[test]
fn contract_job_input_round_trips_from_inline_spec() {
    let raw = r#"{"source":{"kind":"inline","files":[{"path":"a.py","text":"x"}]},"contract":{"mode":"graphql","paths":["src"]}}"#;
    let input: JobInput = serde_json::from_str(raw).expect("input parses");
    assert_eq!(
        input.contract.as_ref().map(|c| c.mode),
        Some(ContractMode::Graphql)
    );
}

const SIMPLE_ROUTES: &str = r#"
from fastapi import APIRouter
router = APIRouter(prefix="/api")
@router.get("/known")
async def known(): pass
"#;

fn fresh_temp_tree(label: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "coding-contract-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

#[test]
fn hundreds_of_parse_errors_are_capped_and_bounded() {
    let mut texts = BTreeMap::new();
    for index in 0..700 {
        texts.insert(
            format!("broken_{index:0>4}.py"),
            "def broken(:\n    pass\n".to_owned(),
        );
    }
    let loaded = LoadedTree::from_texts(texts);
    let report = scan::run_loaded(&loaded, ContractMode::Check);
    assert_eq!(report.summary.parse_errors, 700, "{report:#?}");
    assert_eq!(report.parse_errors.len(), MAX_CONTRACT_ITEMS);
    assert_eq!(report.status, "failed");
    assert!(!report.is_passed());
    assert!(!report.complete);
    assert!(report.summary.truncated);

    let bounded = report.clone().bounded(MAX_CHECK_OUTPUT_BYTES);
    let serialized = serde_json::to_string(&bounded).expect("serializes");
    assert!(
        serialized.len() <= MAX_CHECK_OUTPUT_BYTES,
        "bounded report is {} bytes, over {MAX_CHECK_OUTPUT_BYTES}",
        serialized.len()
    );
    assert_eq!(bounded.summary.parse_errors, 700);
    assert_eq!(bounded.status, "failed");
    assert!(!bounded.is_passed());
    assert!(!bounded.complete);
    assert!(bounded.summary.truncated);

    let json = report.bounded_json(MAX_CHECK_OUTPUT_BYTES);
    assert!(json.len() <= MAX_CHECK_OUTPUT_BYTES);
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("parses");
    assert_eq!(parsed["summary"]["parse_errors"], 700);
    assert_eq!(parsed["complete"], false);
    assert_ne!(parsed["status"], "passed");
}

#[test]
fn huge_allowlist_and_ratchet_detail_are_capped_and_bounded() {
    let entries: Vec<serde_json::Value> = (0..600)
        .map(|index| {
            serde_json::json!({
                "service": "specra-core",
                "method": "GET",
                "path": format!("/api/unknown-{index}"),
                "reason": ""
            })
        })
        .collect();
    let allowlist = serde_json::json!({ "entries": entries }).to_string();
    let mut per_service = serde_json::Map::new();
    for index in 0..600 {
        per_service.insert(format!("service-{index}"), serde_json::json!(0));
    }
    let baseline = serde_json::json!({
        "total_dead": 0,
        "per_service": per_service,
        "services": ["specra-core"]
    })
    .to_string();
    let mut texts = BTreeMap::new();
    texts.insert("contracts/routes.json".to_owned(), DS_ROUTES.to_owned());
    texts.insert(
        "contracts/dead_surface_allowlist.json".to_owned(),
        allowlist,
    );
    texts.insert("contracts/dead_surface_baseline.json".to_owned(), baseline);
    let loaded = LoadedTree::from_texts(texts);
    let report = scan::run_loaded(&loaded, ContractMode::DeadSurface);

    assert_eq!(report.status, "failed");
    assert!(!report.is_passed());
    assert!(report.summary.truncated);
    assert!(report.summary.violations >= 600);
    let allowlist = report.allowlist.as_ref().expect("allowlist report");
    assert!(!allowlist.valid);
    assert_eq!(allowlist.issues.len(), MAX_CONTRACT_ITEMS);
    let ratchet = report.ratchet.as_ref().expect("ratchet report");
    assert!(!ratchet.passed);
    assert_eq!(ratchet.per_service.len(), MAX_CONTRACT_ITEMS);
    assert!(report.violations.len() <= MAX_CONTRACT_ITEMS);

    let bounded = report.clone().bounded(MAX_CHECK_OUTPUT_BYTES);
    let serialized = serde_json::to_string(&bounded).expect("serializes");
    assert!(
        serialized.len() <= MAX_CHECK_OUTPUT_BYTES,
        "bounded report is {} bytes, over {MAX_CHECK_OUTPUT_BYTES}",
        serialized.len()
    );
    assert!(!bounded.is_passed());
    assert!(!bounded.complete);
    assert!(bounded.summary.truncated);
    assert_eq!(bounded.summary.violations, report.summary.violations);
    assert!(
        bounded
            .allowlist
            .as_ref()
            .is_some_and(|allowlist| allowlist.issues.len() <= MAX_CONTRACT_ITEMS)
    );
    let json = report.bounded_json(MAX_CHECK_OUTPUT_BYTES);
    assert!(json.len() <= MAX_CHECK_OUTPUT_BYTES);
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("parses");
    assert_ne!(parsed["status"], "passed");
    assert_eq!(parsed["complete"], false);
    assert_eq!(parsed["summary"]["truncated"], true);
}

#[tokio::test]
async fn runner_truncated_report_is_never_reported_passed() {
    let dir = fresh_temp_tree("runner-truncated-warnings");
    std::fs::write(dir.join("routes.py"), SIMPLE_ROUTES).expect("routes");
    let mut client = String::new();
    for index in 0..=MAX_CONTRACT_ITEMS {
        writeln!(
            client,
            "export async function f{index}(id: string) {{ return fetch(`/api/dynamic/${{id}}/thing{index}`, {{ method: 'GET' }}); }}"
        )
        .expect("write client");
    }
    std::fs::write(dir.join("app.ts"), client).expect("client");
    let result = coding::runner::contracts::execute(
        &spec(ContractMode::Check),
        &[(None, dir.clone())],
        RunnerResult::new(Status::Succeeded, ""),
    );
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(result.status, Status::Failed);
    let check = result.checks.first().expect("contract check");
    assert_eq!(check.status, CheckStatus::Failed);
    let contracts = result.contracts.as_ref().expect("contract report");
    assert_eq!(contracts.summary.warnings, MAX_CONTRACT_ITEMS + 1);
    assert!(contracts.summary.truncated);
    assert!(!contracts.complete);
    assert_eq!(contracts.status, "incomplete");
    assert!(!contracts.is_passed());
    assert!(contracts.warnings.len() <= MAX_CONTRACT_ITEMS);
    let tail = check.output_tail.as_deref().expect("output tail");
    assert!(tail.len() <= MAX_CHECK_OUTPUT_BYTES);
    let serialized = serde_json::to_string(&result).expect("serializes");
    assert!(
        serialized.len() < 256 * 1024,
        "result is {} bytes, over the worker's log read",
        serialized.len()
    );
}

#[tokio::test]
async fn runner_bounds_a_large_passed_report_and_does_not_report_it_passed() {
    let dir = fresh_temp_tree("runner-bounded-pass");
    std::fs::write(dir.join("routes.py"), SIMPLE_ROUTES).expect("routes");
    let long = "a".repeat(400);
    let mut client = String::new();
    for index in 0..150 {
        writeln!(
            client,
            "export async function g{index}(id: string) {{ return fetch(`/api/dynamic/${{id}}/{long}{index}`, {{ method: 'GET' }}); }}"
        )
        .expect("write client");
    }
    std::fs::write(dir.join("app.ts"), client).expect("client");

    let raw = scan::run(&dir, &spec(ContractMode::Check));
    assert!(
        raw.is_passed(),
        "precondition: the untrimmed report passes ({} warnings, {:?})",
        raw.warnings.len(),
        raw.violations
    );
    assert!(raw.summary.warnings <= MAX_CONTRACT_ITEMS);
    let raw_json = serde_json::to_string(&raw).expect("raw serializes");
    assert!(
        raw_json.len() > MAX_CHECK_OUTPUT_BYTES,
        "precondition: untrimmed report is {} bytes",
        raw_json.len()
    );

    let result = coding::runner::contracts::execute(
        &spec(ContractMode::Check),
        &[(None, dir.clone())],
        RunnerResult::new(Status::Succeeded, ""),
    );
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(result.status, Status::Failed);
    let check = result.checks.first().expect("contract check");
    assert_eq!(check.status, CheckStatus::Failed);
    let contracts = result.contracts.as_ref().expect("contract report");
    assert!(!contracts.is_passed());
    assert_eq!(contracts.status, "incomplete");
    assert!(!contracts.complete);
    assert!(contracts.summary.truncated);
    assert_eq!(contracts.summary.warnings, raw.summary.warnings);
    let serialized = serde_json::to_string(contracts).expect("contract report serializes");
    assert!(
        serialized.len() <= MAX_CHECK_OUTPUT_BYTES,
        "typed report is {} bytes, over {MAX_CHECK_OUTPUT_BYTES}",
        serialized.len()
    );
    let tail = check.output_tail.as_deref().expect("output tail");
    assert!(tail.len() <= MAX_CHECK_OUTPUT_BYTES);
    let parsed: serde_json::Value = serde_json::from_str(tail).expect("tail parses");
    assert_ne!(parsed["status"], "passed");
    assert_eq!(parsed["complete"], false);
}

#[tokio::test]
async fn runner_bounds_a_huge_allowlist_report_and_keeps_the_counts() {
    let dir = fresh_temp_tree("runner-huge-allowlist");
    std::fs::create_dir_all(dir.join("contracts")).expect("contracts dir");
    std::fs::write(dir.join("contracts/routes.json"), DS_ROUTES).expect("routes");
    let entries: Vec<serde_json::Value> = (0..600)
        .map(|index| {
            serde_json::json!({
                "service": "specra-core",
                "method": "GET",
                "path": format!("/api/unknown-{index}"),
                "reason": ""
            })
        })
        .collect();
    let allowlist = serde_json::json!({ "entries": entries }).to_string();
    let baseline = serde_json::json!({
        "total_dead": 0,
        "per_service": { "specra-core": 0 },
        "services": ["specra-core"]
    })
    .to_string();
    std::fs::write(dir.join("contracts/dead_surface_allowlist.json"), allowlist)
        .expect("allowlist");
    std::fs::write(dir.join("contracts/dead_surface_baseline.json"), baseline).expect("baseline");

    let result = coding::runner::contracts::execute(
        &spec(ContractMode::DeadSurface),
        &[(None, dir.clone())],
        RunnerResult::new(Status::Succeeded, ""),
    );
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(result.status, Status::Failed);
    let check = result.checks.first().expect("contract check");
    assert_eq!(check.status, CheckStatus::Failed);
    let contracts = result.contracts.as_ref().expect("contract report");
    assert_eq!(contracts.status, "failed");
    assert!(!contracts.is_passed());
    assert!(!contracts.complete);
    assert!(contracts.summary.truncated);
    assert!(contracts.summary.violations >= 600);
    let serialized = serde_json::to_string(contracts).expect("contract report serializes");
    assert!(
        serialized.len() <= MAX_CHECK_OUTPUT_BYTES,
        "typed report is {} bytes, over {MAX_CHECK_OUTPUT_BYTES}",
        serialized.len()
    );
    let tail = check.output_tail.as_deref().expect("output tail");
    assert!(tail.len() <= MAX_CHECK_OUTPUT_BYTES);
    let parsed: serde_json::Value = serde_json::from_str(tail).expect("tail parses");
    assert_eq!(
        parsed["summary"]["violations"],
        contracts.summary.violations
    );
    assert_eq!(parsed["complete"], false);
    assert_ne!(parsed["status"], "passed");
}
