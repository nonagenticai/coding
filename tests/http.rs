//! HTTP-level tests.
//!
//! Validation and routing tests need no database: the pool is lazy and never connects. The one
//! create-job happy path must reach the store, so it runs against `TEST_DATABASE_URL` and fails
//! closed when that is absent (never skips) — the same rule as `tests/worker.rs`.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::get;
use http_body_util::BodyExt;
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;

use coding::tenant::TenantId;
use coding::{AppState, app, openapi};

#[path = "support/stored_zip.rs"]
mod stored_zip;
#[path = "support/tenant_seed.rs"]
mod tenant_seed;

/// A repository the read tests allowlist, and a full commit for `repo_file`.
const READ_REPO: &str = "fixture/read";
const READ_COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

fn state_with(default_tenant: Option<&str>) -> AppState {
    let pool = PgPoolOptions::new()
        .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
        .expect("lazy pool");
    AppState {
        pool,
        default_tenant: default_tenant.map(str::to_owned),
        source_repos: Vec::new(),
        output_repos: Vec::new(),
        github_app: None,
        create_orgs: Vec::new(),
        github_admin_repos: Vec::new(),
        mcp_http: None,
        github_key_root: None,
        admitted_tenants: coding::tenant::AdmittedTenants::Unrestricted,
    }
}

fn state() -> AppState {
    state_with(None)
}

/// State whose read allowlist is exactly `repos`. The route refuses a read before the store, so a
/// lazy pool is enough.
fn state_allowlisting(repos: &[&str]) -> AppState {
    let mut state = state();
    state.source_repos = repos.iter().map(|repo| (*repo).to_owned()).collect();
    state
}

async fn body_json(resp: axum::response::Response) -> serde_json::Value {
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    serde_json::from_slice(&bytes).expect("json body")
}

#[tokio::test]
async fn health_returns_ok_with_build_identity() {
    for path in ["/health", "/api/health"] {
        let resp = app(state())
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{path}");
        assert_eq!(
            body_json(resp).await,
            serde_json::json!({
                "status": "ok",
                "version": env!("CARGO_PKG_VERSION"),
                "build": coding::BUILD_STAMP,
            }),
            "{path}"
        );
    }
    // One build identity everywhere: `<version> build <stamp>`.
    assert_eq!(
        coding::BUILD_VERSION,
        format!("{} build {}", coding::VERSION, coding::BUILD_STAMP)
    );
    assert_ne!(coding::BUILD_STAMP, "");
    let spec = serde_json::to_value(openapi()).unwrap();
    let properties = &spec["components"]["schemas"]["Health"]["properties"];
    assert!(properties["status"].is_object(), "{spec:#}");
    assert!(properties["version"].is_object(), "{spec:#}");
    assert!(properties["build"].is_object(), "{spec:#}");
}

#[tokio::test]
async fn unknown_route_is_404() {
    let resp = app(state())
        .oneshot(Request::get("/nope").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn openapi_documents_the_job_contract() {
    let spec = serde_json::to_value(openapi()).unwrap();
    assert!(spec["openapi"].as_str().unwrap().starts_with("3."));
    assert_eq!(spec["info"]["title"], env!("CARGO_PKG_NAME"));
    for (path, method) in [
        ("/health", "get"),
        ("/api/health", "get"),
        ("/api/health/ready", "get"),
        ("/api/jobs", "post"),
        ("/api/jobs/status", "post"),
        ("/api/jobs/{id}", "get"),
        ("/api/jobs/{id}/cancel", "post"),
        ("/api/jobs/{id}/events", "get"),
        ("/api/jobs/list", "post"),
        ("/api/jobs/files", "post"),
        ("/api/jobs/files/upload", "post"),
        ("/api/jobs/artifacts", "post"),
        ("/api/jobs/artifacts/upload", "post"),
        ("/api/jobs/cancel", "post"),
        ("/api/jobs/events", "post"),
        ("/api/sources", "post"),
        ("/api/sources/{id}/blob", "get"),
    ] {
        assert!(
            spec["paths"][path][method].is_object(),
            "missing {method} {path} in OpenAPI: {spec:#}"
        );
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: one document asserts the full static capability contract.
async fn capabilities_route_is_static_and_in_openapi() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    let resp = app(state())
        .oneshot(
            Request::get("/api/capabilities")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let doc: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(doc["service"], "coding");
    let profiles = doc["profiles"].as_array().expect("profiles array");
    assert_ne!(profiles.len(), 0);
    let rust = profiles
        .iter()
        .find(|profile| profile["name"] == "rust")
        .expect("rust profile");
    assert_eq!(rust["coverage"], true);
    assert_eq!(rust["test_discovery"], true);
    assert!(rust["coverage_formats"].is_array());
    assert!(rust["markers"].is_array());
    assert!(rust["job_kinds"].is_array());
    assert!(rust["test_types"].is_array());
    let js = profiles
        .iter()
        .find(|profile| profile["name"] == "js")
        .expect("js profile");
    assert_eq!(js["coverage"], true);
    assert_eq!(js["test_discovery"], true);
    assert_eq!(js["list_tests"], true);
    assert_eq!(
        js["test_types"],
        serde_json::json!(["unit", "integration", "e2e"])
    );
    let unsupported = doc["unsupported_kinds"]
        .as_array()
        .expect("unsupported kinds");
    assert!(
        unsupported
            .iter()
            .any(|kind| kind.as_str() == Some("parity_perf")),
        "parity_perf remains refused: {unsupported:?}"
    );
    for implemented in ["parity_schema", "parity_behaviour"] {
        assert!(
            !unsupported
                .iter()
                .any(|kind| kind.as_str() == Some(implemented)),
            "{implemented} is implemented and must not be unsupported"
        );
        assert!(
            doc["job_kinds"].as_array().is_some_and(|kinds| kinds
                .iter()
                .any(|kind| kind["name"] == implemented && kind["execution"] == "pod")),
            "{implemented} must be listed as a pod job kind"
        );
    }
    let java = profiles
        .iter()
        .find(|profile| profile["name"] == "java")
        .expect("java profile");
    assert_eq!(java["coverage"], true);
    assert_eq!(java["coverage_formats"], serde_json::json!(["jacoco-xml"]));
    assert_eq!(java["test_discovery"], true);
    assert_eq!(java["list_tests"], true);
    assert_eq!(
        java["test_types"],
        serde_json::json!(["unit", "integration"])
    );
    let csharp = profiles
        .iter()
        .find(|profile| profile["name"] == "csharp")
        .expect("csharp profile");
    assert_eq!(csharp["coverage"], true);
    assert_eq!(
        csharp["coverage_formats"],
        serde_json::json!(["cobertura-xml"])
    );
    assert_eq!(csharp["test_discovery"], true);
    assert!(
        doc["job_kinds"]
            .as_array()
            .is_some_and(|kinds| kinds.iter().any(|kind| kind["name"] == "test"))
    );
    let runner = &doc["runner_capabilities"];
    assert_eq!(runner["coverage"], true);
    assert_eq!(runner["list_tests"], true);
    assert_eq!(runner["race"], true);
    assert_eq!(runner["repo_file_refs"], true);
    assert_eq!(runner["java"], true);
    assert_eq!(runner["csharp"], true);
    assert_eq!(runner["analyze_exhaustive"], true);
    assert_eq!(
        runner["build_selection"], false,
        "CODING_RUNNER_BUILD_SELECTION is not set, so such a job would be refused"
    );
    assert_eq!(runner["dependency_upgrade"], true);
    assert_eq!(
        runner["dependency_upgrade_profiles"],
        serde_json::json!(["rust", "python", "js", "go"])
    );
    assert_eq!(
        runner["dependency_upgrade_modes"],
        serde_json::json!(["in_range", "latest"])
    );
    assert!(runner["profiles"].is_array());
    assert_eq!(
        doc["duplication_modes"],
        serde_json::json!(["bounded", "exhaustive"])
    );

    let families = doc["analyze_families"]
        .as_array()
        .expect("analyze families");
    assert_eq!(families.len(), 10);
    let duplication = families
        .iter()
        .find(|family| family["name"] == "duplication")
        .expect("duplication family");
    assert_eq!(duplication["result_key"], "duplication");
    assert!(
        duplication["thresholds"]
            .as_array()
            .is_some_and(|thresholds| !thresholds.is_empty())
    );
    assert!(
        duplication["caps"]
            .as_array()
            .is_some_and(|caps| !caps.is_empty())
    );
    assert!(
        duplication["supported_ecosystems"]
            .as_array()
            .is_some_and(|ecosystems| ecosystems.contains(&serde_json::json!("rust")))
    );
    for schema in [
        "coding.duplication/2",
        "coding.duplication/3",
        "coding.duplication/4",
        "coding.duplication/5",
        "coding.duplication/6",
    ] {
        assert!(
            doc["schemas"]
                .as_array()
                .is_some_and(|schemas| schemas.contains(&serde_json::json!(schema))),
            "capabilities must advertise {schema}"
        );
    }
    let checks = doc["scan_checks"].as_array().expect("scan checks");
    for name in ["secret", "dependencies", "iac"] {
        assert!(
            checks
                .iter()
                .any(|check| check["name"] == name && check["description"].is_string()),
            "missing scan check {name}: {checks:?}"
        );
    }
    let analyze = doc["job_kinds"]
        .as_array()
        .expect("job kinds")
        .iter()
        .find(|kind| kind["name"] == "analyze")
        .expect("analyze kind");
    assert_eq!(analyze["execution"], "pod");
    assert!(analyze["title"].is_string());
    assert!(analyze["description"].is_string());
    assert_eq!(analyze["requires_source"], true);
    assert!(
        analyze["source_kinds"]
            .as_array()
            .is_some_and(|kinds| kinds.contains(&serde_json::json!("upload")))
    );
    let sources = &doc["sources"];
    assert_eq!(
        sources["upload"]["max_compressed_bytes"].as_u64(),
        Some(256 * 1024 * 1024)
    );
    assert_eq!(
        sources["upload"]["max_expanded_bytes"].as_u64(),
        Some(1024 * 1024 * 1024)
    );
    assert_eq!(sources["upload"]["max_entries"].as_u64(), Some(100_000));
    assert_eq!(
        sources["upload"]["max_file_bytes"].as_u64(),
        Some(32 * 1024 * 1024)
    );
    assert_eq!(sources["inline"]["max_bytes"].as_u64(), Some(48 * 1024));
    assert_eq!(sources["git"]["enabled"], false);
    assert_eq!(sources["git"]["host"], "github.com");
    assert_eq!(sources["git"]["allowlist_only"], true);
    let presets = doc["presets"].as_array().expect("presets");
    assert!(presets.iter().any(|preset| {
        preset["id"] == "find_duplicate_code"
            && preset["kind"] == "analyze"
            && preset["families"] == serde_json::json!(["duplication"])
    }));
    assert!(presets.iter().any(|preset| preset["kind"] == "scan"));
    assert!(
        serde_json::to_value(openapi()).unwrap()["paths"]["/api/capabilities"]["get"].is_object(),
        "GET /api/capabilities must be in the OpenAPI document"
    );
}

#[tokio::test]
async fn capabilities_reflect_git_source_allowlist_without_leaking_entries() {
    let resp = app(state_allowlisting(&["private/repo"]))
        .oneshot(
            Request::get("/api/capabilities")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let body = String::from_utf8_lossy(&bytes);
    assert!(
        !body.contains("private/repo"),
        "git allowlist entries must not leak into capabilities: {body}"
    );
    let doc: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(doc["sources"]["git"]["enabled"], true);
    assert_eq!(doc["sources"]["git"]["host"], "github.com");
    assert_eq!(doc["sources"]["git"]["allowlist_only"], true);
}

#[tokio::test]
async fn docs_openapi_json_serves_the_same_document() {
    let expected = serde_json::to_value(openapi()).unwrap();
    let mut bodies = Vec::new();
    for path in ["/api/openapi.json", "/docs/openapi.json"] {
        let resp = app(state())
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{path}");
        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        assert!(
            content_type.starts_with("application/json"),
            "{path}: content-type {content_type:?}"
        );
        bodies.push(resp.into_body().collect().await.unwrap().to_bytes());
    }
    assert_eq!(bodies[0], bodies[1], "both paths serve one document");
    let first: serde_json::Value = serde_json::from_slice(&bodies[0]).expect("json body");
    assert_eq!(first, expected, "the served document is --print-openapi");
}

#[tokio::test]
async fn job_routes_reject_a_missing_tenant() {
    for path in ["/api/jobs", "/api/jobs/status"] {
        let resp = app(state())
            .oneshot(
                Request::post(path)
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"kind":"test"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{path}");
        let body = body_json(resp).await;
        assert_eq!(body["error"]["code"], "unauthorized", "{body}");
    }
}

fn tenant_app(default: Option<&'static str>) -> Router {
    Router::new()
        .route("/t", get(|t: TenantId| async move { t.0 }))
        .with_state(state_with(default))
}

async fn tenant_call(default: Option<&'static str>, header: Option<&str>) -> (StatusCode, Vec<u8>) {
    let mut req = Request::get("/t");
    if let Some(h) = header {
        req = req.header("x-tenant-id", h);
    }
    let resp = tenant_app(default)
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let body = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, body)
}

#[tokio::test]
async fn tenant_extractor_accepts_trusted_header() {
    let (status, body) = tenant_call(None, Some("5f868d42-aaaa-bbbb")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"5f868d42-aaaa-bbbb");
}

#[tokio::test]
async fn tenant_extractor_rejects_missing_or_invalid_header() {
    for h in [None, Some(""), Some("  "), Some("a b"), Some("../x")] {
        let (status, body) = tenant_call(None, h).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "header {h:?}");
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(
            v["error"]["message"]
                .as_str()
                .unwrap()
                .contains("X-Tenant-Id"),
            "{v}"
        );
    }
    let long = "a".repeat(129);
    assert_eq!(
        tenant_call(None, Some(&long)).await.0,
        StatusCode::UNAUTHORIZED
    );
}

/// A deployment that names a default tenant accepts in-cluster callers with no header; an
/// explicit header still wins.
#[tokio::test]
async fn configured_default_tenant_is_used_only_when_the_header_is_absent() {
    let (status, body) = tenant_call(Some("platform"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"platform");

    let (status, body) = tenant_call(Some("platform"), Some("explicit")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"explicit");
}

async fn post_job(
    state: AppState,
    tenant: &str,
    body: serde_json::Value,
) -> axum::response::Response {
    app(state)
        .oneshot(
            Request::post("/api/jobs")
                .header("content-type", "application/json")
                .header("x-tenant-id", tenant)
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn create_job_without_a_source_is_400_for_test_lint_build() {
    for kind in ["test", "lint", "build"] {
        let resp = post_job(
            state(),
            "contract-tenant",
            serde_json::json!({ "kind": kind }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{kind}");
        let body = body_json(resp).await;
        assert_eq!(body["error"]["code"], "invalid_job_input", "{kind}: {body}");
        assert_eq!(
            body["error"]["message"],
            format!("kind {kind} requires input.source or input.sources")
        );
        assert_eq!(body["error"]["retryable"], false);
    }
}

#[tokio::test]
async fn create_job_rejects_invalid_duplication_v6_mode_budget_and_cursor() {
    let source = serde_json::json!({
        "kind": "inline",
        "files": [{"path": "a.py", "text": "def add(a, b):\n    return a + b\n"}]
    });
    let request = |duplication: serde_json::Value| {
        serde_json::json!({
            "kind": "analyze",
            "input": {
                "source": source.clone(),
                "analyze": {"families": ["duplication"], "duplication": duplication}
            }
        })
    };
    for (duplication, needle) in [
        (
            serde_json::json!({"cursor": "pairs:1"}),
            "cursor is only valid",
        ),
        (
            serde_json::json!({"mode": "bounded", "cursor": "pairs:1"}),
            "cursor is only valid",
        ),
        (
            serde_json::json!({"budget": {"max_pairs_verified": 10}}),
            "budget is only valid",
        ),
        (
            serde_json::json!({"mode": "bounded", "budget": {"max_pairs_verified": 10}}),
            "budget is only valid",
        ),
        (
            serde_json::json!({"mode": "exhaustive", "cursor": "not-a-cursor"}),
            "malformed",
        ),
        (
            serde_json::json!({"mode": "exhaustive", "cursor": "pairs:01"}),
            "malformed",
        ),
        (
            serde_json::json!({"mode": "exhaustive", "cursor": ""}),
            "malformed",
        ),
        (
            serde_json::json!({"mode": "exhaustive", "budget": {"max_pairs_verified": 0}}),
            "max_pairs_verified",
        ),
    ] {
        let resp = post_job(state(), "contract-tenant", request(duplication.clone())).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{duplication}");
        let body = body_json(resp).await;
        assert_eq!(
            body["error"]["code"], "invalid_job_input",
            "{duplication}: {body}"
        );
        let message = body["error"]["message"].as_str().unwrap_or_default();
        assert!(
            message.contains(needle),
            "{duplication}: expected {needle:?} in {message:?}"
        );
    }
    // Unknown mode values are refused by the closed schema.
    let resp = post_job(
        state(),
        "contract-tenant",
        request(serde_json::json!({"mode": "deep"})),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(resp).await["error"]["code"], "invalid_job_input");
}

#[tokio::test]
async fn create_job_with_an_escaping_path_is_400() {
    let resp = post_job(
        state(),
        "contract-tenant",
        serde_json::json!({
            "kind": "test",
            "input": {"source": {"kind": "inline", "files": [
                {"path": "../escape.rs", "text": "fn main() {}"}
            ]}}
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = body_json(resp).await;
    assert_eq!(body["error"]["code"], "invalid_job_input");
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("escapes the source tree"),
        "{body}"
    );
}

#[tokio::test]
async fn create_job_with_an_oversize_inline_source_is_400() {
    let text = "x".repeat(48 * 1024 + 1);
    let resp = post_job(
        state(),
        "contract-tenant",
        serde_json::json!({
            "kind": "build",
            "input": {"source": {"kind": "inline", "files": [
                {"path": "src/lib.rs", "text": text}
            ]}}
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = body_json(resp).await;
    assert_eq!(body["error"]["code"], "invalid_job_input");
    assert_eq!(
        body["error"]["message"],
        "inline source is 49153 bytes, over the 49152-byte cap"
    );
}

#[tokio::test]
async fn create_job_with_both_source_forms_is_400() {
    let resp = post_job(
        state(),
        "contract-tenant",
        serde_json::json!({
            "kind": "check",
            "input": {
                "source": {"kind": "git", "url": "https://github.com/o/one"},
                "sources": [{"name": "target", "profile": "rust",
                             "source": {"kind": "git", "url": "https://github.com/o/two"}}]
            }
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = body_json(resp).await;
    assert_eq!(body["error"]["code"], "invalid_job_input");
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("mutually exclusive")),
        "{body}"
    );
}

#[tokio::test]
async fn create_job_with_an_unsafe_source_name_is_400() {
    for name in ["Target", "../target", "target/one", ""] {
        let resp = post_job(
            state(),
            "contract-tenant",
            serde_json::json!({
                "kind": "check",
                "input": {"sources": [
                    {"name": name, "profile": "rust",
                     "source": {"kind": "git", "url": "https://github.com/o/r"}}
                ]}
            }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{name:?}");
        let body = body_json(resp).await;
        assert_eq!(body["error"]["code"], "invalid_job_input", "{name:?}");
    }
}

#[tokio::test]
async fn image_scan_requires_an_image_ref() {
    let resp = post_job(
        state(),
        "contract-tenant",
        serde_json::json!({ "kind": "image_scan" }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = body_json(resp).await;
    assert_eq!(body["error"]["code"], "invalid_job_input");
    assert_eq!(body["error"]["retryable"], false);
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("input.image")),
        "{body}"
    );
}

#[tokio::test]
async fn image_is_refused_on_kinds_that_scan_a_tree() {
    for kind in [
        "test",
        "check",
        "scan",
        "analyze",
        "sbom",
        "sbom_vulns",
        "crate_map",
    ] {
        let resp = post_job(
            state(),
            "contract-tenant",
            serde_json::json!({
                "kind": kind,
                "input": {
                    "image": "ghcr.io/nonagenticai/coding:1.2.3",
                    "source": {"kind": "inline",
                               "files": [{"path": "Cargo.toml", "text": ""}]}
                }
            }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{kind}");
        let body = body_json(resp).await;
        assert_eq!(body["error"]["code"], "invalid_job_input", "{kind}: {body}");
        assert!(
            body["error"]["message"]
                .as_str()
                .is_some_and(|message| message.contains("must not set input.image")),
            "{kind}: {body}"
        );
    }
}

#[tokio::test]
async fn report_and_mutating_kinds_accept_multi_source_validation() {
    let (mut state, pool) = state_with_db().await;
    let tenant = unique_tenant("http-multi-validate");
    let root = tenant_seed::seed_tenant(&pool, &tenant, "1", "2", &["o/*"], &[], None, &[]).await;
    state.github_key_root = Some(root.path().to_path_buf());
    for kind in [
        "crate_map",
        "dependency_upgrade",
        "sbom",
        "sbom_vulns",
        "format",
        "lock",
        "analyze",
        "scan",
    ] {
        let resp = post_job(
            state.clone(),
            &tenant,
            serde_json::json!({
                "kind": kind,
                "input": {"sources": [
                    {"name": "target", "profile": "rust",
                     "source": {"kind": "git", "url": "https://github.com/o/one"}},
                    {"name": "origin", "profile": "python", "root": "services/one",
                     "source": {"kind": "git", "url": "https://github.com/o/two"}}
                ]}
            }),
        )
        .await;
        let status = resp.status();
        let body = body_json(resp).await;
        assert_ne!(
            status,
            StatusCode::BAD_REQUEST,
            "{kind} should pass input validation: {body}"
        );
        if status != StatusCode::ACCEPTED {
            assert_ne!(body["error"]["code"], "invalid_job_input", "{kind}: {body}");
        }
    }
    sqlx::query("DELETE FROM jobs WHERE tenant_id = $1")
        .bind(&tenant)
        .execute(&pool)
        .await
        .expect("cleanup");
    tenant_seed::cleanup_config(&pool, &tenant).await;
    pool.close().await;
}

#[tokio::test]
async fn an_image_ref_cannot_start_with_a_dash() {
    for image in ["-rm", "--force", "-"] {
        let resp = post_job(
            state(),
            "contract-tenant",
            serde_json::json!({ "kind": "image_scan", "input": {"image": image} }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{image:?}");
        let body = body_json(resp).await;
        assert_eq!(
            body["error"]["code"], "invalid_job_input",
            "{image:?}: {body}"
        );
        assert!(
            body["error"]["message"]
                .as_str()
                .is_some_and(|message| message.contains("input.image")),
            "{image:?}: {body}"
        );
    }
}

/// A tenant id unique to this process and run, so the DB-backed test cannot collide with another
/// test binary using the same Postgres.
fn unique_tenant(prefix: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    format!("{prefix}-{}-{nanos}", std::process::id())
}

/// State backed by a real Postgres 18. Fails closed: a store test must never pass by skipping.
async fn state_with_db() -> (AppState, sqlx::PgPool) {
    let url = std::env::var("TEST_DATABASE_URL").expect(
        "TEST_DATABASE_URL must point at a real Postgres 18: the create-job HTTP test never skips",
    );
    let pool = coding::db::connect(&url)
        .await
        .expect("connect TEST_DATABASE_URL");
    coding::db::migrate(&pool)
        .await
        .expect("migrate TEST_DATABASE_URL");
    (
        AppState {
            pool: pool.clone(),
            default_tenant: None,
            source_repos: vec![READ_REPO.to_owned()],
            output_repos: Vec::new(),
            github_app: None,
            create_orgs: Vec::new(),
            github_admin_repos: Vec::new(),
            mcp_http: None,
            github_key_root: None,
            admitted_tenants: coding::tenant::AdmittedTenants::Unrestricted,
        },
        pool,
    )
}

/// A read for a repository off the allowlist is refused at create time, before any GitHub call.
#[tokio::test]
async fn a_read_job_for_a_non_allowlisted_repo_is_refused() {
    let (mut state, pool) = state_with_db().await;
    let tenant = unique_tenant("http-read-deny");
    let root =
        tenant_seed::seed_tenant(&pool, &tenant, "1", "2", &["allowed/repo"], &[], None, &[]).await;
    state.github_key_root = Some(root.path().to_path_buf());
    let resp = post_job(
        state,
        &tenant,
        serde_json::json!({
            "kind": "repo_tree",
            "input": {"read": {"repo": "evil/repo", "ref": "main"}}
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let body = body_json(resp).await;
    assert_eq!(body["error"]["code"], "source_repo_not_allowed", "{body}");
    assert_eq!(body["error"]["retryable"], false, "{body}");
    tenant_seed::cleanup_config(&pool, &tenant).await;
    pool.close().await;
}

/// A read job for an allowlisted repository is created; an unknown field inside `read` is a 400.
#[tokio::test]
async fn a_read_job_is_created() {
    let (mut state, pool) = state_with_db().await;
    let tenant = unique_tenant("http-read");
    let root =
        tenant_seed::seed_tenant(&pool, &tenant, "1", "2", &[READ_REPO], &[], None, &[]).await;
    state.github_key_root = Some(root.path().to_path_buf());

    let resp = post_job(
        state.clone(),
        &tenant,
        serde_json::json!({
            "kind": "repo_tree",
            "input": {"read": {"repo": READ_REPO, "ref": "main", "limit": 100}}
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let body = body_json(resp).await;
    assert_eq!(body["kind"], "repo_tree", "{body}");
    assert_eq!(body["status"], "queued", "{body}");

    // The typed read survives the trip to jsonb; the branch ref and limit are stored as sent.
    let stored: serde_json::Value =
        sqlx::query_scalar("SELECT input FROM jobs WHERE tenant_id = $1")
            .bind(&tenant)
            .fetch_one(&pool)
            .await
            .expect("stored job");
    assert_eq!(stored["read"]["repo"], READ_REPO, "{stored}");
    assert_eq!(stored["read"]["ref"], "main", "{stored}");
    assert_eq!(stored["read"]["limit"], 100, "{stored}");

    // A misspelt field inside `read` is the service's 400 envelope, not a silent drop.
    let resp = post_job(
        state,
        &tenant,
        serde_json::json!({
            "kind": "repo_file",
            "input": {"read": {
                "repo": READ_REPO, "ref": READ_COMMIT, "path": "Cargo.toml", "bogus": 1
            }}
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = body_json(resp).await;
    assert_eq!(body["error"]["code"], "invalid_job_input", "{body}");

    sqlx::query("DELETE FROM jobs WHERE tenant_id = $1")
        .bind(&tenant)
        .execute(&pool)
        .await
        .expect("cleanup");
    tenant_seed::cleanup_config(&pool, &tenant).await;
    pool.close().await;
}

#[tokio::test]
async fn create_job_with_an_inline_source_is_202_and_stores_the_typed_input() {
    let (state, pool) = state_with_db().await;
    let tenant = unique_tenant("http-inline");

    let resp = post_job(
        state,
        &tenant,
        serde_json::json!({
            "kind": "test",
            "input": {"source": {"kind": "inline", "files": [
                {"path": "Cargo.toml", "text": "[package]\nname = \"x\"\n"}
            ]}}
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let body = body_json(resp).await;
    assert_eq!(body["kind"], "test");
    assert_eq!(body["status"], "queued");
    assert!(
        body["id"].as_str().is_some_and(|id| !id.is_empty()),
        "{body}"
    );

    // The source survives the trip to jsonb: the route serialized the typed input, it did not
    // drop it or store the raw request body.
    let stored: serde_json::Value =
        sqlx::query_scalar("SELECT input FROM jobs WHERE tenant_id = $1")
            .bind(&tenant)
            .fetch_one(&pool)
            .await
            .expect("stored job");
    assert_eq!(stored["source"]["kind"], "inline");
    assert_eq!(stored["source"]["files"][0]["path"], "Cargo.toml");
    assert_eq!(
        stored["source"]["files"][0]["text"],
        serde_json::Value::String("[package]\nname = \"x\"\n".to_owned())
    );

    sqlx::query("DELETE FROM jobs WHERE tenant_id = $1")
        .bind(&tenant)
        .execute(&pool)
        .await
        .expect("cleanup");
    pool.close().await;
}

#[tokio::test]
async fn a_multi_source_job_is_202_and_stores_every_named_source() {
    let (mut state, pool) = state_with_db().await;
    let tenant = unique_tenant("http-sources");
    let root = tenant_seed::seed_tenant(&pool, &tenant, "1", "2", &["o/*"], &[], None, &[]).await;
    state.github_key_root = Some(root.path().to_path_buf());

    let resp = post_job(
        state,
        &tenant,
        serde_json::json!({
            "kind": "check",
            "input": {"sources": [
                {"name": "target", "profile": "rust",
                 "source": {"kind": "git", "url": "https://github.com/o/target-rs", "ref": "abc"}},
                {"name": "source-1", "profile": "python",
                 "source": {"kind": "git", "url": "https://github.com/o/source-py", "ref": "def"}}
            ]}
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let body = body_json(resp).await;
    assert_eq!(body["status"], "queued");

    let stored: serde_json::Value =
        sqlx::query_scalar("SELECT input FROM jobs WHERE tenant_id = $1")
            .bind(&tenant)
            .fetch_one(&pool)
            .await
            .expect("stored job");
    assert!(stored.get("source").is_none());
    assert_eq!(stored["sources"][0]["name"], "target");
    assert_eq!(stored["sources"][0]["profile"], "rust");
    assert_eq!(stored["sources"][1]["profile"], "python");
    assert_eq!(stored["sources"][1]["source"]["ref"], "def");

    sqlx::query("DELETE FROM jobs WHERE tenant_id = $1")
        .bind(&tenant)
        .execute(&pool)
        .await
        .expect("cleanup");
    tenant_seed::cleanup_config(&pool, &tenant).await;
    pool.close().await;
}

#[tokio::test]
async fn a_python_job_stores_its_profile_and_a_rust_job_omits_the_default() {
    let (state, pool) = state_with_db().await;
    let tenant = unique_tenant("http-profile");

    let resp = post_job(
        state.clone(),
        &tenant,
        serde_json::json!({
            "kind": "lint",
            "input": {
                "profile": "python",
                "source": {"kind": "inline", "files": [
                    {"path": "pyproject.toml", "text": "[project]\nname = \"x\"\n"}
                ]}
            }
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let python: serde_json::Value = sqlx::query_scalar(
        "SELECT input FROM jobs WHERE tenant_id = $1 AND input->>'profile' = 'python'",
    )
    .bind(&tenant)
    .fetch_one(&pool)
    .await
    .expect("the python job's stored input");
    assert_eq!(python["source"]["kind"], "inline");

    let resp = post_job(
        state,
        &tenant,
        serde_json::json!({
            "kind": "lint",
            "input": {"source": {"kind": "inline", "files": [
                {"path": "Cargo.toml", "text": "[package]\nname = \"x\"\n"}
            ]}}
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    // The default is not serialized: a runner image built before profiles existed denies
    // unknown fields, so a Rust job must store exactly the input it stored before.
    let rust_with_a_profile: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM jobs
          WHERE tenant_id = $1 AND input ? 'profile' AND input->>'profile' <> 'python'",
    )
    .bind(&tenant)
    .fetch_one(&pool)
    .await
    .expect("count rust jobs carrying a profile");
    assert_eq!(
        rust_with_a_profile, 0,
        "a rust job must not carry a profile key"
    );

    sqlx::query("DELETE FROM jobs WHERE tenant_id = $1")
        .bind(&tenant)
        .execute(&pool)
        .await
        .expect("cleanup");
    pool.close().await;
}

#[tokio::test]
async fn an_unknown_profile_is_rejected_at_the_edge() {
    let resp = post_job(
        state(),
        "contract-tenant",
        serde_json::json!({
            "kind": "lint",
            "input": {
                "profile": "golang",
                "source": {"kind": "inline", "files": [{"path": "go.mod", "text": "module x\n"}]}
            }
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = body_json(resp).await;
    assert_eq!(body["error"]["code"], "invalid_job_input", "{body}");
}

/// A small, valid archive: the same packer the client uses.
fn sample_archive() -> Vec<u8> {
    coding::source_archive::pack(&[
        coding::source_archive::PackFile {
            path: "Cargo.toml".to_owned(),
            data: b"[package]\nname = \"sample\"\n".to_vec(),
            executable: false,
            symlink: false,
        },
        coding::source_archive::PackFile {
            path: "src/lib.rs".to_owned(),
            data: b"pub fn f() {}\n".to_vec(),
            executable: false,
            symlink: false,
        },
    ])
    .expect("pack")
}

async fn post_source(state: AppState, tenant: &str, body: Vec<u8>) -> axum::response::Response {
    app(state)
        .oneshot(
            Request::post("/api/sources")
                .header("content-type", "application/gzip")
                .header("x-tenant-id", tenant)
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn upload_rejects_a_missing_tenant_a_bad_archive_and_an_oversize_body() {
    let resp = app(state())
        .oneshot(
            Request::post("/api/sources")
                .header("content-type", "application/gzip")
                .body(Body::from(sample_archive()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let resp = post_source(state(), "contract-tenant", b"not a gzip tar".to_vec()).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = body_json(resp).await;
    assert_eq!(body["error"]["code"], "invalid_request", "{body}");

    // One byte over the cap, and the route refuses before storing anything.
    let mut oversize = sample_archive();
    oversize.resize(coding::source_archive::MAX_COMPRESSED_BYTES + 1, 0);
    let resp = post_source(state(), "contract-tenant", oversize).await;
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let body = body_json(resp).await;
    assert_eq!(body["error"]["code"], "payload_too_large", "{body}");
}

/// An archive the client would never build: a real gzip tar whose single entry escapes the tree.
fn escaping_archive() -> Vec<u8> {
    use std::io::Write;
    let mut tar = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_size(1);
    header.set_mode(0o644);
    header.set_mtime(0);
    let name = b"../evil";
    let gnu = header.as_gnu_mut().expect("gnu header");
    gnu.name[..name.len()].copy_from_slice(name);
    header.set_cksum();
    tar.append(&header, &b"x"[..]).expect("hostile entry");
    let raw = tar.into_inner().expect("tar");
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(&raw).unwrap();
    encoder.finish().unwrap()
}

fn append_raw_entry(
    builder: &mut tar::Builder<Vec<u8>>,
    path: &str,
    kind: tar::EntryType,
    link: Option<&str>,
    data: &[u8],
) {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(kind);
    header.set_size(u64::try_from(data.len()).expect("fits"));
    header.set_mode(0o644);
    header.set_mtime(0);
    {
        let gnu = header.as_gnu_mut().expect("gnu header");
        let name = path.as_bytes();
        assert!(name.len() < 100);
        gnu.name[..name.len()].copy_from_slice(name);
        if let Some(link) = link {
            let link = link.as_bytes();
            assert!(link.len() < 100);
            gnu.linkname[..link.len()].copy_from_slice(link);
        }
    }
    header.set_cksum();
    builder.append(&header, data).expect("raw entry");
}

/// An archive with one valid file, one symlink entry, one oversize file, one hardlink and one
/// escaping symlink: the valid entries land, the others are skipped.
fn mixed_archive() -> Vec<u8> {
    use std::io::Write;
    let big = vec![0u8; usize::try_from(coding::limits::MAX_FILE_BYTES).unwrap() + 1];
    let mut builder = tar::Builder::new(Vec::new());
    append_raw_entry(
        &mut builder,
        "ok.txt",
        tar::EntryType::Regular,
        None,
        b"ok\n",
    );
    append_raw_entry(&mut builder, "big.bin", tar::EntryType::Regular, None, &big);
    append_raw_entry(
        &mut builder,
        "hard.txt",
        tar::EntryType::Link,
        Some("ok.txt"),
        b"",
    );
    append_raw_entry(
        &mut builder,
        "link.txt",
        tar::EntryType::Symlink,
        Some("ok.txt"),
        b"",
    );
    append_raw_entry(
        &mut builder,
        "escape",
        tar::EntryType::Symlink,
        Some("../outside"),
        b"",
    );
    let raw = builder.into_inner().expect("tar");
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(&raw).unwrap();
    encoder.finish().unwrap()
}

#[tokio::test]
async fn upload_skips_oversize_and_unsupported_entries_and_rejects_truncated() {
    let (state, pool) = state_with_db().await;
    let tenant = unique_tenant("http-archive-skip");
    let resp = post_source(state.clone(), &tenant, mixed_archive()).await;
    let status = resp.status();
    let created = body_json(resp).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["files"], 2, "ok.txt and link.txt land: {created}");

    let truncated = sample_archive();
    let cut = truncated[..truncated.len() / 2].to_vec();
    let resp = post_source(state, &tenant, cut).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    sqlx::query("DELETE FROM sources WHERE tenant_id = $1")
        .bind(&tenant)
        .execute(&pool)
        .await
        .expect("cleanup");
}

#[tokio::test]
async fn upload_rejects_a_path_that_escapes_the_tree() {
    let resp = post_source(state(), "contract-tenant", escaping_archive()).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = body_json(resp).await;
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("escapes"),
        "{body}"
    );
}

#[tokio::test]
async fn an_uploaded_source_round_trips_and_needs_its_token() {
    let (state, pool) = state_with_db().await;
    let tenant = unique_tenant("http-source");
    let blob = sample_archive();
    let sha = coding::source_archive::sha256_hex(&blob);

    let resp = post_source(state.clone(), &tenant, blob.clone()).await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let created = body_json(resp).await;
    let id = created["id"].as_str().expect("id").to_owned();
    assert_eq!(created["sha256"], sha.as_str());
    assert_eq!(created["files"], 2);
    assert_eq!(created["bytes"], blob.len());

    // Nobody can read it without the token the worker mints — and the id alone must not say
    // whether it exists, so a bad token is the same answer as an unknown id.
    let resp = app(state.clone())
        .oneshot(
            Request::get(format!("/api/sources/{id}/blob"))
                .header("x-source-token", "f".repeat(64))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // The worker's mint is the only way in.
    let job_for_token = "11111111-1111-4111-8111-111111111111";
    let (token, minted_sha) = coding::store::mint_source_token(&pool, &tenant, job_for_token, &id)
        .await
        .expect("mint")
        .expect("a live source");
    assert_eq!(minted_sha, sha);

    let resp = app(state.clone())
        .oneshot(
            Request::get(format!("/api/sources/{id}/blob"))
                .header("x-source-token", &token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok()),
        Some("application/gzip")
    );
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(bytes.to_vec(), blob);

    // A re-mint for the same job hands back the same token: a worker that re-encounters its own
    // Pod (409 reattach) must give that Pod the token it is already holding.
    let (again, _) = coding::store::mint_source_token(&pool, &tenant, job_for_token, &id)
        .await
        .expect("mint again")
        .expect("a live source");
    assert_eq!(again, token, "a live token for the same job is reused");

    // Another job gets its own token, which rotates the row.
    let (other, _) = coding::store::mint_source_token(
        &pool,
        &tenant,
        "22222222-2222-4222-8222-222222222222",
        &id,
    )
    .await
    .expect("mint for another job")
    .expect("a live source");
    assert_ne!(other, token);
    let resp = app(state)
        .oneshot(
            Request::get(format!("/api/sources/{id}/blob"))
                .header("x-source-token", &token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::NOT_FOUND,
        "the previous job's token is revoked by the rotate"
    );

    sqlx::query("DELETE FROM sources WHERE tenant_id = $1")
        .bind(&tenant)
        .execute(&pool)
        .await
        .expect("cleanup");
    pool.close().await;
}

#[tokio::test]
async fn a_job_cannot_name_another_tenants_source() {
    let (state, pool) = state_with_db().await;
    let owner = unique_tenant("http-source-owner");
    let other = unique_tenant("http-source-other");
    let created = body_json(post_source(state.clone(), &owner, sample_archive()).await).await;
    let id = created["id"].as_str().expect("id").to_owned();

    let resp = post_job(
        state.clone(),
        &other,
        serde_json::json!({
            "kind": "check",
            "input": {"source": {"kind": "upload", "id": id}},
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let body = body_json(resp).await;
    assert_eq!(body["error"]["code"], "not_found", "{body}");

    // The same rule inside the multi-source form: a foreign id is refused at create time, not
    // accepted 202 and failed later by the worker.
    let resp = post_job(
        state.clone(),
        &other,
        serde_json::json!({
            "kind": "check",
            "input": {"sources": [
                {"name": "target", "profile": "rust",
                 "source": {"kind": "upload", "id": id}}
            ]},
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let body = body_json(resp).await;
    assert_eq!(body["error"]["code"], "not_found", "{body}");

    sqlx::query("DELETE FROM sources WHERE tenant_id = $1")
        .bind(&owner)
        .execute(&pool)
        .await
        .expect("cleanup");
    pool.close().await;
}

#[tokio::test]
// reason: `state` is the app state and `stale` is an upload's age; both names are earned.
#[allow(clippy::similar_names)]
async fn the_source_reaper_deletes_only_unreferenced_old_uploads() {
    async fn store(pool: &sqlx::PgPool, tenant: &str, age_hours: i64) -> String {
        let blob = sample_archive();
        let id = coding::store::create_source(
            pool,
            tenant,
            &coding::source_archive::sha256_hex(&blob),
            i64::try_from(blob.len()).expect("the sample archive fits in i64"),
            2,
            &blob,
        )
        .await
        .expect("store");
        sqlx::query("UPDATE sources SET created_at = now() - make_interval(hours => $2::int) WHERE id = $1::uuid")
            .bind(&id)
            .bind(age_hours)
            .execute(pool)
            .await
            .expect("age");
        id
    }

    let (state, pool) = state_with_db().await;
    let tenant = unique_tenant("http-source-reap");

    let stale = store(&pool, &tenant, 3).await;
    let referenced = store(&pool, &tenant, 3).await;
    // The multi-source form references an upload through `sources[].source.id`, not `source.id`.
    let referenced_multi = store(&pool, &tenant, 3).await;
    let fresh = store(&pool, &tenant, 0).await;

    // A queued job still wants its archive, however old it is.
    let _ = post_job(
        state.clone(),
        &tenant,
        serde_json::json!({
            "kind": "check",
            "input": {"source": {"kind": "upload", "id": referenced}},
        }),
    )
    .await;
    let _ = post_job(
        state.clone(),
        &tenant,
        serde_json::json!({
            "kind": "check",
            "input": {"sources": [
                {"name": "target", "profile": "rust",
                 "source": {"kind": "upload", "id": referenced_multi}}
            ]},
        }),
    )
    .await;

    let reaped = coding::store::reap_sources(&pool, 2 * 60 * 60)
        .await
        .expect("reap");
    assert!(reaped >= 1, "the stale upload must be gone");

    for (id, expected) in [
        (&stale, false),
        (&referenced, true),
        (&referenced_multi, true),
        (&fresh, true),
    ] {
        let present: Option<(i32,)> = sqlx::query_as("SELECT 1 FROM sources WHERE id = $1::uuid")
            .bind(id)
            .fetch_optional(&pool)
            .await
            .expect("read");
        assert_eq!(present.is_some(), expected, "source {id}");
    }

    sqlx::query("DELETE FROM jobs WHERE tenant_id = $1")
        .bind(&tenant)
        .execute(&pool)
        .await
        .expect("cleanup");
    sqlx::query("DELETE FROM sources WHERE tenant_id = $1")
        .bind(&tenant)
        .execute(&pool)
        .await
        .expect("cleanup");
    pool.close().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// GitHub gateway
// ─────────────────────────────────────────────────────────────────────────────

fn github_state(source: &[&str], output: &[&str], admin: &[&str]) -> AppState {
    let mut state = state();
    state.source_repos = source.iter().map(|repo| (*repo).to_owned()).collect();
    state.output_repos = output.iter().map(|repo| (*repo).to_owned()).collect();
    state.github_admin_repos = admin.iter().map(|repo| (*repo).to_owned()).collect();
    state
}

async fn post_github(
    state: AppState,
    tenant: Option<&str>,
    body: serde_json::Value,
) -> axum::response::Response {
    let mut builder = Request::post("/api/github").header("content-type", "application/json");
    if let Some(tenant) = tenant {
        builder = builder.header("x-tenant-id", tenant);
    }
    app(state)
        .oneshot(builder.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap()
}

async fn post_json_at(
    state: AppState,
    tenant: &str,
    path: &str,
    body: serde_json::Value,
) -> axum::response::Response {
    app(state)
        .oneshot(
            Request::post(path)
                .header("content-type", "application/json")
                .header("x-tenant-id", tenant)
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}

#[test]
fn openapi_documents_the_github_gateway() {
    let spec = serde_json::to_value(openapi()).unwrap();
    assert!(
        spec["paths"]["/api/github"]["post"].is_object(),
        "POST /api/github is missing from the OpenAPI document"
    );
    assert!(
        spec["components"]["schemas"]["GithubRequest"].is_object(),
        "GithubRequest schema is missing"
    );
    let github_op_schema = serde_json::to_string(&spec["components"]["schemas"]["GithubOp"])
        .expect("serialize GithubOp schema");
    for op in [
        "pulls_list_files",
        "commits_files",
        "actions_job_logs",
        "actions_artifact_file_get",
        "actions_artifact_extract",
        "actions_runs_rerun_failed",
        "issues_sub_issues_list",
        "issues_sub_issues_add",
        "issues_sub_issues_remove",
        "issues_search",
        "pulls_search",
        "projects_items_list",
        "projects_item_field_set",
        "issues_comment_edit",
        "issues_comment_delete",
        "issues_comments_list",
        "pulls_files",
        "pulls_commits_list",
        "commits_compare",
        "branches_claim",
    ] {
        assert!(
            github_op_schema.contains(op),
            "GithubOp schema is missing {op}"
        );
    }
}

#[tokio::test]
async fn github_route_requires_a_tenant() {
    let resp = post_github(
        github_state(&["fixture/repo"], &[], &[]),
        None,
        serde_json::json!({"op": "issues_list", "repo": "fixture/repo"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(resp).await["error"]["code"], "unauthorized");
}

#[tokio::test]
async fn github_route_rejects_unknown_fields_ops_and_bounded_inputs() {
    let (mut base, pool) = state_with_db().await;
    base.source_repos = vec!["fixture/repo".to_owned()];
    base.output_repos = vec!["fixture/repo".to_owned()];
    base.github_admin_repos = Vec::new();
    for body in [
        serde_json::json!({"op": "issues_list", "repo": "fixture/repo", "bogus": 1}),
        serde_json::json!({"op": "issues_destroy", "repo": "fixture/repo"}),
        serde_json::json!({"op": "issues_get", "repo": "fixture/repo"}),
        serde_json::json!({"op": "issues_create", "repo": "fixture/repo", "title": "x".repeat(257)}),
    ] {
        let resp = post_github(base.clone(), Some("tenant"), body).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let value = body_json(resp).await;
        assert_eq!(value["error"]["code"], "invalid_request", "{value}");
        assert_eq!(value["error"]["retryable"], false, "{value}");
    }
    sqlx::query("DELETE FROM github_access_audit WHERE tenant_id = 'tenant'")
        .execute(&pool)
        .await
        .expect("cleanup audit");
    pool.close().await;
}

#[tokio::test]
async fn github_route_enforces_allowlists_before_any_github_call() {
    let (mut state, pool) = state_with_db().await;
    let tenant = unique_tenant("http-gateway-allow");
    let root = tenant_seed::seed_tenant(
        &pool,
        &tenant,
        "1",
        "2",
        &["fixture/allowed"],
        &["fixture/out"],
        Some(&["fixture/admin"]),
        &[],
    )
    .await;
    state.github_key_root = Some(root.path().to_path_buf());
    // An unreachable API base proves refusal/authorization ordering without touching GitHub.
    state.github_app = Some(std::sync::Arc::new(
        coding::github_app::GitHubApp::with_signer("1", "2", "http://127.0.0.1:1", |_| {
            Ok(vec![1u8; 256])
        }),
    ));

    // A read off the tenant source allowlist is refused as github_permission_denied before any
    // GitHub call.
    let resp = post_github(
        state.clone(),
        Some(&tenant),
        serde_json::json!({"op": "issues_get", "repo": "fixture/denied", "issue_number": 1}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let value = body_json(resp).await;
    assert_eq!(value["error"]["code"], "github_permission_denied");
    assert_eq!(value["error"]["retryable"], false);

    // An ordinary write off the tenant output allowlist is refused the same way.
    let resp = post_github(
        state.clone(),
        Some(&tenant),
        serde_json::json!({"op": "issues_create", "repo": "fixture/allowed", "title": "hi"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "github_permission_denied"
    );

    // Merge is an elevated write: the tenant admin allowlist refuses an output-only repo.
    let resp = post_github(
        state.clone(),
        Some(&tenant),
        serde_json::json!({"op": "pulls_merge", "repo": "fixture/out", "pull_number": 1}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "github_permission_denied"
    );

    // On the admin allowlist it passes authorization and reaches the unreachable token endpoint.
    let resp = post_github(
        state.clone(),
        Some(&tenant),
        serde_json::json!({"op": "pulls_merge", "repo": "fixture/admin", "pull_number": 1}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(body_json(resp).await["error"]["code"], "github_api_error");

    // A tenant with no rows has no installation: typed fail-closed refusal, no GitHub call.
    let resp = post_github(
        state,
        Some("tenant-no-rows-allowlist"),
        serde_json::json!({"op": "issues_list", "repo": "fixture/allowed"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "github_app_not_installed"
    );

    tenant_seed::cleanup_config(&pool, &tenant).await;
    tenant_seed::cleanup_config(&pool, "tenant-no-rows-allowlist").await;
    pool.close().await;
}

async fn empty_workspace(state: &AppState, tenant: &str) -> String {
    coding::workspace_store::create(
        &state.pool,
        tenant,
        None,
        coding::workspace_store::NewWorkspaceBase {
            kind: "empty",
            repo: None,
            git_ref: None,
            commit: None,
        },
        &coding::workspace::Tree::new(),
    )
    .await
    .expect("create workspace")
    .id
}

#[tokio::test]
async fn git_source_allowlist_refused_at_create() {
    let (mut state, pool) = state_with_db().await;
    let tenant = unique_tenant("http-git-deny");
    let root =
        tenant_seed::seed_tenant(&pool, &tenant, "1", "2", &["allowed/repo"], &[], None, &[]).await;
    state.github_key_root = Some(root.path().to_path_buf());
    let resp = post_job(
        state,
        &tenant,
        serde_json::json!({
            "kind": "test",
            "input": {"source": {"kind": "git", "url": "https://github.com/evil/repo.git"}}
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let body = body_json(resp).await;
    assert_eq!(body["error"]["code"], "source_repo_not_allowed", "{body}");
    tenant_seed::cleanup_config(&pool, &tenant).await;
    pool.close().await;
}

#[tokio::test]
async fn large_evaluate_changes_accepted() {
    let (state, pool) = state_with_db().await;
    let tenant = unique_tenant("http-eval-big");
    let workspace_id = empty_workspace(&state, &tenant).await;
    let resp = post_job(
        state.clone(),
        &tenant,
        serde_json::json!({
            "kind": "evaluate",
            "input": {
                "source": {"kind": "workspace", "id": workspace_id},
                "evaluate": {"changes": [{
                    "op": "write",
                    "path": "big.txt",
                    "text": "x".repeat(60_000)
                }]}
            }
        }),
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::ACCEPTED,
        "large changes accepted"
    );
    let body = body_json(resp).await;
    assert_eq!(body["kind"], "evaluate", "{body}");
    sqlx::query("DELETE FROM jobs WHERE tenant_id = $1")
        .bind(&tenant)
        .execute(&pool)
        .await
        .expect("cleanup");
    sqlx::query("DELETE FROM workspaces WHERE tenant_id = $1")
        .bind(&tenant)
        .execute(&pool)
        .await
        .expect("cleanup");
    pool.close().await;
}

#[tokio::test]
async fn large_github_op_body_accepted() {
    let (mut state, pool) = state_with_db().await;
    let tenant = unique_tenant("http-pr-big");
    let root = tenant_seed::seed_tenant(
        &pool,
        &tenant,
        "1",
        "2",
        &[],
        &["fixture/deliver"],
        None,
        &[],
    )
    .await;
    state.github_key_root = Some(root.path().to_path_buf());
    let workspace_id = empty_workspace(&state, &tenant).await;
    let resp = post_job(
        state.clone(),
        &tenant,
        serde_json::json!({
            "kind": "github_op",
            "input": {
                "source": {"kind": "workspace", "id": workspace_id},
                "output": {
                    "repo": "fixture/deliver",
                    "title": "big body",
                    "body": "x".repeat(55_000)
                }
            }
        }),
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::ACCEPTED,
        "large PR body accepted"
    );
    sqlx::query("DELETE FROM jobs WHERE tenant_id = $1")
        .bind(&tenant)
        .execute(&pool)
        .await
        .expect("cleanup");
    sqlx::query("DELETE FROM workspaces WHERE tenant_id = $1")
        .bind(&tenant)
        .execute(&pool)
        .await
        .expect("cleanup");
    tenant_seed::cleanup_config(&pool, &tenant).await;
    pool.close().await;
}

#[tokio::test]
async fn job_status_malformed_json_uses_error_envelope() {
    let resp = app(state())
        .oneshot(
            Request::post("/api/jobs/status")
                .header("content-type", "application/json")
                .header("x-tenant-id", "contract-tenant")
                .body(Body::from("{"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = body_json(resp).await;
    assert_eq!(body["error"]["code"], "invalid_job_input", "{body}");
}

/// Jobs queued within one second keep their exact order, so no page skips one. The older job has the
/// higher id: a sort on the rounded time would put it first and leave the second page empty.
#[tokio::test]
async fn jobs_list_pages_through_jobs_queued_in_the_same_second() {
    let (state, pool) = state_with_db().await;
    let tenant = unique_tenant("http-list-second");
    let mut ids: Vec<String> = Vec::new();
    for (first_digit, millis) in [("f", 100), ("0", 900)] {
        ids.push(
            sqlx::query_scalar(
                "INSERT INTO jobs (id, tenant_id, kind, status, input, queued_at)
                 VALUES (($2 || substr(gen_random_uuid()::text, 2))::uuid, $1, 'test', 'succeeded',
                         '{}', date_trunc('hour', now()) + make_interval(secs => $3 / 1000.0))
                 RETURNING id::text",
            )
            .bind(&tenant)
            .bind(first_digit)
            .bind(millis)
            .fetch_one(&pool)
            .await
            .expect("insert job"),
        );
    }

    let first = body_json(
        post_json_at(
            state.clone(),
            &tenant,
            "/api/jobs/list",
            serde_json::json!({"limit": 1}),
        )
        .await,
    )
    .await;
    assert_eq!(first["jobs"][0]["id"], ids[1].as_str(), "{first}");
    let second = body_json(
        post_json_at(
            state.clone(),
            &tenant,
            "/api/jobs/list",
            serde_json::json!({"limit": 1, "after": first["next"]}),
        )
        .await,
    )
    .await;
    assert_eq!(second["jobs"][0]["id"], ids[0].as_str(), "{second}");
    assert!(second.get("next").is_none(), "{second}");

    sqlx::query("DELETE FROM jobs WHERE tenant_id = $1")
        .bind(&tenant)
        .execute(&pool)
        .await
        .expect("cleanup");
    pool.close().await;
}

#[tokio::test]
async fn jobs_list_is_tenant_scoped_and_filtered() {
    let (state, pool) = state_with_db().await;
    let tenant = unique_tenant("http-list");
    let other = unique_tenant("http-list-other");
    for (target, kind) in [(&tenant, "test"), (&tenant, "lint"), (&other, "test")] {
        let resp = post_job(
            state.clone(),
            target,
            serde_json::json!({
                "kind": kind,
                "input": {"source": {"kind": "inline", "files": [{"path": "Cargo.toml", "text": "x"}]}}
            }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
    }
    let resp = post_json_at(
        state.clone(),
        &tenant,
        "/api/jobs/list",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_json(resp).await;
    assert_eq!(body["jobs"].as_array().expect("jobs").len(), 2, "{body}");

    let resp = post_json_at(
        state.clone(),
        &tenant,
        "/api/jobs/list",
        serde_json::json!({"kind": "lint"}),
    )
    .await;
    let body = body_json(resp).await;
    assert_eq!(body["jobs"].as_array().expect("jobs").len(), 1, "{body}");
    assert_eq!(body["jobs"][0]["kind"], "lint", "{body}");

    let resp = post_json_at(
        state.clone(),
        &tenant,
        "/api/jobs/list",
        serde_json::json!({"limit": 1}),
    )
    .await;
    let page = body_json(resp).await;
    assert!(page["next"].is_string(), "{page}");
    let resp = post_json_at(
        state.clone(),
        &tenant,
        "/api/jobs/list",
        serde_json::json!({"limit": 1, "after": page["next"]}),
    )
    .await;
    let next = body_json(resp).await;
    assert_eq!(next["jobs"].as_array().expect("jobs").len(), 1, "{next}");
    assert!(next.get("next").is_none(), "{next}");

    for target in [&tenant, &other] {
        sqlx::query("DELETE FROM jobs WHERE tenant_id = $1")
            .bind(target)
            .execute(&pool)
            .await
            .expect("cleanup");
    }
    pool.close().await;
}

/// The runner refuses unknown fields and may be older than the API, so a job that does not use the
/// test-run options must be stored, and later sent, without them.
#[tokio::test]
async fn unused_test_run_options_are_not_stored() {
    let (state, pool) = state_with_db().await;
    let tenant = unique_tenant("http-wire");
    let resp = post_job(
        state,
        &tenant,
        serde_json::json!({
            "kind": "test",
            "input": {
                "source": {"kind": "inline", "files": [{"path": "Cargo.toml", "text": "x"}]},
                "options": {"no_fail_fast": false, "skip_doc_tests": true}
            }
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let input: serde_json::Value =
        sqlx::query_scalar("SELECT input FROM jobs WHERE tenant_id = $1")
            .bind(&tenant)
            .fetch_one(&pool)
            .await
            .expect("stored job");
    let options = input["options"].as_object().expect("options");
    assert_eq!(options["skip_doc_tests"], true, "{input}");
    for field in [
        "no_fail_fast",
        "partition",
        "test_threads",
        "packages",
        "features",
        "test_targets",
    ] {
        assert!(!options.contains_key(field), "{field} was stored: {input}");
    }
    sqlx::query("DELETE FROM jobs WHERE tenant_id = $1")
        .bind(&tenant)
        .execute(&pool)
        .await
        .expect("cleanup");
    pool.close().await;
}

#[tokio::test]
async fn jobs_list_is_newest_first_and_filters_by_workspace() {
    let (state, pool) = state_with_db().await;
    let tenant = unique_tenant("http-list-order");
    let workspace = "00000000-0000-4000-8000-00000000abcd";
    let mut ids: Vec<String> = Vec::new();
    // Oldest first; two share a timestamp, so the id must break the tie the same way every time.
    for (minutes, input) in [
        (
            30,
            serde_json::json!({"source": {"kind": "workspace", "id": workspace}}),
        ),
        (20, serde_json::json!({})),
        (
            20,
            serde_json::json!({"source": {"kind": "upload", "id": "other"}}),
        ),
        (
            10,
            serde_json::json!({"sources": [{"name": "a", "source": {"kind": "workspace", "id": workspace}}]}),
        ),
    ] {
        ids.push(
            sqlx::query_scalar(
                "INSERT INTO jobs (tenant_id, kind, status, input, queued_at)
                 VALUES ($1, 'test', 'succeeded', $2, date_trunc('hour', now()) - make_interval(mins => $3))
                 RETURNING id::text",
            )
            .bind(&tenant)
            .bind(&input)
            .bind(minutes)
            .fetch_one(&pool)
            .await
            .expect("insert job"),
        );
    }
    let mut expected = ids.clone();
    expected[1..3].sort();
    expected.reverse();

    let mut seen: Vec<String> = Vec::new();
    let mut body = serde_json::json!({"limit": 1});
    loop {
        let resp = post_json_at(state.clone(), &tenant, "/api/jobs/list", body.clone()).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let page = body_json(resp).await;
        seen.push(page["jobs"][0]["id"].as_str().expect("id").to_owned());
        assert!(seen.len() <= ids.len(), "paging never ends: {seen:?}");
        if page["next"].is_null() {
            break;
        }
        body["after"] = page["next"].clone();
    }
    assert_eq!(seen, expected);

    let resp = post_json_at(
        state.clone(),
        &tenant,
        "/api/jobs/list",
        serde_json::json!({"workspace_id": workspace}),
    )
    .await;
    let page = body_json(resp).await;
    let found: Vec<&str> = page["jobs"]
        .as_array()
        .expect("jobs")
        .iter()
        .filter_map(|job| job["id"].as_str())
        .collect();
    assert_eq!(found, [ids[3].as_str(), ids[0].as_str()], "{page}");

    // A cursor that is not a job of this tenant is an error, not an empty last page.
    for (owner, cursor) in [
        (tenant.clone(), "not-a-job".to_owned()),
        (unique_tenant("http-list-stranger"), ids[0].clone()),
    ] {
        let resp = post_json_at(
            state.clone(),
            &owner,
            "/api/jobs/list",
            serde_json::json!({"after": cursor}),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }
    sqlx::query("DELETE FROM jobs WHERE tenant_id = $1")
        .bind(&tenant)
        .execute(&pool)
        .await
        .expect("cleanup");
    pool.close().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: one end-to-end list/status/get summary flow.
async fn jobs_list_omits_result_while_status_and_get_keep_it() {
    let (state, pool) = state_with_db().await;
    let tenant = unique_tenant("http-list-summary");
    let blob_bytes = 12_000usize;
    let inserted: Vec<String> = sqlx::query_scalar(
        r"
        INSERT INTO jobs (tenant_id, kind, status, input, context, result, started_at, finished_at)
        SELECT $1, 'test', 'succeeded', '{}'::jsonb,
               jsonb_build_object('project_id', 'proj-big'),
               jsonb_build_object('status', 'succeeded', 'blob', repeat('x', $2::int)),
               now(), now()
        FROM generate_series(1, 201)
        RETURNING id::text
        ",
    )
    .bind(&tenant)
    .bind(i32::try_from(blob_bytes).expect("fits i32"))
    .fetch_all(&pool)
    .await
    .expect("insert jobs with large results");
    assert_eq!(inserted.len(), 201);
    // 201 large results exceed 1 MiB in full; the limit=200 page must stay well under it.
    // A different project stays outside the filtered page.
    sqlx::query(
        r"
        INSERT INTO jobs (tenant_id, kind, status, input, context, result, started_at, finished_at)
        VALUES ($1, 'test', 'succeeded', '{}'::jsonb,
                jsonb_build_object('project_id', 'proj-other'),
                jsonb_build_object('status', 'succeeded', 'blob', 'other'),
                now(), now())
        ",
    )
    .bind(&tenant)
    .execute(&pool)
    .await
    .expect("insert other-project job");

    let resp = post_json_at(
        state.clone(),
        &tenant,
        "/api/jobs/list",
        serde_json::json!({"limit": 200, "project_id": "proj-big"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let page_bytes = bytes.len();
    assert!(
        page_bytes < 1024 * 1024,
        "limit=200 jobs page must serialize under 1 MiB, got {page_bytes} bytes"
    );
    let page: serde_json::Value = serde_json::from_slice(&bytes).expect("json page");
    let jobs = page["jobs"].as_array().expect("jobs");
    assert_eq!(jobs.len(), 200, "limit=200 page");
    assert!(
        page["next"].is_string(),
        "201 project jobs leave a next cursor: {page}"
    );
    for job in jobs {
        assert!(
            job.get("result").is_none(),
            "list rows must omit result: {job}"
        );
        assert_eq!(job["status"], "succeeded");
        assert_eq!(job["context"]["project_id"], "proj-big");
    }
    let first_id = jobs[0]["id"].as_str().expect("id").to_owned();

    // Paging and filters still work alongside the summary rows.
    let resp = post_json_at(
        state.clone(),
        &tenant,
        "/api/jobs/list",
        serde_json::json!({"limit": 200, "after": page["next"], "project_id": "proj-big"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let second = body_json(resp).await;
    let jobs = second["jobs"].as_array().expect("jobs");
    assert_eq!(
        jobs.len(),
        1,
        "second page holds the one remaining project job: {second}"
    );
    assert!(
        jobs[0].get("result").is_none(),
        "second page rows omit result: {second}"
    );
    assert!(second.get("next").is_none(), "{second}");

    // Full results remain available by id on status and GET.
    let resp = post_json_at(
        state.clone(),
        &tenant,
        "/api/jobs/status",
        serde_json::json!({"id": first_id}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let status = body_json(resp).await;
    assert_eq!(
        status["result"]["blob"].as_str().map(str::len),
        Some(blob_bytes),
        "status keeps the full result"
    );
    assert_eq!(status["result"]["status"], "succeeded");

    let resp = app(state.clone())
        .oneshot(
            Request::get(format!("/api/jobs/{first_id}"))
                .header("x-tenant-id", &tenant)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let detail = body_json(resp).await;
    assert_eq!(
        detail["result"]["blob"].as_str().map(str::len),
        Some(blob_bytes),
        "GET /api/jobs/{{id}} keeps the full result"
    );
    assert_eq!(detail["result"]["status"], "succeeded");

    sqlx::query("DELETE FROM jobs WHERE tenant_id = $1")
        .bind(&tenant)
        .execute(&pool)
        .await
        .expect("cleanup");
    pool.close().await;
}

#[tokio::test]
async fn idempotency_key_request_mismatch_and_terminal_retry() {
    let (state, pool) = state_with_db().await;
    let tenant = unique_tenant("http-idem");
    let input_a = serde_json::json!({
        "kind": "test",
        "idempotency_key": "k-1",
        "input": {"source": {"kind": "inline", "files": [{"path": "Cargo.toml", "text": "a"}]}}
    });
    let input_b = serde_json::json!({
        "kind": "test",
        "idempotency_key": "k-1",
        "input": {"source": {"kind": "inline", "files": [{"path": "Cargo.toml", "text": "b"}]}}
    });
    let first = body_json(post_job(state.clone(), &tenant, input_a.clone()).await).await;
    let first_id = first["id"].as_str().expect("id").to_owned();

    let resp = post_job(state.clone(), &tenant, input_b).await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let body = body_json(resp).await;
    assert_eq!(body["error"]["code"], "idempotency_conflict", "{body}");

    sqlx::query("UPDATE jobs SET status = 'failed', finished_at = now() WHERE id = $1::uuid")
        .bind(&first_id)
        .execute(&pool)
        .await
        .expect("mark failed");
    let resp = post_job(state.clone(), &tenant, input_a).await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let second = body_json(resp).await;
    assert_ne!(second["id"].as_str().expect("id"), first_id);

    sqlx::query("DELETE FROM jobs WHERE tenant_id = $1")
        .bind(&tenant)
        .execute(&pool)
        .await
        .expect("cleanup");
    pool.close().await;
}

async fn post_files(
    state: AppState,
    path: &str,
    tenant: Option<&str>,
    token: Option<&str>,
    body: &serde_json::Value,
) -> axum::response::Response {
    let mut request = Request::post(path).header("content-type", "application/json");
    if let Some(tenant) = tenant {
        request = request.header("x-tenant-id", tenant);
    }
    if let Some(token) = token {
        request = request.header("x-files-token", token);
    }
    app(state)
        .oneshot(request.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap()
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: one end-to-end upload/paging/apply test.
async fn job_files_pages_artifact_and_rejects_wrong_token() {
    let (state, pool) = state_with_db().await;
    let tenant = unique_tenant("http-files");
    let other = unique_tenant("http-files-other");
    let job = coding::store::create_job(
        &pool,
        &tenant,
        coding::domain::JobKind::Format,
        None,
        &serde_json::json!({}),
        None,
        900,
        "test-hash",
    )
    .await
    .expect("job");
    let token = coding::store::mint_job_files_token(&pool, &tenant, &job.id, 300)
        .await
        .expect("mint")
        .expect("the job row exists");
    let contents: Vec<String> = (0..3)
        .map(|index| format!("fn f{index}() {{}}\n"))
        .collect();
    let files: Vec<serde_json::Value> = contents
        .iter()
        .enumerate()
        .map(|(index, text)| {
            serde_json::json!({
                "path": format!("src/f{index}.rs"),
                "sha256": coding::workspace::sha256_hex(text.as_bytes()),
                "size": text.len(),
                "encoding": "gzip+base64",
                "data": coding::runner::mutate::encode_gzip_base64(text.as_bytes()),
            })
        })
        .collect();
    let upload = serde_json::json!({"files": files});

    // A wrong capability token is refused before anything is stored.
    let resp = post_files(
        state.clone(),
        "/api/jobs/files/upload",
        None,
        Some("not-the-token"),
        &upload,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let resp = post_files(
        state.clone(),
        "/api/jobs/files/upload",
        None,
        Some(&token),
        &upload,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let uploaded = body_json(resp).await;
    assert_eq!(uploaded["count"], 3, "{uploaded}");
    assert_eq!(
        uploaded["total_bytes"],
        contents.iter().map(String::len).sum::<usize>(),
        "{uploaded}"
    );

    // Another tenant cannot page this job's files.
    let resp = post_files(
        state.clone(),
        "/api/jobs/files",
        Some(&other),
        None,
        &serde_json::json!({"id": job.id}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // Page 1: two files and a cursor; page 2: the remaining file with no next cursor.
    let resp = post_files(
        state.clone(),
        "/api/jobs/files",
        Some(&tenant),
        None,
        &serde_json::json!({"id": job.id, "limit": 2}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let page1 = body_json(resp).await;
    assert_eq!(page1["files"].as_array().unwrap().len(), 2, "{page1}");
    assert_eq!(page1["next"], 2, "{page1}");
    assert_eq!(page1["total"], 3, "{page1}");
    let resp = post_files(
        state.clone(),
        "/api/jobs/files",
        Some(&tenant),
        None,
        &serde_json::json!({"id": job.id, "after": page1["next"], "limit": 2}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let page2 = body_json(resp).await;
    assert_eq!(page2["files"].as_array().unwrap().len(), 1, "{page2}");
    assert!(page2.get("next").is_none(), "{page2}");
    assert_eq!(page2["total"], 3, "{page2}");

    // Every paged item applies to a workspace.
    let mut ops = Vec::new();
    for page in [page1, page2] {
        for file in page["files"].as_array().expect("files") {
            ops.push(coding::workspace::EditOp::Write {
                path: file["path"].as_str().expect("path").to_owned(),
                text: None,
                base64: Some(file["data"].as_str().expect("data").to_owned()),
                encoding: Some(file["encoding"].as_str().expect("encoding").to_owned()),
                executable: None,
            });
        }
    }
    let applied = coding::workspace::apply_ops(&coding::workspace::Tree::new(), 0, 0, &ops)
        .expect("paged files apply");
    assert_eq!(applied.outcomes.len(), 3);

    sqlx::query("DELETE FROM jobs WHERE tenant_id = $1")
        .bind(&tenant)
        .execute(&pool)
        .await
        .expect("cleanup");
    pool.close().await;
}

async fn post_artifact(
    state: AppState,
    path: &str,
    tenant: Option<&str>,
    token: Option<&str>,
    body: &serde_json::Value,
) -> axum::response::Response {
    let mut request = Request::post(path).header("content-type", "application/json");
    if let Some(tenant) = tenant {
        request = request.header("x-tenant-id", tenant);
    }
    if let Some(token) = token {
        request = request.header("x-artifact-token", token);
    }
    app(state)
        .oneshot(request.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap()
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: one end-to-end artifact upload/fetch/upsert test.
async fn job_artifacts_round_trip_upsert_and_isolate_tenants() {
    let (state, pool) = state_with_db().await;
    let tenant = unique_tenant("http-artifacts");
    let other = unique_tenant("http-artifacts-other");
    let job = coding::store::create_job(
        &pool,
        &tenant,
        coding::domain::JobKind::Analyze,
        None,
        &serde_json::json!({}),
        None,
        900,
        "test-hash",
    )
    .await
    .expect("job");
    let token = coding::store::mint_job_artifact_token(&pool, &tenant, &job.id, 300)
        .await
        .expect("mint")
        .expect("the job row exists");

    let payload = serde_json::json!({
        "format": "coding.duplication/3",
        "engine": {"name": "coding-duplication", "version": "3.0.0", "contract": "coding.duplication/3"},
        "clusters": [{
            "kind": "exact",
            "language": "Python",
            "tokens": 15,
            "lines": 3,
            "similarity": 10000,
            "locations": [
                {"path": "a.py", "start_line": 1, "end_line": 3},
                {"path": "b.py", "start_line": 1, "end_line": 3}
            ]
        }]
    });
    let bytes = serde_json::to_vec(&payload).expect("payload");
    let sha256 = coding::workspace::sha256_hex(&bytes);
    let data = coding::runner::mutate::encode_gzip_base64(&bytes);
    let upload = serde_json::json!({
        "kind": "duplication_report",
        "format": "coding.duplication/3",
        "encoding": "gzip+json",
        "sha256": sha256,
        "data": data,
    });

    // Missing/wrong token, bad format and bad sha are refused before storing.
    let resp = post_artifact(
        state.clone(),
        "/api/jobs/artifacts/upload",
        None,
        None,
        &upload,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let resp = post_artifact(
        state.clone(),
        "/api/jobs/artifacts/upload",
        None,
        Some("not-the-token"),
        &upload,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let mut bad_format = upload.clone();
    bad_format["format"] = serde_json::json!("coding.unknown/9");
    let resp = post_artifact(
        state.clone(),
        "/api/jobs/artifacts/upload",
        None,
        Some(&token),
        &bad_format,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let mut bad_sha = upload.clone();
    bad_sha["sha256"] = serde_json::json!("0".repeat(64));
    let resp = post_artifact(
        state.clone(),
        "/api/jobs/artifacts/upload",
        None,
        Some(&token),
        &bad_sha,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    let resp = post_artifact(
        state.clone(),
        "/api/jobs/artifacts/upload",
        None,
        Some(&token),
        &upload,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let uploaded = body_json(resp).await;
    assert_eq!(uploaded["sha256"], sha256, "{uploaded}");
    assert!(uploaded["compressed_bytes"].as_u64().is_some());
    assert_eq!(uploaded["uncompressed_bytes"], bytes.len());

    // Another tenant cannot fetch this job's artifact.
    let resp = post_artifact(
        state.clone(),
        "/api/jobs/artifacts",
        Some(&other),
        None,
        &serde_json::json!({"id": job.id, "kind": "duplication_report"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let resp = post_artifact(
        state.clone(),
        "/api/jobs/artifacts",
        Some(&tenant),
        None,
        &serde_json::json!({"id": job.id, "kind": "duplication_report"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let fetched = resp.into_body().collect().await.expect("body").to_bytes();
    assert_eq!(fetched.as_ref(), bytes.as_slice());
    assert_eq!(coding::workspace::sha256_hex(&fetched), sha256);

    // A retry replaces the deterministic report (upsert).
    let second = serde_json::json!({
        "format": "coding.duplication/3",
        "clusters": [],
        "revision": 2
    });
    let second_bytes = serde_json::to_vec(&second).expect("payload");
    let second_data = coding::runner::mutate::encode_gzip_base64(&second_bytes);
    let second_upload = serde_json::json!({
        "kind": "duplication_report",
        "format": "coding.duplication/3",
        "encoding": "gzip+json",
        "sha256": coding::workspace::sha256_hex(&second_bytes),
        "data": second_data,
    });
    let resp = post_artifact(
        state.clone(),
        "/api/jobs/artifacts/upload",
        None,
        Some(&token),
        &second_upload,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = post_artifact(
        state.clone(),
        "/api/jobs/artifacts",
        Some(&tenant),
        None,
        &serde_json::json!({"id": job.id, "kind": "duplication_report"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await, second);

    // Multi-source artifacts are keyed by source; a missing source is artifact_not_found.
    let mut sourced = upload.clone();
    sourced["source"] = serde_json::json!("widget");
    let resp = post_artifact(
        state.clone(),
        "/api/jobs/artifacts/upload",
        None,
        Some(&token),
        &sourced,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = post_artifact(
        state.clone(),
        "/api/jobs/artifacts",
        Some(&tenant),
        None,
        &serde_json::json!({"id": job.id, "kind": "duplication_report", "source": "widget"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await, payload);
    let resp = post_artifact(
        state.clone(),
        "/api/jobs/artifacts",
        Some(&tenant),
        None,
        &serde_json::json!({"id": job.id, "kind": "duplication_report", "source": "missing"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(body_json(resp).await["error"]["code"], "artifact_not_found");

    // The compressed cap is enforced (413).
    let oversized = serde_json::json!({
        "kind": "duplication_report",
        "format": "coding.duplication/3",
        "encoding": "gzip+json",
        "sha256": "0".repeat(64),
        "data": "A".repeat(5_592_420usize),
    });
    let resp = post_artifact(
        state.clone(),
        "/api/jobs/artifacts/upload",
        None,
        Some(&token),
        &oversized,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // The fetched bytes are exact: a payload with non-alphabetical key order is returned
    // byte-for-byte (no Value round-trip) and its sha256 matches the manifest sha256.
    let raw: &[u8] = br#"{"z":"last","format":"coding.duplication/4","a":[1,2,3]}"#;
    let raw_sha = coding::workspace::sha256_hex(raw);
    let raw_upload = serde_json::json!({
        "kind": "duplication_report",
        "format": "coding.duplication/4",
        "encoding": "gzip+json",
        "sha256": raw_sha,
        "data": coding::runner::mutate::encode_gzip_base64(raw),
    });
    let resp = post_artifact(
        state.clone(),
        "/api/jobs/artifacts/upload",
        None,
        Some(&token),
        &raw_upload,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = post_artifact(
        state.clone(),
        "/api/jobs/artifacts",
        Some(&tenant),
        None,
        &serde_json::json!({"id": job.id, "kind": "duplication_report"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let fetched = resp.into_body().collect().await.expect("body").to_bytes();
    assert_eq!(fetched.as_ref(), raw);
    assert_eq!(coding::workspace::sha256_hex(&fetched), raw_sha);

    // `/5` is accepted alongside legacy `/2`–`/4`.
    let v5_payload: &[u8] = br#"{"format":"coding.duplication/5","engine":{"name":"coding-duplication","version":"5.0.0","contract":"coding.duplication/5"}}"#;
    let v5_digest = coding::workspace::sha256_hex(v5_payload);
    let v5_upload = serde_json::json!({
        "kind": "duplication_report",
        "format": "coding.duplication/5",
        "encoding": "gzip+json",
        "sha256": v5_digest,
        "data": coding::runner::mutate::encode_gzip_base64(v5_payload),
    });
    let resp = post_artifact(
        state.clone(),
        "/api/jobs/artifacts/upload",
        None,
        Some(&token),
        &v5_upload,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = post_artifact(
        state.clone(),
        "/api/jobs/artifacts",
        Some(&tenant),
        None,
        &serde_json::json!({"id": job.id, "kind": "duplication_report"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let fetched = resp.into_body().collect().await.expect("body").to_bytes();
    assert_eq!(fetched.as_ref(), v5_payload);
    assert_eq!(coding::workspace::sha256_hex(&fetched), v5_digest);

    // `/2` (oldest accepted legacy format) still round-trips.
    let v2_payload: &[u8] = br#"{"format":"coding.duplication/2","clusters":[]}"#;
    let v2_digest = coding::workspace::sha256_hex(v2_payload);
    let v2_upload = serde_json::json!({
        "kind": "duplication_report",
        "format": "coding.duplication/2",
        "encoding": "gzip+json",
        "sha256": v2_digest,
        "data": coding::runner::mutate::encode_gzip_base64(v2_payload),
    });
    let resp = post_artifact(
        state.clone(),
        "/api/jobs/artifacts/upload",
        None,
        Some(&token),
        &v2_upload,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = post_artifact(
        state.clone(),
        "/api/jobs/artifacts",
        Some(&tenant),
        None,
        &serde_json::json!({"id": job.id, "kind": "duplication_report"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let fetched = resp.into_body().collect().await.expect("body").to_bytes();
    assert_eq!(fetched.as_ref(), v2_payload);

    // `/6` (current contract) is accepted and fetched byte-identically.
    let v6_payload: &[u8] = br#"{"format":"coding.duplication/6","mode":"bounded","discovery":{"complete":true,"budget_exhausted":false,"cursor":null,"enumeration":{"complete":true,"units_total":2,"units_eligible":2,"units_represented":2,"units_unrepresentable":0},"representation":{"complete":true,"units_with_complete_shingles":2,"shingles_total":8},"candidates":{"complete":true,"candidate_pairs":1},"verification":{"complete":true,"pairs_verified":1,"pairs_remaining":0},"clustering":{"complete":true,"clusters_derived":1}},"delivery":{"clusters_retained":1,"clusters_omitted":0,"items_returned":1,"items_omitted":0,"complete":true},"engine":{"name":"coding-duplication","version":"6.0.0","contract":"coding.duplication/6"}}"#;
    let v6_digest = coding::workspace::sha256_hex(v6_payload);
    let v6_upload = serde_json::json!({
        "kind": "duplication_report",
        "format": "coding.duplication/6",
        "encoding": "gzip+json",
        "sha256": v6_digest,
        "data": coding::runner::mutate::encode_gzip_base64(v6_payload),
    });
    let resp = post_artifact(
        state.clone(),
        "/api/jobs/artifacts/upload",
        None,
        Some(&token),
        &v6_upload,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let uploaded = body_json(resp).await;
    assert_eq!(uploaded["format"], "coding.duplication/6");
    assert_eq!(uploaded["sha256"], v6_digest);
    let resp = post_artifact(
        state.clone(),
        "/api/jobs/artifacts",
        Some(&tenant),
        None,
        &serde_json::json!({"id": job.id, "kind": "duplication_report"}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let fetched = resp.into_body().collect().await.expect("body").to_bytes();
    assert_eq!(fetched.as_ref(), v6_payload);
    assert_eq!(coding::workspace::sha256_hex(&fetched), v6_digest);

    sqlx::query("DELETE FROM jobs WHERE tenant_id = $1")
        .bind(&tenant)
        .execute(&pool)
        .await
        .expect("cleanup");
    pool.close().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// Action catalog and typed request builder (no database: lazy pool)
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn actions_routes_require_a_tenant_header() {
    let response = app(state())
        .oneshot(
            Request::get("/api/actions")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(response).await["error"]["code"], "unauthorized");

    let response = app(state())
        .oneshot(
            Request::post("/api/actions/build")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({"action_id": "job.test", "fields": {}}).to_string(),
                ))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(response).await["error"]["code"], "unauthorized");
}

#[allow(clippy::similar_names, clippy::too_many_lines)] // reason: repeated built request values across the catalog scenarios.
#[tokio::test]
async fn actions_catalog_lists_capabilities_and_builder_returns_typed_requests() {
    const TENANT: &str = "actions-test";
    let response = app(state())
        .oneshot(
            Request::get("/api/actions")
                .header("x-tenant-id", TENANT)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let catalog = body_json(response).await;
    assert_eq!(catalog["version"], "1");
    let actions = catalog["actions"].as_array().expect("actions array");
    let test = actions
        .iter()
        .find(|entry| entry["id"] == "job.test")
        .expect("job.test entry");
    assert_eq!(test["endpoint"]["path"], "/api/jobs");
    assert_eq!(test["target"], "job");
    assert!(
        test["fields"]
            .as_array()
            .expect("fields")
            .iter()
            .any(|field| field["name"] == "source" && field["required"] == true)
    );
    assert!(
        actions
            .iter()
            .any(|entry| entry["id"] == "github.gateway.pulls_get"),
        "gateway operations are catalogued"
    );

    let build = |action_id: &str, fields: serde_json::Value| {
        Request::post("/api/actions/build")
            .header("content-type", "application/json")
            .header("x-tenant-id", TENANT)
            .body(Body::from(
                serde_json::json!({"action_id": action_id, "fields": fields}).to_string(),
            ))
            .expect("request")
    };

    let response = app(state())
        .oneshot(build(
            "job.test",
            serde_json::json!({"source": {"kind": "workspace", "id": "ws-1"}}),
        ))
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let built = body_json(response).await;
    assert_eq!(built["method"], "POST");
    assert_eq!(built["path"], "/api/jobs");
    assert_eq!(built["body"]["kind"], "test");
    assert_eq!(built["body"]["input"]["source"]["kind"], "workspace");
    assert_eq!(built["body"]["timeout_seconds"], 900);

    let response = app(state())
        .oneshot(build(
            "github.gateway.pulls_get",
            serde_json::json!({"repo": "owner/repo", "pull_number": 7}),
        ))
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let built = body_json(response).await;
    assert_eq!(built["path"], "/api/github");
    assert_eq!(built["body"]["op"], "pulls_get");
    assert_eq!(built["body"]["pull_number"], 7);

    let response = app(state())
        .oneshot(build("workspace.status", serde_json::json!({"id": "ws-1"})))
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let built = body_json(response).await;
    assert_eq!(built["path"], "/api/workspaces/status");
    assert_eq!(built["body"]["id"], "ws-1");

    // The job catalog exposes the dependency-upgrade mode; latest is the incompatible bump.
    let response = app(state())
        .oneshot(build(
            "job.dependency_upgrade",
            serde_json::json!({
                "source": {"kind": "workspace", "id": "ws-1"},
                "apply": true,
                "mode": "latest"
            }),
        ))
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let built = body_json(response).await;
    assert_eq!(built["path"], "/api/jobs");
    assert_eq!(built["body"]["kind"], "dependency_upgrade");
    assert_eq!(built["body"]["input"]["upgrade"]["apply"], true);
    assert_eq!(built["body"]["input"]["upgrade"]["mode"], "latest");
    assert!(built["body"]["input"]["upgrade"].get("ecosystem").is_none());
    for (ecosystem, status) in [
        ("javascript", StatusCode::OK),
        ("java", StatusCode::BAD_REQUEST),
    ] {
        let response = app(state())
            .oneshot(build(
                "job.dependency_upgrade",
                serde_json::json!({
                    "source": {"kind": "workspace", "id": "ws-1"},
                    "ecosystem": ecosystem
                }),
            ))
            .await
            .expect("response");
        assert_eq!(response.status(), status, "{ecosystem}");
        let built = body_json(response).await;
        if status == StatusCode::OK {
            assert_eq!(built["body"]["input"]["upgrade"]["ecosystem"], ecosystem);
        } else {
            assert_eq!(built["error"]["code"], "invalid_action_fields");
        }
    }
    let response = app(state())
        .oneshot(build(
            "job.dependency_upgrade",
            serde_json::json!({
                "source": {"kind": "workspace", "id": "ws-1"},
                "mode": "publish"
            }),
        ))
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(response).await["error"]["code"],
        "invalid_action_fields"
    );

    let response = app(state())
        .oneshot(build("job.nope", serde_json::json!({})))
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(response).await["error"]["code"], "invalid_action");

    let response = app(state())
        .oneshot(build("job.test", serde_json::json!({"unknown": true})))
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(response).await["error"]["code"],
        "invalid_action_fields"
    );
}

/// Serve one artifact archive and the installation token that fetches it.
async fn serve_artifact(archive: Vec<u8>) -> String {
    let router = Router::new()
        .route(
            "/app/installations/{id}/access_tokens",
            axum::routing::post(|| async {
                (
                    StatusCode::CREATED,
                    axum::Json(serde_json::json!({
                        "token": "fixture-installation", "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/repos/fixture/allowed/actions/artifacts/77/zip",
            get(move || {
                let archive = archive.clone();
                async move { ([("content-type", "application/zip")], archive) }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the fake GitHub");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move { axum::serve(listener, router).await });
    format!("http://{address}")
}

#[allow(clippy::too_many_lines)] // reason: one end-to-end journey from the archive to the workspace.
#[tokio::test]
async fn github_route_extracts_an_artifact_file_into_the_callers_workspace_only() {
    let (mut state, pool) = state_with_db().await;
    let tenant = unique_tenant("http-artifact-extract");
    let other = unique_tenant("http-artifact-other");
    let root = tenant_seed::seed_tenant(
        &pool,
        &tenant,
        "1",
        "2",
        &["fixture/allowed"],
        &[],
        None,
        &[],
    )
    .await;
    state.github_key_root = Some(root.path().to_path_buf());
    let base = serve_artifact(stored_zip::stored_zip(&[(
        "reports/junit.xml",
        b"<testsuite/>",
    )]))
    .await;
    state.github_app = Some(std::sync::Arc::new(
        coding::github_app::GitHubApp::with_signer("1", "2", &base, |_| Ok(vec![1u8; 256])),
    ));
    let mut ids = Vec::new();
    for owner in [&tenant, &other] {
        let created = post_json_at(
            state.clone(),
            owner,
            "/api/workspaces",
            serde_json::json!({"from": {"kind": "empty"}}),
        )
        .await;
        assert!(created.status().is_success(), "{}", created.status());
        let created = body_json(created).await;
        ids.push(created["id"].as_str().expect("workspace id").to_owned());
    }
    let extract = |workspace: &str, target: &str, revision: Option<i64>| {
        let mut body = serde_json::json!({
            "op": "actions_artifact_extract", "repo": "fixture/allowed", "artifact_id": 77,
            "path": "reports/junit.xml", "workspace_id": workspace, "workspace_path": target
        });
        if let Some(revision) = revision {
            body["expected_revision"] = revision.into();
        }
        body
    };

    let resp = post_github(
        state.clone(),
        Some(&tenant),
        extract(&ids[0], "ci/junit.xml", None),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let value = body_json(resp).await;
    assert_eq!(value["workspace_path"], "ci/junit.xml");
    assert_eq!(value["bytes"], 12);
    assert!(value.get("content").is_none(), "the file is not echoed");
    let read = post_json_at(
        state.clone(),
        &tenant,
        "/api/workspaces/read",
        serde_json::json!({"id": ids[0], "path": "ci/junit.xml"}),
    )
    .await;
    assert_eq!(read.status(), StatusCode::OK);
    assert!(
        body_json(read).await.to_string().contains("<testsuite/>"),
        "the extracted file is readable"
    );

    // Another tenant's workspace, a stale revision and an escaping target write nothing.
    let refused = [
        (
            extract(&ids[1], "ci/junit.xml", None),
            StatusCode::NOT_FOUND,
        ),
        (
            extract(&ids[0], "ci/again.xml", Some(9_999)),
            StatusCode::CONFLICT,
        ),
        (
            extract(&ids[0], "../junit.xml", None),
            StatusCode::BAD_REQUEST,
        ),
    ];
    for (body, expected) in refused {
        let resp = post_github(state.clone(), Some(&tenant), body.clone()).await;
        assert_eq!(resp.status(), expected, "{body}");
    }
    let tree = post_json_at(
        state.clone(),
        &tenant,
        "/api/workspaces/tree",
        serde_json::json!({"id": ids[0]}),
    )
    .await;
    assert!(!body_json(tree).await.to_string().contains("again.xml"));

    tenant_seed::cleanup_config(&pool, &tenant).await;
    pool.close().await;
}
