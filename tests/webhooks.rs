//! Route wiring, catalog and fail-closed webhook tests that need no live database.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;

use coding::{AppState, action_catalog, app, openapi};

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

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    serde_json::from_slice(&bytes).expect("json body")
}

async fn post(
    path: &str,
    tenant: Option<&str>,
    headers: &[(&str, &str)],
    body: &str,
) -> axum::response::Response {
    let mut builder = Request::post(path).header("content-type", "application/json");
    if let Some(tenant) = tenant {
        builder = builder.header("x-tenant-id", tenant);
    }
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let state = state_with(Some("default-tenant"));
    app(state)
        .oneshot(builder.body(Body::from(body.to_owned())).expect("request"))
        .await
        .expect("response")
}

#[tokio::test]
async fn webhook_missing_signature_and_malformed_event_are_refused_before_db() {
    let resp = post(
        "/api/webhooks/github",
        None,
        &[
            ("x-github-event", "pull_request"),
            ("x-github-delivery", "delivery-1"),
        ],
        "{}",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "webhook_signature_missing"
    );

    let resp = post(
        "/api/webhooks/github",
        None,
        &[
            ("x-github-event", "bad event"),
            ("x-github-delivery", "delivery-1"),
            ("x-hub-signature-256", "sha256=00"),
        ],
        "{}",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "webhook_invalid_header"
    );

    let resp = post(
        "/api/webhooks/github",
        None,
        &[("x-github-event", "pull_request")],
        "{}",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(resp).await["error"]["code"],
        "webhook_invalid_header"
    );
}

#[tokio::test]
async fn git_routes_require_a_tenant_and_validate_static_inputs_before_db() {
    let resp = app(state_with(None))
        .oneshot(
            Request::post("/api/git/status")
                .header("content-type", "application/json")
                .body(Body::from("{\"workspace_id\":\"x\"}"))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let resp = post(
        "/api/git/diff",
        Some("tenant-a"),
        &[],
        "{\"workspace_id\":\"00000000-0000-0000-0000-000000000001\",\"paths\":[\"../escape\"]}",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(resp).await["error"]["code"], "path_invalid");

    let resp = post(
        "/api/validation/pr",
        Some("tenant-a"),
        &[],
        "{\"workspace_id\":\"00000000-0000-0000-0000-000000000001\",\"base_revision\":-1}",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(resp).await["error"]["code"], "git_invalid");

    let resp = app(state_with(None))
        .oneshot(
            Request::post("/api/webhooks/list")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let resp = post(
        "/api/git/commit",
        Some("tenant-a"),
        &[],
        "{\"workspace_id\":\"x\",\"message\":\"   \"}",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(resp).await["error"]["code"], "git_invalid");
}

#[test]
fn openapi_documents_git_validation_and_webhook_routes() {
    let spec = serde_json::to_value(openapi()).expect("openapi");
    for path in [
        "/api/git/status",
        "/api/git/diff",
        "/api/git/commit",
        "/api/git/restore",
        "/api/git/branch",
        "/api/git/push",
        "/api/git/fetch",
        "/api/git/merge",
        "/api/git/rebase",
        "/api/git/continue",
        "/api/git/abort",
        "/api/validation/pr",
        "/api/webhooks/github",
        "/api/webhooks/list",
    ] {
        assert!(spec["paths"][path]["post"].is_object(), "{path} is missing");
    }
    let op_schema =
        serde_json::to_string(&spec["components"]["schemas"]["GithubOp"]).expect("GithubOp schema");
    for op in [
        "repo_tree",
        "repo_contents",
        "code_search",
        "commits_checks",
        "pulls_mark_ready",
    ] {
        assert!(op_schema.contains(op), "GithubOp schema is missing {op}");
    }
}

#[test]
fn catalog_carries_ci_wait_git_validation_webhook_and_new_gateway_ops() {
    let catalog = action_catalog::catalog();
    let mut ids = std::collections::BTreeSet::new();
    for entry in &catalog.actions {
        assert!(ids.insert(entry.id.clone()), "duplicate id {}", entry.id);
    }
    for id in [
        "job.ci_wait",
        "git.status",
        "git.diff",
        "git.commit",
        "git.restore",
        "git.branch",
        "git.push",
        "git.fetch",
        "git.merge",
        "git.rebase",
        "git.continue",
        "git.abort",
        "validation.pr",
        "webhooks.list",
        "github.gateway.repo_tree",
        "github.gateway.repo_contents",
        "github.gateway.code_search",
        "github.gateway.commits_checks",
        "github.gateway.pulls_mark_ready",
    ] {
        assert!(
            action_catalog::find(id).is_some(),
            "catalog is missing {id}"
        );
    }
    // Webhook intake is a GitHub-to-server callback (signed headers over the raw body), not a
    // user-invokable action; the route stays registered but is deliberately not catalogued.
    assert!(
        action_catalog::find("webhooks.github.receive").is_none(),
        "webhooks.github.receive must not be exposed as a callable action"
    );
    let ci_wait = action_catalog::find("job.ci_wait").expect("ci_wait entry");
    let built = ci_wait
        .build_request(
            json!({"repo": "read/repo", "pr": 7, "timeout_seconds": 30})
                .as_object()
                .expect("object"),
        )
        .expect("build ci_wait");
    assert_eq!(built.path, "/api/jobs");
    assert_eq!(built.body["kind"], "ci_wait");
    assert_eq!(built.body["input"]["ci_wait"]["repo"], "read/repo");
    assert_eq!(built.body["input"]["ci_wait"]["pr"], 7);
    assert_eq!(built.body["input"]["ci_wait"]["timeout_seconds"], 30);

    let tree = action_catalog::find("github.gateway.repo_tree").expect("repo_tree");
    let built = tree
        .build_request(
            json!({"repo": "read/repo", "ref": "main"})
                .as_object()
                .expect("object"),
        )
        .expect("build repo_tree");
    assert_eq!(built.path, "/api/github");
    assert_eq!(built.body["op"], "repo_tree");
    assert_eq!(built.body["ref"], "main");

    let status = action_catalog::find("git.status").expect("git.status");
    let built = status
        .build_request(
            json!({"workspace_id": "00000000-0000-0000-0000-000000000001"})
                .as_object()
                .expect("object"),
        )
        .expect("build status");
    assert_eq!(built.path, "/api/git/status");
    assert_eq!(
        built.body["workspace_id"],
        "00000000-0000-0000-0000-000000000001"
    );
}
