//! Validation, routing and catalog tests for the evidence-bundle and annotation routes.
//!
//! Every request here is refused before any database access (a lazy pool is enough), so the
//! suite needs no Postgres. Database-backed behaviour lives in `tests/annotations_pg.rs`.

#![allow(clippy::too_many_lines)] // reason: one route-validation table per module.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;

use coding::action_catalog::{self, ActionBinding, ActionGroup, ExecutionTarget};
use coding::routes::annotations::engine::archimate;
use coding::routes::annotations::engine::types::AiBoundary;
use coding::workspace::{Tree, TreeFile};
use coding::{AppState, app, openapi};

const WORKSPACE: &str = "00000000-0000-4000-8000-000000000010";
const JOB: &str = "00000000-0000-4000-8000-000000000011";
const ANNOTATION: &str = "00000000-0000-4000-8000-000000000012";

const ROUTES: &[(&str, bool)] = &[
    ("/api/evidence/insights", false),
    ("/api/evidence/bug_hunt", false),
    ("/api/evidence/test_failure", false),
    ("/api/evidence/architecture_classification", false),
    ("/api/evidence/similarity", false),
    ("/api/annotations/create", true),
    ("/api/annotations/list", false),
    ("/api/annotations/get", false),
    ("/api/annotations/delete", true),
    ("/api/annotations/supersede", true),
];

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
        github_key_root: None,
        admitted_tenants: coding::tenant::AdmittedTenants::Unrestricted,
    }
}

async fn post_json(tenant: Option<&str>, path: &str, body: Value) -> (StatusCode, Value) {
    let mut request = Request::post(path)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .expect("request");
    if let Some(tenant) = tenant {
        request
            .headers_mut()
            .insert("x-tenant-id", tenant.parse().expect("header"));
    }
    let response = app(state()).oneshot(request).await.expect("response");
    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

#[test]
fn openapi_documents_every_evidence_and_annotation_route() {
    let spec = serde_json::to_value(openapi()).expect("openapi");
    for (path, _) in ROUTES {
        assert!(
            spec["paths"][path]["post"].is_object(),
            "POST {path} is missing from the OpenAPI document"
        );
    }
}

#[test]
fn catalog_has_one_typed_entry_per_route() {
    let catalog = action_catalog::catalog();
    let entries: Vec<_> = catalog
        .actions
        .iter()
        .filter(|entry| entry.group == ActionGroup::Annotations)
        .collect();
    assert_eq!(entries.len(), ROUTES.len(), "annotations group size");
    let mut ids = std::collections::BTreeSet::new();
    for entry in &entries {
        assert!(ids.insert(entry.id.clone()), "duplicate id {}", entry.id);
    }
    for (path, destructive) in ROUTES {
        let entry = entries
            .iter()
            .find(|entry| entry.endpoint.path == *path)
            .unwrap_or_else(|| panic!("no catalog entry for {path}"));
        assert_eq!(entry.endpoint.method, "POST");
        assert_eq!(
            entry.binding,
            ActionBinding::Route {
                method: "POST",
                path
            }
        );
        assert_eq!(entry.destructive, *destructive, "{} destructive", entry.id);
        assert!(!entry.fields.is_empty(), "{} has no fields", entry.id);
        assert_eq!(
            entry.target,
            ExecutionTarget::Workspace,
            "{} target",
            entry.id
        );
        for field in &entry.fields {
            if field.kind == action_catalog::FieldKind::Enum {
                assert!(!field.enum_values.is_empty(), "{} {}", entry.id, field.name);
            }
        }
    }
    // Required fields alone must produce a request targeting the declared route.
    for entry in &entries {
        let required: serde_json::Map<String, Value> = entry
            .fields
            .iter()
            .filter(|field| field.required)
            .map(|field| {
                let value = match field.kind {
                    action_catalog::FieldKind::Enum => {
                        json!(field.enum_values.first().copied().unwrap_or("example"))
                    }
                    _ => json!("example"),
                };
                (field.name.to_owned(), value)
            })
            .collect();
        let built = entry
            .build_request(&required)
            .unwrap_or_else(|error| panic!("{} builder: {error}", entry.id));
        assert_eq!(built.path, entry.endpoint.path, "{}", entry.id);
        assert_eq!(built.method, "POST", "{}", entry.id);
    }
}

#[tokio::test]
async fn every_route_requires_a_tenant() {
    for (path, _) in ROUTES {
        let (status, body) = post_json(None, path, json!({})).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(body["error"]["code"], "unauthorized");
    }
}

#[tokio::test]
async fn insights_rejects_bad_type_workspace_cap_and_scope_without_db() {
    let tenant = Some("annotations-tenant");
    let (status, body) = post_json(
        tenant,
        "/api/evidence/insights",
        json!({"workspace_id": WORKSPACE, "insight_type": "vibes"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "invalid_request");

    let (status, _) = post_json(
        tenant,
        "/api/evidence/insights",
        json!({"workspace_id": "not-a-uuid", "insight_type": "security"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _) = post_json(
        tenant,
        "/api/evidence/insights",
        json!({"workspace_id": WORKSPACE, "insight_type": "security", "max_items": 0}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _) = post_json(
        tenant,
        "/api/evidence/insights",
        json!({"workspace_id": WORKSPACE, "insight_type": "security", "revision": -1}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let long_prefix = "a".repeat(600);
    let (status, _) = post_json(
        tenant,
        "/api/evidence/insights",
        json!({
            "workspace_id": WORKSPACE,
            "insight_type": "security",
            "path_prefix": long_prefix
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn evidence_routes_validate_workspace_and_job_ids_without_db() {
    let tenant = Some("annotations-tenant");
    for (path, extra) in [
        ("/api/evidence/bug_hunt", json!({"job_id": "not-a-uuid"})),
        (
            "/api/evidence/test_failure",
            json!({"job_id": "not-a-uuid"}),
        ),
        (
            "/api/evidence/architecture_classification",
            json!({"path_prefix": "x".repeat(600)}),
        ),
        ("/api/evidence/similarity", json!({"max_items": 500})),
    ] {
        let mut body = json!({"workspace_id": WORKSPACE});
        if let Value::Object(extra) = extra {
            for (key, value) in extra {
                body[key] = value;
            }
        }
        let (status, _) = post_json(tenant, path, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}");
    }
    let (status, _) = post_json(
        tenant,
        "/api/evidence/bug_hunt",
        json!({"workspace_id": "bad"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn annotation_routes_validate_without_db() {
    let tenant = Some("annotations-tenant");
    let valid_proposal: Value =
        serde_json::from_str(include_str!("fixtures/annotations/valid_proposal.json"))
            .expect("fixture");
    let invalid_proposal: Value =
        serde_json::from_str(include_str!("fixtures/annotations/invalid_proposal.json"))
            .expect("fixture");

    // Create: target shape, kind, title and ArchiMate proposal validation all precede the DB.
    for body in [
        json!({
            "target_kind": "workspace_revision",
            "kind": "note",
            "title": "note",
            "author": "author"
        }),
        json!({
            "target_kind": "job",
            "kind": "note",
            "title": "note",
            "author": "author"
        }),
        json!({
            "target_kind": "workspace_revision",
            "kind": "weird",
            "workspace_id": WORKSPACE,
            "title": "note",
            "author": "author"
        }),
        json!({
            "target_kind": "workspace_revision",
            "kind": "note",
            "workspace_id": WORKSPACE,
            "title": "x".repeat(201),
            "author": "author"
        }),
        json!({
            "target_kind": "workspace_revision",
            "kind": "note",
            "workspace_id": WORKSPACE,
            "title": "note",
            "author": "author",
            "content": "not-an-object"
        }),
        json!({
            "target_kind": "workspace_revision",
            "kind": "proposal",
            "workspace_id": WORKSPACE,
            "title": "proposal",
            "author": "author",
            "content": invalid_proposal
        }),
        json!({
            "target_kind": "job",
            "kind": "note",
            "job_id": JOB,
            "workspace_id": WORKSPACE,
            "revision": 1,
            "title": "note",
            "author": "author"
        }),
        // Source-reference shape and ordering rules are enforced before any database access.
        json!({
            "target_kind": "workspace_revision",
            "kind": "proposal",
            "workspace_id": WORKSPACE,
            "title": "proposal",
            "author": "author",
            "content": {"elements": [{
                "name": "API",
                "archimate_type": "application_service",
                "source_refs": [{"start_line": 1}]
            }]}
        }),
        json!({
            "target_kind": "workspace_revision",
            "kind": "proposal",
            "workspace_id": WORKSPACE,
            "title": "proposal",
            "author": "author",
            "content": {"elements": [{
                "name": "API",
                "archimate_type": "application_service",
                "source_refs": [{"path": "src/lib.rs", "start_line": 5, "end_line": 2}]
            }]}
        }),
        json!({
            "target_kind": "workspace_revision",
            "kind": "proposal",
            "workspace_id": WORKSPACE,
            "title": "proposal",
            "author": "author",
            "content": {"elements": [{
                "name": "API",
                "archimate_type": "application_service",
                "source_refs": [{"path": "src/lib.rs", "start_line": 0}]
            }]}
        }),
        json!({
            "target_kind": "workspace_revision",
            "kind": "proposal",
            "workspace_id": WORKSPACE,
            "title": "proposal",
            "author": "author",
            "content": {"elements": [{
                "name": "API",
                "archimate_type": "application_service",
                "layer": "business"
            }]}
        }),
        json!({
            "target_kind": "workspace_revision",
            "kind": "proposal",
            "workspace_id": WORKSPACE,
            "title": "proposal",
            "author": "author",
            "content": {
                "elements": [{"name": "API", "archimate_type": "application_service"}],
                "relationships": [{"type": "teleports", "from": "API", "to": "API"}]
            }
        }),
    ] {
        let (status, body) = post_json(tenant, "/api/annotations/create", body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }

    // List: needs workspace_id or job_id, a bounded limit and a valid kind.
    for body in [
        json!({}),
        json!({"revision": 1}),
        json!({"workspace_id": WORKSPACE, "limit": 0}),
        json!({"workspace_id": WORKSPACE, "limit": 201}),
        json!({"workspace_id": WORKSPACE, "kind": "weird"}),
        json!({"workspace_id": "bad"}),
    ] {
        let (status, _) = post_json(tenant, "/api/annotations/list", body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    // Get / delete / supersede: id and content validation precede the DB.
    for path in ["/api/annotations/get", "/api/annotations/delete"] {
        let (status, _) = post_json(tenant, path, json!({"id": "bad"})).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}");
    }
    for body in [
        json!({
            "id": "bad",
            "kind": "note",
            "title": "replacement",
            "author": "author"
        }),
        json!({
            "id": ANNOTATION,
            "kind": "proposal",
            "title": "replacement",
            "author": "author",
            "content": invalid_proposal
        }),
        json!({
            "id": ANNOTATION,
            "kind": "note",
            "title": "replacement",
            "author": "author",
            "content": valid_proposal,
            "body": "x".repeat(20_001)
        }),
    ] {
        let (status, _) = post_json(tenant, "/api/annotations/supersede", body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn malformed_json_bodies_are_400() {
    let response = app(state())
        .oneshot(
            Request::post("/api/annotations/create")
                .header("content-type", "application/json")
                .header("x-tenant-id", "annotations-tenant")
                .body(Body::from("{not json"))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[test]
fn proposal_source_refs_ground_against_a_pinned_tree_and_abstain_without_one() {
    let mut tree = Tree::new();
    tree.insert(
        "src/lib.rs".to_owned(),
        TreeFile::regular(b"line1\nline2\nline3\n".to_vec(), false),
    );
    let valid = json!({"elements": [{
        "name": "API",
        "archimate_type": "application_service",
        "source_refs": [{"path": "src/lib.rs", "start_line": 1, "end_line": 3}]
    }]});
    let report = archimate::validate_proposal_content_grounded(&valid, Some(&tree))
        .expect("grounded proposal");
    assert_eq!(report.status, "checked");
    assert_eq!(report.refs_checked, 1);
    assert_eq!(report.lines_unverifiable, 0);

    let missing = json!({"elements": [{
        "name": "API",
        "archimate_type": "application_service",
        "source_refs": [{"path": "src/missing.rs"}]
    }]});
    let error = archimate::validate_proposal_content_grounded(&missing, Some(&tree))
        .expect_err("missing path must be refused");
    assert!(
        error.contains("does not exist in the pinned workspace tree"),
        "{error}"
    );

    let too_long = json!({"elements": [{
        "name": "API",
        "archimate_type": "application_service",
        "source_refs": [{"path": "src/lib.rs", "start_line": 1, "end_line": 9}]
    }]});
    let error = archimate::validate_proposal_content_grounded(&too_long, Some(&tree))
        .expect_err("line beyond file end must be refused");
    assert!(error.contains("exceeds"), "{error}");

    let abstained = archimate::validate_proposal_content_grounded(&valid, None)
        .expect("no pinned tree abstains");
    assert_eq!(abstained.status, "abstained");
    assert!(
        abstained
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("no pinned workspace tree"))
    );

    let bad_order = json!({"elements": [{
        "name": "API",
        "archimate_type": "application_service",
        "source_refs": [{"path": "src/lib.rs", "start_line": 3, "end_line": 1}]
    }]});
    assert!(archimate::validate_proposal_content_grounded(&bad_order, Some(&tree)).is_err());

    let no_refs = json!({"elements": [{"name": "API", "archimate_type": "application_service"}]});
    let report = archimate::validate_proposal_content_grounded(&no_refs, None).expect("no refs");
    assert_eq!(report.status, "not_applicable");
}

#[test]
fn evidence_ai_boundary_declares_no_model_prose_verdict_or_fix() {
    let boundary = AiBoundary::new("deterministic facts only");
    assert!(!boundary.generated_prose);
    assert!(!boundary.model_verdict);
    assert!(!boundary.generated_fix);
    assert!(!boundary.external_model_call);
    assert_eq!(boundary.statement, "deterministic facts only");
}
