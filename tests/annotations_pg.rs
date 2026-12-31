//! Postgres-backed HTTP tests for annotations and evidence bundles.
//!
//! `TEST_DATABASE_URL` is REQUIRED: these tests fail closed, never skip. Each test runs in its
//! own schema.

#![allow(clippy::too_many_lines, clippy::assert_is_empty)] // reason: end-to-end scenario tests and non-empty assertions read clearly as written.

use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};
use tower::ServiceExt;

use coding::domain::JobKind;
use coding::workspace::{Tree, TreeFile};
use coding::workspace_store::{self, NewWorkspaceBase};
use coding::{AppState, app, db, store};

const TENANT: &str = "annotations-http";
const OTHER_TENANT: &str = "annotations-http-other";

struct TestDb {
    pool: PgPool,
    admin: PgPool,
    schema: String,
}

static SCHEMA_SEQ: AtomicU64 = AtomicU64::new(0);

impl TestDb {
    async fn new() -> Self {
        let url = std::env::var("TEST_DATABASE_URL")
            .expect("TEST_DATABASE_URL must point at a real Postgres: annotation tests never skip");
        let options = PgConnectOptions::from_str(&url).expect("parse TEST_DATABASE_URL");
        let admin = PgPoolOptions::new()
            .max_connections(1)
            .connect_with(options.clone())
            .await
            .expect("connect TEST_DATABASE_URL");
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let seq = SCHEMA_SEQ.fetch_add(1, Ordering::Relaxed);
        let schema = format!("annotations_{}_{nanos}_{seq}", std::process::id());
        sqlx::query(AssertSqlSafe(format!("CREATE SCHEMA \"{schema}\"")))
            .execute(&admin)
            .await
            .expect("create test schema");
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .connect_with(options.options([("search_path", schema.clone())]))
            .await
            .expect("connect test schema");
        db::migrate(&pool).await.expect("migrate test schema");
        Self {
            pool,
            admin,
            schema,
        }
    }

    async fn finish(self) {
        let Self {
            pool,
            admin,
            schema,
        } = self;
        pool.close().await;
        sqlx::query(AssertSqlSafe(format!("DROP SCHEMA \"{schema}\" CASCADE")))
            .execute(&admin)
            .await
            .expect("drop test schema");
        admin.close().await;
    }
}

fn state_for(pool: &PgPool) -> AppState {
    AppState {
        pool: pool.clone(),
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

async fn body_json(resp: Response) -> Value {
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    serde_json::from_slice(&bytes).expect("json body")
}

async fn post_json(state: &AppState, tenant: &str, path: &str, body: Value) -> Response {
    app(state.clone())
        .oneshot(
            Request::post(path)
                .header("content-type", "application/json")
                .header("x-tenant-id", tenant)
                .body(Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("response")
}

async fn post_ok(state: &AppState, tenant: &str, path: &str, body: Value) -> Value {
    let resp = post_json(state, tenant, path, body).await;
    let status = resp.status();
    let value = body_json(resp).await;
    assert!(status.is_success(), "{path} failed with {status}: {value}");
    value
}

async fn post_status(
    state: &AppState,
    tenant: &str,
    path: &str,
    body: Value,
) -> (StatusCode, Value) {
    let resp = post_json(state, tenant, path, body).await;
    let status = resp.status();
    (status, body_json(resp).await)
}

fn sample_tree() -> Tree {
    let mut tree = Tree::new();
    let lib = r"pub fn risky(x: Option<i32>) -> i32 {
    if x.is_some() {
        let mut sum = 0;
        if sum == 0 { sum += 1; }
        if sum == 1 { sum += 1; }
        if sum == 2 { sum += 1; }
        if sum == 3 { sum += 1; }
        if sum == 4 { sum += 1; }
        if sum == 5 { sum += 1; }
        if sum == 6 { sum += 1; }
        if sum == 7 { sum += 1; }
        if sum == 8 { sum += 1; }
        if sum == 9 { sum += 1; }
        if sum == 10 { sum += 1; }
        if sum == 11 { sum += 1; }
        return sum + x.unwrap();
    }
    0
}
";
    let dup = r"pub fn compute(value: i32) -> i32 {
    let mut total = value;
    total += 1;
    total *= 2;
    total -= 3;
    total += 5;
    total *= 7;
    total -= 11;
    total
}
";
    for (path, text) in [
        ("src/lib.rs", lib),
        ("src/dup_a.rs", dup),
        ("src/dup_b.rs", dup),
    ] {
        tree.insert(
            path.to_owned(),
            TreeFile::regular(text.as_bytes().to_vec(), false),
        );
    }
    tree
}

async fn create_workspace(pool: &PgPool, tenant: &str) -> workspace_store::WorkspaceMeta {
    workspace_store::create(
        pool,
        tenant,
        Some("evidence-test"),
        NewWorkspaceBase {
            kind: "empty",
            repo: None,
            git_ref: None,
            commit: None,
        },
        &sample_tree(),
    )
    .await
    .expect("create workspace")
}

#[tokio::test]
async fn annotation_lifecycle_and_tenant_isolation() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let meta = create_workspace(&db.pool, TENANT).await;

    let created = post_ok(
        &state,
        TENANT,
        "/api/annotations/create",
        json!({
            "target_kind": "workspace_revision",
            "kind": "note",
            "workspace_id": meta.id,
            "title": "First note",
            "body": "review context",
            "content": {"k": "v"},
            "author": "reviewer"
        }),
    )
    .await;
    assert_eq!(created["status"], "active");
    assert_eq!(created["revision"], meta.revision);
    assert_eq!(created["workspace_id"], meta.id);
    assert_eq!(created["content"]["k"], "v");
    let note_id = created["id"].as_str().expect("id").to_owned();

    let valid_proposal: Value =
        serde_json::from_str(include_str!("fixtures/annotations/valid_proposal.json"))
            .expect("fixture");
    let invalid_proposal: Value =
        serde_json::from_str(include_str!("fixtures/annotations/invalid_proposal.json"))
            .expect("fixture");
    let proposal = post_ok(
        &state,
        TENANT,
        "/api/annotations/create",
        json!({
            "target_kind": "workspace_revision",
            "kind": "proposal",
            "workspace_id": meta.id,
            "revision": meta.revision,
            "title": "Classification proposal",
            "content": valid_proposal,
            "author": "architect"
        }),
    )
    .await;
    assert_eq!(proposal["status"], "active");
    let proposal_id = proposal["id"].as_str().expect("id").to_owned();

    let (status, body) = post_status(
        &state,
        TENANT,
        "/api/annotations/create",
        json!({
            "target_kind": "workspace_revision",
            "kind": "proposal",
            "workspace_id": meta.id,
            "title": "Bad proposal",
            "content": invalid_proposal,
            "author": "architect"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    // Foreign tenant cannot see or write the workspace.
    let (status, body) = post_status(
        &state,
        OTHER_TENANT,
        "/api/annotations/create",
        json!({
            "target_kind": "workspace_revision",
            "kind": "note",
            "workspace_id": meta.id,
            "title": "Foreign",
            "author": "attacker"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"]["code"], "workspace_not_found");
    let (status, body) = post_status(
        &state,
        OTHER_TENANT,
        "/api/annotations/get",
        json!({"id": note_id}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"]["code"], "annotation_not_found");
    let (status, body) = post_status(
        &state,
        OTHER_TENANT,
        "/api/annotations/list",
        json!({"workspace_id": meta.id}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"]["code"], "workspace_not_found");

    let listed = post_ok(
        &state,
        TENANT,
        "/api/annotations/list",
        json!({"workspace_id": meta.id, "revision": meta.revision}),
    )
    .await;
    let annotations = listed["annotations"].as_array().expect("list");
    assert_eq!(annotations.len(), 2);

    // Explicit supersede: new row references old, old becomes superseded.
    let replacement = post_ok(
        &state,
        TENANT,
        "/api/annotations/supersede",
        json!({
            "id": note_id,
            "kind": "note",
            "title": "Updated note",
            "body": "revised",
            "author": "reviewer"
        }),
    )
    .await;
    assert_eq!(replacement["supersedes"], note_id);
    assert_eq!(replacement["revision"], meta.revision);
    let replacement_id = replacement["id"].as_str().expect("id").to_owned();
    let old = post_ok(
        &state,
        TENANT,
        "/api/annotations/get",
        json!({"id": note_id}),
    )
    .await;
    assert_eq!(old["status"], "superseded");
    assert_eq!(old["superseded_by"], replacement_id);

    let (status, body) = post_status(
        &state,
        TENANT,
        "/api/annotations/supersede",
        json!({
            "id": note_id,
            "kind": "note",
            "title": "Again",
            "author": "reviewer"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"]["code"], "annotation_already_superseded");

    let (status, body) = post_status(
        &state,
        TENANT,
        "/api/annotations/delete",
        json!({"id": note_id}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"]["code"], "annotation_superseded");

    let listed = post_ok(
        &state,
        TENANT,
        "/api/annotations/list",
        json!({"workspace_id": meta.id}),
    )
    .await;
    assert_eq!(listed["annotations"].as_array().map_or(0, Vec::len), 2);
    let listed = post_ok(
        &state,
        TENANT,
        "/api/annotations/list",
        json!({"workspace_id": meta.id, "include_superseded": true}),
    )
    .await;
    assert_eq!(listed["annotations"].as_array().map_or(0, Vec::len), 3);

    let deleted = post_ok(
        &state,
        TENANT,
        "/api/annotations/delete",
        json!({"id": replacement_id}),
    )
    .await;
    assert_eq!(deleted["deleted"], true);
    let (status, body) = post_status(
        &state,
        TENANT,
        "/api/annotations/get",
        json!({"id": replacement_id}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"]["code"], "annotation_not_found");
    let (status, _) = post_status(
        &state,
        TENANT,
        "/api/annotations/delete",
        json!({"id": replacement_id}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let listed = post_ok(
        &state,
        TENANT,
        "/api/annotations/list",
        json!({"workspace_id": meta.id}),
    )
    .await;
    assert_eq!(listed["annotations"].as_array().map_or(0, Vec::len), 1);
    let listed = post_ok(
        &state,
        TENANT,
        "/api/annotations/list",
        json!({"workspace_id": meta.id, "include_deleted": true}),
    )
    .await;
    assert_eq!(listed["annotations"].as_array().map_or(0, Vec::len), 2);

    let proposal_got = post_ok(
        &state,
        TENANT,
        "/api/annotations/get",
        json!({"id": proposal_id}),
    )
    .await;
    assert_eq!(proposal_got["kind"], "proposal");
    db.finish().await;
}

#[tokio::test]
async fn job_annotations_and_evidence_bundles_are_grounded() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let meta = create_workspace(&db.pool, TENANT).await;

    let job = store::create_job(
        &db.pool,
        TENANT,
        JobKind::Analyze,
        Some(&meta.id),
        &json!({}),
        None,
        900,
        "hash",
    )
    .await
    .expect("create job");
    let annotation = post_ok(
        &state,
        TENANT,
        "/api/annotations/create",
        json!({
            "target_kind": "job",
            "kind": "note",
            "job_id": job.id,
            "title": "Job note",
            "author": "reviewer"
        }),
    )
    .await;
    assert_eq!(annotation["workspace_id"], meta.id);
    assert_eq!(annotation["job_id"], job.id);
    let listed = post_ok(
        &state,
        TENANT,
        "/api/annotations/list",
        json!({"job_id": job.id}),
    )
    .await;
    assert_eq!(listed["annotations"].as_array().map_or(0, Vec::len), 1);

    let (status, _) = post_status(
        &state,
        TENANT,
        "/api/annotations/create",
        json!({
            "target_kind": "job",
            "kind": "note",
            "job_id": job.id,
            "workspace_id": "00000000-0000-4000-8000-000000000099",
            "title": "Mismatch",
            "author": "reviewer"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Record a failed run+case and a proposal for the classification bundle.
    let run: (String,) = sqlx::query_as(
        "INSERT INTO test_runs (tenant_id, workspace_id, source, status, total, passed, failed) \
         VALUES ($1, $2::uuid, 'recorded', 'failed', 2, 1, 1) RETURNING id::text",
    )
    .bind(TENANT)
    .bind(&meta.id)
    .fetch_one(&db.pool)
    .await
    .expect("insert run");
    sqlx::query(
        "INSERT INTO test_cases (run_id, tenant_id, workspace_id, name, status, message) \
         VALUES ($1::uuid, $2, $3::uuid, 'suite::fails', 'failed', 'assertion failed')",
    )
    .bind(&run.0)
    .bind(TENANT)
    .bind(&meta.id)
    .execute(&db.pool)
    .await
    .expect("insert case");
    let valid_proposal: Value =
        serde_json::from_str(include_str!("fixtures/annotations/valid_proposal.json"))
            .expect("fixture");
    let _ = post_ok(
        &state,
        TENANT,
        "/api/annotations/create",
        json!({
            "target_kind": "workspace_revision",
            "kind": "proposal",
            "workspace_id": meta.id,
            "title": "Classification proposal",
            "content": valid_proposal,
            "author": "architect"
        }),
    )
    .await;

    for insight in [
        "architecture",
        "security",
        "performance",
        "maintainability",
        "quality",
        "testing",
    ] {
        let bundle = post_ok(
            &state,
            TENANT,
            "/api/evidence/insights",
            json!({"workspace_id": meta.id, "insight_type": insight}),
        )
        .await;
        assert_eq!(bundle["schema"], "coding.evidence/1", "{insight}");
        assert_eq!(bundle["bundle"], "insights", "{insight}");
        assert_eq!(bundle["insight_type"], insight);
        assert_eq!(bundle["revision"], meta.revision);
        assert_eq!(bundle["ai_boundary"]["generated_prose"], false);
        assert_eq!(bundle["ai_boundary"]["model_verdict"], false);
        assert_eq!(bundle["ai_boundary"]["generated_fix"], false);
        assert_eq!(bundle["ai_boundary"]["external_model_call"], false);
        assert!(!bundle["digest"].as_str().unwrap_or("").is_empty());
        match insight {
            "architecture" => {
                assert!(bundle["metrics"]["components"].as_u64().unwrap_or(0) >= 1);
                assert_eq!(bundle["graph_facts"]["applicable"], true);
            }
            "security" => {
                let signals = bundle["signals"].as_array().expect("signals");
                assert!(signals.iter().any(|signal| {
                    signal["signal"] == "security_rule_scan" && signal["status"] == "available"
                }));
                assert!(
                    signals
                        .iter()
                        .any(|signal| signal["signal"] == "stored_security_scan"
                            && signal["status"] == "missing")
                );
            }
            "performance" => {
                assert!(
                    bundle["metrics"]["complexity"]["files_analyzed"]
                        .as_u64()
                        .unwrap_or(0)
                        >= 1
                );
                let findings = bundle["findings"].as_array().expect("findings");
                assert!(
                    findings
                        .iter()
                        .any(|finding| finding["rule_id"] == "performance.high_complexity"),
                    "expected complexity finding: {findings:?}"
                );
                assert!(
                    bundle["signals"]
                        .as_array()
                        .expect("signals")
                        .iter()
                        .any(|signal| signal["signal"] == "performance_benchmark"
                            && signal["status"] == "missing")
                );
            }
            "maintainability" => {
                assert_eq!(bundle["graph_facts"]["applicable"], true);
                assert!(
                    bundle["signals"]
                        .as_array()
                        .expect("signals")
                        .iter()
                        .any(|signal| signal["signal"] == "architecture_boundaries"
                            && signal["status"] == "missing")
                );
            }
            "quality" => {
                let signals = bundle["signals"].as_array().expect("signals");
                assert!(signals.iter().any(|signal| {
                    signal["signal"] == "persisted_quality_scores" && signal["status"] == "missing"
                }));
                assert!(signals.iter().any(|signal| {
                    signal["signal"] == "duplication_signal" && signal["status"] == "available"
                }));
            }
            "testing" => {
                let signals = bundle["signals"].as_array().expect("signals");
                assert!(signals.iter().any(|signal| {
                    signal["signal"] == "test_history" && signal["status"] == "available"
                }));
                assert!(
                    bundle["metrics"]["failed_cases"]["cases_returned"]
                        .as_u64()
                        .unwrap_or(0)
                        >= 1
                );
            }
            _ => {}
        }
    }

    // Revision pin at revision 0 resolves from the revision manifest.
    let pinned = post_ok(
        &state,
        TENANT,
        "/api/evidence/insights",
        json!({"workspace_id": meta.id, "insight_type": "architecture", "revision": 0}),
    )
    .await;
    assert_eq!(pinned["revision"], 0);
    assert_eq!(pinned["revision_requested"], 0);

    let classification = post_ok(
        &state,
        TENANT,
        "/api/evidence/architecture_classification",
        json!({"workspace_id": meta.id}),
    )
    .await;
    assert_eq!(classification["bundle"], "architecture_classification");
    assert_eq!(
        classification["metrics"]["archimate_schema"]["version"],
        "archimate-3.2"
    );
    assert!(
        classification["metrics"]["existing_proposals_total"]
            .as_u64()
            .unwrap_or(0)
            >= 1
    );
    assert!(
        classification["signals"]
            .as_array()
            .expect("signals")
            .iter()
            .any(|signal| signal["signal"] == "classification_generation"
                && signal["status"] == "missing")
    );

    let similarity = post_ok(
        &state,
        TENANT,
        "/api/evidence/similarity",
        json!({"workspace_id": meta.id}),
    )
    .await;
    assert_eq!(similarity["bundle"], "similarity");
    assert_eq!(similarity["metrics"]["duplication"]["available"], true);
    assert!(
        !similarity["findings"]
            .as_array()
            .expect("findings")
            .is_empty()
    );
    assert!(
        similarity["signals"]
            .as_array()
            .expect("signals")
            .iter()
            .any(
                |signal| signal["signal"] == "semantic_similarity" && signal["status"] == "missing"
            )
    );

    let hunt = post_ok(
        &state,
        TENANT,
        "/api/evidence/bug_hunt",
        json!({"workspace_id": meta.id}),
    )
    .await;
    assert_eq!(hunt["bundle"], "bug_hunt");
    assert_eq!(hunt["ai_boundary"]["generated_fix"], false);
    assert!(!hunt["findings"].as_array().expect("findings").is_empty());
    assert!(!hunt["source_slices"].as_array().expect("slices").is_empty());
    assert!(
        hunt["signals"]
            .as_array()
            .expect("signals")
            .iter()
            .any(|signal| signal["signal"] == "line_blame" && signal["status"] == "missing")
    );
    let (status, body) = post_status(
        &state,
        TENANT,
        "/api/evidence/bug_hunt",
        json!({"workspace_id": meta.id, "job_id": job.id}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    let failure = post_ok(
        &state,
        TENANT,
        "/api/evidence/test_failure",
        json!({"workspace_id": meta.id}),
    )
    .await;
    assert_eq!(failure["bundle"], "test_failure");
    assert!(
        failure["metrics"]["parsed_failures"]["failures_returned"]
            .as_u64()
            .unwrap_or(0)
            >= 1
    );
    assert!(
        failure["findings"]
            .as_array()
            .expect("findings")
            .iter()
            .any(|finding| finding["rule_id"] == "testing.failed_case")
    );
    assert!(failure["metrics"]["diff"].is_object());
    assert!(failure["signals"].as_array().expect("signals").iter().any(
        |signal| signal["signal"] == "flaky_statistics" && signal["status"] == "available"
    ));

    let (status, body) = post_status(
        &state,
        OTHER_TENANT,
        "/api/evidence/insights",
        json!({"workspace_id": meta.id, "insight_type": "security"}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"]["code"], "workspace_not_found");
    db.finish().await;
}

#[tokio::test]
async fn proposal_source_refs_are_grounded_on_create_and_supersede() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let meta = create_workspace(&db.pool, TENANT).await;

    let valid = json!({"elements": [{
        "name": "Coding API",
        "archimate_type": "application_service",
        "source_refs": [{"path": "src/lib.rs", "start_line": 1, "end_line": 3}]
    }]});
    let created = post_ok(
        &state,
        TENANT,
        "/api/annotations/create",
        json!({
            "target_kind": "workspace_revision",
            "kind": "proposal",
            "workspace_id": meta.id,
            "revision": meta.revision,
            "title": "Grounded proposal",
            "content": valid,
            "author": "architect"
        }),
    )
    .await;
    let proposal_id = created["id"].as_str().expect("id").to_owned();

    let missing_path = json!({"elements": [{
        "name": "Coding API",
        "archimate_type": "application_service",
        "source_refs": [{"path": "src/missing.rs", "start_line": 1}]
    }]});
    let (status, body) = post_status(
        &state,
        TENANT,
        "/api/annotations/create",
        json!({
            "target_kind": "workspace_revision",
            "kind": "proposal",
            "workspace_id": meta.id,
            "revision": meta.revision,
            "title": "Fabricated path",
            "content": missing_path,
            "author": "architect"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("does not exist in the pinned workspace tree")),
        "{body}"
    );

    let out_of_range = json!({"elements": [{
        "name": "Coding API",
        "archimate_type": "application_service",
        "source_refs": [{"path": "src/lib.rs", "start_line": 1, "end_line": 9999}]
    }]});
    let (status, body) = post_status(
        &state,
        TENANT,
        "/api/annotations/create",
        json!({
            "target_kind": "workspace_revision",
            "kind": "proposal",
            "workspace_id": meta.id,
            "revision": meta.revision,
            "title": "Fabricated line",
            "content": out_of_range,
            "author": "architect"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("exceeds")),
        "{body}"
    );

    // Supersede runs the same grounding check against the old row's pinned revision.
    let (status, body) = post_status(
        &state,
        TENANT,
        "/api/annotations/supersede",
        json!({
            "id": proposal_id,
            "kind": "proposal",
            "title": "Replacement with fabricated path",
            "author": "architect",
            "content": {"elements": [{
                "name": "Coding API",
                "archimate_type": "application_service",
                "source_refs": [{"path": "src/nope.rs"}]
            }]}
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    // A job target carries no pinned revision: grounding abstains honestly and accepts the
    // shape-valid proposal rather than pretending the references were verified.
    let job = store::create_job(
        &db.pool,
        TENANT,
        JobKind::Analyze,
        Some(&meta.id),
        &json!({}),
        None,
        900,
        "hash-grounding",
    )
    .await
    .expect("create job");
    let accepted = post_ok(
        &state,
        TENANT,
        "/api/annotations/create",
        json!({
            "target_kind": "job",
            "kind": "proposal",
            "job_id": job.id,
            "title": "Job proposal",
            "content": {"elements": [{
                "name": "Coding API",
                "archimate_type": "application_service",
                "source_refs": [{"path": "src/not-pinned.rs"}]
            }]},
            "author": "architect"
        }),
    )
    .await;
    assert_eq!(accepted["status"], "active");

    db.finish().await;
}
