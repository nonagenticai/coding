//! HTTP integration tests for the security/dependency routes against a real Postgres.
//! `TEST_DATABASE_URL` is REQUIRED: these tests fail closed, never skip.

#![allow(clippy::too_many_lines)] // reason: end-to-end HTTP scenario tests read as linear flows.

use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};
use tower::ServiceExt;

use coding::workspace::{Tree, TreeFile};
use coding::workspace_store::{self, NewWorkspaceBase};
use coding::{AppState, app, db};

const TENANT: &str = "security-test";
const OTHER_TENANT: &str = "security-other";

struct TestDb {
    pool: PgPool,
    admin: PgPool,
    schema: String,
}

static SCHEMA_SEQ: AtomicU64 = AtomicU64::new(0);

impl TestDb {
    async fn new() -> Self {
        let url = std::env::var("TEST_DATABASE_URL")
            .expect("TEST_DATABASE_URL must point at a real Postgres: security tests never skip");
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
        let schema = format!("security_{}_{nanos}_{seq}", std::process::id());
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

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    serde_json::from_slice(&bytes).expect("json body")
}

async fn post_json(
    state: &AppState,
    tenant: &str,
    path: &str,
    body: Value,
) -> axum::response::Response {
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

async fn post_no_tenant(state: &AppState, path: &str, body: Value) -> axum::response::Response {
    app(state.clone())
        .oneshot(
            Request::post(path)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("response")
}

fn sample_tree() -> Tree {
    let mut tree = Tree::new();
    for (path, text) in [
        (
            "app.py",
            "import hashlib\ncursor.execute(f\"SELECT * FROM u WHERE id={uid}\")\nhashlib.md5(pw)\n",
        ),
        (
            "Cargo.toml",
            "[package]\nname = \"app\"\n[dependencies]\nserde = \"1\"\n",
        ),
    ] {
        tree.insert(
            path.to_owned(),
            TreeFile::regular(text.as_bytes().to_vec(), false),
        );
    }
    tree
}

async fn create_workspace(pool: &PgPool, tenant: &str) -> String {
    let meta = workspace_store::create(
        pool,
        tenant,
        Some("security-fixture"),
        NewWorkspaceBase {
            kind: "empty",
            repo: None,
            git_ref: None,
            commit: None,
        },
        &sample_tree(),
    )
    .await
    .expect("create workspace");
    meta.id
}

#[tokio::test]
async fn patterns_and_sandbox_routes_require_tenant_and_report_honestly() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let unauth = post_no_tenant(&state, "/api/security/patterns", json!({})).await;
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let resp = post_json(&state, TENANT, "/api/security/patterns", json!({})).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_json(resp).await;
    assert_eq!(body["status"], "success");
    assert!(body["total_patterns"].as_u64().unwrap_or(0) > 0);
    let patterns = body["patterns"].as_array().expect("patterns");
    assert!(
        patterns
            .iter()
            .all(|p| p["cwe"].as_str().is_some_and(|cwe| cwe.starts_with("CWE-")))
    );
    assert!(
        body["external_scanners"]
            .as_array()
            .is_some_and(|list| list.iter().any(|s| s["status"] == "unavailable"))
    );

    let strict = post_json(
        &state,
        TENANT,
        "/api/security/sandbox-config",
        json!({"language": "python", "security_level": "strict"}),
    )
    .await;
    assert_eq!(strict.status(), StatusCode::OK);
    let body = body_json(strict).await;
    assert_eq!(body["recommendation_only"], true);
    assert_eq!(body["enforced"], false);
    assert_eq!(body["config"]["network_access"], false);
    assert_eq!(body["language_recognized"], true);

    db.finish().await;
}

#[tokio::test]
async fn validate_checks_snippet_and_workspace_without_claiming_safety() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let workspace_id = create_workspace(&db.pool, TENANT).await;

    let bad = post_json(
        &state,
        TENANT,
        "/api/security/validate",
        json!({"code": "eval(x)\n", "language": "python"}),
    )
    .await;
    assert_eq!(bad.status(), StatusCode::OK);
    let body = body_json(bad).await;
    assert_eq!(body["source"], "snippet");
    assert_eq!(body["is_safe"], false);
    assert_eq!(body["status"], "success");
    assert_eq!(body["sandbox_config"]["enforced"], false);
    assert!(
        body["violations"]
            .as_array()
            .is_some_and(|list| list.iter().any(|v| v["rule_id"] == "SEC008"))
    );
    assert!(body["does_not_prove"].as_array().is_some_and(|list| {
        list.iter()
            .any(|line| line.as_str().is_some_and(|l| l.contains("not a proof")))
    }));

    let clean = post_json(
        &state,
        TENANT,
        "/api/security/validate",
        json!({"code": "def add(a, b):\n    return a + b\n", "language": "python"}),
    )
    .await;
    let body = body_json(clean).await;
    assert_eq!(body["is_safe"], true);
    assert_eq!(body["status"], "success");

    let unknown_language = post_json(
        &state,
        TENANT,
        "/api/security/validate",
        json!({"code": "x", "language": "brainfuck"}),
    )
    .await;
    assert_eq!(unknown_language.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(unknown_language).await["error"]["code"],
        "language_not_covered"
    );

    let file = post_json(
        &state,
        TENANT,
        "/api/security/validate",
        json!({"workspace_id": workspace_id, "path": "app.py"}),
    )
    .await;
    assert_eq!(file.status(), StatusCode::OK);
    let body = body_json(file).await;
    assert_eq!(body["source"], "workspace_file");
    assert_eq!(body["is_safe"], false);
    assert!(
        body["violations"]
            .as_array()
            .is_some_and(|list| list.iter().any(|v| v["path"] == "app.py"))
    );

    let tree = post_json(
        &state,
        TENANT,
        "/api/security/validate",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    assert_eq!(tree.status(), StatusCode::OK);
    let body = body_json(tree).await;
    assert_eq!(body["source"], "workspace_tree");
    assert_eq!(body["is_safe"], false);
    assert!(body["files_scanned"].as_u64().unwrap_or(0) >= 2);

    let foreign = post_json(
        &state,
        OTHER_TENANT,
        "/api/security/validate",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    assert_eq!(foreign.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        body_json(foreign).await["error"]["code"],
        "workspace_not_found"
    );

    db.finish().await;
}

#[tokio::test]
async fn sync_quick_and_report_routes_store_results_and_degrade() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let workspace_id = create_workspace(&db.pool, TENANT).await;

    let scan = post_json(
        &state,
        TENANT,
        "/api/security/scan",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    assert_eq!(scan.status(), StatusCode::OK);
    let body = body_json(scan).await;
    assert_eq!(body["status"], "degraded");
    assert_eq!(body["result"]["scan_degraded"], true);
    assert_eq!(body["result"]["coverage_complete"], false);
    assert_ne!(body["result"]["security_grade"], "A");
    assert!(body["result"]["checks"].as_array().is_some_and(|checks| {
        checks
            .iter()
            .any(|c| c["name"] == "dependencies" && c["status"] == "degraded")
    }));
    assert!(
        body["result"]["hotspots"]
            .as_array()
            .is_some_and(|hotspots| hotspots.iter().any(|h| h["path"] == "app.py"))
    );
    let result_id = body["result_id"].as_str().expect("result_id").to_owned();

    let stored = post_json(
        &state,
        TENANT,
        "/api/security/scan/stored",
        json!({"result_id": result_id}),
    )
    .await;
    assert_eq!(stored.status(), StatusCode::OK);
    let stored_body = body_json(stored).await;
    assert_eq!(stored_body["result_id"], result_id);
    assert_eq!(stored_body["result"]["scan_degraded"], true);

    let foreign_stored = post_json(
        &state,
        OTHER_TENANT,
        "/api/security/scan/stored",
        json!({"result_id": result_id}),
    )
    .await;
    assert_eq!(foreign_stored.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        body_json(foreign_stored).await["error"]["code"],
        "result_not_found"
    );

    let quick = post_json(
        &state,
        TENANT,
        "/api/security/scan/quick",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    assert_eq!(quick.status(), StatusCode::OK);
    let quick_body = body_json(quick).await;
    assert_eq!(quick_body["result"]["scan_type"], "quick");
    assert_eq!(quick_body["result"]["scan_degraded"], false);
    assert_eq!(quick_body["status"], "success");
    assert!(
        quick_body["result"]["checks"]
            .as_array()
            .is_some_and(|checks| checks.iter().all(|c| c["name"] != "dependencies"))
    );
    assert!(
        quick_body["result"]["findings"]
            .as_array()
            .is_some_and(|findings| findings
                .iter()
                .all(|f| f["severity"] == "high" || f["severity"] == "critical"))
    );

    let report = post_json(
        &state,
        TENANT,
        "/api/security/report",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    assert_eq!(report.status(), StatusCode::OK);
    let report_body = body_json(report).await;
    assert_eq!(report_body["stored"], true);
    assert_eq!(report_body["status"], "degraded");
    assert!(report_body["result_id"].is_string());
    assert_ne!(report_body["security_grade"], "A");
    assert!(
        report_body["recommendations"]
            .as_array()
            .is_some_and(|r| !r.is_empty())
    );
    assert!(
        report_body["hotspots"]
            .as_array()
            .is_some_and(|h| !h.is_empty())
    );

    let foreign = post_json(
        &state,
        OTHER_TENANT,
        "/api/security/report",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    assert_eq!(foreign.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        body_json(foreign).await["error"]["code"],
        "workspace_not_found"
    );

    db.finish().await;
}

#[tokio::test]
async fn async_scan_polls_to_result_and_reports_tenant_and_expiry() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let workspace_id = create_workspace(&db.pool, TENANT).await;

    let accepted = post_json(
        &state,
        TENANT,
        "/api/security/scan/async",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    assert_eq!(accepted.status(), StatusCode::ACCEPTED);
    let accepted_body = body_json(accepted).await;
    assert_eq!(accepted_body["status"], "queued");
    assert!(accepted_body.get("result").is_none());
    let task_id = accepted_body["task_id"]
        .as_str()
        .expect("task_id")
        .to_owned();

    let foreign_poll = post_json(
        &state,
        OTHER_TENANT,
        "/api/security/scan/results",
        json!({"task_id": task_id}),
    )
    .await;
    assert_eq!(foreign_poll.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        body_json(foreign_poll).await["error"]["code"],
        "task_not_found"
    );

    let mut completed = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < deadline {
        let poll = post_json(
            &state,
            TENANT,
            "/api/security/scan/results",
            json!({"task_id": task_id}),
        )
        .await;
        assert_eq!(poll.status(), StatusCode::OK);
        let body = body_json(poll).await;
        match body["status"].as_str() {
            Some("completed") => {
                assert_eq!(body["pending"], false);
                assert!(body["result"].is_object());
                assert_eq!(body["result"]["workspace_id"], workspace_id);
                completed = Some(body);
                break;
            }
            Some("queued" | "running") => {
                assert_eq!(body["pending"], true);
                assert!(body.get("result").is_none());
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            other => panic!("unexpected async task status: {other:?} {body}"),
        }
    }
    let completed = completed.expect("async scan completed within deadline");
    assert_eq!(completed["result"]["scan_degraded"], true);

    // A task past its expiry is reported expired and its result is withheld.
    sqlx::query(
        "UPDATE security_scan_tasks SET expires_at = now() - interval '1 minute' WHERE task_id = $1::uuid",
    )
    .bind(&task_id)
    .execute(&db.pool)
    .await
    .expect("expire task");
    let expired = post_json(
        &state,
        TENANT,
        "/api/security/scan/results",
        json!({"task_id": task_id}),
    )
    .await;
    assert_eq!(expired.status(), StatusCode::OK);
    let expired_body = body_json(expired).await;
    assert_eq!(expired_body["status"], "expired");
    assert_eq!(expired_body["expired"], true);
    assert!(expired_body.get("result").is_none());
    assert!(
        expired_body["message"]
            .as_str()
            .is_some_and(|message| message.contains("expired"))
    );

    // Unknown well-formed uuid -> the same not-found answer as a foreign task; malformed id -> 400.
    let unknown = post_json(
        &state,
        TENANT,
        "/api/security/scan/results",
        json!({"task_id": "00000000-0000-4000-8000-000000000000"}),
    )
    .await;
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
    let unknown_body = body_json(unknown).await;
    assert_eq!(unknown_body["error"]["code"], "task_not_found");
    let malformed = post_json(
        &state,
        TENANT,
        "/api/security/scan/results",
        json!({"task_id": "not-a-uuid"}),
    )
    .await;
    assert_eq!(malformed.status(), StatusCode::BAD_REQUEST);

    db.finish().await;
}

#[tokio::test]
async fn scan_task_poll_is_tenant_scoped_in_sql_and_foreign_equals_unknown() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let foreign_workspace = create_workspace(&db.pool, OTHER_TENANT).await;
    let (task_id,): (String,) = sqlx::query_as(
        "INSERT INTO security_scan_tasks \
             (tenant_id, workspace_id, scan_type, request, expires_at) \
         VALUES ($1, $2::uuid, 'full', '{}'::jsonb, now() + interval '1 hour') \
         RETURNING task_id::text",
    )
    .bind(OTHER_TENANT)
    .bind(&foreign_workspace)
    .fetch_one(&db.pool)
    .await
    .expect("insert foreign task");

    // Another tenant's task and an unknown id answer identically.
    let foreign = post_json(
        &state,
        TENANT,
        "/api/security/scan/results",
        json!({"task_id": task_id}),
    )
    .await;
    assert_eq!(foreign.status(), StatusCode::NOT_FOUND);
    assert_eq!(body_json(foreign).await["error"]["code"], "task_not_found");
    let unknown = post_json(
        &state,
        TENANT,
        "/api/security/scan/results",
        json!({"task_id": "00000000-0000-4000-8000-000000000000"}),
    )
    .await;
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
    assert_eq!(body_json(unknown).await["error"]["code"], "task_not_found");

    // The owning tenant still sees its queued task.
    let owner = post_json(
        &state,
        OTHER_TENANT,
        "/api/security/scan/results",
        json!({"task_id": task_id}),
    )
    .await;
    assert_eq!(owner.status(), StatusCode::OK);
    let owner_body = body_json(owner).await;
    assert_eq!(owner_body["task_id"], task_id);
    assert_eq!(owner_body["pending"], true);

    db.finish().await;
}

#[tokio::test]
async fn dependency_routes_inventory_and_degrade_reject_foreign_workspaces() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let workspace_id = create_workspace(&db.pool, TENANT).await;

    let inventory = post_json(
        &state,
        TENANT,
        "/api/dependencies/inventory",
        json!({"workspace_id": workspace_id}),
    )
    .await;
    assert_eq!(inventory.status(), StatusCode::OK);
    let body = body_json(inventory).await;
    assert_eq!(body["status"], "complete");
    assert_eq!(body["package_count"], 1);
    assert_eq!(body["packages"][0]["name"], "serde");

    for path in [
        "/api/dependencies/outdated",
        "/api/dependencies/vulnerable",
        "/api/dependencies/report",
    ] {
        let resp = post_json(&state, TENANT, path, json!({"workspace_id": workspace_id})).await;
        assert_eq!(resp.status(), StatusCode::OK, "{path}");
        let body = body_json(resp).await;
        assert_eq!(body["degraded"], true, "{path}");
        assert_eq!(body["status"], "degraded", "{path}");

        let foreign = post_json(
            &state,
            OTHER_TENANT,
            path,
            json!({"workspace_id": workspace_id}),
        )
        .await;
        assert_eq!(foreign.status(), StatusCode::NOT_FOUND, "{path}");
        assert_eq!(
            body_json(foreign).await["error"]["code"],
            "workspace_not_found"
        );
        let missing = post_json(
            &state,
            TENANT,
            path,
            json!({"workspace_id": "00000000-0000-4000-8000-000000000000"}),
        )
        .await;
        assert_eq!(missing.status(), StatusCode::NOT_FOUND, "{path}");
        assert_eq!(
            body_json(missing).await["error"]["code"],
            "workspace_not_found"
        );
    }

    let missing_inventory = post_json(
        &state,
        TENANT,
        "/api/dependencies/inventory",
        json!({"workspace_id": "00000000-0000-4000-8000-000000000000"}),
    )
    .await;
    assert_eq!(missing_inventory.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        body_json(missing_inventory).await["error"]["code"],
        "workspace_not_found"
    );

    db.finish().await;
}

#[tokio::test]
async fn validate_reports_inline_rules_suppressions_and_security_level_grading() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);

    // Aliased Python call caught by the inline AST engine.
    let inline = post_json(
        &state,
        TENANT,
        "/api/security/validate",
        json!({"code": "import os as o\no.system(cmd)\n", "language": "python"}),
    )
    .await;
    assert_eq!(inline.status(), StatusCode::OK);
    let body = body_json(inline).await;
    assert_eq!(body["is_safe"], false);
    assert_eq!(body["risk_threshold"], 50);
    assert!(body["risk_within_threshold"].is_boolean());
    assert!(body["suppressed"].is_object());
    assert!(
        body["blocking_reasons"]
            .as_array()
            .is_some_and(|reasons| { reasons.iter().any(|reason| reason == "critical_finding") })
    );
    assert!(body["violations"].as_array().is_some_and(|violations| {
        violations.iter().any(|violation| {
            violation["engine"] == "in-process-inline"
                && violation["category"] == "process_execution"
        })
    }));

    // An inline suppression marker removes the finding and its reason is counted.
    let suppressed = post_json(
        &state,
        TENANT,
        "/api/security/validate",
        json!({"code": "eval(x)  # nosec\n", "language": "python"}),
    )
    .await;
    let body = body_json(suppressed).await;
    assert_eq!(body["status"], "success");
    assert_eq!(body["violation_count"], 0);
    assert_eq!(body["is_safe"], true);
    assert!(
        body["suppressed"]["inline_suppression"]
            .as_u64()
            .unwrap_or(0)
            >= 1,
        "{body}"
    );

    // Strict level: 3 high findings (risk 30) cross the 20 threshold; standard (50) does not.
    let strict = post_json(
        &state,
        TENANT,
        "/api/security/validate",
        json!({
            "code": "eval(a)\neval(b)\neval(c)\n",
            "language": "javascript",
            "security_level": "strict"
        }),
    )
    .await;
    let strict_body = body_json(strict).await;
    assert_eq!(strict_body["risk_threshold"], 20);
    assert_eq!(strict_body["risk_within_threshold"], false);
    assert!(
        strict_body["blocking_reasons"]
            .as_array()
            .is_some_and(|reasons| reasons
                .iter()
                .any(|reason| reason == "risk_score_above_threshold")),
        "{strict_body}"
    );

    let standard = post_json(
        &state,
        TENANT,
        "/api/security/validate",
        json!({
            "code": "eval(a)\neval(b)\neval(c)\n",
            "language": "javascript",
            "security_level": "standard"
        }),
    )
    .await;
    let standard_body = body_json(standard).await;
    assert_eq!(standard_body["risk_threshold"], 50);
    assert_eq!(standard_body["risk_within_threshold"], true);
    assert!(
        !standard_body["blocking_reasons"]
            .as_array()
            .is_some_and(|reasons| reasons
                .iter()
                .any(|reason| reason == "risk_score_above_threshold")),
        "{standard_body}"
    );

    // A degraded AST-budget validation is never safe and names the reason.
    let big = "f(a)\n".repeat(30_000);
    let degraded = post_json(
        &state,
        TENANT,
        "/api/security/validate",
        json!({"code": big, "language": "python", "security_level": "relaxed"}),
    )
    .await;
    assert_eq!(degraded.status(), StatusCode::OK);
    let body = body_json(degraded).await;
    assert_eq!(body["is_safe"], false);
    assert_eq!(body["analysis_degraded"], true);
    assert_eq!(body["status"], "degraded");
    assert!(
        body["degraded_reasons"]
            .as_array()
            .is_some_and(|reasons| reasons
                .iter()
                .any(|reason| reason.as_str().is_some_and(|r| r.contains("budget")))),
        "{body}"
    );
    assert!(
        body["violations"]
            .as_array()
            .is_some_and(|violations| violations
                .iter()
                .any(|v| v["rule_id"] == "ast_budget_exceeded")),
        "{body}"
    );

    db.finish().await;
}
