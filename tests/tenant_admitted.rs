//! Route-level tests for the `CODING_ADMITTED_TENANTS` admission allowlist.
//!
//! The refusal tests need no database (the extractor refuses before the store); the accepted
//! job tests use `TEST_DATABASE_URL` and fail closed when it is absent, like `tests/http.rs`.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;

use coding::tenant::AdmittedTenants;
use coding::{AppState, app};

fn lazy_pool() -> sqlx::PgPool {
    PgPoolOptions::new()
        .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
        .expect("lazy pool")
}

fn state_with(
    pool: sqlx::PgPool,
    default_tenant: Option<&str>,
    admitted_tenants: AdmittedTenants,
) -> AppState {
    AppState {
        pool,
        default_tenant: default_tenant.map(str::to_owned),
        admitted_tenants,
        source_repos: Vec::new(),
        output_repos: Vec::new(),
        github_app: None,
        create_orgs: Vec::new(),
        github_admin_repos: Vec::new(),
        mcp_http: None,
        github_key_root: None,
    }
}

async fn post_job(
    state: AppState,
    tenant: Option<&str>,
    body: serde_json::Value,
) -> axum::response::Response {
    let mut request = Request::post("/api/jobs").header("content-type", "application/json");
    if let Some(tenant) = tenant {
        request = request.header("x-tenant-id", tenant);
    }
    app(state)
        .oneshot(request.body(Body::from(body.to_string())).expect("request"))
        .await
        .expect("response")
}

fn inline_test_job() -> serde_json::Value {
    serde_json::json!({
        "kind": "test",
        "input": {"source": {"kind": "inline", "files": [
            {"path": "Cargo.toml", "text": "[package]\nname = \"x\"\n"}
        ]}}
    })
}

async fn body_json(resp: axum::response::Response) -> serde_json::Value {
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    serde_json::from_slice(&bytes).expect("json body")
}

fn unique_tenant(prefix: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    format!("{prefix}-{}-{nanos}", std::process::id())
}

async fn db_pool() -> sqlx::PgPool {
    let url = std::env::var("TEST_DATABASE_URL").expect(
        "TEST_DATABASE_URL must point at a real Postgres: admitted-tenant tests never skip",
    );
    let pool = coding::db::connect(&url)
        .await
        .expect("connect TEST_DATABASE_URL");
    coding::db::migrate(&pool)
        .await
        .expect("migrate TEST_DATABASE_URL");
    pool
}

async fn job_count(pool: &sqlx::PgPool, tenant: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM jobs WHERE tenant_id = $1")
        .bind(tenant)
        .fetch_one(pool)
        .await
        .expect("count jobs")
}

async fn cleanup_jobs(pool: &sqlx::PgPool, tenant: &str) {
    sqlx::query("DELETE FROM jobs WHERE tenant_id = $1")
        .bind(tenant)
        .execute(pool)
        .await
        .expect("cleanup jobs");
}

// @verify=CC-AT-01
#[tokio::test]
async fn unset_list_allows_any_tenant() {
    let pool = db_pool().await;
    let tenant = unique_tenant("at-unset");
    let state = state_with(pool.clone(), None, AdmittedTenants::Unrestricted);
    let resp = post_job(state, Some(&tenant), inline_test_job()).await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    assert_eq!(job_count(&pool, &tenant).await, 1);
    cleanup_jobs(&pool, &tenant).await;
    pool.close().await;
}

// @verify=CC-AT-02
#[tokio::test]
async fn admitted_tenant_creates_a_job() {
    let pool = db_pool().await;
    let tenant = unique_tenant("at-admitted");
    let state = state_with(pool.clone(), None, AdmittedTenants::parse(Some(&tenant)));
    let resp = post_job(state, Some(&tenant), inline_test_job()).await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let body = body_json(resp).await;
    assert_eq!(body["status"], "queued", "{body}");
    assert_eq!(job_count(&pool, &tenant).await, 1);
    cleanup_jobs(&pool, &tenant).await;
    pool.close().await;
}

// @verify=CC-AT-03
#[tokio::test]
async fn refused_tenant_is_403_and_creates_no_job_row() {
    let pool = db_pool().await;
    let admitted = unique_tenant("at-allowed");
    let refused = unique_tenant("at-refused");
    let state = state_with(pool.clone(), None, AdmittedTenants::parse(Some(&admitted)));
    let resp = post_job(state, Some(&refused), inline_test_job()).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let body = body_json(resp).await;
    assert_eq!(body["error"]["code"], "tenant_not_admitted", "{body}");
    assert_eq!(job_count(&pool, &refused).await, 0);
    assert_eq!(job_count(&pool, &admitted).await, 0);
    pool.close().await;
}

// @verify=CC-AT-04
#[tokio::test]
async fn missing_header_default_tenant_is_checked_against_the_list() {
    let pool = db_pool().await;

    let admitted_default = unique_tenant("at-default-ok");
    let state = state_with(
        pool.clone(),
        Some(&admitted_default),
        AdmittedTenants::parse(Some(&admitted_default)),
    );
    let resp = post_job(state, None, inline_test_job()).await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    assert_eq!(job_count(&pool, &admitted_default).await, 1);
    cleanup_jobs(&pool, &admitted_default).await;

    let refused_default = unique_tenant("at-default-deny");
    let other = unique_tenant("at-other");
    let state = state_with(
        pool.clone(),
        Some(&refused_default),
        AdmittedTenants::parse(Some(&other)),
    );
    let resp = post_job(state, None, inline_test_job()).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let body = body_json(resp).await;
    assert_eq!(body["error"]["code"], "tenant_not_admitted", "{body}");
    assert_eq!(job_count(&pool, &refused_default).await, 0);

    pool.close().await;
}

// @verify=CC-AT-05
#[tokio::test]
async fn empty_blank_unreadable_and_malformed_lists_admit_nobody() {
    for raw in ["", "   ", ",", "tenant-a,", "tenant-a tenant-b", "../x"] {
        let policy = AdmittedTenants::parse(Some(raw));
        assert_eq!(policy, AdmittedTenants::DenyAll, "{raw:?}");

        let state = state_with(lazy_pool(), Some("default-tenant"), policy.clone());
        let resp = post_job(state, Some("tenant-a"), inline_test_job()).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{raw:?} header");
        let body = body_json(resp).await;
        assert_eq!(
            body["error"]["code"], "tenant_not_admitted",
            "{raw:?}: {body}"
        );

        let state = state_with(lazy_pool(), Some("default-tenant"), policy);
        let resp = post_job(state, None, inline_test_job()).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{raw:?} default");
        let body = body_json(resp).await;
        assert_eq!(
            body["error"]["code"], "tenant_not_admitted",
            "{raw:?}: {body}"
        );
    }
}
