//! Workspaces larger than any single request may load: metadata calls read no contents, search
//! covers every file or says how to continue, and contents stay with their tenant. Runs against
//! a real Postgres; `TEST_DATABASE_URL` is REQUIRED: these tests fail closed, never skip.

use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};
use tower::ServiceExt;

use coding::workspace::SearchQuery;
use coding::workspace_search::{self, IncompleteReason, SearchBudget};
use coding::{AppState, app, db};

const TENANT: &str = "large-workspace-test";
const OTHER_TENANT: &str = "large-workspace-other";
struct TestDb {
    pool: PgPool,
    admin: PgPool,
    schema: String,
}

static SCHEMA_SEQ: AtomicU64 = AtomicU64::new(0);

impl TestDb {
    async fn new() -> Self {
        let url = std::env::var("TEST_DATABASE_URL").expect(
            "TEST_DATABASE_URL must point at a real Postgres 19: workspace tests never skip",
        );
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
        let schema = format!("workspace_large_{}_{nanos}_{seq}", std::process::id());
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
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn create_empty(state: &AppState, tenant: &str) -> String {
    let resp = post_json(
        state,
        tenant,
        "/api/workspaces",
        json!({"from": {"kind": "empty"}}),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let body = body_json(resp).await;
    body["id"].as_str().expect("id").to_owned()
}

async fn ok_json(state: &AppState, tenant: &str, path: &str, body: Value) -> Value {
    let resp = post_json(state, tenant, path, body).await;
    let status = resp.status();
    let body = body_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{path}: {body}");
    body
}

/// List `path` in the workspace under `sha`, without storing any content for it.
async fn list_file(pool: &PgPool, tenant: &str, id: &str, path: &str, sha: &str, size: i64) {
    sqlx::query(
        "INSERT INTO workspace_files (tenant_id, workspace_id, path, sha256, size, mode, is_binary) \
         VALUES ($1, $2::uuid, $3, $4, $5, 420, false)",
    )
    .bind(tenant)
    .bind(id)
    .bind(path)
    .bind(sha)
    .bind(size)
    .execute(pool)
    .await
    .expect("insert file row");
}

/// Store `text` and list it at `path`.
async fn add_file(pool: &PgPool, tenant: &str, id: &str, path: &str, text: &str) -> String {
    let sha = coding::workspace::sha256_hex(text.as_bytes());
    sqlx::query(
        "INSERT INTO workspace_blobs (tenant_id, sha256, bytes) VALUES ($1, $2, $3) \
         ON CONFLICT DO NOTHING",
    )
    .bind(tenant)
    .bind(&sha)
    .bind(text.as_bytes())
    .execute(pool)
    .await
    .expect("insert blob");
    let size = i64::try_from(text.len()).expect("size");
    list_file(pool, tenant, id, path, &sha, size).await;
    sha
}

fn query(pattern: &str) -> SearchQuery {
    serde_json::from_value(json!({"pattern": pattern})).expect("query")
}

/// A file without stored content makes any read of it fail, so an answer proves no read.
#[tokio::test]
async fn metadata_and_single_file_calls_do_not_read_other_contents() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_empty(&state, TENANT).await;
    add_file(
        &db.pool,
        TENANT,
        &id,
        "Cargo.toml",
        "[package]\nname = \"demo\"\n",
    )
    .await;
    add_file(&db.pool, TENANT, &id, "src/lib.rs", "pub fn demo() {}\n").await;
    list_file(&db.pool, TENANT, &id, "src/unread.rs", &"0".repeat(64), 17).await;

    let tree = ok_json(&state, TENANT, "/api/workspaces/tree", json!({"id": id})).await;
    assert_eq!(tree["entries"].as_array().expect("entries").len(), 3);
    let read = ok_json(
        &state,
        TENANT,
        "/api/workspaces/read",
        json!({"id": id, "path": "src/lib.rs"}),
    )
    .await;
    assert_eq!(read["files"][0]["text"], "pub fn demo() {}\n");
    ok_json(
        &state,
        TENANT,
        "/api/testing/discover",
        json!({"workspace_id": id}),
    )
    .await;
    ok_json(
        &state,
        TENANT,
        "/api/validation/file-reference",
        json!({"id": id, "file_path": "src/unread.rs"}),
    )
    .await;
    // A graph limited to other files does not read it; one that covers it does.
    ok_json(
        &state,
        TENANT,
        "/api/workspaces/graph",
        json!({"id": id, "include": ["src/lib.rs"]}),
    )
    .await;
    let covered = post_json(&state, TENANT, "/api/workspaces/graph", json!({"id": id})).await;
    assert_eq!(covered.status(), StatusCode::CONFLICT);
    let covered = body_json(covered).await;
    assert_eq!(
        covered["error"]["code"], "workspace_blob_missing",
        "{covered}"
    );

    db.finish().await;
}

#[tokio::test]
async fn search_finds_a_match_in_the_last_file_past_64_mib() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_empty(&state, TENANT).await;
    // 18 files of 4 MiB: 72 MiB of text before the match.
    sqlx::query(
        "WITH content AS MATERIALIZED ( \
             SELECT n, convert_to(n || E'\\n' || repeat(repeat('x', 63) || E'\\n', 65536), 'UTF8') AS bytes \
             FROM generate_series(10, 27) AS n \
         ), stored AS ( \
             INSERT INTO workspace_blobs (tenant_id, sha256, bytes) \
             SELECT $1, encode(sha256(bytes), 'hex'), bytes FROM content \
         ) \
         INSERT INTO workspace_files (tenant_id, workspace_id, path, sha256, size, mode, is_binary) \
         SELECT $1, $2::uuid, 'big/' || n || '.txt', encode(sha256(bytes), 'hex'), \
                octet_length(bytes), 420, false FROM content",
    )
    .bind(TENANT)
    .bind(&id)
    .execute(&db.pool)
    .await
    .expect("insert large files");
    add_file(
        &db.pool,
        TENANT,
        &id,
        "zz/last.txt",
        "first\nthe Needle_42 is here\n",
    )
    .await;

    for request in [
        json!({"id": id, "pattern": "Needle_42"}),
        json!({"id": id, "pattern": "needle_42", "case_sensitive": false}),
        json!({"id": id, "pattern": r"Needle_\d+", "regex": true}),
    ] {
        let found = ok_json(&state, TENANT, "/api/workspaces/search", request).await;
        assert_eq!(found["hits"].as_array().expect("hits").len(), 1, "{found}");
        assert_eq!(found["hits"][0]["path"], "zz/last.txt");
        assert_eq!(found["hits"][0]["line"], 2);
        assert_eq!(found["complete"], true);
        assert_eq!(found["truncated"], false);
        assert_eq!(found["files_searched"], 19);
        assert!(found["bytes_searched"].as_u64().expect("bytes") > 64 * 1024 * 1024);
        assert!(found.get("next_cursor").is_none(), "{found}");
    }
    db.finish().await;
}

#[tokio::test]
async fn an_incomplete_search_says_so_and_continues_without_loss() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_empty(&state, TENANT).await;
    for name in ["a", "b", "c"] {
        let text = format!("hit {name}1\nother\nhit {name}2\nhit {name}3\n");
        add_file(&db.pool, TENANT, &id, &format!("{name}.txt"), &text).await;
    }
    let mut lines = Vec::new();
    let mut cursor: Option<String> = None;
    for page in 0..5 {
        let mut request = json!({"id": id, "pattern": "hit", "max_results": 2});
        if let Some(cursor) = &cursor {
            request["cursor"] = json!(cursor);
        }
        let found = ok_json(&state, TENANT, "/api/workspaces/search", request).await;
        for hit in found["hits"].as_array().expect("hits") {
            lines.push(hit["text"].as_str().expect("text").to_owned());
        }
        if page == 4 {
            assert_eq!(found["complete"], true, "{found}");
            assert_eq!(found["files_remaining"], 0);
            break;
        }
        assert_eq!(found["complete"], false, "{found}");
        assert_eq!(found["truncated"], true);
        assert_eq!(found["incomplete_reason"], "max_results");
        assert!(
            found["hint"]
                .as_str()
                .expect("hint")
                .contains("next_cursor"),
            "{found}"
        );
        cursor = Some(found["next_cursor"].as_str().expect("cursor").to_owned());
    }
    assert_eq!(
        lines,
        [
            "hit a1", "hit a2", "hit a3", "hit b1", "hit b2", "hit b3", "hit c1", "hit c2",
            "hit c3"
        ]
    );

    // Exactly as many hits as asked for is complete, not "maybe more".
    let exact = ok_json(
        &state,
        TENANT,
        "/api/workspaces/search",
        json!({"id": id, "pattern": "hit", "max_results": 9}),
    )
    .await;
    assert_eq!(exact["complete"], true, "{exact}");

    // A cursor continues only the search it came from.
    let other = post_json(
        &state,
        TENANT,
        "/api/workspaces/search",
        json!({"id": id, "pattern": "other", "cursor": cursor}),
    )
    .await;
    assert_eq!(other.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(other).await["error"]["code"], "workspace_invalid");

    db.finish().await;
}

#[tokio::test]
async fn a_search_out_of_time_makes_progress_and_can_be_finished() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_empty(&state, TENANT).await;
    for index in 0..5 {
        let text = format!("value {index}\n");
        add_file(&db.pool, TENANT, &id, &format!("f{index}.txt"), &text).await;
    }
    let budget = SearchBudget {
        time: Duration::ZERO,
        scan_files: 2,
        fetch_files: 1,
        ..SearchBudget::default()
    };
    let query = query("value");
    let mut cursor: Option<String> = None;
    let mut paths = Vec::new();
    for remaining in (0..5_u64).rev() {
        let page =
            workspace_search::search(&db.pool, TENANT, &id, &query, cursor.as_deref(), budget)
                .await
                .expect("search");
        paths.extend(page.hits.into_iter().map(|hit| hit.path));
        assert_eq!(page.files_total, 5);
        assert_eq!(page.files_searched, 1);
        assert_eq!(page.files_remaining, remaining);
        assert_eq!(page.complete, remaining == 0);
        if remaining > 0 {
            assert_eq!(page.incomplete_reason, Some(IncompleteReason::TimeBudget));
        }
        cursor = page.next_cursor;
    }
    assert!(cursor.is_none());
    assert_eq!(paths, ["f0.txt", "f1.txt", "f2.txt", "f3.txt", "f4.txt"]);
    db.finish().await;
}

#[tokio::test]
async fn the_server_side_filter_never_hides_a_match() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_empty(&state, TENANT).await;
    add_file(&db.pool, TENANT, &id, "a.txt", "path\\to\\file\n").await;
    add_file(&db.pool, TENANT, &id, "b.txt", "\u{212a}elvin\n").await;
    add_file(&db.pool, TENANT, &id, "c.txt", "Größe 12\n").await;
    for (pattern, regex, case_sensitive, path) in [
        ("path\\to", false, true, "a.txt"),
        ("PATH\\TO", false, false, "a.txt"),
        ("kelvin", false, false, "b.txt"),
        ("GRÖßE", false, false, "c.txt"),
        ("Größe", false, true, "c.txt"),
        (r"\d\d", true, true, "c.txt"),
        ("(?:nothing|größe)", true, false, "c.txt"),
    ] {
        let found = ok_json(
            &state,
            TENANT,
            "/api/workspaces/search",
            json!({
                "id": id, "pattern": pattern, "regex": regex, "case_sensitive": case_sensitive,
            }),
        )
        .await;
        assert_eq!(found["hits"][0]["path"], path, "{pattern}: {found}");
        assert_eq!(found["hits"].as_array().expect("hits").len(), 1);
    }
    db.finish().await;
}

#[tokio::test]
async fn contents_are_never_shared_between_tenants() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let mine = create_empty(&state, TENANT).await;
    let theirs = create_empty(&state, OTHER_TENANT).await;
    let sha = add_file(&db.pool, TENANT, &mine, "secret.txt", "tenant only text\n").await;
    // Read it once, so that it is cached for its own tenant.
    let read = json!({"id": mine, "path": "secret.txt"});
    ok_json(&state, TENANT, "/api/workspaces/read", read.clone()).await;

    // The other tenant cannot reach the workspace.
    for (path, body) in [
        ("/api/workspaces/read", read),
        (
            "/api/workspaces/search",
            json!({"id": mine, "pattern": "tenant"}),
        ),
        ("/api/workspaces/graph", json!({"id": mine})),
    ] {
        let refused = post_json(&state, OTHER_TENANT, path, body).await;
        assert_eq!(refused.status(), StatusCode::NOT_FOUND, "{path}");
    }

    // Even a row naming the same hash yields nothing: the other tenant stored no such content.
    list_file(&db.pool, OTHER_TENANT, &theirs, "guess.txt", &sha, 17).await;
    for (path, body) in [
        (
            "/api/workspaces/read",
            json!({"id": theirs, "path": "guess.txt"}),
        ),
        (
            "/api/workspaces/search",
            json!({"id": theirs, "pattern": "tenant"}),
        ),
        ("/api/workspaces/graph", json!({"id": theirs})),
    ] {
        let refused = post_json(&state, OTHER_TENANT, path, body).await;
        assert_eq!(refused.status(), StatusCode::CONFLICT, "{path}");
        let refused = body_json(refused).await;
        assert_eq!(
            refused["error"]["code"], "workspace_blob_missing",
            "{refused}"
        );
    }
    db.finish().await;
}

async fn apply(state: &AppState, id: &str, ops: Value) {
    ok_json(
        state,
        TENANT,
        "/api/workspaces/apply",
        json!({"id": id, "ops": ops}),
    )
    .await;
}

#[tokio::test]
async fn a_search_covers_more_than_4336_files() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_empty(&state, TENANT).await;
    sqlx::query(
        "WITH content AS MATERIALIZED ( \
             SELECT n, convert_to('file ' || n || E'\\n', 'UTF8') AS bytes \
             FROM generate_series(10001, 15000) AS n \
         ), stored AS ( \
             INSERT INTO workspace_blobs (tenant_id, sha256, bytes) \
             SELECT $1, encode(sha256(bytes), 'hex'), bytes FROM content \
         ) \
         INSERT INTO workspace_files (tenant_id, workspace_id, path, sha256, size, mode, is_binary) \
         SELECT $1, $2::uuid, 'many/' || n || '.txt', encode(sha256(bytes), 'hex'), \
                octet_length(bytes), 420, false FROM content",
    )
    .bind(TENANT)
    .bind(&id)
    .execute(&db.pool)
    .await
    .expect("insert many files");
    for request in [
        json!({"id": id, "pattern": "file 15000"}),
        // Nothing to filter on, so every file is fetched and matched.
        json!({"id": id, "pattern": r"\b[1][5][0]{3}\b", "regex": true}),
    ] {
        let found = ok_json(&state, TENANT, "/api/workspaces/search", request).await;
        assert_eq!(found["complete"], true, "{found}");
        assert_eq!(found["files_searched"], 5000);
        assert_eq!(found["hits"].as_array().expect("hits").len(), 1, "{found}");
        assert_eq!(found["hits"][0]["path"], "many/15000.txt");
    }
    db.finish().await;
}

#[tokio::test]
async fn a_cursor_stays_on_its_revision_when_the_workspace_is_edited() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_empty(&state, TENANT).await;
    let write = |path: &str, text: &str| json!({"op": "write", "path": path, "text": text});
    apply(
        &state,
        &id,
        json!([write("a.txt", "hit 1\nhit 2\n"), write("b.txt", "hit 3\n")]),
    )
    .await;
    let search = |cursor: Option<Value>, max_results: u32| {
        let mut request = json!({"id": id, "pattern": "hit", "max_results": max_results});
        if let Some(cursor) = cursor {
            request["cursor"] = cursor;
        }
        request
    };
    let first = ok_json(&state, TENANT, "/api/workspaces/search", search(None, 1)).await;
    assert_eq!(first["complete"], false, "{first}");

    apply(
        &state,
        &id,
        json!([
            write("a.txt", "new\n"),
            write("b.txt", "new\n"),
            write("aa.txt", "hit new\n")
        ]),
    )
    .await;

    let cursor = first["next_cursor"].clone();
    let second = ok_json(
        &state,
        TENANT,
        "/api/workspaces/search",
        search(Some(cursor), 10),
    )
    .await;
    assert_eq!(second["revision"], first["revision"]);
    assert_eq!(second["complete"], true, "{second}");
    let texts: Vec<&str> = second["hits"]
        .as_array()
        .expect("hits")
        .iter()
        .map(|hit| hit["text"].as_str().expect("text"))
        .collect();
    assert_eq!(texts, ["hit 2", "hit 3"]);

    let fresh = ok_json(&state, TENANT, "/api/workspaces/search", search(None, 10)).await;
    assert_ne!(fresh["revision"], first["revision"]);
    assert_eq!(fresh["hits"].as_array().expect("hits").len(), 1, "{fresh}");
    assert_eq!(fresh["hits"][0]["path"], "aa.txt");
    db.finish().await;
}

/// The runtime has one thread here: matching on it would hold up every other request.
#[tokio::test(flavor = "current_thread")]
async fn an_expensive_pattern_does_not_block_another_request() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_empty(&state, TENANT).await;
    // Pseudo-random bits keep about 500 candidate matches alive at every byte of the pattern.
    let mut seed = 1_u32;
    let mut text = String::new();
    for _ in 0..500 {
        for _ in 0..2_000 {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            text.push(if seed & 0x1_0000 == 0 { '0' } else { '1' });
        }
        text.push('\n');
    }
    add_file(&db.pool, TENANT, &id, "bits.txt", &text).await;

    let pool = db.pool.clone();
    let searched = id.clone();
    let search = tokio::spawn(async move {
        let query: SearchQuery =
            serde_json::from_value(json!({"pattern": "1[01]{1000}[^01]", "regex": true}))
                .expect("query");
        let budget = SearchBudget {
            time: Duration::from_secs(1),
            ..SearchBudget::default()
        };
        workspace_search::search(&pool, TENANT, &searched, &query, None, budget).await
    });
    let mut answered = 0;
    let mut slowest = Duration::ZERO;
    while !search.is_finished() {
        let asked = Instant::now();
        ok_json(&state, TENANT, "/api/workspaces/tree", json!({"id": id})).await;
        slowest = slowest.max(asked.elapsed());
        answered += 1;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let page = search.await.expect("join").expect("search");
    // The clock is read within the file: the one file is neither finished nor given up.
    assert_eq!(page.incomplete_reason, Some(IncompleteReason::TimeBudget));
    assert!(!page.complete);
    assert_eq!(page.files_remaining, 1);
    assert!(page.next_cursor.is_some());
    assert!(answered >= 5, "only {answered} requests got through");
    assert!(
        slowest < Duration::from_secs(1),
        "a request waited {slowest:?}"
    );
    db.finish().await;
}

#[tokio::test]
async fn a_statement_timeout_is_reported_and_the_search_can_continue() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_empty(&state, TENANT).await;
    for index in 0..4 {
        let text = format!("{index}\n{}", "some filler text\n".repeat(200_000));
        add_file(&db.pool, TENANT, &id, &format!("f{index}.txt"), &text).await;
    }
    add_file(&db.pool, TENANT, &id, "z.txt", "Needle\n").await;
    let query: SearchQuery =
        serde_json::from_value(json!({"pattern": "needle", "case_sensitive": false}))
            .expect("query");
    let budget = SearchBudget {
        statement_timeout: Duration::from_millis(1),
        ..SearchBudget::default()
    };
    let first = workspace_search::search(&db.pool, TENANT, &id, &query, None, budget)
        .await
        .expect("search");
    assert!(!first.complete);
    assert_eq!(
        first.incomplete_reason,
        Some(IncompleteReason::DatabaseTimeout)
    );
    assert_eq!(first.files_searched, 1, "the first file needs no filter");
    assert_eq!(first.files_remaining, 4);

    let cursor = first.next_cursor.expect("cursor");
    let second = workspace_search::search(
        &db.pool,
        TENANT,
        &id,
        &query,
        Some(&cursor),
        SearchBudget::default(),
    )
    .await
    .expect("continue");
    assert!(second.complete);
    assert_eq!(second.hits.len(), 1);
    assert_eq!(second.hits[0].path, "z.txt");

    // The limit was local to the search: the connections of the pool are unaffected.
    let timeout: String = sqlx::query_scalar("SHOW statement_timeout")
        .fetch_one(&db.pool)
        .await
        .expect("show");
    assert_ne!(timeout, "1ms");
    db.finish().await;
}

#[tokio::test]
async fn a_line_too_long_for_a_regex_is_reported() {
    let db = TestDb::new().await;
    let state = state_for(&db.pool);
    let id = create_empty(&state, TENANT).await;
    let text = format!("Needle_1\n{}Needle_2\n", "x".repeat(600 * 1024));
    add_file(&db.pool, TENANT, &id, "min.js", &text).await;
    let found = ok_json(
        &state,
        TENANT,
        "/api/workspaces/search",
        json!({"id": id, "pattern": "Needle_[0-9]", "regex": true}),
    )
    .await;
    assert_eq!(found["hits"].as_array().expect("hits").len(), 1);
    assert_eq!(found["complete"], false);
    assert_eq!(found["incomplete_reason"], "line_too_long");
    assert_eq!(found["lines_skipped"], 1);
    assert!(found.get("next_cursor").is_none());
    let literal = ok_json(
        &state,
        TENANT,
        "/api/workspaces/search",
        json!({"id": id, "pattern": "Needle_"}),
    )
    .await;
    assert_eq!(literal["hits"].as_array().expect("hits").len(), 2);
    assert_eq!(literal["complete"], true);
    db.finish().await;
}
