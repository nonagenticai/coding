//! Migrations against a real Postgres 18.
//!
//! Server selection (the estate's test-DB standard): `TEST_DATABASE_URL`, else `DATABASE_URL`
//! (a URL whose user may CREATE DATABASE), else an ephemeral `postgres:18` container started
//! here with docker and removed afterwards, else FAIL (never skip). `TEST_PG_REGISTRY` selects a
//! registry prefix for that image (default: Docker Hub).
//! Each run gets its own fresh database, dropped at the end.

use std::process::Command;
use std::str::FromStr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, Connection, PgConnection};

use coding::db;
use coding::domain::{JobInput, JobKind};

struct Server {
    url: String,
    container: Option<String>,
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(id) = &self.container {
            let _ = Command::new("docker").args(["rm", "-f", "-v", id]).output();
        }
    }
}

fn env_url() -> Option<String> {
    ["TEST_DATABASE_URL", "DATABASE_URL"]
        .iter()
        .filter_map(|k| std::env::var(k).ok())
        .find(|v| !v.trim().is_empty())
}

async fn server() -> Server {
    if let Some(url) = env_url() {
        return Server {
            url,
            container: None,
        };
    }
    let image = match std::env::var("TEST_PG_REGISTRY") {
        Ok(r) if !r.trim().is_empty() => format!("{}/postgres:19", r.trim_end_matches('/')),
        _ => "postgres:19".to_owned(),
    };
    let out = Command::new("docker")
        .args([
            "run",
            "-d",
            "--rm",
            "--tmpfs",
            "/var/lib/postgresql",
            "-e",
            "POSTGRES_PASSWORD=postgres",
            "-p",
            "127.0.0.1::5432",
            &image,
            "-c",
            "fsync=off",
        ])
        .output()
        .expect("no TEST_DATABASE_URL/DATABASE_URL and `docker` cannot run: failing closed");
    assert!(
        out.status.success(),
        "docker run {image} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let id = String::from_utf8(out.stdout).unwrap().trim().to_owned();
    // Guard first, so the container is removed even if the port lookup or wait panics.
    let mut srv = Server {
        url: String::new(),
        container: Some(id.clone()),
    };
    let port_out = Command::new("docker")
        .args(["port", &id, "5432/tcp"])
        .output()
        .expect("docker port");
    let mapping = String::from_utf8(port_out.stdout).unwrap();
    let port = mapping
        .lines()
        .next()
        .and_then(|l| l.rsplit(':').next())
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| panic!("no published port for {id}: {mapping:?}"))
        .to_owned();
    srv.url = format!("postgres://postgres:postgres@127.0.0.1:{port}/postgres");

    // The image's init-time server listens on the unix socket only, so the first TCP
    // connection that succeeds is the final server.
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        match PgConnection::connect(&srv.url).await {
            Ok(c) => {
                let _ = c.close().await;
                break;
            }
            Err(e) if Instant::now() > deadline => panic!("postgres never became ready: {e}"),
            Err(_) => tokio::time::sleep(Duration::from_millis(300)).await,
        }
    }
    srv
}

#[tokio::test]
async fn migrations_apply_and_are_idempotent() {
    let srv = server().await;
    let admin_opts = PgConnectOptions::from_str(&srv.url).expect("parse database url");
    let mut admin = PgConnection::connect_with(&admin_opts)
        .await
        .expect("connect");

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let name = format!("tmpl_migrate_{}_{nanos}", std::process::id());
    sqlx::query(AssertSqlSafe(format!("CREATE DATABASE \"{name}\"")))
        .execute(&mut admin)
        .await
        .expect("create test database");

    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(admin_opts.clone().database(&name))
        .await
        .expect("connect test database");
    db::migrate(&pool).await.expect("first migrate");
    db::migrate(&pool).await.expect("second migrate is a no-op");

    let applied: i64 = sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations WHERE success")
        .fetch_one(&pool)
        .await
        .expect("read _sqlx_migrations");
    let embedded = db::MIGRATOR.iter().count();
    assert!(embedded >= 1, "no migrations embedded");
    assert_eq!(applied, i64::try_from(embedded).unwrap());

    let server_version: i32 =
        sqlx::query_scalar("SELECT current_setting('server_version_num')::int")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        server_version >= 180_000,
        "need Postgres 18, got {server_version}"
    );

    pool.close().await;
    sqlx::query(AssertSqlSafe(format!(
        "DROP DATABASE \"{name}\" WITH (FORCE)"
    )))
    .execute(&mut admin)
    .await
    .expect("drop test database");
}

// ─────────────────────────────────────────────────────────────────────────────
// RD.1 — the domain contract admits only a read body. These need no database.
// ─────────────────────────────────────────────────────────────────────────────

/// The test commit a `repo_file` read names: a full 40-hex sha.
const READ_COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

fn input(value: serde_json::Value) -> JobInput {
    serde_json::from_value(value).expect("a valid JobInput")
}

#[test]
fn read_tree_and_file_bodies_validate() {
    let tree = input(serde_json::json!({
        "read": {"repo": "fixture/read", "ref": "main"}
    }));
    assert_eq!(tree.validate(JobKind::RepoTree), Ok(()));
    // The default entry cap is 5,000.
    assert_eq!(tree.read.as_ref().expect("read").limit(), 5_000);

    let file = input(serde_json::json!({
        "read": {"repo": "fixture/read", "ref": READ_COMMIT, "path": "Cargo.toml"}
    }));
    assert_eq!(file.validate(JobKind::RepoFile), Ok(()));

    // A file read also accepts a branch or tag ref; the worker resolves it to a commit.
    for git_ref in ["main", "release/1.2", "v1.2.3"] {
        let file = input(serde_json::json!({
            "read": {"repo": "fixture/read", "ref": git_ref, "path": "Cargo.toml"}
        }));
        assert_eq!(
            file.validate(JobKind::RepoFile),
            Ok(()),
            "ref {git_ref:?} must be accepted"
        );
    }

    // A tree may also carry a prefix and an explicit limit.
    let scoped = input(serde_json::json!({
        "read": {"repo": "fixture/read", "ref": "feature/x", "prefix": "src/lib", "limit": 20_000}
    }));
    assert_eq!(scoped.validate(JobKind::RepoTree), Ok(()));
}

#[test]
fn read_file_validates_refs_safely_and_requires_a_path() {
    // A branch ref is accepted; the ref grammar still refuses escapes and separators.
    let branch = input(serde_json::json!({
        "read": {"repo": "fixture/read", "ref": "feature/x", "path": "Cargo.toml"}
    }));
    assert_eq!(branch.validate(JobKind::RepoFile), Ok(()));

    for bad_ref in [
        "", "..", "../main", "-main", "/main", "main/", "a b", "main;rm",
    ] {
        let file = input(serde_json::json!({
            "read": {"repo": "fixture/read", "ref": bad_ref, "path": "Cargo.toml"}
        }));
        let error = file
            .validate(JobKind::RepoFile)
            .expect_err("an unsafe ref is refused");
        assert_eq!(error.code, "invalid_job_input", "ref {bad_ref:?}");
        assert!(
            error.message.contains("input.read.ref"),
            "{}",
            error.message
        );
    }

    // And `path` is required for a file read.
    let no_path = input(serde_json::json!({
        "read": {"repo": "fixture/read", "ref": READ_COMMIT}
    }));
    let error = no_path
        .validate(JobKind::RepoFile)
        .expect_err("path is required");
    assert!(
        error.message.contains("input.read.path"),
        "{}",
        error.message
    );
}

#[test]
fn read_refuses_an_unknown_field() {
    // `ReadSpec` is deny-unknown: a field the contract does not name fails to deserialize.
    let parsed: Result<JobInput, _> = serde_json::from_value(serde_json::json!({
        "read": {"repo": "fixture/read", "ref": "main", "bogus": 1}
    }));
    assert!(parsed.is_err(), "an unknown read field must be refused");
}

#[test]
fn read_refuses_a_source_and_bad_bounds() {
    // A read runs no source tree.
    let with_source = input(serde_json::json!({
        "read": {"repo": "fixture/read", "ref": "main"},
        "source": {"kind": "inline", "files": [{"path": "a.txt", "text": "x"}]}
    }));
    let error = with_source
        .validate(JobKind::RepoTree)
        .expect_err("no source");
    assert!(error.message.contains("input.source"), "{}", error.message);

    // The prefix must be a relative path; the limit is 1..=20,000.
    for read in [
        serde_json::json!({"repo": "fixture/read", "ref": "main", "prefix": "/abs"}),
        serde_json::json!({"repo": "fixture/read", "ref": "main", "limit": 0}),
        serde_json::json!({"repo": "fixture/read", "ref": "main", "limit": 20_001}),
    ] {
        let value = input(serde_json::json!({ "read": read }));
        assert!(
            value.validate(JobKind::RepoTree).is_err(),
            "must be refused: {value:?}"
        );
    }
}

#[test]
fn read_is_refused_on_a_non_read_kind() {
    let value = input(serde_json::json!({
        "read": {"repo": "fixture/read", "ref": "main"}
    }));
    let error = value
        .validate(JobKind::Test)
        .expect_err("read only on read kinds");
    assert!(error.message.contains("input.read"), "{}", error.message);

    // And a read kind without a read body is refused.
    let empty = input(serde_json::json!({}));
    let error = empty
        .validate(JobKind::RepoTree)
        .expect_err("read is required");
    assert!(error.message.contains("input.read"), "{}", error.message);
}

// ─────────────────────────────────────────────────────────────────────────────
// DL.1 — an inline source is a `github_op` delivery. No database needed.
// ─────────────────────────────────────────────────────────────────────────────

/// DL.1: `github_op` accepts inline files, and still refuses a source over the 48 KiB cap.
#[test]
fn inline_source_is_accepted_for_github_op() {
    let output = serde_json::json!({
        "repo": "fixture/deliver",
        "base": "main",
        "branch_prefix": "coding/deliver",
        "title": "Deliver the tree"
    });
    let inline = input(serde_json::json!({
        "source": {
            "kind": "inline",
            "files": [{"path": "src/lib.rs", "text": "pub fn changed() {}"}]
        },
        "output": output.clone(),
    }));
    assert_eq!(inline.validate(JobKind::GithubOp), Ok(()));

    let over = input(serde_json::json!({
        "source": {
            "kind": "inline",
            "files": [{"path": "big.txt", "text": "x".repeat(49_153)}]
        },
        "output": output,
    }));
    let error = over
        .validate(JobKind::GithubOp)
        .expect_err("an inline source over the cap is still refused");
    assert_eq!(error.code, "invalid_job_input");
    assert!(error.message.contains("49152"), "{}", error.message);
}
