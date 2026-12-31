//! Workspace retention protection: the reaper keeps expired workspaces that still hold
//! unfinished work and reports each kept workspace with its reasons.
//!
//! `TEST_DATABASE_URL` is REQUIRED: these tests fail closed, never skip. Each test gets its own
//! schema in the shared Postgres 19.

use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};

use coding::db;
use coding::workspace::{EditOp, Tree, TreeFile};
use coding::workspace_store::{self, NewWorkspaceBase, ReapReport};

const TENANT: &str = "workspace-reap-protection-test";
/// A local commit id (40 hex, the length the schema accepts).
const HEAD: &str = "1111111111111111111111111111111111111111";
/// Another commit id, used as a differing recorded pushed commit.
const OTHER_HEAD: &str = "2222222222222222222222222222222222222222";
/// An upstream commit id: fetched from GitHub, on the remote by definition.
const UPSTREAM: &str = "3333333333333333333333333333333333333333";
/// Retention window used by every test; aged workspaces are older than this.
const WINDOW: i64 = 60;

struct TestDb {
    pool: PgPool,
    admin: PgPool,
    schema: String,
}

static SCHEMA_SEQ: AtomicU64 = AtomicU64::new(0);

impl TestDb {
    async fn new() -> Self {
        let url = std::env::var("TEST_DATABASE_URL").expect(
            "TEST_DATABASE_URL must point at a real Postgres 19: reap protection tests never skip",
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
        let schema = format!("wsreap_{}_{nanos}_{seq}", std::process::id());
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

async fn create_workspace(pool: &PgPool, files: &[(&str, &str)]) -> String {
    workspace_store::create(
        pool,
        TENANT,
        Some("reap-protection"),
        NewWorkspaceBase {
            kind: "empty",
            repo: None,
            git_ref: None,
            commit: None,
        },
        &tree_of(files),
    )
    .await
    .expect("create workspace")
    .id
}

async fn age_workspace(pool: &PgPool, id: &str) {
    sqlx::query(
        "UPDATE workspaces SET updated_at = now() - interval '30 days' WHERE id = $1::uuid",
    )
    .bind(id)
    .execute(pool)
    .await
    .expect("age workspace");
}

async fn seed_state_and_branch(
    pool: &PgPool,
    id: &str,
    head_commit: Option<&str>,
    pushed_commit: Option<&str>,
) {
    sqlx::query(
        "INSERT INTO workspace_git_state (tenant_id, workspace_id, current_branch) \
         VALUES ($1, $2::uuid, 'main')",
    )
    .bind(TENANT)
    .bind(id)
    .execute(pool)
    .await
    .expect("insert git state");
    sqlx::query(
        "INSERT INTO workspace_git_branches \
         (tenant_id, workspace_id, name, head_commit, pushed_commit) \
         VALUES ($1, $2::uuid, 'main', $3, $4)",
    )
    .bind(TENANT)
    .bind(id)
    .bind(head_commit)
    .bind(pushed_commit)
    .execute(pool)
    .await
    .expect("insert branch");
}

async fn insert_commit(
    pool: &PgPool,
    id: &str,
    commit_id: &str,
    revision: i64,
    upstream_repo: Option<&str>,
) {
    sqlx::query(
        "INSERT INTO workspace_git_commits \
         (tenant_id, workspace_id, commit_id, branch, revision, message, upstream_repo) \
         VALUES ($1, $2::uuid, $3, 'main', $4, 'test commit', $5)",
    )
    .bind(TENANT)
    .bind(id)
    .bind(commit_id)
    .bind(revision)
    .bind(upstream_repo)
    .execute(pool)
    .await
    .expect("insert commit");
}

/// A clean, fully pushed workspace: the working tree matches head commit revision 1 and the head
/// is recorded pushed at the same commit.
async fn clean_pushed_workspace(pool: &PgPool) -> String {
    let id = create_workspace(pool, &[("a.txt", "alpha\n")]).await;
    seed_state_and_branch(pool, &id, Some(HEAD), Some(HEAD)).await;
    insert_commit(pool, &id, HEAD, 1, None).await;
    id
}

fn write_op(path: &str, text: &str) -> EditOp {
    EditOp::Write {
        path: path.to_owned(),
        text: Some(text.to_owned()),
        base64: None,
        encoding: None,
        executable: None,
    }
}

fn reasons_for<'a>(report: &'a ReapReport, id: &str) -> &'a [String] {
    let Some(kept) = report.kept.iter().find(|kept| kept.workspace_id == id) else {
        return &[];
    };
    &kept.reasons
}

fn assert_kept_with(report: &ReapReport, id: &str, expected: &str) {
    let reasons = reasons_for(report, id);
    assert!(
        reasons.iter().any(|reason| reason.contains(expected)),
        "workspace {id} must be kept with {expected:?}; reasons were {reasons:?}"
    );
}

/// Uncommitted changes against the checked-out branch head commit keep the workspace.
///
/// @verify=RP-01
#[tokio::test]
async fn uncommitted_changes_keep_an_expired_workspace() {
    let db = TestDb::new().await;
    // Branch head commit at revision 1; the working tree is edited to revision 2.
    let id = create_workspace(&db.pool, &[("a.txt", "alpha\n")]).await;
    seed_state_and_branch(&db.pool, &id, Some(HEAD), Some(HEAD)).await;
    insert_commit(&db.pool, &id, HEAD, 1, None).await;
    let ops = [write_op("b.txt", "beta\n")];
    workspace_store::apply(&db.pool, TENANT, &id, Some(1), &ops)
        .await
        .expect("apply edit");
    // An unborn branch (no head commit) compares against revision 0.
    let unborn = create_workspace(&db.pool, &[("a.txt", "alpha\n")]).await;
    seed_state_and_branch(&db.pool, &unborn, None, None).await;
    workspace_store::apply(&db.pool, TENANT, &unborn, Some(1), &ops)
        .await
        .expect("apply edit on unborn branch");
    age_workspace(&db.pool, &id).await;
    age_workspace(&db.pool, &unborn).await;

    let report = workspace_store::reap_expired_report(&db.pool, WINDOW)
        .await
        .expect("reap");
    assert_eq!(report.deleted, 0, "{report:?}");
    assert_kept_with(&report, &id, "uncommitted changes");
    assert_kept_with(&report, &unborn, "uncommitted changes");
    assert!(
        !reasons_for(&report, &id)
            .iter()
            .any(|reason| reason.contains("unpushed")),
        "a pushed head must not add an unpushed reason: {report:?}"
    );
    assert!(
        workspace_store::exists(&db.pool, TENANT, &id)
            .await
            .expect("exists")
    );
    assert!(
        workspace_store::exists(&db.pool, TENANT, &unborn)
            .await
            .expect("exists")
    );
    db.finish().await;
}

/// Unpushed branch commits keep the workspace, including a missing commit row as doubt.
///
/// @verify=RP-02
#[tokio::test]
async fn unpushed_commits_keep_an_expired_workspace() {
    let db = TestDb::new().await;
    // Head recorded never pushed.
    let never = clean_pushed_workspace(&db.pool).await;
    sqlx::query(
        "UPDATE workspace_git_branches SET pushed_commit = NULL WHERE workspace_id = $1::uuid",
    )
    .bind(&never)
    .execute(&db.pool)
    .await
    .expect("clear pushed commit");
    // Head recorded pushed at a different commit.
    let moved = clean_pushed_workspace(&db.pool).await;
    sqlx::query(
        "UPDATE workspace_git_branches SET pushed_commit = $2 WHERE workspace_id = $1::uuid",
    )
    .bind(&moved)
    .bind(OTHER_HEAD)
    .execute(&db.pool)
    .await
    .expect("move pushed commit");
    // A head commit whose commit row is missing is doubt and protects its branch.
    let missing = create_workspace(&db.pool, &[("a.txt", "alpha\n")]).await;
    seed_state_and_branch(&db.pool, &missing, Some(OTHER_HEAD), None).await;
    for id in [&never, &moved, &missing] {
        age_workspace(&db.pool, id).await;
    }

    let report = workspace_store::reap_expired_report(&db.pool, WINDOW)
        .await
        .expect("reap");
    assert_eq!(report.deleted, 0, "{report:?}");
    for id in [&never, &moved, &missing] {
        assert_kept_with(&report, id, "unpushed commits on branch(es): main");
        assert!(
            workspace_store::exists(&db.pool, TENANT, id)
                .await
                .expect("exists")
        );
    }
    for id in [&never, &moved] {
        assert!(
            !reasons_for(&report, id)
                .iter()
                .any(|reason| reason.contains("uncommitted")),
            "a clean head tree must not add an uncommitted reason: {report:?}"
        );
    }
    db.finish().await;
}

/// An open conflict in the descent of the current revision keeps the workspace.
///
/// @verify=RP-03
#[tokio::test]
async fn open_conflict_keeps_an_expired_workspace() {
    let db = TestDb::new().await;
    let id = clean_pushed_workspace(&db.pool).await;
    sqlx::query(
        "INSERT INTO workspace_git_conflicts (tenant_id, workspace_id, revision) \
         VALUES ($1, $2::uuid, 1)",
    )
    .bind(TENANT)
    .bind(&id)
    .execute(&db.pool)
    .await
    .expect("insert open conflict");
    age_workspace(&db.pool, &id).await;

    let report = workspace_store::reap_expired_report(&db.pool, WINDOW)
        .await
        .expect("reap");
    assert_eq!(report.deleted, 0, "{report:?}");
    assert_kept_with(&report, &id, "open conflict");
    assert!(
        workspace_store::exists(&db.pool, TENANT, &id)
            .await
            .expect("exists")
    );
    db.finish().await;
}

/// A running merge or rebase operation keeps the workspace.
///
/// @verify=RP-04
#[tokio::test]
async fn running_operation_keeps_an_expired_workspace() {
    let db = TestDb::new().await;
    let id = clean_pushed_workspace(&db.pool).await;
    sqlx::query(
        "INSERT INTO workspace_git_operations (tenant_id, workspace_id, kind, branch, state) \
         VALUES ($1, $2::uuid, 'merge', 'main', '{}'::jsonb)",
    )
    .bind(TENANT)
    .bind(&id)
    .execute(&db.pool)
    .await
    .expect("insert running operation");
    age_workspace(&db.pool, &id).await;

    let report = workspace_store::reap_expired_report(&db.pool, WINDOW)
        .await
        .expect("reap");
    assert_eq!(report.deleted, 0, "{report:?}");
    assert_kept_with(&report, &id, "running operation (merge)");
    assert!(
        workspace_store::exists(&db.pool, TENANT, &id)
            .await
            .expect("exists")
    );
    db.finish().await;
}

/// An active ingest or a non-ready workspace state keeps the workspace.
///
/// @verify=RP-05
#[tokio::test]
async fn active_ingest_and_non_ready_state_keep_an_expired_workspace() {
    let db = TestDb::new().await;
    let queued = clean_pushed_workspace(&db.pool).await;
    sqlx::query(
        "INSERT INTO workspace_ingests (tenant_id, workspace_id, kind, source, state) \
         VALUES ($1, $2::uuid, 'create', '{}'::jsonb, 'queued')",
    )
    .bind(TENANT)
    .bind(&queued)
    .execute(&db.pool)
    .await
    .expect("insert queued ingest");
    let running = clean_pushed_workspace(&db.pool).await;
    sqlx::query(
        "INSERT INTO workspace_ingests (tenant_id, workspace_id, kind, source, state) \
         VALUES ($1, $2::uuid, 'import', '{}'::jsonb, 'running')",
    )
    .bind(TENANT)
    .bind(&running)
    .execute(&db.pool)
    .await
    .expect("insert running ingest");
    let creating = clean_pushed_workspace(&db.pool).await;
    sqlx::query("UPDATE workspaces SET state = 'creating' WHERE id = $1::uuid")
        .bind(&creating)
        .execute(&db.pool)
        .await
        .expect("mark creating");
    for id in [&queued, &running, &creating] {
        age_workspace(&db.pool, id).await;
    }

    let report = workspace_store::reap_expired_report(&db.pool, WINDOW)
        .await
        .expect("reap");
    assert_eq!(report.deleted, 0, "{report:?}");
    assert_kept_with(&report, &queued, "active ingest");
    assert_kept_with(&report, &running, "active ingest");
    assert_kept_with(&report, &creating, "not ready (creating)");
    for id in [&queued, &running, &creating] {
        assert!(
            workspace_store::exists(&db.pool, TENANT, id)
                .await
                .expect("exists")
        );
    }
    db.finish().await;
}

/// Clean pushed, no-branch, clean-unborn and empty workspaces are still deleted.
///
/// @verify=RP-06
#[tokio::test]
async fn clean_pushed_and_no_branch_workspaces_are_deleted() {
    let db = TestDb::new().await;
    let pushed = clean_pushed_workspace(&db.pool).await;
    let no_branch = create_workspace(&db.pool, &[("a.txt", "alpha\n")]).await;
    let unborn = create_workspace(&db.pool, &[("a.txt", "alpha\n")]).await;
    seed_state_and_branch(&db.pool, &unborn, None, None).await;
    let empty = create_workspace(&db.pool, &[]).await;
    for id in [&pushed, &no_branch, &unborn, &empty] {
        age_workspace(&db.pool, id).await;
    }

    let report = workspace_store::reap_expired_report(&db.pool, WINDOW)
        .await
        .expect("reap");
    assert_eq!(report.deleted, 4, "{report:?}");
    assert!(report.kept.is_empty(), "{report:?}");
    for id in [&pushed, &no_branch, &unborn, &empty] {
        assert!(
            !workspace_store::exists(&db.pool, TENANT, id)
                .await
                .expect("exists"),
            "workspace {id} must be deleted"
        );
    }
    db.finish().await;
}

/// A workspace locked by a concurrent edit is skipped, never deleted between check and delete.
///
/// @verify=RP-07
#[tokio::test]
async fn a_locked_workspace_is_skipped_and_never_deleted_mid_edit() {
    let db = TestDb::new().await;
    let id = create_workspace(&db.pool, &[("a.txt", "alpha\n")]).await;
    age_workspace(&db.pool, &id).await;

    // Simulate an edit holding the workspace row lock (as every mutation does through
    // lock_workspace_tx) while the reaper runs on another connection.
    let mut edit = db.pool.begin().await.expect("begin edit");
    let locked: Option<(i64,)> = sqlx::query_as(
        "SELECT revision FROM workspaces WHERE id = $2::uuid AND tenant_id = $1 FOR UPDATE",
    )
    .bind(TENANT)
    .bind(&id)
    .fetch_optional(&mut *edit)
    .await
    .expect("lock workspace row");
    assert_eq!(locked, Some((1,)));

    let report = tokio::time::timeout(
        Duration::from_secs(5),
        workspace_store::reap_expired_report(&db.pool, WINDOW),
    )
    .await
    .expect("the reaper must not wait for the edit's row lock")
    .expect("reap");
    assert_eq!(
        report.deleted, 0,
        "a locked workspace must be skipped: {report:?}"
    );
    assert!(
        report.kept.is_empty(),
        "a skipped lock is not a kept report: {report:?}"
    );
    assert!(
        workspace_store::exists(&db.pool, TENANT, &id)
            .await
            .expect("exists")
    );

    // Commit the edit: a new file in the working tree and the revision bump.
    let sha = coding::workspace::sha256_hex(b"beta\n");
    let bytes = b"beta\n".to_vec();
    sqlx::query(
        "INSERT INTO workspace_blobs (tenant_id, sha256, bytes) VALUES ($1, $2, $3) \
         ON CONFLICT DO NOTHING",
    )
    .bind(TENANT)
    .bind(&sha)
    .bind(&bytes)
    .execute(&mut *edit)
    .await
    .expect("insert blob");
    sqlx::query(
        "INSERT INTO workspace_files \
         (tenant_id, workspace_id, path, sha256, size, mode, is_binary) \
         VALUES ($1, $2::uuid, 'b.txt', $3, $4, 420, false)",
    )
    .bind(TENANT)
    .bind(&id)
    .bind(&sha)
    .bind(i64::try_from(bytes.len()).expect("fits"))
    .execute(&mut *edit)
    .await
    .expect("insert edited file");
    sqlx::query(
        "UPDATE workspaces SET revision = revision + 1, updated_at = now() WHERE id = $1::uuid",
    )
    .bind(&id)
    .execute(&mut *edit)
    .await
    .expect("bump revision");
    edit.commit().await.expect("commit edit");
    age_workspace(&db.pool, &id).await;

    let report = workspace_store::reap_expired_report(&db.pool, WINDOW)
        .await
        .expect("reap after edit");
    assert_eq!(report.deleted, 0, "{report:?}");
    assert_kept_with(&report, &id, "uncommitted changes");
    assert!(
        workspace_store::exists(&db.pool, TENANT, &id)
            .await
            .expect("exists")
    );
    db.finish().await;
}

/// The report carries each kept workspace id and its reasons; the count-only entry point counts
/// only deletions.
///
/// @verify=RP-08
#[tokio::test]
async fn every_kept_workspace_is_reported_with_its_reasons() {
    let db = TestDb::new().await;
    let dirty = create_workspace(&db.pool, &[("a.txt", "alpha\n")]).await;
    let ops = [write_op("b.txt", "beta\n")];
    workspace_store::apply(&db.pool, TENANT, &dirty, Some(1), &ops)
        .await
        .expect("apply edit");
    let unpushed = clean_pushed_workspace(&db.pool).await;
    sqlx::query(
        "UPDATE workspace_git_branches SET pushed_commit = NULL WHERE workspace_id = $1::uuid",
    )
    .bind(&unpushed)
    .execute(&db.pool)
    .await
    .expect("clear pushed");
    let clean = clean_pushed_workspace(&db.pool).await;
    for id in [&dirty, &unpushed, &clean] {
        age_workspace(&db.pool, id).await;
    }

    let report = workspace_store::reap_expired_report(&db.pool, WINDOW)
        .await
        .expect("reap");
    assert_eq!(report.deleted, 1, "{report:?}");
    assert_eq!(report.kept.len(), 2, "{report:?}");
    assert_kept_with(&report, &dirty, "uncommitted changes");
    assert_kept_with(&report, &unpushed, "unpushed commits on branch(es): main");
    assert!(
        reasons_for(&report, &clean).is_empty(),
        "a deleted workspace must not be reported as kept"
    );
    assert!(
        workspace_store::exists(&db.pool, TENANT, &dirty)
            .await
            .expect("exists")
    );
    assert!(
        workspace_store::exists(&db.pool, TENANT, &unpushed)
            .await
            .expect("exists")
    );
    assert!(
        !workspace_store::exists(&db.pool, TENANT, &clean)
            .await
            .expect("exists")
    );

    // reap_expired keeps its count-only signature and counts only deletions.
    let next = clean_pushed_workspace(&db.pool).await;
    age_workspace(&db.pool, &next).await;
    assert_eq!(
        workspace_store::reap_expired(&db.pool, WINDOW)
            .await
            .expect("reap"),
        1
    );
    assert!(
        workspace_store::exists(&db.pool, TENANT, &dirty)
            .await
            .expect("exists")
    );
    db.finish().await;
}

/// Settled or aborted conflict state and upstream-only commits do not protect clean work.
///
/// @verify=RP-09
#[tokio::test]
async fn settled_aborted_and_upstream_only_state_does_not_protect_clean_work() {
    let db = TestDb::new().await;
    // A settled conflict finished in these files.
    let settled = clean_pushed_workspace(&db.pool).await;
    sqlx::query(
        "INSERT INTO workspace_git_conflicts (tenant_id, workspace_id, revision, settled) \
         VALUES ($1, $2::uuid, 1, 1)",
    )
    .bind(TENANT)
    .bind(&settled)
    .execute(&db.pool)
    .await
    .expect("insert settled conflict");
    // An aborted conflict: the files jumped behind revision 2 to revision 1.
    let aborted = clean_pushed_workspace(&db.pool).await;
    sqlx::query(
        "INSERT INTO workspace_git_conflicts (tenant_id, workspace_id, revision) \
         VALUES ($1, $2::uuid, 2)",
    )
    .bind(TENANT)
    .bind(&aborted)
    .execute(&db.pool)
    .await
    .expect("insert aborted conflict");
    sqlx::query(
        "INSERT INTO workspace_git_lineage (tenant_id, workspace_id, revision, follows) \
         VALUES ($1, $2::uuid, 3, 1)",
    )
    .bind(TENANT)
    .bind(&aborted)
    .execute(&db.pool)
    .await
    .expect("insert abort lineage");
    sqlx::query("UPDATE workspaces SET revision = 3 WHERE id = $1::uuid")
        .bind(&aborted)
        .execute(&db.pool)
        .await
        .expect("set aborted revision");
    // An upstream commit head: on the remote by definition even when no push is recorded.
    let upstream = create_workspace(&db.pool, &[("a.txt", "alpha\n")]).await;
    seed_state_and_branch(&db.pool, &upstream, Some(UPSTREAM), None).await;
    insert_commit(
        &db.pool,
        &upstream,
        UPSTREAM,
        1,
        Some("nonagenticai/coding"),
    )
    .await;
    for id in [&settled, &aborted, &upstream] {
        age_workspace(&db.pool, id).await;
    }

    let report = workspace_store::reap_expired_report(&db.pool, WINDOW)
        .await
        .expect("reap");
    assert_eq!(report.deleted, 3, "{report:?}");
    assert!(report.kept.is_empty(), "{report:?}");
    for id in [&settled, &aborted, &upstream] {
        assert!(
            !workspace_store::exists(&db.pool, TENANT, id)
                .await
                .expect("exists"),
            "workspace {id} must be deleted"
        );
    }
    db.finish().await;
}
