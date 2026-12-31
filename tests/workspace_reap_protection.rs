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
/// A head commit id for a workspace whose head points at a sparse revision.
const SPARSE_HEAD: &str = "4444444444444444444444444444444444444444";
/// A local commit id on a second branch, never pushed.
const FEATURE_HEAD: &str = "5555555555555555555555555555555555555555";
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

/// A clean, fully pushed workspace whose initial full manifest (revision 1) has `files`.
async fn clean_pushed_workspace_with(pool: &PgPool, files: &[(&str, &str)]) -> String {
    let id = create_workspace(pool, files).await;
    seed_state_and_branch(pool, &id, Some(HEAD), Some(HEAD)).await;
    insert_commit(pool, &id, HEAD, 1, None).await;
    id
}

/// Store `bytes` as a tenant blob and return its sha256.
async fn insert_blob(pool: &PgPool, bytes: &[u8]) -> String {
    let sha = coding::workspace::sha256_hex(bytes);
    sqlx::query(
        "INSERT INTO workspace_blobs (tenant_id, sha256, bytes) VALUES ($1, $2, $3) \
         ON CONFLICT DO NOTHING",
    )
    .bind(TENANT)
    .bind(&sha)
    .bind(bytes)
    .execute(pool)
    .await
    .expect("insert blob");
    sha
}

/// Record `revision` as a sparse delta over `base`: `changed` paths are its physical overlay rows
/// and `removed` paths its removal rows; every other path of `base` is inherited by
/// `workspace_revision_tree`.
async fn insert_sparse_revision(
    pool: &PgPool,
    id: &str,
    revision: i64,
    base: i64,
    changed: &[(&str, &str)],
    removed: &[&str],
) {
    sqlx::query(
        "INSERT INTO workspace_revisions \
         (tenant_id, workspace_id, revision, cause, base_revision) \
         VALUES ($1, $2::uuid, $3, 'import', $4)",
    )
    .bind(TENANT)
    .bind(id)
    .bind(revision)
    .bind(base)
    .execute(pool)
    .await
    .expect("insert sparse revision");
    for (path, text) in changed {
        let bytes = text.as_bytes();
        let sha = insert_blob(pool, bytes).await;
        sqlx::query(
            "INSERT INTO workspace_revision_files \
             (tenant_id, workspace_id, revision, path, sha256, size, mode, is_binary) \
             VALUES ($1, $2::uuid, $3, $4, $5, $6, 420, false)",
        )
        .bind(TENANT)
        .bind(id)
        .bind(revision)
        .bind(*path)
        .bind(&sha)
        .bind(i64::try_from(bytes.len()).expect("fits"))
        .execute(pool)
        .await
        .expect("insert sparse overlay row");
    }
    for path in removed {
        sqlx::query(
            "INSERT INTO workspace_revision_removed (tenant_id, workspace_id, revision, path) \
             VALUES ($1, $2::uuid, $3, $4)",
        )
        .bind(TENANT)
        .bind(id)
        .bind(revision)
        .bind(*path)
        .execute(pool)
        .await
        .expect("insert sparse removed path");
    }
}

/// Replace one working file's content directly, as an edit would leave the working tree.
async fn replace_working_file(pool: &PgPool, id: &str, path: &str, text: &str) {
    let bytes = text.as_bytes();
    let sha = insert_blob(pool, bytes).await;
    let updated = sqlx::query(
        "UPDATE workspace_files SET sha256 = $3, size = $4 \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND path = $5",
    )
    .bind(TENANT)
    .bind(id)
    .bind(&sha)
    .bind(i64::try_from(bytes.len()).expect("fits"))
    .bind(path)
    .execute(pool)
    .await
    .expect("replace working file")
    .rows_affected();
    assert_eq!(updated, 1, "working file {path} must exist to be replaced");
}

/// Remove one working file directly, as a delete would leave the working tree.
async fn remove_working_file(pool: &PgPool, id: &str, path: &str) {
    let deleted = sqlx::query(
        "DELETE FROM workspace_files \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND path = $3",
    )
    .bind(TENANT)
    .bind(id)
    .bind(path)
    .execute(pool)
    .await
    .expect("remove working file")
    .rows_affected();
    assert_eq!(deleted, 1, "working file {path} must exist to be removed");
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

/// A sparse head revision compares against its resolved tree, not its overlay rows: a clean
/// workspace behind a sparse pushed head is deleted and a dirty one is kept. Without the
/// resolver the inherited paths would look missing and the clean workspace would never be
/// deleted.
///
/// @verify=RS-01
#[tokio::test]
async fn sparse_head_revision_compares_against_its_resolved_tree() {
    let db = TestDb::new().await;
    let files = [("a.txt", "a\n"), ("b.txt", "b\n"), ("c.txt", "c0\n")];
    // Revision 1 is the full base manifest; revision 2 is a sparse delta that changes c.txt and
    // removes b.txt, leaving a.txt inherited from revision 1.
    let clean = create_workspace(&db.pool, &files).await;
    insert_sparse_revision(&db.pool, &clean, 2, 1, &[("c.txt", "c2\n")], &["b.txt"]).await;
    replace_working_file(&db.pool, &clean, "c.txt", "c2\n").await;
    remove_working_file(&db.pool, &clean, "b.txt").await;
    seed_state_and_branch(&db.pool, &clean, Some(SPARSE_HEAD), Some(SPARSE_HEAD)).await;
    insert_commit(&db.pool, &clean, SPARSE_HEAD, 2, None).await;

    // Same sparse head, but the working tree also modifies the inherited a.txt.
    let dirty = create_workspace(&db.pool, &files).await;
    insert_sparse_revision(&db.pool, &dirty, 2, 1, &[("c.txt", "c2\n")], &["b.txt"]).await;
    replace_working_file(&db.pool, &dirty, "c.txt", "c2\n").await;
    replace_working_file(&db.pool, &dirty, "a.txt", "a-edited\n").await;
    remove_working_file(&db.pool, &dirty, "b.txt").await;
    seed_state_and_branch(&db.pool, &dirty, Some(OTHER_HEAD), Some(OTHER_HEAD)).await;
    insert_commit(&db.pool, &dirty, OTHER_HEAD, 2, None).await;

    age_workspace(&db.pool, &clean).await;
    age_workspace(&db.pool, &dirty).await;

    let report = workspace_store::reap_expired_report(&db.pool, WINDOW)
        .await
        .expect("reap");
    assert_eq!(report.deleted, 1, "{report:?}");
    assert_kept_with(&report, &dirty, "uncommitted changes");
    assert!(
        !reasons_for(&report, &clean)
            .iter()
            .any(|reason| reason.contains("uncommitted")),
        "the clean sparse-head workspace must not be reported: {report:?}"
    );
    assert!(
        !workspace_store::exists(&db.pool, TENANT, &clean)
            .await
            .expect("exists"),
        "the clean sparse-head workspace must be deleted"
    );
    assert!(
        workspace_store::exists(&db.pool, TENANT, &dirty)
            .await
            .expect("exists")
    );
    db.finish().await;
}

/// Modifying content, changing a file's mode and removing a file all count as uncommitted
/// changes against the head commit tree, not just adding a new path.
///
/// @verify=RS-02
#[tokio::test]
async fn content_mode_and_removal_changes_against_the_head_are_uncommitted() {
    let db = TestDb::new().await;
    let files = [
        ("a.txt", "a\n"),
        ("b.txt", "b\n"),
        ("c.txt", "c\n"),
        ("d.txt", "d\n"),
    ];

    // Content change: a.txt keeps its path and mode but has a new sha256.
    let modified = clean_pushed_workspace_with(&db.pool, &files).await;
    replace_working_file(&db.pool, &modified, "a.txt", "a-modified\n").await;

    // Mode change: b.txt keeps its path and content but becomes executable (420 -> 493).
    let chmod = clean_pushed_workspace_with(&db.pool, &files).await;
    sqlx::query(
        "UPDATE workspace_files SET mode = 493 \
         WHERE tenant_id = $1 AND workspace_id = $2::uuid AND path = 'b.txt'",
    )
    .bind(TENANT)
    .bind(&chmod)
    .execute(&db.pool)
    .await
    .expect("chmod working file");

    // Removal: c.txt is gone from the working tree.
    let removed = clean_pushed_workspace_with(&db.pool, &files).await;
    remove_working_file(&db.pool, &removed, "c.txt").await;

    for id in [&modified, &chmod, &removed] {
        age_workspace(&db.pool, id).await;
    }

    let report = workspace_store::reap_expired_report(&db.pool, WINDOW)
        .await
        .expect("reap");
    assert_eq!(report.deleted, 0, "{report:?}");
    for id in [&modified, &chmod, &removed] {
        assert_kept_with(&report, id, "uncommitted changes");
        assert!(
            !reasons_for(&report, id)
                .iter()
                .any(|reason| reason.contains("unpushed")),
            "the heads are pushed: {report:?}"
        );
        assert!(
            workspace_store::exists(&db.pool, TENANT, id)
                .await
                .expect("exists"),
            "workspace {id} must be kept"
        );
    }
    db.finish().await;
}

/// The head commit's tree — not base revision 0 — decides dirtiness: a working tree equal to
/// revision 0 but behind a later pushed head is uncommitted and kept, while a working tree equal
/// to that later head (though different from revision 0) is clean and deleted.
///
/// @verify=RS-03
#[tokio::test]
async fn later_head_commit_not_base_revision_decides_dirtiness() {
    let db = TestDb::new().await;
    let base_tree = [("a.txt", "base\n")];
    let head_ops = [write_op("a.txt", "head\n")];
    let back_ops = [write_op("a.txt", "base\n")];

    // Working tree equals revision 0 ("base") but the pushed head commit is revision 2 ("head").
    let behind = create_workspace(&db.pool, &base_tree).await;
    workspace_store::apply(&db.pool, TENANT, &behind, Some(1), &head_ops)
        .await
        .expect("apply head content");
    workspace_store::apply(&db.pool, TENANT, &behind, Some(2), &back_ops)
        .await
        .expect("apply base content back");
    seed_state_and_branch(&db.pool, &behind, Some(HEAD), Some(HEAD)).await;
    insert_commit(&db.pool, &behind, HEAD, 2, None).await;

    // Working tree equals the later pushed head revision 2 ("head") while revision 0 is "base".
    let ahead = create_workspace(&db.pool, &base_tree).await;
    workspace_store::apply(&db.pool, TENANT, &ahead, Some(1), &head_ops)
        .await
        .expect("apply head content");
    seed_state_and_branch(&db.pool, &ahead, Some(OTHER_HEAD), Some(OTHER_HEAD)).await;
    insert_commit(&db.pool, &ahead, OTHER_HEAD, 2, None).await;

    age_workspace(&db.pool, &behind).await;
    age_workspace(&db.pool, &ahead).await;

    let report = workspace_store::reap_expired_report(&db.pool, WINDOW)
        .await
        .expect("reap");
    assert_eq!(report.deleted, 1, "{report:?}");
    assert_kept_with(&report, &behind, "uncommitted changes");
    assert!(
        !reasons_for(&report, &behind)
            .iter()
            .any(|reason| reason.contains("unpushed")),
        "the head is pushed: {report:?}"
    );
    assert!(
        workspace_store::exists(&db.pool, TENANT, &behind)
            .await
            .expect("exists")
    );
    assert!(
        !workspace_store::exists(&db.pool, TENANT, &ahead)
            .await
            .expect("exists"),
        "the workspace equal to its pushed head must be deleted"
    );
    db.finish().await;
}

/// An unpushed commit on a second branch keeps an expired workspace even when the checked-out
/// branch is clean and pushed: every branch is checked, not only the current one.
///
/// @verify=RS-04
#[tokio::test]
async fn an_unpushed_second_branch_keeps_an_expired_workspace() {
    let db = TestDb::new().await;
    let id = clean_pushed_workspace(&db.pool).await;
    sqlx::query(
        "INSERT INTO workspace_git_branches \
         (tenant_id, workspace_id, name, head_commit, pushed_commit) \
         VALUES ($1, $2::uuid, 'feature', $3, NULL)",
    )
    .bind(TENANT)
    .bind(&id)
    .bind(FEATURE_HEAD)
    .execute(&db.pool)
    .await
    .expect("insert feature branch");
    sqlx::query(
        "INSERT INTO workspace_git_commits \
         (tenant_id, workspace_id, commit_id, branch, revision, message) \
         VALUES ($1, $2::uuid, $3, 'feature', 1, 'feature commit')",
    )
    .bind(TENANT)
    .bind(&id)
    .bind(FEATURE_HEAD)
    .execute(&db.pool)
    .await
    .expect("insert feature commit");
    age_workspace(&db.pool, &id).await;

    let report = workspace_store::reap_expired_report(&db.pool, WINDOW)
        .await
        .expect("reap");
    assert_eq!(report.deleted, 0, "{report:?}");
    assert_kept_with(&report, &id, "unpushed commits on branch(es): feature");
    assert!(
        !reasons_for(&report, &id)
            .iter()
            .any(|reason| reason.contains("uncommitted")),
        "the checked-out branch and working tree are clean: {report:?}"
    );
    assert!(
        workspace_store::exists(&db.pool, TENANT, &id)
            .await
            .expect("exists")
    );
    db.finish().await;
}
