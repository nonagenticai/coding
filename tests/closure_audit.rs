//! Closure audit rules, determinism, recheck, action catalog contract and the GitHub collector
//! against a local stub API. No database: the audit is pure and the collector is worker-side.

use std::sync::{Arc, Mutex};

use axum::extract::{Request, State};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde_json::{Value, json};

use coding::action_catalog;
use coding::closure_audit::{
    CLOSURE_SNAPSHOT_SCHEMA, ClosedIssue, ClosedPull, ClosureAuditSpec, ClosureSnapshot, Finding,
    PullFile, build_recheck, scan_tree, validate_spec,
};
use coding::closure_snapshot::fetch_with_allowlist;
use coding::github_app::GitHubApp;
use coding::workspace::{Tree, TreeFile};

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

fn issue(number: u64, body: &str, closing_prs: Vec<u64>) -> ClosedIssue {
    ClosedIssue {
        number,
        title: "closed work".to_owned(),
        state_reason: Some("completed".to_owned()),
        body: body.to_owned(),
        comments: Vec::new(),
        closing_prs,
    }
}

fn merged_pull(number: u64, closing: Vec<u64>, files: Vec<PullFile>) -> ClosedPull {
    ClosedPull {
        number,
        title: "the fix".to_owned(),
        merged: true,
        merge_commit: Some("abc123".to_owned()),
        body: String::new(),
        comments: Vec::new(),
        closing_issues: closing,
        files,
    }
}

fn rules(snapshot: &ClosureSnapshot, tree: &Tree) -> Vec<Finding> {
    scan_tree(tree, snapshot).expect("scan").findings
}

fn rule_ids(findings: &[Finding]) -> Vec<&str> {
    let mut ids: Vec<&str> = findings
        .iter()
        .map(|finding| finding.rule_id.as_str())
        .collect();
    ids.sort_unstable();
    ids
}

#[test]
fn every_rule_fires_on_its_positive_case_and_not_on_not_planned() {
    let snapshot = ClosureSnapshot {
        schema: Some(CLOSURE_SNAPSHOT_SCHEMA.to_owned()),
        issues: vec![
            // Completed with no closing PR at all.
            issue(10, "Completed with nothing to link.", Vec::new()),
            // Completed with only an unmerged closing PR.
            issue(11, "Closed by an unmerged PR.", Vec::new()),
            // Closed as not planned is not a completion claim.
            ClosedIssue {
                number: 12,
                title: "dropped".to_owned(),
                state_reason: Some("not_planned".to_owned()),
                body: "deferred forever".to_owned(),
                comments: Vec::new(),
                closing_prs: Vec::new(),
            },
            // Unchecked DoD box plus a promised path that does not exist.
            issue(
                13,
                "## Definition of Done\n- [x] done\n- [ ] not done\nSee `docs/missing.md`.\n",
                vec![2],
            ),
            // Detached deferral: no open tracker is named anywhere.
            issue(14, "This is deferred to phase 2.", vec![2]),
            // Deferral that names an open tracking issue is tracked debt, not a finding.
            issue(15, "Follow-up tracked in #99.", vec![2]),
        ],
        pulls: vec![
            ClosedPull {
                number: 1,
                title: "unmerged attempt".to_owned(),
                merged: false,
                body: "Closes #11".to_owned(),
                closing_issues: vec![11],
                ..ClosedPull::default()
            },
            merged_pull(
                2,
                vec![13, 14, 15],
                vec![
                    PullFile {
                        path: "src/lib.rs".to_owned(),
                        added_lines: vec!["todo!()".to_owned()],
                    },
                    PullFile {
                        path: "tests/a.rs".to_owned(),
                        added_lines: vec!["#[ignore]".to_owned()],
                    },
                    PullFile {
                        path: "src/clean.rs".to_owned(),
                        added_lines: vec!["// TODO was removed".to_owned()],
                    },
                ],
            ),
        ],
        open_issues: vec![99],
        truncated: false,
        ..ClosureSnapshot::default()
    };
    let tree = tree_of(&[
        ("src/lib.rs", "pub fn done() {\n    todo!()\n}\n"),
        ("tests/a.rs", "#[ignore]\nfn test_x() {}\n"),
        ("src/clean.rs", "pub fn clean() {}\n"),
    ]);
    let findings = rules(&snapshot, &tree);
    let ids = rule_ids(&findings);
    assert!(ids.contains(&"closure.no_merged_pr"), "{ids:?}");
    assert!(ids.contains(&"closure.unmerged_pr"), "{ids:?}");
    assert!(ids.contains(&"closure.unchecked_dod"), "{ids:?}");
    assert!(ids.contains(&"closure.detached_deferral"), "{ids:?}");
    assert!(ids.contains(&"claim.missing_path"), "{ids:?}");
    assert!(ids.contains(&"code.stub_in_claimed_path"), "{ids:?}");
    assert!(ids.contains(&"gate.softened_gate"), "{ids:?}");

    // Issue 12 (not planned) contributes nothing.
    assert!(
        !findings
            .iter()
            .any(|finding| finding.closed_ref == "issue#12"),
        "not_planned issue must not be audited as completed"
    );
    // Issue 13's unchecked box is confirmed because no open tracker is named.
    let unchecked = findings
        .iter()
        .find(|finding| finding.rule_id == "closure.unchecked_dod")
        .expect("unchecked DoD finding");
    assert_eq!(unchecked.classification, "confirmed");
    // Issue 15 names open issue #99 so its deferral is not a detached deferral.
    assert!(
        !findings
            .iter()
            .any(|finding| finding.closed_ref == "issue#15"
                && finding.rule_id == "closure.detached_deferral"),
        "an open tracker makes the deferral tracked debt, not a finding"
    );
    // The clean file carries no present marker.
    assert!(
        !findings
            .iter()
            .any(|finding| finding.path == "src/clean.rs"),
        "an added marker that was later removed is not a finding"
    );
    // Stub finding carries PR provenance and line.
    let stub = findings
        .iter()
        .find(|finding| finding.rule_id == "code.stub_in_claimed_path")
        .expect("stub finding");
    assert_eq!(stub.path, "src/lib.rs");
    assert_eq!(stub.line, 2);
    assert_eq!(stub.pr, Some(2));
    assert_eq!(stub.commit.as_deref(), Some("abc123"));
}

#[test]
fn rule_findings_are_independent_of_input_order_and_digest_stable() {
    let mut first = ClosureSnapshot {
        schema: Some(CLOSURE_SNAPSHOT_SCHEMA.to_owned()),
        issues: vec![
            issue(30, "deferred work", Vec::new()),
            issue(20, "also deferred work", Vec::new()),
        ],
        open_issues: vec![5, 4],
        ..ClosureSnapshot::default()
    };
    let mut second = first.clone();
    first.issues.reverse();
    second.open_issues = vec![4, 5];
    let one = scan_tree(&tree_of(&[]), &first).expect("scan one");
    let two = scan_tree(&tree_of(&[]), &second).expect("scan two");
    assert_eq!(one, two);
    assert_eq!(one.digest, two.digest);
}

#[test]
fn recheck_classifies_new_fixed_and_unchanged_fingerprints() {
    let snapshot = ClosureSnapshot {
        schema: Some(CLOSURE_SNAPSHOT_SCHEMA.to_owned()),
        issues: vec![issue(40, "Completed with nothing.", Vec::new())],
        ..ClosureSnapshot::default()
    };
    let before = scan_tree(&tree_of(&[]), &snapshot).expect("before");
    assert_eq!(before.findings.len(), 1);

    // The same snapshot after adding a merged PR discharges the finding.
    let fixed_snapshot = ClosureSnapshot {
        schema: Some(CLOSURE_SNAPSHOT_SCHEMA.to_owned()),
        issues: vec![issue(40, "Completed with nothing.", vec![7])],
        pulls: vec![merged_pull(7, vec![40], Vec::new())],
        ..ClosureSnapshot::default()
    };
    let after_fix = scan_tree(&tree_of(&[]), &fixed_snapshot).expect("after fix");
    let report = build_recheck(&before.findings, &after_fix.findings, "baseline-job");
    assert_eq!(report.counts.new, 0);
    assert_eq!(report.counts.fixed, 1);
    assert_eq!(report.counts.unchanged, 0);
    assert_eq!(report.fixed[0].rule_id, "closure.no_merged_pr");

    // A new issue with an unchecked DoD box appears as new.
    let grown = ClosureSnapshot {
        schema: Some(CLOSURE_SNAPSHOT_SCHEMA.to_owned()),
        issues: vec![
            issue(40, "Completed with nothing.", vec![7]),
            issue(41, "## Definition of Done\n- [ ] pending\n", vec![7]),
        ],
        pulls: vec![merged_pull(7, vec![40, 41], Vec::new())],
        ..ClosureSnapshot::default()
    };
    let after_growth = scan_tree(&tree_of(&[]), &grown).expect("after growth");
    let report = build_recheck(&before.findings, &after_growth.findings, "baseline-job");
    assert_eq!(report.counts.new, 1);
    assert_eq!(report.counts.fixed, 1);
    assert_eq!(report.new[0].rule_id, "closure.unchecked_dod");
}

#[test]
fn snapshot_spec_validation_requires_repo_and_rejects_bad_modes() {
    let ok = ClosureAuditSpec {
        mode: Some("snapshot".to_owned()),
        repo: Some("read/repo".to_owned()),
        ..ClosureAuditSpec::default()
    };
    assert!(validate_spec(&ok).is_ok());
    let missing_repo = ClosureAuditSpec {
        mode: Some("snapshot".to_owned()),
        ..ClosureAuditSpec::default()
    };
    assert!(validate_spec(&missing_repo).is_err());
    let bad_mode = ClosureAuditSpec {
        mode: Some("explode".to_owned()),
        ..ClosureAuditSpec::default()
    };
    assert!(validate_spec(&bad_mode).is_err());
}

#[test]
fn action_catalog_exposes_closure_audit_and_snapshot_actions() {
    let audit = action_catalog::find("job.closure_audit").expect("job.closure_audit");
    let snapshot = action_catalog::find("job.closure_snapshot").expect("job.closure_snapshot");
    assert_eq!(audit.endpoint.method, "POST");
    assert_eq!(audit.endpoint.path, "/api/jobs");
    assert_eq!(snapshot.endpoint.path, "/api/jobs");

    let snapshot_body = snapshot.build_request(&{
        let mut map = serde_json::Map::new();
        map.insert("repo".to_owned(), json!("read/repo"));
        map
    });
    let request = snapshot_body.expect("snapshot action builds");
    assert_eq!(request.body["kind"], "closure_audit");
    assert_eq!(request.body["input"]["closure_audit"]["mode"], "snapshot");
    assert_eq!(request.body["input"]["closure_audit"]["repo"], "read/repo");

    // Recheck requires a baseline job id; the catalog rejects it before the API does.
    let mut map = serde_json::Map::new();
    map.insert("mode".to_owned(), json!("recheck"));
    map.insert(
        "source".to_owned(),
        json!({"kind": "inline", "files": [{"path": "a.rs", "content": "fn a() {}"}]}),
    );
    let error = audit
        .build_request(&map)
        .expect_err("recheck without a baseline must be rejected");
    assert!(
        error.message.contains("baseline_job_id"),
        "{}",
        error.message
    );
}

#[derive(Clone, Default)]
struct Stub {
    inner: Arc<Mutex<Inner>>,
}

#[derive(Default)]
struct Inner {
    requests: Vec<(String, String)>,
    comments: Option<usize>,
}

async fn serve(stub: Stub) -> String {
    let app = Router::new().fallback(api).with_state(stub);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stub");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{address}")
}

async fn api(State(stub): State<Stub>, request: Request) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let query = request.uri().query().unwrap_or("").to_owned();
    let mut inner = stub.inner.lock().expect("stub");
    inner
        .requests
        .push((method.to_string(), format!("{path}?{query}")));
    if path.starts_with("/app/installations/") {
        return Json(json!({"token": "ghs_closure"})).into_response();
    }
    if method != Method::GET {
        return (StatusCode::INTERNAL_SERVER_ERROR, "non-GET request").into_response();
    }
    if path == "/repos/read/repo/issues" && query.contains("state=closed") {
        return Json(json!([
            {
                "number": 1, "title": "closed issue", "state_reason": "completed",
                "body": "Implemented.", "pull_request": null
            },
            {
                "number": 5, "title": "closed pr", "state_reason": "completed",
                "body": "Closes #1",
                "pull_request": {"url": "https://example.test/pulls/5"}
            }
        ]))
        .into_response();
    }
    if path == "/repos/read/repo/issues" && query.contains("state=open") {
        return Json(json!([{"number": 99, "title": "open tracker", "body": ""}])).into_response();
    }
    if path == "/repos/read/repo/pulls" {
        return Json(json!([{
            "number": 5, "title": "closed pr", "body": "Closes #1",
            "merged_at": "2026-12-19T00:00:00Z", "merge_commit_sha": "abc123"
        }]))
        .into_response();
    }
    if path == "/repos/read/repo/pulls/5/files" {
        return Json(json!([{
            "filename": "src/lib.rs",
            "patch": "@@ -1 +1 @@\n-old\n+todo!()\n+let x = 1;"
        }]))
        .into_response();
    }
    if path == "/repos/read/repo/issues/1/comments" {
        if let Some(count) = inner.comments {
            return Json(Value::Array(
                (0..count)
                    .map(|index| json!({"body": format!("comment {index}")}))
                    .collect(),
            ))
            .into_response();
        }
        return Json(json!([{"body": "follow-up tracked in #99"}])).into_response();
    }
    if path == "/repos/read/repo/issues/5/comments" {
        return Json(json!([])).into_response();
    }
    (StatusCode::NOT_FOUND, format!("unexpected {path}")).into_response()
}

fn snapshot_spec(max_issues: Option<u32>) -> ClosureAuditSpec {
    ClosureAuditSpec {
        mode: Some("snapshot".to_owned()),
        repo: Some("read/repo".to_owned()),
        max_issues,
        ..ClosureAuditSpec::default()
    }
}

#[tokio::test]
async fn collector_captures_closed_work_comments_files_and_uses_get_only() {
    let stub = Stub::default();
    let base = serve(stub.clone()).await;
    let app = GitHubApp::with_signer("1", "2", &base, |_| Ok(vec![1u8; 256]));
    let snapshot =
        fetch_with_allowlist(Some(&app), &snapshot_spec(None), &["read/repo".to_owned()])
            .await
            .expect("snapshot");

    assert_eq!(snapshot.schema.as_deref(), Some(CLOSURE_SNAPSHOT_SCHEMA));
    assert_eq!(snapshot.repo.as_deref(), Some("read/repo"));
    assert_eq!(snapshot.issues.len(), 1);
    let closed = &snapshot.issues[0];
    assert_eq!(closed.number, 1);
    assert_eq!(closed.comments, vec!["follow-up tracked in #99".to_owned()]);
    assert_eq!(closed.closing_prs, vec![5]);
    assert_eq!(snapshot.open_issues, vec![99]);
    assert_eq!(snapshot.pulls.len(), 1);
    let pull = &snapshot.pulls[0];
    assert_eq!(pull.number, 5);
    assert!(pull.merged);
    assert_eq!(pull.merge_commit.as_deref(), Some("abc123"));
    assert_eq!(pull.closing_issues, vec![1]);
    assert_eq!(pull.files.len(), 1);
    assert_eq!(pull.files[0].path, "src/lib.rs");
    assert_eq!(pull.files[0].added_lines, vec!["todo!()".to_owned()]);
    assert!(!snapshot.truncated);

    let inner = stub.inner.lock().expect("stub");
    let repo_requests: Vec<&(String, String)> = inner
        .requests
        .iter()
        .filter(|(_, target)| target.starts_with("/repos/"))
        .collect();
    assert!(
        repo_requests
            .iter()
            .any(|(_, target)| target.contains("/pulls/5/files")),
        "collector must read pull files: {repo_requests:?}"
    );
    assert!(
        repo_requests.iter().all(|(method, _)| method == "GET"),
        "collector must reach no write endpoint: {repo_requests:?}"
    );
}

#[tokio::test]
async fn collector_flags_truncation_for_capped_lists_and_long_comment_threads() {
    let stub = Stub::default();
    {
        stub.inner.lock().expect("stub").comments = Some(51);
    }
    let base = serve(stub.clone()).await;
    let app = GitHubApp::with_signer("1", "2", &base, |_| Ok(vec![1u8; 256]));
    let snapshot = fetch_with_allowlist(
        Some(&app),
        &snapshot_spec(Some(1)),
        &["read/repo".to_owned()],
    )
    .await
    .expect("snapshot");
    assert!(
        snapshot.truncated,
        "capped issue list and 51 comments must flag truncation"
    );
    assert_eq!(snapshot.issues.len(), 1);
    assert_eq!(snapshot.issues[0].comments.len(), 50);
}

#[tokio::test]
async fn collector_refuses_a_repository_off_the_allowlist_and_a_missing_app() {
    let stub = Stub::default();
    let base = serve(stub).await;
    let app = GitHubApp::with_signer("1", "2", &base, |_| Ok(vec![1u8; 256]));

    let mut spec = snapshot_spec(None);
    let refused = fetch_with_allowlist(Some(&app), &spec, &["other/repo".to_owned()])
        .await
        .expect_err("off-allowlist repo must be refused");
    assert_eq!(refused.code, "source_repo_not_allowed");

    spec.repo = Some("read/repo".to_owned());
    let no_app = fetch_with_allowlist(None, &spec, &["read/repo".to_owned()])
        .await
        .expect_err("missing app must be refused");
    assert_eq!(no_app.code, "github_app_error");
}
