//! Closure audit rules, determinism, recheck, action catalog contract and the GitHub collector
//! against a local stub API. No database: the audit is pure and the collector is worker-side.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use axum::extract::{Request, State};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde_json::{Value, json};

use coding::action_catalog;
use coding::closure_audit::{
    CLOSURE_SNAPSHOT_SCHEMA, ClosedIssue, ClosedPull, ClosureAuditSpec, ClosureSnapshot, Finding,
    PullFile, RULE_SET, build_recheck, scan_tree, scan_tree_with, validate_spec,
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
                "## Definition of Done\n- [x] done\n- [ ] not done\nSee `src/missing.rs`.\n",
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
        json!({"kind": "inline", "files": [{"path": "a.rs", "text": "fn a() {}"}]}),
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
                "body": "Implemented."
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
    assert_eq!(snapshot.issues[0].comments.len(), 10);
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

#[test]
fn calibration_ignores_out_of_scope_deferrals_and_template_boilerplate() {
    let template = "- [ ] Every scenario passes at the PR head; the table has one row per scenario.\n\
                    - [ ] Repo gate green at the exact head (`preflight.yml` for the compile/lint \
                    verdict, the PR's `ci-public` as the final gate).\n";
    let tree = tree_of(&[(".github/ISSUE_TEMPLATE/unit.md", template)]);
    let snapshot = ClosureSnapshot {
        schema: Some(CLOSURE_SNAPSHOT_SCHEMA.to_owned()),
        issues: vec![
            // Out of scope is an exclusion, not deferred promised work.
            issue(
                40,
                "## Out of scope\n- Database migration is deferred to later.\n",
                vec![1],
            ),
            // Checklist beside a filled per-@verify evidence table is template scaffolding.
            issue(
                41,
                "## Definition of Done\n\
                 | Scenario | Evidence at completion | Verify: |\n|---|---|---|\n\
                 | `@verify=T.1` | passed at abc123 | test_t |\n\n\
                 - [ ] Every scenario passes at the PR head; the table has one row per scenario.\n\
                 - [ ] A custom box left open beside the table.\n",
                vec![1],
            ),
            // Without an evidence table, template lines are exempt but a real gap is reported.
            issue(
                42,
                "## Definition of Done\n\
                 - [ ] Every scenario passes at the PR head; the table has one row per scenario.\n\
                 - [ ] A genuine custom gap.\n",
                vec![1],
            ),
        ],
        pulls: vec![merged_pull(1, vec![40, 41, 42], Vec::new())],
        ..ClosureSnapshot::default()
    };
    let findings = rules(&snapshot, &tree);
    assert!(
        !findings
            .iter()
            .any(|f| f.rule_id == "closure.detached_deferral"),
        "out-of-scope text must not be a deferral: {findings:?}"
    );
    assert!(
        !findings
            .iter()
            .any(|f| f.closed_ref == "issue#41" && f.rule_id == "closure.unchecked_dod"),
        "a checklist beside a filled evidence table is scaffolding"
    );
    let gaps: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.closed_ref == "issue#42" && f.rule_id == "closure.unchecked_dod")
        .collect();
    assert_eq!(gaps.len(), 1, "{gaps:?}");
    assert!(gaps[0].evidence.contains("genuine custom gap"));
}

#[test]
fn unfilled_dod_evidence_rows_are_reported_with_the_filled_row_skipped() {
    let snapshot = ClosureSnapshot {
        schema: Some(CLOSURE_SNAPSHOT_SCHEMA.to_owned()),
        issues: vec![issue(
            43,
            "## Definition of Done\n\
             | Scenario | Evidence at completion | Verify: |\n|---|---|---|\n\
             | `@verify=A.1` | PENDING | test_a |\n\
             | `@verify=A.2` | passed at abc123 | test_b |\n\
             | `@verify=A.3` | — | test_c |\n",
            vec![1],
        )],
        pulls: vec![merged_pull(1, vec![43], Vec::new())],
        ..ClosureSnapshot::default()
    };
    let findings = rules(&snapshot, &tree_of(&[]));
    let unfilled: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.rule_id == "closure.unfilled_dod")
        .collect();
    assert_eq!(unfilled.len(), 2, "{unfilled:?}");
    assert!(unfilled.iter().any(|f| f.evidence.contains("PENDING")));
    assert!(unfilled.iter().any(|f| f.evidence.contains("A.3")));
    assert!(!unfilled.iter().any(|f| f.evidence.contains("A.2")));
}

#[test]
fn unfilled_dod_rows_recorded_in_the_closing_pull_body_are_not_reported() {
    let mut pull = merged_pull(2, vec![44], Vec::new());
    pull.body = "| `@verify=B1.1` | Passes at head abc (exit 0) | cmd1 |\n\
                 | B1.2 is mentioned here without a result |\n"
        .to_owned();
    let snapshot = ClosureSnapshot {
        schema: Some(CLOSURE_SNAPSHOT_SCHEMA.to_owned()),
        issues: vec![issue(
            44,
            "## Definition of Done\n\
             | Scenario | Evidence at completion | Verify: |\n|---|---|---|\n\
             | `@verify=B1.1` | — | cmd1 |\n\
             | `@verify=B1.2` | PENDING | cmd2 |\n",
            vec![2],
        )],
        pulls: vec![pull],
        ..ClosureSnapshot::default()
    };
    let findings = rules(&snapshot, &tree_of(&[]));
    let unfilled: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.rule_id == "closure.unfilled_dod")
        .collect();
    assert_eq!(unfilled.len(), 1, "{unfilled:?}");
    assert!(unfilled[0].evidence.contains("B1.2"), "{unfilled:?}");
}

#[test]
fn absence_rules_become_unverified_when_the_snapshot_or_tree_is_truncated() {
    let snapshot = ClosureSnapshot {
        schema: Some(CLOSURE_SNAPSHOT_SCHEMA.to_owned()),
        issues: vec![
            issue(50, "Completed with nothing linked.", Vec::new()),
            issue(
                51,
                "## Definition of Done\n- [ ] custom open box\nDone: `docs/missing.md`.\n",
                vec![1],
            ),
            issue(52, "Linked to an uncaptured pull.", vec![9]),
        ],
        pulls: vec![merged_pull(1, vec![51], Vec::new())],
        truncated: true,
        truncated_sections: vec!["pulls".to_owned(), "open_issues".to_owned()],
        ..ClosureSnapshot::default()
    };
    let findings = scan_tree_with(&tree_of(&[]), &snapshot, true)
        .expect("scan")
        .findings;
    let no_pr = findings
        .iter()
        .find(|f| f.closed_ref == "issue#50" && f.rule_id == "closure.no_merged_pr")
        .expect("no merged PR finding");
    assert_eq!(no_pr.classification, "unverified", "{no_pr:?}");
    assert_eq!(no_pr.severity, "low");
    let unknown_pr = findings
        .iter()
        .find(|f| f.closed_ref == "issue#52" && f.rule_id == "closure.unmerged_pr")
        .expect("unknown closing PR finding");
    assert_eq!(unknown_pr.classification, "unverified");
    assert!(
        unknown_pr
            .evidence
            .contains("absent from the snapshot pulls")
    );
    let missing = findings
        .iter()
        .find(|f| f.closed_ref == "issue#51" && f.rule_id == "claim.missing_path")
        .expect("missing path");
    assert_eq!(missing.classification, "unverified");
    let unchecked = findings
        .iter()
        .find(|f| f.closed_ref == "issue#51" && f.rule_id == "closure.unchecked_dod")
        .expect("unchecked dod");
    assert_eq!(unchecked.classification, "unverified");
}

#[test]
fn legacy_truncated_snapshot_without_sections_is_conservative() {
    let snapshot = ClosureSnapshot {
        schema: Some(CLOSURE_SNAPSHOT_SCHEMA.to_owned()),
        issues: vec![issue(60, "Completed.", Vec::new())],
        truncated: true,
        ..ClosureSnapshot::default()
    };
    let findings = rules(&snapshot, &tree_of(&[]));
    let finding = findings
        .iter()
        .find(|f| f.rule_id == "closure.no_merged_pr")
        .expect("finding");
    assert_eq!(finding.classification, "unverified");
}

#[test]
fn snapshot_job_id_validation_and_catalog_builder() {
    let both = ClosureAuditSpec {
        mode: Some("audit".to_owned()),
        snapshot: Some(ClosureSnapshot::default()),
        snapshot_job_id: Some("snap-1".to_owned()),
        ..ClosureAuditSpec::default()
    };
    assert!(validate_spec(&both).is_err());
    let snapshot_mode = ClosureAuditSpec {
        mode: Some("snapshot".to_owned()),
        repo: Some("read/repo".to_owned()),
        snapshot_job_id: Some("snap-1".to_owned()),
        ..ClosureAuditSpec::default()
    };
    assert!(validate_spec(&snapshot_mode).is_err());
    let audit_with_repo = ClosureAuditSpec {
        mode: Some("audit".to_owned()),
        repo: Some("read/repo".to_owned()),
        ..ClosureAuditSpec::default()
    };
    assert!(validate_spec(&audit_with_repo).is_err());
    let valid = ClosureAuditSpec {
        mode: Some("audit".to_owned()),
        snapshot_job_id: Some("snap-1".to_owned()),
        ..ClosureAuditSpec::default()
    };
    assert!(validate_spec(&valid).is_ok());

    let audit = action_catalog::find("job.closure_audit").expect("job.closure_audit");
    let mut map = serde_json::Map::new();
    map.insert("snapshot_job_id".to_owned(), json!("snap-1"));
    map.insert(
        "source".to_owned(),
        json!({"kind": "inline", "files": [{"path": "a.rs", "text": "fn a() {}"}]}),
    );
    let request = audit.build_request(&map).expect("snapshot_job_id builds");
    assert_eq!(
        request.body["input"]["closure_audit"]["snapshot_job_id"],
        "snap-1"
    );
    map.insert(
        "snapshot_json".to_owned(),
        json!({"schema": "coding.closures/1"}),
    );
    assert!(
        audit.build_request(&map).is_err(),
        "snapshot_json and snapshot_job_id are mutually exclusive"
    );
}

#[derive(Clone, Default)]
struct TreeStub {
    requests: Arc<Mutex<Vec<String>>>,
    listing_truncated: bool,
}

async fn serve_tree_stub(stub: TreeStub) -> String {
    let app = Router::new().fallback(tree_api).with_state(stub);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stub");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{address}")
}

async fn tree_api(State(stub): State<TreeStub>, request: Request) -> Response {
    let path = request.uri().path().to_owned();
    let query = request.uri().query().unwrap_or("").to_owned();
    stub.requests
        .lock()
        .expect("stub")
        .push(format!("{path}?{query}"));
    if path.starts_with("/app/installations/") {
        return Json(json!({"token": "ghs_tree"})).into_response();
    }
    if path == "/repos/read/repo/commits/main" {
        return Json(json!({"sha": "a".repeat(40)})).into_response();
    }
    if path == format!("/repos/read/repo/git/trees/{}", "a".repeat(40)) {
        return Json(json!({
            "sha": "tree-sha",
            "truncated": stub.listing_truncated,
            "tree": [
                {"path": "src/lib.rs", "mode": "100644", "type": "blob", "sha": "sha-lib", "size": 9},
                {"path": "src/other.rs", "mode": "100644", "type": "blob", "sha": "sha-other", "size": 10},
                {"path": "docs/plan.md", "mode": "100644", "type": "blob", "sha": "sha-plan", "size": 5},
                {"path": ".github/ISSUE_TEMPLATE/unit.md", "mode": "100644", "type": "blob", "sha": "sha-tpl", "size": 6},
                {"path": "src", "mode": "040000", "type": "tree", "sha": "sha-dir"}
            ]
        }))
        .into_response();
    }
    if path == "/repos/read/repo/git/blobs/sha-lib" {
        return Json(json!({"encoding": "base64", "content": "dG9kbyEoKQo="})).into_response();
    }
    if path == "/repos/read/repo/git/blobs/sha-tpl" {
        return Json(json!({"encoding": "base64", "content": "IyB1bml0Ci0gWyBdIEV2ZXJ5IHNjZW5hcmlvIHBhc3NlcyBhdCB0aGUgUFIgaGVhZDsgdGhlIHRhYmxlIGhhcyBvbmUgcm93IHBlciBzY2VuYXJpby4K"})).into_response();
    }
    (StatusCode::NOT_FOUND, format!("unexpected {path}")).into_response()
}

#[tokio::test]
async fn selective_git_tree_lists_every_path_and_fetches_only_needed_content() {
    let stub = TreeStub::default();
    let base = serve_tree_stub(stub.clone()).await;
    let app = GitHubApp::with_signer("1", "2", &base, |_| Ok(vec![1u8; 256]));
    let fetched = coding::workspace_git::fetch_tree_with_paths(
        Some(&app),
        &["read/repo".to_owned()],
        "read/repo",
        "main",
        &["src/lib.rs".to_owned()],
    )
    .await
    .expect("selective tree");
    assert_eq!(fetched.commit, "a".repeat(40));
    assert!(!fetched.truncated);
    assert!(fetched.tree.contains_key("src/other.rs"));
    assert!(fetched.tree.contains_key("docs/plan.md"));
    assert_eq!(fetched.tree["src/lib.rs"].data, b"todo!()\n");
    assert_eq!(
        std::str::from_utf8(&fetched.tree[".github/ISSUE_TEMPLATE/unit.md"].data)
            .expect("template utf8"),
        "# unit\n- [ ] Every scenario passes at the PR head; the table has one row per scenario.\n"
    );
    assert_eq!(fetched.tree["src/other.rs"].data, Vec::<u8>::new());
    let requests = stub.requests.lock().expect("stub").clone();
    assert!(requests.iter().any(|r| r.contains("/git/blobs/sha-lib")));
    assert!(requests.iter().any(|r| r.contains("/git/blobs/sha-tpl")));
    assert!(!requests.iter().any(|r| r.contains("/git/blobs/sha-other")));
    assert!(!requests.iter().any(|r| r.contains("/git/blobs/sha-plan")));

    let refused = coding::workspace_git::fetch_tree_with_paths(
        Some(&app),
        &["other/repo".to_owned()],
        "read/repo",
        "main",
        &[],
    )
    .await
    .err()
    .expect("allowlist refusal");
    match refused {
        coding::error::AppError::Coded { code, .. } => {
            assert_eq!(code, "source_repo_not_allowed");
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn collector_uses_authoritative_links_and_skips_unneeded_reads() {
    #[derive(Clone, Default)]
    struct GraphStub {
        inner: Arc<Mutex<Vec<(String, String)>>>,
    }
    async fn api(State(stub): State<GraphStub>, request: Request) -> Response {
        let method = request.method().to_string();
        let path = request.uri().path().to_owned();
        let query = request.uri().query().unwrap_or("").to_owned();
        stub.inner
            .lock()
            .expect("stub")
            .push((method.clone(), format!("{path}?{query}")));
        if path.starts_with("/app/installations/") {
            return Json(json!({"token": "ghs_links"})).into_response();
        }
        if path == "/graphql" {
            assert_eq!(method, "POST");
            return Json(json!({
                "data": {"repository": {
                    "i10": {"closedByPullRequestsReferences": {"nodes": [{"number": 20}, {"number": 22}]}}
                }}
            }))
            .into_response();
        }
        if method != "GET" {
            return (StatusCode::INTERNAL_SERVER_ERROR, "non-GET").into_response();
        }
        if path == "/repos/read/repo/issues" && query.contains("state=closed") {
            return Json(json!([
                {"number": 10, "title": "closed", "state_reason": "completed", "body": "Implemented."}
            ]))
            .into_response();
        }
        if path == "/repos/read/repo/issues" && query.contains("state=open") {
            return Json(json!([])).into_response();
        }
        if path == "/repos/read/repo/pulls" {
            return Json(json!([
                {"number": 20, "title": "Work", "body": "No keyword", "merged_at": "2026-12-19T00:00:00Z", "merge_commit_sha": "m20"},
                {"number": 21, "title": "Other", "body": "", "merged_at": "2026-12-19T00:00:00Z", "merge_commit_sha": "m21"},
                {"number": 22, "title": "Attempt", "body": "", "merged_at": null}
            ]))
            .into_response();
        }
        if path == "/repos/read/repo/issues/10/comments" {
            return Json(json!([])).into_response();
        }
        if path == "/repos/read/repo/pulls/20/files" {
            return Json(json!([{"filename": "src/a.rs", "patch": "@@ -1 +1 @@\n+todo!()\n"}]))
                .into_response();
        }
        (StatusCode::NOT_FOUND, format!("unexpected {path}")).into_response()
    }
    let stub = GraphStub::default();
    let app = Router::new().fallback(api).with_state(stub.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stub");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base = format!("http://{address}");
    let github_app = GitHubApp::with_signer("1", "2", &base, |_| Ok(vec![1u8; 256]));
    let snapshot = fetch_with_allowlist(
        Some(&github_app),
        &snapshot_spec(None),
        &["read/repo".to_owned()],
    )
    .await
    .expect("snapshot");
    assert_eq!(snapshot.issues[0].closing_prs, vec![20, 22]);
    let pull20 = snapshot
        .pulls
        .iter()
        .find(|p| p.number == 20)
        .expect("pull 20");
    assert_eq!(pull20.files.len(), 1);
    let pull21 = snapshot
        .pulls
        .iter()
        .find(|p| p.number == 21)
        .expect("pull 21");
    assert_eq!(pull21.files, Vec::new());
    let requests = stub.inner.lock().expect("stub").clone();
    let targets: Vec<&str> = requests.iter().map(|(_, t)| t.as_str()).collect();
    assert!(targets.iter().any(|t| t.starts_with("/graphql")));
    assert!(targets.iter().any(|t| t.contains("/pulls/20/files")));
    assert!(!targets.iter().any(|t| t.contains("/pulls/21/files")));
    assert!(!targets.iter().any(|t| t.contains("/pulls/22/files")));
    assert!(
        !targets
            .iter()
            .any(|t| t.contains("/comments") && t.contains("/pulls/"))
    );
    assert!(
        requests.iter().all(|(method, target)| method == "GET"
            || target.starts_with("/graphql?")
            || target.starts_with("/app/installations/")),
        "only the token mint and read-only GraphQL query may POST: {requests:?}"
    );
}

#[test]
fn code_rules_ignore_docs_status_words_and_conditional_test_guards() {
    let snapshot = ClosureSnapshot {
        schema: Some(CLOSURE_SNAPSHOT_SCHEMA.to_owned()),
        issues: vec![issue(70, "Delivered.", vec![1])],
        pulls: vec![merged_pull(
            1,
            vec![70],
            vec![
                PullFile {
                    path: "docs/design/game.html".to_owned(),
                    added_lines: vec!["<body>TODO write this</body>".to_owned()],
                },
                PullFile {
                    path: "crates/board/tasks.rs".to_owned(),
                    added_lines: vec![
                        "const TASK_STATUSES: [&str; 4] = [\"todo\", \"in_progress\"];".to_owned(),
                    ],
                },
                PullFile {
                    path: "src/lib.rs".to_owned(),
                    added_lines: vec![
                        "// TODO: finish this".to_owned(),
                        "test.skip(!isDevAuth(), \"deployed has one principal\");".to_owned(),
                        "#[ignore = \"needs a live endpoint\"]".to_owned(),
                    ],
                },
                PullFile {
                    path: "tests/a.rs".to_owned(),
                    added_lines: vec!["#[ignore]".to_owned()],
                },
                PullFile {
                    path: "tests/a.py".to_owned(),
                    added_lines: vec!["@pytest.mark.skip".to_owned()],
                },
                PullFile {
                    path: "scripts/check-claims.py".to_owned(),
                    added_lines: vec![
                        "\"pub async fn asset_publish_tx() { todo!() }\\n\"".to_owned(),
                    ],
                },
                PullFile {
                    path: "scripts/ci/tests/web_four_state.sh".to_owned(),
                    added_lines: vec![
                        "# Only real declarations: a line that opens `test(` / `test.skip(` / `test.only(`."
                            .to_owned(),
                    ],
                },
            ],
        )],
        ..ClosureSnapshot::default()
    };
    let tree = tree_of(&[
        ("docs/design/game.html", "<body>TODO write this</body>\n"),
        (
            "crates/board/tasks.rs",
            "const TASK_STATUSES: [&str; 4] = [\"todo\", \"in_progress\"];\n",
        ),
        (
            "src/lib.rs",
            "// TODO: finish this\ntest.skip(!isDevAuth(), \"deployed has one principal\");\n#[ignore = \"needs a live endpoint\"]\n",
        ),
        ("tests/a.rs", "#[ignore]\n"),
        ("tests/a.py", "@pytest.mark.skip\n"),
        (
            "scripts/check-claims.py",
            "\"pub async fn asset_publish_tx() { todo!() }\\n\"\n",
        ),
        (
            "scripts/ci/tests/web_four_state.sh",
            "# Only real declarations: a line that opens `test(` / `test.skip(` / `test.only(`.\n",
        ),
    ]);
    let findings = rules(&snapshot, &tree);
    let stubs: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.rule_id == "code.stub_in_claimed_path")
        .collect();
    assert_eq!(stubs.len(), 1, "{stubs:?}");
    assert_eq!(stubs[0].path, "src/lib.rs");
    let gates: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.rule_id == "gate.softened_gate")
        .collect();
    assert_eq!(gates.len(), 2, "{gates:?}");
    assert!(gates.iter().any(|f| f.path == "tests/a.rs"));
    assert!(gates.iter().any(|f| f.path == "tests/a.py"));
}

#[test]
fn deferred_phrases_are_explicit_and_promised_paths_are_dod_scoped() {
    let snapshot = ClosureSnapshot {
        schema: Some(CLOSURE_SNAPSHOT_SCHEMA.to_owned()),
        issues: vec![
            issue(
                80,
                "The implementation is a linked follow-up unit, never this one. Prose mentions \
                 `docs/prose-only.md`.\n\n## Definition of Done\n- [x] see `src/lib.rs`\n",
                vec![1],
            ),
            issue(
                81,
                "Part of the build is deferred to the next phase.",
                vec![1],
            ),
        ],
        pulls: vec![merged_pull(1, vec![80, 81], Vec::new())],
        ..ClosureSnapshot::default()
    };
    let tree = tree_of(&[("src/lib.rs", "pub fn ok() {}\n")]);
    let findings = rules(&snapshot, &tree);
    let deferrals: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.rule_id == "closure.detached_deferral")
        .collect();
    assert_eq!(deferrals.len(), 1, "{deferrals:?}");
    assert_eq!(deferrals[0].closed_ref, "issue#81");
    assert!(
        !findings.iter().any(|f| f.rule_id == "claim.missing_path"),
        "paths outside the Definition of Done are not promised artefacts: {findings:?}"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn comment_and_body_truncation_makes_text_dependent_findings_unverified() {
    for section in ["comments", "bodies"] {
        let snapshot = ClosureSnapshot {
            schema: Some(CLOSURE_SNAPSHOT_SCHEMA.to_owned()),
            issues: vec![
                issue(
                    70,
                    "## Definition of Done\n- [ ] custom open box\n",
                    vec![1],
                ),
                issue(
                    71,
                    "## Definition of Done\n\
                     | Scenario | Evidence at completion | Verify: |\n\
                     |---|---|---|\n\
                     | `@verify=C.1` | PENDING | test_c |\n",
                    vec![1],
                ),
                issue(72, "The remaining work is deferred to phase 2.", vec![1]),
                issue(
                    73,
                    "The remaining work is deferred to phase 2; tracked in #99.",
                    vec![1],
                ),
                // Body-derived missing path: `claim.missing_path` reads `issue.body` and must
                // not be confirmed while bodies capture (or comments capture) is truncated.
                issue(
                    74,
                    "## Definition of Done\nDone: `docs/missing.md`.\n",
                    vec![1],
                ),
                // An open tracker still wins as tracked_debt over truncation.
                issue(
                    75,
                    "## Definition of Done\n- [ ] custom open box\nDone: `docs/missing.md`; follow-up tracked in #99.\n",
                    vec![1],
                ),
                issue(
                    76,
                    "## Definition of Done\n\
                     | Scenario | Evidence at completion | Verify: |\n\
                     |---|---|---|\n\
                     | `@verify=T.1` | PENDING | test_t |\n\n\
                     Follow-up tracked in #99.\n",
                    vec![1],
                ),
            ],
            pulls: vec![merged_pull(1, vec![70, 71, 72, 73, 74, 75, 76], Vec::new())],
            open_issues: vec![99],
            truncated: true,
            truncated_sections: vec![section.to_owned()],
            ..ClosureSnapshot::default()
        };
        let findings = scan_tree(&tree_of(&[]), &snapshot).expect("scan").findings;
        for (number, rule) in [
            (70, "closure.unchecked_dod"),
            (71, "closure.unfilled_dod"),
            (72, "closure.detached_deferral"),
            (74, "claim.missing_path"),
        ] {
            let closed_ref = format!("issue#{number}");
            let finding = findings
                .iter()
                .find(|f| f.closed_ref == closed_ref && f.rule_id == rule)
                .unwrap_or_else(|| {
                    panic!("{rule} missing for {closed_ref} under {section} truncation")
                });
            assert_eq!(
                finding.classification, "unverified",
                "{section} truncation must not confirm {rule}: {finding:?}"
            );
        }
        for (number, rule) in [
            (75, "closure.unchecked_dod"),
            (75, "claim.missing_path"),
            (76, "closure.unfilled_dod"),
        ] {
            let closed_ref = format!("issue#{number}");
            let finding = findings
                .iter()
                .find(|f| f.closed_ref == closed_ref && f.rule_id == rule)
                .unwrap_or_else(|| {
                    panic!("{rule} missing for {closed_ref} under {section} truncation")
                });
            assert_eq!(
                finding.classification, "tracked_debt",
                "{section} truncation must keep the open-tracker tracked_debt precedence for {rule}: {finding:?}"
            );
        }
        assert!(
            !findings
                .iter()
                .any(|f| f.closed_ref == "issue#73" && f.rule_id == "closure.detached_deferral"),
            "an open tracker remains tracked debt, not a detached deferral"
        );

        let mut clean = snapshot.clone();
        clean.truncated = false;
        clean.truncated_sections.clear();
        let clean_findings = scan_tree(&tree_of(&[]), &clean)
            .expect("clean scan")
            .findings;
        let confirmed = clean_findings
            .iter()
            .find(|f| f.closed_ref == "issue#70" && f.rule_id == "closure.unchecked_dod")
            .expect("unchecked dod finding");
        assert_eq!(confirmed.classification, "confirmed");
        let missing_confirmed = clean_findings
            .iter()
            .find(|f| f.closed_ref == "issue#74" && f.rule_id == "claim.missing_path")
            .expect("missing path finding");
        assert_eq!(missing_confirmed.classification, "confirmed");
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn calibrated_rules_match_measured_precision_and_excerpt_basis_regression() {
    // Excerpt-basis regression, not a full snapshot+tree replay: the fixture embeds one exact
    // issue-body excerpt per verified real finding from snapshot job b411f430; this test runs
    // the real rule engine over a synthetic `ClosureSnapshot` assembled from those excerpts.
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/closure_audit/calibration.json"))
            .expect("calibration fixture parses");
    assert_eq!(
        fixture["schema"].as_str(),
        Some("coding.closure_audit_calibration/1")
    );
    assert_eq!(fixture["rule_set"].as_str(), Some(RULE_SET));
    assert_eq!(RULE_SET, "v5");
    let basis = fixture["provenance"]["basis"]
        .as_str()
        .expect("fixture provenance basis");
    assert!(basis.contains("excerpt-basis"), "{basis}");
    assert!(basis.contains("not a full snapshot+tree replay"), "{basis}");
    assert_eq!(
        fixture["provenance"]["snapshot_job"].as_str(),
        Some("b411f430-eab3-454d-9f07-383bbb8fc2af")
    );
    assert_eq!(
        fixture["provenance"]["v2_job"].as_str(),
        Some("356fcea4-bb40-421f-a681-386ac4889147")
    );
    assert_eq!(
        fixture["provenance"]["v3_job"].as_str(),
        Some("c2544f5a-bb7e-4396-965d-75574eb9cc9f")
    );
    let truncated_sections: Vec<&str> = fixture["snapshot"]["truncated_sections"]
        .as_array()
        .expect("snapshot truncated_sections")
        .iter()
        .map(|section| section.as_str().expect("section name"))
        .collect();
    assert_eq!(truncated_sections, vec!["comments", "files"]);

    let cases = fixture["cases"].as_array().expect("cases");
    assert_eq!(
        cases.len(),
        16,
        "2 dropped-FP cases (3 paths) + 14 per-finding kept cases"
    );

    // Precision table and residual false-positive classes are asserted against the fixture's
    // measured totals and per-finding cases rather than a duplicate hard-coded table.
    let precision = fixture["precision"].as_array().expect("precision table");
    let mut precision_by_rule: BTreeMap<&str, &Value> = BTreeMap::new();
    for row in precision {
        let rule = row["rule"].as_str().expect("precision rule");
        assert!(
            precision_by_rule.insert(rule, row).is_none(),
            "duplicate precision row for {rule}"
        );
        assert!(
            row["dominant_fp_class"]
                .as_str()
                .is_some_and(|text| !text.is_empty()),
            "{rule} needs a recorded FP class"
        );
    }
    let residual = fixture["residual_fp_classes_v3"]
        .as_object()
        .expect("residual_fp_classes_v3 object");
    assert!(!residual.is_empty());
    for (rule, classes) in residual {
        let list = classes.as_array().expect("residual classes array");
        assert!(!list.is_empty(), "{rule} needs at least one residual class");
        assert!(
            list.iter()
                .all(|class| class.as_str().is_some_and(|text| !text.is_empty())),
            "{rule} residual classes must be non-empty strings"
        );
        assert!(
            precision_by_rule.contains_key(rule.as_str()),
            "{rule} residual class must have a precision row"
        );
    }
    for expected_rule in [
        "claim.missing_path",
        "closure.unchecked_dod",
        "closure.unfilled_dod",
        "closure.detached_deferral",
    ] {
        assert!(
            residual.contains_key(expected_rule),
            "missing residual classes for {expected_rule}"
        );
    }
    let missing_classes = residual["claim.missing_path"]
        .as_array()
        .expect("claim residual classes");
    assert!(
        missing_classes.iter().any(|class| class
            .as_str()
            .is_some_and(|text| text.contains("negative-existence"))),
        "claim.missing_path residual classes must name negative-existence promises"
    );
    assert!(
        missing_classes
            .iter()
            .any(|class| class.as_str().is_some_and(|text| text.contains("Gherkin"))),
        "claim.missing_path residual classes must name illustrative Gherkin"
    );

    // Build one issue body per case issue from the per-finding entries. Entries that share an
    // issue (issue#18's three findings) must carry the same excerpt.
    let mut issue_bodies: BTreeMap<u64, String> = BTreeMap::new();
    for case in cases {
        let issue = case["issue"].as_u64().expect("issue number");
        let body = case["body"].as_str().expect("case body");
        if let Some(existing) = issue_bodies.get(&issue) {
            assert_eq!(
                existing.as_str(),
                body,
                "case excerpts disagree for issue#{issue}"
            );
        } else {
            issue_bodies.insert(issue, body.to_owned());
        }
    }
    assert_eq!(
        issue_bodies.len(),
        14,
        "12 verified issues plus the 2 dropped-FP issues"
    );
    let snapshot_for = |truncated: bool| ClosureSnapshot {
        schema: Some(CLOSURE_SNAPSHOT_SCHEMA.to_owned()),
        issues: issue_bodies
            .iter()
            .map(|(number, body)| issue(*number, body, vec![1]))
            .collect(),
        pulls: vec![merged_pull(
            1,
            issue_bodies.keys().copied().collect(),
            Vec::new(),
        )],
        truncated,
        truncated_sections: if truncated {
            truncated_sections
                .iter()
                .map(|section| (*section).to_owned())
                .collect()
        } else {
            Vec::new()
        },
        ..ClosureSnapshot::default()
    };
    let tree_files: Vec<(&str, &str)> = fixture["tree_paths_present"]
        .as_array()
        .expect("tree_paths_present")
        .iter()
        .map(|path| (path.as_str().expect("tree path"), ""))
        .collect();
    let tree = tree_of(&tree_files);
    let clean = scan_tree(&tree, &snapshot_for(false))
        .expect("clean scan")
        .findings;
    let truncated = scan_tree(&tree, &snapshot_for(true))
        .expect("truncated scan")
        .findings;

    // The real rule engine over the fixture produces exactly the 14 verified real findings:
    // 12 closure.unchecked_dod + 2 closure.detached_deferral, and no other rule.
    let mut clean_rule_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for finding in &clean {
        *clean_rule_counts
            .entry(finding.rule_id.as_str())
            .or_default() += 1;
    }
    assert_eq!(clean.len(), 14, "clean fixture scan findings: {clean:#?}");
    assert_eq!(clean_rule_counts.get("closure.unchecked_dod"), Some(&12));
    assert_eq!(clean_rule_counts.get("closure.detached_deferral"), Some(&2));
    assert_eq!(
        clean_rule_counts.len(),
        2,
        "unexpected rule output: {clean_rule_counts:?}"
    );
    assert!(
        clean
            .iter()
            .all(|finding| finding.classification == "confirmed"),
        "{clean:#?}"
    );
    assert_eq!(
        truncated.len(),
        14,
        "truncated fixture scan findings: {truncated:#?}"
    );
    assert!(
        truncated
            .iter()
            .all(|finding| finding.classification == "unverified"),
        "{truncated:#?}"
    );

    let mut dropped_paths = BTreeSet::new();
    let mut kept_findings = 0usize;
    let mut kept_issues = BTreeSet::new();
    let mut kept_by_rule: BTreeMap<&str, u64> = BTreeMap::new();
    let mut unchecked_issues = BTreeSet::new();
    let mut unchecked_per_issue: BTreeMap<u64, usize> = BTreeMap::new();
    for case in cases {
        let issue_number = case["issue"].as_u64().expect("issue number");
        let rule = case["rule"].as_str().expect("rule");
        let closed_ref = format!("issue#{issue_number}");
        match case["kind"].as_str() {
            Some("dropped_false_positive") => {
                assert!(
                    !clean.iter().any(|f| f.closed_ref == closed_ref),
                    "{closed_ref} must produce no finding on the clean fixture scan"
                );
                assert!(
                    !truncated.iter().any(|f| f.closed_ref == closed_ref),
                    "{closed_ref} must produce no finding on the truncated fixture scan"
                );
                for path in case["paths"].as_array().expect("paths") {
                    let path = path.as_str().expect("path");
                    dropped_paths.insert(path.to_owned());
                    assert!(
                        !clean.iter().any(|f| f.rule_id == rule
                            && f.closed_ref == closed_ref
                            && f.evidence == path),
                        "{closed_ref} {path} must not be confirmed as {rule}"
                    );
                    assert!(
                        !truncated.iter().any(|f| f.rule_id == rule
                            && f.closed_ref == closed_ref
                            && f.evidence == path),
                        "{closed_ref} {path} must stay dropped on the truncated snapshot"
                    );
                }
            }
            Some("kept_real_finding") => {
                kept_findings += 1;
                kept_issues.insert(issue_number);
                *kept_by_rule.entry(rule).or_default() += 1;
                if rule == "closure.unchecked_dod" {
                    unchecked_issues.insert(issue_number);
                    *unchecked_per_issue.entry(issue_number).or_default() += 1;
                } else {
                    assert_eq!(rule, "closure.detached_deferral");
                }
                assert!(
                    case["snapshot_line"].as_u64().is_some_and(|line| line > 0),
                    "{} needs a snapshot line",
                    case["id"]
                );
                let matches_finding = |finding: &&Finding| -> bool {
                    if finding.closed_ref != closed_ref || finding.rule_id != rule {
                        return false;
                    }
                    match rule {
                        "closure.unchecked_dod" => case["expected_evidence"]
                            .as_str()
                            .is_some_and(|expected| finding.evidence == expected),
                        "closure.detached_deferral" => case["expected_evidence_contains"]
                            .as_str()
                            .is_some_and(|expected| finding.evidence.contains(expected)),
                        other => panic!("unexpected kept rule {other}"),
                    }
                };
                let case_id = case["id"].as_str().expect("case id");
                let confirmed = clean
                    .iter()
                    .find(|f| matches_finding(f))
                    .unwrap_or_else(|| panic!("{rule} must fire for {closed_ref} ({case_id})"));
                assert_eq!(
                    confirmed.classification, "confirmed",
                    "{closed_ref} {rule} ({case_id})"
                );
                let retained = truncated
                    .iter()
                    .find(|f| matches_finding(f))
                    .unwrap_or_else(|| panic!("{rule} must be kept for {closed_ref} ({case_id})"));
                assert_eq!(
                    retained.classification, "unverified",
                    "truncated comments must not confirm {closed_ref} {rule} ({case_id})"
                );
            }
            other => panic!("unknown calibration case kind {other:?}"),
        }
    }
    assert_eq!(
        dropped_paths,
        BTreeSet::from([
            "docs/blog/role-map.md".to_owned(),
            "docs/blog/taxonomy.json".to_owned(),
            "scripts/does-not-exist.sh".to_owned(),
        ]),
        "the three dropped confirmed FP paths (#1721 and #2017)"
    );
    assert_eq!(kept_findings, 14, "all 14 verified real findings recorded");
    assert_eq!(kept_issues.len(), 12, "14 findings span 12 verified issues");
    assert_eq!(unchecked_issues.len(), 10, "unchecked_dod spans 10 issues");
    assert_eq!(unchecked_per_issue.values().sum::<usize>(), 12);
    assert_eq!(
        unchecked_per_issue.get(&18),
        Some(&3),
        "follow-up conveyor#3361 records three #18 unchecked_dod findings (lines 86, 87, 88)"
    );
    assert_eq!(
        unchecked_per_issue.len(),
        10,
        "the other verified unchecked_dod issues carry one finding each"
    );
    assert_eq!(kept_by_rule.get("closure.unchecked_dod"), Some(&12));
    assert_eq!(kept_by_rule.get("closure.detached_deferral"), Some(&2));

    // The fixture's verified-real declaration agrees with its per-finding cases.
    let declared = &fixture["verified_real_findings"];
    assert_eq!(declared["total"].as_u64(), Some(14));
    assert_eq!(declared["issues"].as_u64(), Some(12));
    assert_eq!(
        declared["by_rule"]["closure.unchecked_dod"]["count"].as_u64(),
        Some(12)
    );
    assert_eq!(
        declared["by_rule"]["closure.detached_deferral"]["count"].as_u64(),
        Some(2)
    );
    let declared_unchecked_issues: BTreeSet<u64> =
        declared["by_rule"]["closure.unchecked_dod"]["issues"]
            .as_array()
            .expect("declared unchecked issues")
            .iter()
            .map(|number| number.as_u64().expect("issue number"))
            .collect();
    assert_eq!(declared_unchecked_issues, unchecked_issues);
    let declared_detached_issues: BTreeSet<u64> = declared["by_rule"]["closure.detached_deferral"]
        ["issues"]
        .as_array()
        .expect("declared detached issues")
        .iter()
        .map(|number| number.as_u64().expect("issue number"))
        .collect();
    let declared_all_issues: BTreeSet<u64> = declared_unchecked_issues
        .union(&declared_detached_issues)
        .copied()
        .collect();
    assert_eq!(declared_all_issues, kept_issues);
    assert_eq!(
        declared["by_rule"]["closure.unchecked_dod"]["findings"]
            .as_array()
            .expect("declared unchecked findings")
            .len(),
        12
    );

    // Precision table values are derived from the fixture's kept cases and measured totals.
    let precision_sum = |field: &str| -> u64 {
        precision
            .iter()
            .map(|row| {
                row[field]
                    .as_u64()
                    .unwrap_or_else(|| panic!("numeric precision field {field}"))
            })
            .sum()
    };
    for (rule, row) in &precision_by_rule {
        let fixture_real = kept_by_rule.get(*rule).copied().unwrap_or(0);
        assert_eq!(
            row["verified_real"].as_u64(),
            Some(fixture_real),
            "{rule} verified_real must equal the fixture's kept cases"
        );
        let v2_confirmed = row["v2_confirmed"].as_u64().expect("v2_confirmed");
        let v2_unverified = row["v2_unverified"].as_u64().expect("v2_unverified");
        let v3_confirmed = row["v3_confirmed"].as_u64().expect("v3_confirmed");
        assert!(
            v2_confirmed > 0 || v2_unverified > 0 || v3_confirmed > 0,
            "{rule} measured counts must not all be zero"
        );
    }
    for rule in kept_by_rule.keys() {
        assert!(
            precision_by_rule.contains_key(rule),
            "precision table missing kept rule {rule}"
        );
    }
    let audit_v2 = &fixture["audit_runs"]["v2_findings"];
    let audit_v3 = &fixture["audit_runs"]["v3_findings"];
    assert_eq!(
        precision_sum("v2_confirmed"),
        audit_v2["confirmed"].as_u64().expect("v2 confirmed")
    );
    assert_eq!(
        precision_sum("v2_unverified"),
        audit_v2["unverified"].as_u64().expect("v2 unverified")
    );
    assert_eq!(
        precision_sum("v3_confirmed"),
        audit_v3["confirmed"].as_u64().expect("v3 confirmed")
    );
    let v3_total = audit_v3["total"].as_u64().expect("v3 total");
    assert_eq!(
        v3_total,
        audit_v3["confirmed"].as_u64().expect("v3 confirmed")
            + audit_v3["tracked_debt"].as_u64().expect("v3 tracked_debt")
            + audit_v3["unverified"].as_u64().expect("v3 unverified")
    );
}
