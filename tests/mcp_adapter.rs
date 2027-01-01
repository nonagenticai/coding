use std::collections::BTreeSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::{Value, json};

#[path = "support/mcp.rs"]
mod mcp;
use mcp::{Harness, WS, error_reply, job, meta, spawn_mock, temp_journal};

static LOCAL_REPO_SEQ: AtomicU64 = AtomicU64::new(0);

fn git(dir: &Path, args: &[&str]) {
    let status = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .status()
        .expect("run git");
    assert!(status.success(), "git {args:?}");
}

fn local_git_repo(label: &str) -> PathBuf {
    let seq = LOCAL_REPO_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "coding-mcp-local-{}-{seq}-{label}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).expect("create local source");
    std::fs::write(dir.join("src/main.rs"), "fn main() {}\n").expect("write main");
    std::fs::write(dir.join("README.md"), "# local\n").expect("write readme");
    std::fs::write(dir.join(".gitignore"), ".env\n").expect("write gitignore");
    std::fs::write(dir.join(".env"), "SECRET=1\n").expect("write env");
    git(&dir, &["init", "-q"]);
    git(&dir, &["add", "README.md", "src/main.rs", ".gitignore"]);
    git(
        &dir,
        &[
            "-c",
            "user.email=test@example.com",
            "-c",
            "user.name=test",
            "commit",
            "-qm",
            "init",
        ],
    );
    std::fs::write(dir.join("src/untracked.rs"), "pub fn untracked() {}\n")
        .expect("write untracked");
    dir
}

// ─────────────────────────────────────────────────────────────────────────────
// Fixtures
// ─────────────────────────────────────────────────────────────────────────────

fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let index =
        |value: u32| -> char { char::from(TABLE[usize::try_from(value & 0x3f).unwrap_or(0)]) };
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let first = u32::from(chunk.first().copied().unwrap_or(0));
        let second = u32::from(chunk.get(1).copied().unwrap_or(0));
        let third = u32::from(chunk.get(2).copied().unwrap_or(0));
        let triple = (first << 16) | (second << 8) | third;
        out.push(index(triple >> 18));
        out.push(index(triple >> 12));
        out.push(if chunk.len() > 1 {
            index(triple >> 6)
        } else {
            '='
        });
        out.push(if chunk.len() > 2 { index(triple) } else { '=' });
    }
    out
}

fn gzip_base64(data: &[u8]) -> String {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).expect("gzip write");
    let compressed = encoder.finish().expect("gzip finish");
    base64_encode(&compressed)
}

fn changed_file(path: &str, data: &[u8]) -> Value {
    json!({
        "path": path,
        "sha256": coding::workspace::sha256_hex(data),
        "size": data.len(),
        "encoding": "gzip+base64",
        "data": gzip_base64(data)
    })
}

fn run_hook(input: &str) -> Value {
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_coding"))
        .arg("mcp-hook")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn coding mcp-hook");
    child
        .stdin
        .take()
        .expect("hook stdin")
        .write_all(input.as_bytes())
        .expect("write hook input");
    let output = child.wait_with_output().expect("hook output");
    assert!(
        output.status.success(),
        "hook failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).expect("hook stdout utf8");
    serde_json::from_str(text.trim()).expect("hook decision JSON")
}

fn hook_decision(input: &str) -> String {
    let value = run_hook(input);
    assert_eq!(value["hookSpecificOutput"]["hookEventName"], "PreToolUse");
    value["hookSpecificOutput"]["permissionDecision"]
        .as_str()
        .unwrap_or("missing")
        .to_owned()
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests (one per @verify scenario)
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn stdio_jsonrpc_and_tools_list() {
    let (_mock, url) = spawn_mock().await;
    let journal = temp_journal("stdio");
    let mut client = Harness::spawn(&url, &journal, None);

    let init = client
        .request(
            "initialize",
            json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "1"}
            }),
        )
        .await;
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(init["result"]["serverInfo"]["name"], "coding-mcp");
    assert!(init["result"]["capabilities"]["tools"].is_object());

    client.notify("notifications/initialized", json!({})).await;
    let listed = client.request("tools/list", json!({})).await;
    let tools = listed["result"]["tools"].as_array().expect("tools array");
    let names: BTreeSet<String> = tools
        .iter()
        .filter_map(|tool| tool["name"].as_str().map(str::to_owned))
        .collect();
    let expected: BTreeSet<String> = [
        "apply",
        "create_repo",
        "delete",
        "deliver",
        "edit",
        "github_call",
        "grep",
        "job_apply_files",
        "job_artifact",
        "job_cancel",
        "job_events",
        "job_files_list",
        "job_status",
        "job_submit",
        "job_wait",
        "jobs_list",
        "list_files",
        "move",
        "patch",
        "read_file",
        "run_analyze",
        "run_build",
        "run_check",
        "run_evaluate",
        "run_format",
        "run_lint",
        "run_lock",
        "run_parity",
        "run_report",
        "run_scan",
        "run_test",
        "run_upgrade",
        "source_upload",
        "symbols",
        "workspace_architecture",
        "workspace_delete",
        "workspace_diagrams",
        "workspace_graph",
        "workspace_impact",
        "workspace_redundancy",
        "workspace_traceability",
        "workspace_diff",
        "workspace_blob",
        "workspace_checkpoint",
        "workspace_import",
        "workspace_list",
        "workspace_open",
        "workspace_restore",
        "workspace_revisions",
        "workspace_status",
        "workspace_use",
        "write",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert!(expected.is_subset(&names));
    assert_eq!(
        tools.len(),
        expected.len() + coding::action_catalog::catalog().actions.len()
    );
    assert!(names.contains("coding_action_job_test"));
    let github_call = tools
        .iter()
        .find(|tool| tool["name"] == "github_call")
        .expect("github_call tool");
    let ops = github_call["inputSchema"]["properties"]["op"]["enum"]
        .as_array()
        .expect("github_call op enum");
    for op in [
        "commits_get",
        "commits_files",
        "actions_job_logs",
        "actions_artifact_file_get",
        "actions_artifact_extract",
        "actions_runs_rerun_failed",
        "issues_sub_issues_list",
        "issues_sub_issues_add",
        "issues_sub_issues_remove",
        "issues_search",
        "pulls_search",
        "projects_items_list",
        "projects_item_field_set",
        "issues_comment_edit",
        "issues_comment_delete",
        "issues_comments_list",
        "commits_compare",
        "pulls_get",
        "pulls_files",
        "pulls_commits_list",
    ] {
        assert!(
            ops.iter().any(|value| value.as_str() == Some(op)),
            "github_call op enum is missing {op}"
        );
    }
    for tool in tools {
        assert_eq!(tool["inputSchema"]["type"], "object", "{tool}");
    }

    let unknown = client.request("nope/method", json!({})).await;
    assert_eq!(unknown["error"]["code"], -32_601);
    assert_eq!(unknown["error"]["data"]["class"], "unsupported");

    let bad_json = client.raw("{not json").await;
    assert_eq!(bad_json["error"]["code"], -32_700);
    assert_eq!(bad_json["error"]["data"]["class"], "invalid_argument");

    let bad_params = client.request("tools/call", json!({})).await;
    assert_eq!(bad_params["error"]["code"], -32_602);
    assert_eq!(bad_params["error"]["data"]["class"], "invalid_argument");
    let _ = std::fs::remove_file(&journal);
}

/// COD.MCP.LOCAL: `source_upload` packs a local working tree confined under the MCP server cwd
/// into a gzip tar <= 256 MiB and posts it to `/api/sources`; `workspace_open` with a local source
/// uploads then opens the returned upload id; paths escaping the cwd are refused before upload.
#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: one local-upload journey over pack, open and refusals.
async fn local_source_upload_and_workspace_open() {
    let repo = local_git_repo("repo");
    let (mock, url) = spawn_mock().await;
    mock.push(
        "/api/sources",
        201,
        json!({"id": "src-local", "sha256": "server-sha256", "bytes": 321, "files": 3}),
    );
    let journal = temp_journal("local");
    let mut client = Harness::spawn_in(&url, &journal, None, Some(&repo));

    let uploaded = client.ok("source_upload", json!({"dir": "."})).await;
    assert_eq!(uploaded["id"], "src-local");
    assert_eq!(uploaded["sha256"], "server-sha256");
    let source_requests = mock.requests("/api/sources");
    assert_eq!(source_requests.len(), 1);
    let first_request = &source_requests[0];
    assert_eq!(
        first_request
            .headers
            .get("content-type")
            .map(String::as_str),
        Some("application/gzip")
    );
    assert_eq!(
        first_request.headers.get("x-tenant-id").map(String::as_str),
        Some("test-tenant")
    );
    assert!(
        first_request.raw.len() <= coding::limits::MAX_COMPRESSED_BYTES,
        "archive is {} bytes",
        first_request.raw.len()
    );
    let tree = coding::source_archive::read_tree(&first_request.raw).expect("gzip tar archive");
    let paths: BTreeSet<&str> = tree.files.iter().map(|file| file.path.as_str()).collect();
    assert!(paths.contains("README.md"), "{paths:?}");
    assert!(paths.contains("src/main.rs"), "{paths:?}");
    assert!(paths.contains("src/untracked.rs"), "{paths:?}");
    assert!(!paths.contains(".env"), "{paths:?}");
    assert!(
        !paths.iter().any(|path| path.starts_with(".git/")),
        "{paths:?}"
    );
    let readme = tree
        .files
        .iter()
        .find(|file| file.path == "README.md")
        .expect("README.md in archive");
    assert_eq!(readme.data, b"# local\n");

    // A subdirectory is packed relative to itself, never with files outside it.
    let subdir = client.ok("source_upload", json!({"dir": "src"})).await;
    assert_eq!(subdir["id"], "src-local");
    let source_requests = mock.requests("/api/sources");
    assert_eq!(source_requests.len(), 2);
    let subdir_tree = coding::source_archive::read_tree(&source_requests[1].raw)
        .expect("subdir archive is valid");
    let subdir_paths: BTreeSet<&str> = subdir_tree
        .files
        .iter()
        .map(|file| file.path.as_str())
        .collect();
    assert_eq!(
        subdir_paths,
        BTreeSet::from(["main.rs", "untracked.rs"]),
        "{subdir_paths:?}"
    );

    // workspace_open with a local source uploads, then opens from the upload id.
    mock.push("/api/workspaces", 201, meta(WS, None, 1));
    let opened = client
        .ok(
            "workspace_open",
            json!({"from": {"kind": "local", "dir": "."}, "alias": "localws"}),
        )
        .await;
    assert_eq!(opened["id"], WS);
    assert_eq!(mock.requests("/api/sources").len(), 3);
    let open_request = mock.requests("/api/workspaces").remove(0);
    assert_eq!(
        open_request.body["from"],
        json!({"kind": "upload", "id": "src-local"})
    );
    let journal_text = std::fs::read_to_string(&journal).expect("journal");
    assert!(journal_text.contains("localws"), "{journal_text}");

    // Escaping the MCP server cwd is refused before any upload request.
    let before = mock.requests("/api/sources").len();
    let escaped = client
        .err("source_upload", json!({"dir": "../outside"}))
        .await;
    assert_eq!(escaped["class"], "invalid_argument", "{escaped}");
    let outside = std::env::temp_dir();
    let absolute = client
        .err("source_upload", json!({"dir": outside.to_string_lossy()}))
        .await;
    assert_eq!(absolute["class"], "invalid_argument", "{absolute}");
    let bad_open = client
        .err(
            "workspace_open",
            json!({"from": {"kind": "local", "dir": ".."}}),
        )
        .await;
    assert_eq!(bad_open["class"], "invalid_argument", "{bad_open}");
    #[cfg(unix)]
    {
        let link = repo.join("escape-link");
        std::os::unix::fs::symlink(&outside, &link).expect("symlink outside");
        let via_link = client
            .err("source_upload", json!({"dir": "escape-link"}))
            .await;
        assert_eq!(via_link["class"], "invalid_argument", "{via_link}");
        let _ = std::fs::remove_file(&link);
    }
    assert_eq!(mock.requests("/api/sources").len(), before);

    drop(client);
    let _ = std::fs::remove_file(&journal);
    let _ = std::fs::remove_dir_all(&repo);
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: one end-to-end journey over every workspace tool.
async fn workspace_tools_and_journal_aliases() {
    let (mock, url) = spawn_mock().await;
    mock.push("/api/workspaces", 201, meta(WS, Some("demo"), 0));
    mock.push("/api/workspaces/status", 200, meta(WS, None, 3));
    mock.push("/api/workspaces/status", 200, meta(WS, None, 4));
    mock.push(
        "/api/workspaces/import",
        200,
        json!({"id": WS, "revision": 4, "imported": 2, "replaced": 0, "skipped": 0, "files": 2, "bytes": 10}),
    );
    mock.push(
        "/api/workspaces/list",
        200,
        json!({"workspaces": [meta(WS, None, 4)]}),
    );
    mock.push(
        "/api/workspaces/restore",
        200,
        json!({"id": WS, "revision": 5, "restored": 1, "deleted": 0}),
    );
    mock.push(
        "/api/workspaces/diff",
        200,
        json!({
            "files_changed": 1, "insertions": 1, "deletions": 0,
            "added": ["a"], "modified": [], "removed": [], "diff": "+a", "truncated": false
        }),
    );
    mock.push(
        "/api/workspaces/delete",
        200,
        json!({"id": WS, "deleted": true}),
    );

    let journal = temp_journal("workspace");
    let mut client = Harness::spawn(&url, &journal, None);

    let opened = client
        .ok(
            "workspace_open",
            json!({"from": {"kind": "empty"}, "alias": "demo"}),
        )
        .await;
    assert_eq!(opened["id"], WS);
    let text = std::fs::read_to_string(&journal).expect("journal");
    assert!(text.contains("\"type\":\"alias\""));
    assert!(text.contains("\"alias\":\"demo\""));
    assert!(text.contains(WS));
    assert!(text.contains("\"type\":\"use\""));
    assert!(text.contains("\"type\":\"revision\""));

    let used = client
        .ok("workspace_use", json!({"workspace": "demo"}))
        .await;
    assert_eq!(used["revision"], 3);
    let status_requests = mock.requests("/api/workspaces/status");
    assert_eq!(status_requests.last().unwrap().body["id"], WS);

    let imported = client
        .ok(
            "workspace_import",
            json!({
                "workspace": "demo",
                "from": {"kind": "upload", "id": "upload-1"},
                "prefix": "sub",
                "replace": true
            }),
        )
        .await;
    assert_eq!(imported["revision"], 4);
    let import_request = mock.requests("/api/workspaces/import").remove(0);
    assert_eq!(import_request.body["id"], WS);
    assert_eq!(import_request.body["expected_revision"], 3);
    assert_eq!(import_request.body["prefix"], "sub");
    assert_eq!(import_request.body["replace"], json!(true));

    let status = client
        .ok("workspace_status", json!({"workspace": "demo"}))
        .await;
    assert_eq!(status["revision"], 4);

    let listed = client.ok("workspace_list", json!({"limit": 10})).await;
    assert_eq!(listed["workspaces"].as_array().unwrap().len(), 1);
    assert_eq!(
        mock.requests("/api/workspaces/list").remove(0).body["limit"],
        10
    );

    let restored = client
        .ok(
            "workspace_restore",
            json!({"workspace": "demo", "paths": ["a"]}),
        )
        .await;
    assert_eq!(restored["revision"], 5);
    let restore_request = mock.requests("/api/workspaces/restore").remove(0);
    assert_eq!(restore_request.body["expected_revision"], 4);
    assert_eq!(restore_request.body["paths"], json!(["a"]));

    let diff = client
        .ok(
            "workspace_diff",
            json!({"workspace": "demo", "paths": ["a"]}),
        )
        .await;
    assert_eq!(diff["files_changed"], 1);
    assert_eq!(
        mock.requests("/api/workspaces/diff").remove(0).body["paths"],
        json!(["a"])
    );

    let deleted = client
        .ok("workspace_delete", json!({"workspace": "demo"}))
        .await;
    assert_eq!(deleted["deleted"], json!(true));
    let missing = client
        .err("workspace_use", json!({"workspace": "demo"}))
        .await;
    assert_eq!(missing["class"], "not_found");

    for request in mock.all_requests() {
        assert_eq!(
            request.headers.get("x-tenant-id").map(String::as_str),
            Some("test-tenant"),
            "missing tenant header on {}",
            request.path
        );
    }
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: one end-to-end journey over every file tool.
async fn file_tools_and_revision_pin() {
    let (mock, url) = spawn_mock().await;
    mock.push("/api/workspaces", 201, meta(WS, None, 7));
    mock.push(
        "/api/workspaces/tree",
        200,
        json!({
            "entries": [{
                "path": "src/lib.rs", "bytes": 2, "sha256": "aa",
                "binary": false, "executable": false
            }],
            "truncated": false
        }),
    );
    mock.push(
        "/api/workspaces/search",
        200,
        json!({"hits": [], "files_searched": 1, "bytes_searched": 2, "truncated": false}),
    );
    mock.push(
        "/api/workspaces/read",
        200,
        json!({"files": [{
            "path": "src/lib.rs", "sha256": "aa", "size": 2,
            "binary": false, "executable": false, "text": "fn",
            "line_count": 1, "start_line": 1, "end_line": 1, "truncated": false
        }]}),
    );
    mock.push(
        "/api/workspaces/symbols",
        200,
        json!({"symbols": [], "imports": [], "files_parsed": 0, "files_skipped": 0, "truncated": false}),
    );
    for revision in 8..=13 {
        mock.push(
            "/api/workspaces/apply",
            200,
            json!({"id": WS, "revision": revision, "results": []}),
        );
    }
    let (conflict_status, conflict_body) = error_reply(409, "revision_conflict");
    mock.push("/api/workspaces/apply", conflict_status, conflict_body);

    let journal = temp_journal("files");
    let mut client = Harness::spawn(&url, &journal, None);
    client.ok("workspace_open", json!({"alias": "w"})).await;

    let tree = client
        .ok(
            "list_files",
            json!({"workspace": "w", "prefix": "src", "include": ["**/*.rs"], "limit": 5}),
        )
        .await;
    assert_eq!(tree["entries"].as_array().unwrap().len(), 1);
    let tree_request = mock.requests("/api/workspaces/tree").remove(0);
    assert_eq!(tree_request.body["id"], WS);
    assert_eq!(tree_request.body["prefix"], "src");
    assert_eq!(tree_request.body["limit"], 5);

    let hits = client
        .ok(
            "grep",
            json!({"workspace": "w", "pattern": "fn", "regex": true, "max_results": 10}),
        )
        .await;
    assert_eq!(hits["truncated"], json!(false));
    let search_request = mock.requests("/api/workspaces/search").remove(0);
    assert_eq!(search_request.body["pattern"], "fn");
    assert_eq!(search_request.body["regex"], json!(true));
    assert_eq!(search_request.body["max_results"], 10);

    let read = client
        .ok(
            "read_file",
            json!({"workspace": "w", "path": "src/lib.rs", "start_line": 1, "end_line": 5}),
        )
        .await;
    assert_eq!(read["files"].as_array().unwrap().len(), 1);
    let read_request = mock.requests("/api/workspaces/read").remove(0);
    assert_eq!(read_request.body["path"], "src/lib.rs");
    assert_eq!(read_request.body["start_line"], 1);

    let outline = client.ok("symbols", json!({"workspace": "w"})).await;
    assert_eq!(outline["files_parsed"], 0);
    assert_eq!(
        mock.requests("/api/workspaces/symbols").remove(0).body["id"],
        WS
    );

    let written = client
        .ok(
            "write",
            json!({"workspace": "w", "path": "a.txt", "text": "hi"}),
        )
        .await;
    assert_eq!(written["revision"], 8);
    let edited = client
        .ok(
            "edit",
            json!({"workspace": "w", "path": "a.txt", "old_text": "hi", "new_text": "yo"}),
        )
        .await;
    assert_eq!(edited["revision"], 9);
    let applied = client
        .ok(
            "apply",
            json!({"workspace": "w", "ops": [{"op": "delete", "path": "x"}]}),
        )
        .await;
    assert_eq!(applied["revision"], 10);
    let patched = client
        .ok(
            "patch",
            json!({"workspace": "w", "path": "a.txt", "diff": "--- a\n+++ b\n"}),
        )
        .await;
    assert_eq!(patched["revision"], 11);
    let moved = client
        .ok(
            "move",
            json!({"workspace": "w", "from": "a.txt", "to": "b.txt"}),
        )
        .await;
    assert_eq!(moved["revision"], 12);
    let removed = client
        .ok("delete", json!({"workspace": "w", "path": "b.txt"}))
        .await;
    assert_eq!(removed["revision"], 13);

    let apply_requests = mock.requests("/api/workspaces/apply");
    assert_eq!(apply_requests.len(), 6);
    let expected_revisions = [7, 8, 9, 10, 11, 12];
    for (request, expected) in apply_requests.iter().zip(expected_revisions) {
        assert_eq!(request.body["expected_revision"], expected);
    }
    assert_eq!(apply_requests[0].body["ops"][0]["op"], "write");
    assert_eq!(apply_requests[0].body["ops"][0]["text"], "hi");
    assert_eq!(apply_requests[1].body["ops"][0]["op"], "edit");
    assert_eq!(apply_requests[1].body["ops"][0]["old_text"], "hi");
    assert_eq!(apply_requests[2].body["ops"][0]["op"], "delete");
    assert_eq!(apply_requests[3].body["ops"][0]["op"], "patch");
    assert_eq!(apply_requests[4].body["ops"][0]["op"], "move");
    assert_eq!(apply_requests[4].body["ops"][0]["from"], "a.txt");
    assert_eq!(apply_requests[5].body["ops"][0]["op"], "delete");
    for request in &apply_requests {
        assert!(request.headers.contains_key("idempotency-key"));
    }
    let journal_text = std::fs::read_to_string(&journal).expect("journal");
    assert!(journal_text.contains("\"revision\":13"));

    let conflict = client
        .err(
            "write",
            json!({"workspace": "w", "path": "a.txt", "text": "x"}),
        )
        .await;
    assert_eq!(conflict["class"], "conflict_revision");
    assert_eq!(conflict["retryable"], json!(false));
    assert_eq!(conflict["server_code"], "revision_conflict");
    assert_eq!(conflict["http_status"], 409);
    assert_eq!(
        mock.requests("/api/workspaces/apply").len(),
        7,
        "a conflict must not be retried"
    );
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: one end-to-end journey over every job tool.
async fn job_tools_and_bounded_wait() {
    let (mock, url) = spawn_mock().await;
    mock.push("/api/workspaces", 201, meta(WS, None, 2));
    mock.push("/api/jobs", 202, job("job-1", "check", "queued", None));
    mock.push("/api/jobs", 202, job("job-2", "test", "queued", None));
    mock.push("/api/jobs", 202, job("job-3", "lint", "queued", None));
    mock.push("/api/jobs", 202, job("job-4", "check", "queued", None));
    mock.push(
        "/api/jobs/status",
        200,
        job("job-1", "check", "running", None),
    );
    mock.push(
        "/api/jobs/status",
        200,
        job(
            "job-1",
            "check",
            "succeeded",
            Some(json!({"status": "succeeded", "checks": []})),
        ),
    );
    mock.push(
        "/api/jobs/events",
        200,
        json!({"events": [{"seq": 1, "kind": "queued", "payload": {}}], "next": 1}),
    );
    mock.push(
        "/api/jobs/cancel",
        200,
        job("job-1", "check", "cancelled", None),
    );

    let journal = temp_journal("jobs");
    let mut client = Harness::spawn(&url, &journal, None);
    client.ok("workspace_open", json!({"alias": "w"})).await;

    let submitted = client
        .ok(
            "job_submit",
            json!({
                "kind": "check",
                "input": {"source": {"kind": "workspace", "id": "w"}},
                "timeout_seconds": 300,
                "idempotency_key": "idem-1"
            }),
        )
        .await;
    assert_eq!(submitted["id"], "job-1");
    let submit_request = mock.requests("/api/jobs").remove(0);
    assert_eq!(submit_request.body["kind"], "check");
    assert_eq!(submit_request.body["input"]["source"]["id"], WS);
    assert_eq!(submit_request.body["idempotency_key"], "idem-1");
    assert_eq!(submit_request.body["timeout_seconds"], 300);
    let journal_text = std::fs::read_to_string(&journal).expect("journal");
    assert!(journal_text.contains("\"job_id\":\"job-1\""));
    assert!(journal_text.contains("\"revision\":2"));
    assert!(journal_text.contains("idem-1"));

    let waited = client
        .ok("job_wait", json!({"job": "job-1", "wait_seconds": 5}))
        .await;
    assert_eq!(waited["status"], "succeeded");
    assert!(waited.get("wait_timed_out").is_none());
    assert_eq!(mock.requests("/api/jobs/status").len(), 2);

    let status = client.ok("job_status", json!({"job": "job-1"})).await;
    assert_eq!(status["id"], "job-1");

    let events = client
        .ok(
            "job_events",
            json!({"job": "job-1", "after": 0, "limit": 10}),
        )
        .await;
    assert_eq!(events["next"], 1);
    let events_request = mock.requests("/api/jobs/events").remove(0);
    assert_eq!(events_request.body["id"], "job-1");
    assert_eq!(events_request.body["after"], 0);
    assert_eq!(events_request.body["limit"], 10);

    let cancelled = client.ok("job_cancel", json!({"job": "job-1"})).await;
    assert_eq!(cancelled["status"], "cancelled");
    assert_eq!(
        mock.requests("/api/jobs/cancel").remove(0).body["id"],
        "job-1"
    );

    client
        .ok(
            "job_submit",
            json!({"kind": "test", "input": {"source": {"kind": "workspace", "id": "w"}}}),
        )
        .await;
    mock.push(
        "/api/jobs/status",
        200,
        job(
            "job-2",
            "test",
            "failed",
            Some(json!({
                "status": "failed",
                "checks": [{"name": "test", "status": "failed"}],
                "error": null
            })),
        ),
    );
    let failed = client
        .err("job_wait", json!({"job": "job-2", "wait_seconds": 5}))
        .await;
    assert_eq!(failed["class"], "code_failed");
    assert_eq!(failed["retryable"], json!(false));

    client
        .ok(
            "job_submit",
            json!({"kind": "lint", "input": {"source": {"kind": "workspace", "id": "w"}}}),
        )
        .await;
    mock.push(
        "/api/jobs/status",
        200,
        job("job-3", "lint", "unsupported", None),
    );
    let unsupported = client
        .err("job_wait", json!({"job": "job-3", "wait_seconds": 5}))
        .await;
    assert_eq!(unsupported["class"], "unsupported");

    client
        .ok(
            "job_submit",
            json!({"kind": "check", "input": {"source": {"kind": "workspace", "id": "w"}}}),
        )
        .await;
    mock.push(
        "/api/jobs/status",
        200,
        job("job-4", "check", "running", None),
    );
    let polls_before = mock.requests("/api/jobs/status").len();
    let still_running = client
        .ok("job_wait", json!({"job": "job-4", "wait_seconds": 0}))
        .await;
    assert_eq!(still_running["status"], "running");
    assert_eq!(still_running["wait_timed_out"], json!(true));
    assert_eq!(
        mock.requests("/api/jobs/status").len(),
        polls_before + 1,
        "wait_seconds 0 polls once"
    );

    let bad_wait = client
        .err("job_wait", json!({"job": "job-1", "wait_seconds": -1}))
        .await;
    assert_eq!(bad_wait["class"], "invalid_argument");
    let _ = std::fs::remove_file(&journal);
}

/// CC-CIWAIT-TIMEDOUT-01 / CC-CIWAIT-TIMEDOUT-02: a finished `ci_wait` job whose result is the
/// non-terminal timeout is a normal tool result; a job that timed out without that result (the
/// `fail_job` infra timeout) stays an `infra_transient` error.
#[tokio::test]
async fn ci_wait_timed_out_job_wait_is_a_normal_result() {
    let (mock, url) = spawn_mock().await;
    let journal = temp_journal("ciwait-timeout");
    let mut client = Harness::spawn(&url, &journal, None);

    let pending = job(
        "ci-pending",
        "ci_wait",
        "timed_out",
        Some(json!({
            "status": "timeout",
            "state": "timed_out",
            "terminal": false,
            "summary": "ci_wait: timed out after 900s for org/repo#7; CI was still pending or missing checks",
            "timed_out": true
        })),
    );
    mock.push("/api/jobs/status", 200, pending);
    let waited = client
        .ok("job_wait", json!({"job": "ci-pending", "wait_seconds": 0}))
        .await;
    assert_eq!(waited["status"], "timed_out");
    assert_eq!(waited["kind"], "ci_wait");
    assert_eq!(waited["result"]["state"], "timed_out");
    assert_eq!(waited["result"]["terminal"], json!(false));
    assert!(
        waited["result"]["summary"]
            .as_str()
            .is_some_and(|summary| summary.contains("still pending")),
        "{waited}"
    );
    assert!(waited.get("wait_timed_out").is_none());

    let mut infra = job("ci-infra", "ci_wait", "timed_out", None);
    infra["error"] = json!({"code": "timeout", "message": "job timed out"});
    mock.push("/api/jobs/status", 200, infra);
    let error = client
        .err("job_wait", json!({"job": "ci-infra", "wait_seconds": 0}))
        .await;
    assert_eq!(error["class"], "infra_transient");
    assert_eq!(error["message"], "job timed out");
    assert_eq!(error["retryable"], json!(true));

    let mut terminal = job(
        "ci-terminal",
        "ci_wait",
        "timed_out",
        Some(json!({"status": "timeout", "state": "timed_out", "terminal": true})),
    );
    terminal["error"] = json!({"code": "timeout", "message": "job timed out"});
    mock.push("/api/jobs/status", 200, terminal);
    let error = client
        .err("job_wait", json!({"job": "ci-terminal", "wait_seconds": 0}))
        .await;
    assert_eq!(error["class"], "infra_transient");
    assert_eq!(error["retryable"], json!(true));
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: one end-to-end journey over every run helper.
async fn run_helpers_cover_gates_and_reports() {
    let (mock, url) = spawn_mock().await;
    mock.push("/api/workspaces", 201, meta(WS, None, 1));
    mock.push("/api/jobs", 202, job("run-job", "check", "queued", None));
    mock.push(
        "/api/jobs/status",
        200,
        job(
            "run-job",
            "check",
            "succeeded",
            Some(json!({"status": "succeeded", "checks": []})),
        ),
    );

    let journal = temp_journal("run");
    let mut client = Harness::spawn(&url, &journal, None);
    client.ok("workspace_open", json!({"alias": "w"})).await;

    client
        .ok(
            "run_check",
            json!({"workspace": "w", "skip_doc_tests": true}),
        )
        .await;
    client
        .ok(
            "run_test",
            json!({
                "workspace": "w",
                "test_filter": "name",
                "coverage": true,
                "list_tests": true,
                "race": true,
                "no_fail_fast": true,
                "partition": "count:1/4",
                "test_threads": 2
            }),
        )
        .await;
    client.ok("run_lint", json!({"workspace": "w"})).await;
    client
        .ok("run_build", json!({"workspace": "w", "profile": "python"}))
        .await;
    client.ok("run_format", json!({"workspace": "w"})).await;
    client.ok("run_lock", json!({"workspace": "w"})).await;
    client
        .ok(
            "run_evaluate",
            json!({
                "workspace": "w",
                "changes": [{"op": "write", "path": "a", "text": "b"}],
                "evaluate_kind": "test"
            }),
        )
        .await;
    client.ok("run_scan", json!({"workspace": "w"})).await;
    client.ok("run_analyze", json!({"workspace": "w"})).await;
    client
        .ok(
            "run_upgrade",
            json!({"workspace": "w", "apply": true, "packages": ["serde"]}),
        )
        .await;
    client
        .ok("run_report", json!({"workspace": "w", "report": "sbom"}))
        .await;

    let submits = mock.requests("/api/jobs");
    let kinds: Vec<String> = submits
        .iter()
        .map(|request| request.body["kind"].as_str().unwrap_or("").to_owned())
        .collect();
    assert_eq!(
        kinds,
        vec![
            "check",
            "test",
            "lint",
            "build",
            "format",
            "lock",
            "evaluate",
            "scan",
            "analyze",
            "dependency_upgrade",
            "sbom",
        ]
    );
    for request in &submits {
        assert_eq!(
            request.body["input"]["source"],
            json!({"kind": "workspace", "id": WS}),
            "body: {}",
            request.body
        );
    }
    assert_eq!(
        submits[0].body["input"]["options"]["skip_doc_tests"],
        json!(true)
    );
    assert_eq!(submits[1].body["input"]["options"]["test_filter"], "name");
    assert_eq!(submits[1].body["input"]["options"]["no_fail_fast"], true);
    assert_eq!(
        submits[1].body["input"]["options"]["partition"],
        "count:1/4"
    );
    assert_eq!(submits[1].body["input"]["options"]["test_threads"], 2);
    assert_eq!(submits[1].body["input"]["options"]["coverage"], json!(true));
    assert_eq!(
        submits[1].body["input"]["options"]["list_tests"],
        json!(true)
    );
    assert_eq!(submits[1].body["input"]["options"]["race"], json!(true));
    assert_eq!(submits[3].body["input"]["profile"], "python");
    let evaluate = &submits[6].body["input"]["evaluate"];
    assert_eq!(evaluate["kind"], "test");
    assert_eq!(evaluate["expected_revision"], 1);
    assert_eq!(evaluate["changes"][0]["op"], "write");
    assert_eq!(submits[9].body["input"]["upgrade"]["apply"], json!(true));
    assert_eq!(
        submits[9].body["input"]["upgrade"]["packages"],
        json!(["serde"])
    );
    assert_eq!(submits[10].body["input"]["source"]["id"], WS);
    assert_eq!(mock.requests("/api/workspaces/status").len(), 0);
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
async fn run_upgrade_exposes_latest_mode_and_refuses_unknown_mode() {
    let (mock, url) = spawn_mock().await;
    mock.push("/api/workspaces", 201, meta(WS, None, 1));
    mock.push(
        "/api/jobs",
        202,
        job("upgrade-job", "dependency_upgrade", "queued", None),
    );
    mock.push(
        "/api/jobs/status",
        200,
        job(
            "upgrade-job",
            "dependency_upgrade",
            "succeeded",
            Some(json!({"status": "succeeded", "checks": []})),
        ),
    );
    let journal = temp_journal("upgrade-mode");
    let mut client = Harness::spawn(&url, &journal, None);
    client.ok("workspace_open", json!({"alias": "w"})).await;
    client
        .ok(
            "run_upgrade",
            json!({"workspace": "w", "apply": true, "mode": "latest"}),
        )
        .await;
    client
        .ok(
            "run_upgrade",
            json!({"workspace": "w", "apply": true, "mode": "all", "ecosystem": "javascript"}),
        )
        .await;
    let submits = mock.requests("/api/jobs");
    assert_eq!(submits.len(), 2);
    assert_eq!(submits[0].body["kind"], "dependency_upgrade");
    assert_eq!(submits[0].body["input"]["upgrade"]["mode"], "latest");
    assert_eq!(submits[1].body["input"]["upgrade"]["mode"], "all");
    // The ecosystem is sent only when named: without it the runner detects one.
    assert!(
        submits[0].body["input"]["upgrade"]
            .get("ecosystem")
            .is_none()
    );
    assert_eq!(
        submits[1].body["input"]["upgrade"]["ecosystem"],
        "javascript"
    );

    for refused in [
        json!({"workspace": "w", "apply": true, "mode": "publish"}),
        json!({"workspace": "w", "apply": true, "ecosystem": "java"}),
    ] {
        let error = client.err("run_upgrade", refused).await;
        assert_eq!(error["class"], "invalid_argument", "{error}");
    }
    assert_eq!(mock.requests("/api/jobs").len(), 2);
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
async fn run_check_after_workspace_edit_derives_a_new_idempotency_key() {
    let (mock, url) = spawn_mock().await;
    mock.push("/api/workspaces", 201, meta(WS, None, 1));
    mock.push("/api/jobs", 202, job("job-1", "check", "queued", None));
    mock.push(
        "/api/jobs/status",
        200,
        job(
            "job-1",
            "check",
            "succeeded",
            Some(json!({"status": "succeeded", "checks": []})),
        ),
    );
    let journal = temp_journal("idem-rev-edit");
    let mut client = Harness::spawn(&url, &journal, None);
    client.ok("workspace_open", json!({"alias": "w"})).await;

    let first = client.ok("run_check", json!({"workspace": "w"})).await;
    assert_eq!(first["id"], "job-1");

    // CC-IDEM-WS-REV-02: an identical call against the unchanged workspace derives the same
    // key, so the service replays the original job.
    let repeated = client.ok("run_check", json!({"workspace": "w"})).await;
    assert_eq!(repeated["id"], "job-1");

    // Edit the workspace through the adapter: the journal revision advances to 2.
    mock.push(
        "/api/workspaces/apply",
        200,
        json!({"id": WS, "revision": 2, "results": []}),
    );
    let written = client
        .ok(
            "write",
            json!({"workspace": "w", "path": "a.txt", "text": "hi"}),
        )
        .await;
    assert_eq!(written["revision"], 2);

    // CC-IDEM-WS-REV-01: the identical run_check now derives a new key and submits a new job.
    mock.push("/api/jobs", 202, job("job-2", "check", "queued", None));
    mock.push(
        "/api/jobs/status",
        200,
        job(
            "job-2",
            "check",
            "succeeded",
            Some(json!({"status": "succeeded", "checks": []})),
        ),
    );
    let after_edit = client.ok("run_check", json!({"workspace": "w"})).await;
    assert_eq!(after_edit["id"], "job-2");

    let submits = mock.requests("/api/jobs");
    assert_eq!(submits.len(), 3);
    let keys: Vec<&str> = submits
        .iter()
        .map(|request| {
            request.body["idempotency_key"]
                .as_str()
                .expect("idempotency key")
        })
        .collect();
    // Submits [0] and [1] are the two pre-edit calls at revision 1; [2] is the identical call
    // after the edit to revision 2.
    assert_eq!(
        keys[0], keys[1],
        "unchanged state must replay the same key: {keys:?}"
    );
    assert_ne!(keys[0], keys[2], "an edit must derive a new key: {keys:?}");
    assert_eq!(submits[0].body["input"], submits[1].body["input"]);
    assert_eq!(submits[0].body["input"], submits[2].body["input"]);
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
async fn catalog_workspace_apply_advances_the_derived_key_revision() {
    let (mock, url) = spawn_mock().await;
    mock.push("/api/workspaces", 201, meta(WS, None, 1));
    mock.push("/api/jobs", 202, job("job-1", "check", "queued", None));
    mock.push(
        "/api/jobs/status",
        200,
        job(
            "job-1",
            "check",
            "succeeded",
            Some(json!({"status": "succeeded", "checks": []})),
        ),
    );
    let journal = temp_journal("idem-rev-catalog");
    let mut client = Harness::spawn(&url, &journal, None);
    client.ok("workspace_open", json!({"alias": "w"})).await;
    client.ok("run_check", json!({"workspace": "w"})).await;

    // CC-IDEM-WS-REV-03: a catalog action edits the workspace through the HTTP route, not the
    // fixed tools; the adapter must still learn the new revision for the derived key.
    mock.push(
        "/api/workspaces/apply",
        200,
        json!({"id": WS, "revision": 2, "results": []}),
    );
    let applied = client
        .ok(
            "coding_action_workspace_apply",
            json!({"id": WS, "ops": [{"op": "write", "path": "a.txt", "text": "hi"}]}),
        )
        .await;
    assert_eq!(applied["revision"], 2);
    let journal_text = std::fs::read_to_string(&journal).expect("journal");
    assert!(journal_text.contains("\"revision\":2"), "{journal_text}");

    mock.push("/api/jobs", 202, job("job-2", "check", "queued", None));
    mock.push(
        "/api/jobs/status",
        200,
        job(
            "job-2",
            "check",
            "succeeded",
            Some(json!({"status": "succeeded", "checks": []})),
        ),
    );
    let after_edit = client.ok("run_check", json!({"workspace": "w"})).await;
    assert_eq!(after_edit["id"], "job-2");

    let submits = mock.requests("/api/jobs");
    assert_eq!(submits.len(), 2);
    let first_key = submits[0].body["idempotency_key"]
        .as_str()
        .expect("idempotency key");
    let second_key = submits[1].body["idempotency_key"]
        .as_str()
        .expect("idempotency key");
    assert_ne!(first_key, second_key);
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
async fn run_report_and_run_upgrade_refuse_gate_only_option_keys() {
    let (mock, url) = spawn_mock().await;
    mock.push("/api/workspaces", 201, meta(WS, None, 1));
    let journal = temp_journal("gate-only-options");
    let mut client = Harness::spawn(&url, &journal, None);
    client.ok("workspace_open", json!({"alias": "w"})).await;
    for key in [
        "coverage",
        "list_tests",
        "race",
        "test_filter",
        "skip_doc_tests",
        "no_fail_fast",
        "partition",
        "test_threads",
        "features",
        "test_targets",
    ] {
        let value = match key {
            "features" | "test_targets" => json!(["name"]),
            "test_filter" => json!("name"),
            "partition" => json!("count:1/2"),
            "test_threads" => json!(2),
            _ => json!(true),
        };
        let mut report_args = serde_json::Map::new();
        report_args.insert("workspace".to_owned(), json!("w"));
        report_args.insert("report".to_owned(), json!("sbom"));
        report_args.insert(key.to_owned(), value.clone());
        let error = client.err("run_report", Value::Object(report_args)).await;
        assert_eq!(error["class"], "invalid_argument", "{key}: {error}");
        let message = error["message"].as_str().expect("message");
        assert!(message.contains(key), "{key}: {error}");
        for (tool, takes_it) in [
            ("run_test", true),
            ("run_lint", key != "test_targets"),
            ("run_format", !matches!(key, "features" | "test_targets")),
        ] {
            assert_eq!(message.contains(tool), takes_it, "{key}: {message}");
        }
        let mut upgrade_args = serde_json::Map::new();
        upgrade_args.insert("workspace".to_owned(), json!("w"));
        upgrade_args.insert("apply".to_owned(), json!(false));
        upgrade_args.insert(key.to_owned(), value);
        let error = client.err("run_upgrade", Value::Object(upgrade_args)).await;
        assert_eq!(error["class"], "invalid_argument", "{key}: {error}");
    }
    assert!(
        mock.requests("/api/jobs").is_empty(),
        "a refused option must not submit a job"
    );
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
async fn ps5_a_build_selection_reaches_the_job_and_no_report_takes_it() {
    let (mock, url) = spawn_mock().await;
    mock.push("/api/workspaces", 201, meta(WS, None, 1));
    mock.push("/api/jobs", 202, job("run-job", "test", "queued", None));
    mock.push(
        "/api/jobs/status",
        200,
        job(
            "run-job",
            "test",
            "succeeded",
            Some(json!({"status": "succeeded", "checks": []})),
        ),
    );
    let journal = temp_journal("build-selection");
    let mut client = Harness::spawn(&url, &journal, None);
    client.ok("workspace_open", json!({"alias": "w"})).await;
    for (tool, targets) in [
        ("run_test", true),
        ("run_lint", false),
        ("run_check", false),
        ("run_build", false),
    ] {
        let mut args = json!({
            "workspace": "w",
            "packages": ["alpha", "beta"],
            "features": ["alpha/tls"]
        });
        if targets {
            args["test_targets"] = json!(["smoke"]);
        }
        client.ok(tool, args).await;
    }
    let submits = mock.requests("/api/jobs");
    assert_eq!(submits.len(), 4);
    for (index, submit) in submits.iter().enumerate() {
        let options = &submit.body["input"]["options"];
        assert_eq!(options["packages"], json!(["alpha", "beta"]), "{options}");
        assert_eq!(options["features"], json!(["alpha/tls"]), "{options}");
        assert_eq!(options.get("test_targets").is_some(), index == 0);
    }
    let error = client
        .err(
            "run_report",
            json!({"workspace": "w", "report": "sbom", "packages": ["alpha"]}),
        )
        .await;
    assert_eq!(error["class"], "invalid_argument", "{error}");
    assert!(
        error["message"]
            .as_str()
            .is_some_and(|message| message.contains("packages")),
        "{error}"
    );
    assert_eq!(mock.requests("/api/jobs").len(), 4);
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: one end-to-end journey over decode/apply/stale/conflict.
async fn job_apply_files_is_atomic_and_pinned() {
    let (mock, url) = spawn_mock().await;
    mock.push("/api/workspaces", 201, meta(WS, None, 5));
    mock.push("/api/jobs", 202, job("job-fmt", "format", "queued", None));

    let lock_bytes = b"lockfile = 1\n";
    let toml_bytes = b"toml = true\n";
    let files = json!([
        changed_file("Cargo.lock", lock_bytes),
        changed_file("Cargo.toml", toml_bytes)
    ]);
    let result = |revision: i64, files: &Value| {
        json!({
            "status": "succeeded",
            "checks": [],
            "files": files,
            "workspaces": [{"id": WS, "revision": revision}]
        })
    };
    mock.push(
        "/api/jobs/status",
        200,
        job("job-fmt", "format", "succeeded", Some(result(5, &files))),
    );
    mock.push(
        "/api/jobs/status",
        200,
        job("job-fmt", "format", "succeeded", Some(result(4, &files))),
    );
    mock.push(
        "/api/jobs/status",
        200,
        job("job-fmt", "format", "succeeded", Some(result(5, &files))),
    );
    mock.push(
        "/api/jobs/status",
        200,
        job("job-fmt", "format", "succeeded", Some(result(5, &files))),
    );
    mock.push(
        "/api/jobs/status",
        200,
        job(
            "job-missing",
            "format",
            "succeeded",
            Some(result(5, &files)),
        ),
    );
    let corrupt = json!([{
        "path": "Cargo.lock",
        "encoding": "gzip+base64",
        "data": base64_encode(b"not gzip")
    }]);
    mock.push(
        "/api/jobs/status",
        200,
        job("job-fmt", "format", "succeeded", Some(result(5, &corrupt))),
    );
    mock.push(
        "/api/workspaces/apply",
        200,
        json!({"id": WS, "revision": 6, "results": []}),
    );
    let (conflict_status, conflict_body) = error_reply(409, "revision_conflict");
    mock.push("/api/workspaces/apply", conflict_status, conflict_body);

    let journal = temp_journal("apply-files");
    let mut client = Harness::spawn(&url, &journal, None);
    client.ok("workspace_open", json!({"alias": "w"})).await;
    client
        .ok(
            "job_submit",
            json!({"kind": "format", "input": {"source": {"kind": "workspace", "id": "w"}}}),
        )
        .await;

    let applied = client
        .ok("job_apply_files", json!({"job": "job-fmt"}))
        .await;
    assert_eq!(applied["id"], WS);
    assert_eq!(applied["revision"], 6);
    let apply_requests = mock.requests("/api/workspaces/apply");
    assert_eq!(apply_requests.len(), 1);
    let request = &apply_requests[0];
    assert_eq!(request.body["id"], WS);
    assert_eq!(request.body["expected_revision"], 5);
    let ops = request.body["ops"].as_array().expect("ops array");
    assert_eq!(ops.len(), 2);
    let first = coding::workspace::base64_decode(ops[0]["base64"].as_str().unwrap()).unwrap();
    let second = coding::workspace::base64_decode(ops[1]["base64"].as_str().unwrap()).unwrap();
    assert_eq!(first, lock_bytes);
    assert_eq!(second, toml_bytes);
    assert_eq!(ops[0]["op"], "write");
    assert_eq!(ops[0]["path"], "Cargo.lock");
    assert!(ops[0].get("encoding").is_none());
    let journal_text = std::fs::read_to_string(&journal).expect("journal");
    assert!(journal_text.contains("\"revision\":6"));

    let stale = client
        .err("job_apply_files", json!({"job": "job-fmt"}))
        .await;
    assert_eq!(stale["class"], "stale_snapshot");

    let mismatch_pin = client
        .err(
            "job_apply_files",
            json!({"job": "job-fmt", "expected_revision": 99}),
        )
        .await;
    assert_eq!(mismatch_pin["class"], "stale_snapshot");

    let moved = client
        .err("job_apply_files", json!({"job": "job-fmt"}))
        .await;
    assert_eq!(moved["class"], "conflict_revision");
    assert_eq!(
        mock.requests("/api/workspaces/apply").len(),
        2,
        "a conflict must not be retried"
    );

    let unknown = client
        .err("job_apply_files", json!({"job": "job-missing"}))
        .await;
    assert_eq!(unknown["class"], "stale_snapshot");

    let corrupt_error = client
        .err("job_apply_files", json!({"job": "job-fmt"}))
        .await;
    assert_eq!(corrupt_error["class"], "code_failed");
    assert_eq!(
        mock.requests("/api/workspaces/apply").len(),
        2,
        "a corrupt result must not reach the apply route"
    );
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
async fn job_apply_files_sends_a_stored_set_by_job_id() {
    let (mock, url) = spawn_mock().await;
    mock.push("/api/workspaces", 201, meta(WS, None, 5));
    mock.push("/api/jobs", 202, job("job-gen", "command", "queued", None));
    let ignored = json!({"count": 2, "paths": [{"path": "dist", "count": 2}]});
    mock.push(
        "/api/jobs/status",
        200,
        job(
            "job-gen",
            "command",
            "succeeded",
            Some(json!({
                "status": "succeeded",
                "files_artifact": {"count": 300, "total_bytes": 900, "sha256": "ab"},
                "deleted_files": ["old.txt"],
                "ignored_changes": ignored,
                "workspaces": [{"id": WS, "revision": 5}]
            })),
        ),
    );
    mock.push(
        "/api/workspaces/apply",
        200,
        json!({"id": WS, "revision": 6, "results": [{"op": "write", "path": "a"}]}),
    );
    let journal = temp_journal("apply-stored");
    let mut client = Harness::spawn(&url, &journal, None);
    client.ok("workspace_open", json!({"alias": "w"})).await;
    client
        .ok(
            "job_submit",
            json!({"kind": "command", "input": {
                "source": {"kind": "workspace", "id": "w"},
                "command": {"argv": ["bash", "gen.sh"], "mutates": true}
            }}),
        )
        .await;
    let applied = client
        .ok("job_apply_files", json!({"job": "job-gen"}))
        .await;
    assert_eq!(applied["revision"], 6, "{applied}");
    assert_eq!(applied["applied"], 300);
    assert_eq!(applied["deleted"], 1);
    assert_eq!(applied["ignored_changes"], ignored);
    let requests = mock.requests("/api/workspaces/apply");
    assert_eq!(requests.len(), 1, "one request, so one transaction");
    assert_eq!(
        requests[0].body,
        json!({"id": WS, "expected_revision": 5, "job": "job-gen"})
    );
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: deliver, create_repo and every stable error class.
async fn deliver_create_repo_and_error_classes() {
    let (mock, url) = spawn_mock().await;
    mock.push("/api/workspaces", 201, meta(WS, None, 2));
    mock.push(
        "/api/jobs",
        202,
        job("job-deliver", "github_op", "queued", None),
    );
    mock.push(
        "/api/jobs",
        202,
        job("job-repo", "repo_create", "queued", None),
    );
    mock.push(
        "/api/jobs/status",
        200,
        job(
            "job-deliver",
            "github_op",
            "succeeded",
            Some(json!({"status": "succeeded", "checks": []})),
        ),
    );
    mock.push(
        "/api/jobs/status",
        200,
        job(
            "job-repo",
            "repo_create",
            "succeeded",
            Some(json!({"status": "succeeded", "checks": []})),
        ),
    );

    let journal = temp_journal("deliver");
    let mut client = Harness::spawn(&url, &journal, None);
    client.ok("workspace_open", json!({"alias": "w"})).await;

    let delivered = client
        .ok(
            "deliver",
            json!({
                "workspace": "w",
                "repo": "acme/app",
                "title": "Fix",
                "body": "body",
                "base": "main",
                "draft": true,
                "include": ["src/**"],
                "root": "src",
                "prune": true,
                "mark_ready": true,
                "allow_moved_base": true,
                "expected_head": "0123456789abcdef0123456789abcdef01234567"
            }),
        )
        .await;
    assert_eq!(delivered["id"], "job-deliver");
    let submits = mock.requests("/api/jobs");
    assert_eq!(submits[0].body["kind"], "github_op");
    assert_eq!(
        submits[0].body["input"]["source"],
        json!({"kind": "workspace", "id": WS})
    );
    assert_eq!(submits[0].body["input"]["output"]["repo"], "acme/app");
    assert_eq!(submits[0].body["input"]["output"]["title"], "Fix");
    assert_eq!(submits[0].body["input"]["output"]["base"], "main");
    assert_eq!(submits[0].body["input"]["output"]["draft"], json!(true));
    assert_eq!(
        submits[0].body["input"]["output"]["mark_ready"],
        json!(true)
    );
    assert_eq!(
        submits[0].body["input"]["output"]["include"],
        json!(["src/**"])
    );
    assert_eq!(submits[0].body["input"]["output"]["root"], "src");
    assert_eq!(submits[0].body["input"]["output"]["prune"], true);
    assert_eq!(submits[0].body["input"]["output"]["allow_moved_base"], true);
    assert_eq!(
        submits[0].body["input"]["output"]["expected_head"],
        "0123456789abcdef0123456789abcdef01234567"
    );

    // A root that escapes the workspace is refused before any job is submitted.
    let job_count = mock.requests("/api/jobs").len();
    let bad_root = client
        .err(
            "deliver",
            json!({"workspace": "w", "repo": "acme/app", "title": "Fix", "root": "../escape"}),
        )
        .await;
    assert_eq!(bad_root["class"], "invalid_argument", "{bad_root}");
    assert_eq!(mock.requests("/api/jobs").len(), job_count);

    let created = client
        .ok(
            "create_repo",
            json!({"repo": "acme/new", "private": true, "description": "Demo"}),
        )
        .await;
    assert_eq!(created["id"], "job-repo");
    let submits = mock.requests("/api/jobs");
    assert_eq!(submits[1].body["kind"], "repo_create");
    assert_eq!(
        submits[1].body["input"]["repo_create"],
        json!({"repo": "acme/new", "private": true, "description": "Demo"})
    );
    assert!(submits[1].body["input"].get("source").is_none());

    let status_cases = [
        ("auth", 401, "unauthorized"),
        ("not_found", 404, "workspace_not_found"),
        ("invalid_argument", 400, "invalid_request"),
        ("conflict_revision", 409, "revision_conflict"),
        ("conflict_content", 409, "edit_conflict"),
        ("conflict_content", 409, "workspace_blob_missing"),
        ("limit", 413, "workspace_too_large"),
        ("unsupported", 400, "unsupported_job_kind"),
        ("infra_transient", 503, "unavailable"),
    ];
    for (expected, status, code) in status_cases {
        let (status, body) = error_reply(status, code);
        mock.push("/api/workspaces/status", status, body);
        let error = client
            .err("workspace_status", json!({"workspace": "w"}))
            .await;
        assert_eq!(error["class"], expected, "case {code}: {error}");
        a_retryable_check(expected, &error);
    }

    mock.push("/api/jobs", 202, job("job-fail", "test", "queued", None));
    mock.push(
        "/api/jobs/status",
        200,
        job(
            "job-fail",
            "test",
            "failed",
            Some(json!({
                "status": "failed",
                "checks": [{"name": "test", "status": "failed"}],
                "error": null
            })),
        ),
    );
    client
        .ok(
            "job_submit",
            json!({"kind": "test", "input": {"source": {"kind": "workspace", "id": "w"}}}),
        )
        .await;
    let code_failed = client
        .err("job_wait", json!({"job": "job-fail", "wait_seconds": 1}))
        .await;
    assert_eq!(code_failed["class"], "code_failed");

    mock.push(
        "/api/jobs/status",
        200,
        job(
            "job-unknown",
            "format",
            "succeeded",
            Some(json!({"status": "succeeded", "checks": [], "files": []})),
        ),
    );
    let stale = client
        .err("job_apply_files", json!({"job": "job-unknown"}))
        .await;
    assert_eq!(stale["class"], "stale_snapshot");

    let unknown_kind = client
        .err("job_submit", json!({"kind": "bogus", "input": {}}))
        .await;
    assert_eq!(unknown_kind["class"], "invalid_argument");
    let parity = client
        .err("job_submit", json!({"kind": "parity_perf", "input": {}}))
        .await;
    assert_eq!(parity["class"], "unsupported");
    let _ = std::fs::remove_file(&journal);
}

/// #104 MCPC.1–MCPC.4: command/github kinds submit, the new history/blob/jobs/gateway tools
/// dispatch to their routes, `read_only` is forwarded and `path_protected` is its own class.
#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: one journey over the new tools and error mapping.
async fn new_tools_and_complete_surface() {
    let (mock, url) = spawn_mock().await;
    let journal = temp_journal("complete");
    let mut client = Harness::spawn(&url, &journal, None);

    // MCPC.4: workspace_open forwards read_only.
    mock.push("/api/workspaces", 201, meta(WS, None, 1));
    client
        .ok("workspace_open", json!({"alias": "w", "read_only": true}))
        .await;
    assert_eq!(
        mock.requests("/api/workspaces").remove(0).body["read_only"],
        true
    );

    // MCPC.4: workspace_import forwards read_only.
    mock.push("/api/workspaces/import", 200, meta(WS, None, 2));
    client
        .ok(
            "workspace_import",
            json!({
                "from": {"kind": "upload", "id": "src-1"},
                "prefix": "sources/a",
                "read_only": true
            }),
        )
        .await;
    let import_request = mock.requests("/api/workspaces/import").remove(0);
    assert_eq!(import_request.body["read_only"], true);
    assert_eq!(import_request.body["prefix"], "sources/a");

    // MCPC.1: job_submit accepts command and github kinds.
    mock.push("/api/jobs", 202, job("job-cmd", "command", "queued", None));
    mock.push("/api/jobs", 202, job("job-gh", "github", "queued", None));
    let command = client
        .ok(
            "job_submit",
            json!({
                "kind": "command",
                "input": {
                    "source": {"kind": "upload", "id": "src-1"},
                    "command": {"argv": ["cargo", "metadata"]}
                }
            }),
        )
        .await;
    assert_eq!(command["id"], "job-cmd");
    let github = client
        .ok(
            "job_submit",
            json!({
                "kind": "github",
                "input": {"github": {"operation": "pr_state", "repo": "owner/repo", "number": 1}}
            }),
        )
        .await;
    assert_eq!(github["id"], "job-gh");
    let submits = mock.requests("/api/jobs");
    assert_eq!(submits[0].body["kind"], "command");
    assert_eq!(submits[1].body["kind"], "github");

    // MCPC.2: the new tools dispatch to their documented routes.
    mock.push(
        "/api/workspaces/revisions",
        200,
        json!({"revisions": [], "next": null}),
    );
    client
        .ok(
            "workspace_revisions",
            json!({"workspace": "w", "limit": 10, "after": 0}),
        )
        .await;
    let revisions = mock.requests("/api/workspaces/revisions").remove(0);
    assert_eq!(revisions.body["id"], WS);
    assert_eq!(revisions.body["limit"], 10);
    assert_eq!(revisions.body["after"], 0);

    mock.push(
        "/api/workspaces/checkpoint",
        200,
        json!({"id": WS, "revision": 2, "label": "cp", "cause": "checkpoint", "created_at": "2026-12-15T00:00:00Z"}),
    );
    client
        .ok(
            "workspace_checkpoint",
            json!({"workspace": "w", "label": "cp", "revision": 2}),
        )
        .await;
    let checkpoint = mock.requests("/api/workspaces/checkpoint").remove(0);
    assert_eq!(checkpoint.body["id"], WS);
    assert_eq!(checkpoint.body["label"], "cp");
    assert_eq!(checkpoint.body["revision"], 2);

    mock.push(
        "/api/workspaces/blob",
        200,
        json!({"path": "a.bin", "sha256": "x", "size": 1, "offset": 0, "length": 1,
               "encoding": "base64", "data": "AA==", "truncated": false}),
    );
    client
        .ok(
            "workspace_blob",
            json!({"workspace": "w", "path": "a.bin", "offset": 0, "length": 1}),
        )
        .await;
    let blob = mock.requests("/api/workspaces/blob").remove(0);
    assert_eq!(blob.body["id"], WS);
    assert_eq!(blob.body["path"], "a.bin");
    assert_eq!(blob.body["offset"], 0);
    assert_eq!(blob.body["length"], 1);

    mock.push("/api/jobs/list", 200, json!({"jobs": [], "next": null}));
    client
        .ok(
            "jobs_list",
            json!({"limit": 5, "kind": "check", "status": "failed", "after": "job-1", "workspace": WS}),
        )
        .await;
    let list = mock.requests("/api/jobs/list").remove(0);
    assert_eq!(list.body["limit"], 5);
    assert_eq!(list.body["kind"], "check");
    assert_eq!(list.body["status"], "failed");
    assert_eq!(list.body["after"], "job-1");
    assert_eq!(list.body["workspace_id"], WS);

    mock.push("/api/jobs/files", 200, json!({"files": [], "total": 0}));
    client
        .ok(
            "job_files_list",
            json!({"job": "job-cmd", "after": 0, "limit": 10}),
        )
        .await;
    let files = mock.requests("/api/jobs/files").remove(0);
    assert_eq!(files.body["id"], "job-cmd");
    assert_eq!(files.body["after"], 0);
    assert_eq!(files.body["limit"], 10);

    mock.push("/api/github", 200, json!({"number": 5}));
    client
        .ok(
            "github_call",
            json!({"op": "pulls_get", "repo": "owner/repo", "pull_number": 5}),
        )
        .await;
    let gateway = mock.requests("/api/github").remove(0);
    assert_eq!(
        gateway.body,
        json!({"op": "pulls_get", "repo": "owner/repo", "pull_number": 5})
    );

    // MCPC.3: path_protected carries its own class and server_code.
    let (status, body) = error_reply(409, "path_protected");
    mock.push("/api/workspaces/apply", status, body);
    let protected = client
        .err(
            "delete",
            json!({"workspace": "w", "path": "sources/a/x.py"}),
        )
        .await;
    assert_eq!(protected["class"], "path_protected", "{protected}");
    assert_eq!(protected["server_code"], "path_protected", "{protected}");

    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
async fn run_parity_submits_schema_and_behaviour_jobs() {
    let (mock, url) = spawn_mock().await;
    let journal = temp_journal("parity");
    let mut client = Harness::spawn(&url, &journal, None);
    for (id, kind) in [
        ("parity-schema-job", "parity_schema"),
        ("parity-behaviour-job", "parity_behaviour"),
    ] {
        mock.push("/api/jobs", 202, job(id, kind, "queued", None));
        mock.push(
            "/api/jobs/status",
            200,
            job(
                id,
                kind,
                "succeeded",
                Some(json!({"status": "succeeded", "checks": [], "parity_schema": {"computed": true, "equal": true}})),
            ),
        );
    }
    client
        .ok(
            "run_parity",
            json!({
                "kind": "parity_schema",
                "sources": [
                    {"name": "target", "profile": "rust", "source": {"kind": "git", "url": "https://github.com/o/t", "ref": "main"}},
                    {"name": "source-1", "profile": "python", "source": {"kind": "git", "url": "https://github.com/o/s", "ref": "main"}}
                ],
                "parity": {"target": "target"},
                "schema": {"ignore": {"source-1": ["alembic_version"]}}
            }),
        )
        .await;
    client
        .ok(
            "run_parity",
            json!({
                "kind": "parity_behaviour",
                "sources": [
                    {"name": "target", "profile": "rust", "source": {"kind": "git", "url": "https://github.com/o/t", "ref": "main"}},
                    {"name": "source-1", "profile": "python", "source": {"kind": "git", "url": "https://github.com/o/s", "ref": "main"}}
                ],
                "behaviour": {
                    "cases": [{"name": "help", "args": ["--help"], "expected_exit": 0}],
                    "sides": {
                        "target": {"kind": "cli", "start": ["cargo", "run"]},
                        "source-1": {"kind": "cli", "start": ["uv", "run", "python"]}
                    }
                }
            }),
        )
        .await;

    let submits = mock.requests("/api/jobs");
    assert_eq!(submits.len(), 2);
    assert_eq!(submits[0].body["kind"], "parity_schema");
    assert_eq!(
        submits[0].body["input"]["parity"]["schema"]["ignore"]["source-1"][0],
        "alembic_version"
    );
    assert_eq!(submits[1].body["kind"], "parity_behaviour");
    assert_eq!(submits[1].body["input"]["parity"]["target"], "target");
    assert_eq!(
        submits[1].body["input"]["parity"]["behaviour"]["cases"][0]["name"],
        "help"
    );
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
async fn tool_filter_grammar_scopes_stdio_surface_to_exact_actions() {
    let (_mock, url) = spawn_mock().await;
    let journal = temp_journal("filter-actions");
    let mut client = Harness::spawn_with_env(
        &url,
        &journal,
        None,
        None,
        &[("CODING_MCP_TOOLS", "fixed,git.commit,action:git.push")],
    );
    let init = client
        .request(
            "initialize",
            json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "1"}
            }),
        )
        .await;
    assert!(init["result"]["capabilities"]["tools"].is_object());
    client.notify("notifications/initialized", json!({})).await;
    let listed = client.request("tools/list", json!({})).await;
    let tools = listed["result"]["tools"].as_array().expect("tools array");
    let names: BTreeSet<String> = tools
        .iter()
        .filter_map(|tool| tool["name"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(tools.len(), 54);
    assert!(names.contains("workspace_open"), "{names:?}");
    assert!(names.contains("coding_action_git_commit"), "{names:?}");
    assert!(names.contains("coding_action_git_push"), "{names:?}");
    assert!(!names.contains("coding_action_git_status"), "{names:?}");
    assert!(
        !names.contains("coding_action_workspace_create"),
        "{names:?}"
    );
    assert!(!names.contains("coding_action_job_test"), "{names:?}");

    // A tool outside the filter is refused before any coding HTTP request.
    let refused = client
        .call("coding_action_git_status", json!({"workspace_id": WS}))
        .await;
    assert_eq!(refused["isError"], json!(true), "{refused}");
    assert_eq!(
        refused["structuredContent"]["error"]["class"],
        json!("unsupported"),
        "{refused}"
    );
    let _ = std::fs::remove_file(&journal);

    // An unknown action token refuses the adapter before initialize.
    let bad_journal = temp_journal("filter-bad");
    let mut bad = Harness::spawn_with_env(
        &url,
        &bad_journal,
        None,
        None,
        &[("CODING_MCP_TOOLS", "fixed,action:git.nope")],
    );
    let error = bad
        .raw(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}).to_string())
        .await;
    assert_eq!(error["error"]["code"], json!(-32_000), "{error}");
    let message = error["error"]["message"].as_str().expect("message");
    assert!(
        message.contains("adapter initialisation failed"),
        "{message}"
    );
    assert!(message.contains("unknown token"), "{message}");
    let _ = std::fs::remove_file(&bad_journal);
}

fn workspace_creating(id: &str, revision: i64, ingest_state: &str) -> Value {
    json!({
        "id": id,
        "name": "issue/328",
        "base_kind": "git",
        "base_repo": "owner/repo",
        "base_ref": "main",
        "base_commit": "abc123",
        "revision": revision,
        "files": 0,
        "bytes": 0,
        "state": "creating",
        "skipped": [],
        "ingest": {
            "kind": "create",
            "state": ingest_state,
            "files_done": 0,
            "bytes_done": 0,
            "skipped": []
        },
        "created_at": "2026-12-31T00:00:00Z",
        "updated_at": "2026-12-31T00:00:00Z"
    })
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: one journey over the workspace readiness wait cases.
async fn workspace_open_and_import_wait_for_ready_ingest() {
    let (mock, url) = spawn_mock().await;
    let journal = temp_journal("wait-ready");
    let mut client = Harness::spawn(&url, &journal, None);

    // Omitted wait_seconds keeps the immediate create response and never polls status.
    mock.push("/api/workspaces", 201, workspace_creating(WS, 1, "queued"));
    let immediate = client.ok("workspace_open", json!({"alias": "w"})).await;
    assert_eq!(immediate["state"], json!("creating"));
    assert_eq!(immediate["skipped"], json!([]));
    assert!(mock.requests("/api/workspaces/status").is_empty());

    // wait_seconds 0 is the same as omitted.
    mock.push("/api/workspaces", 201, workspace_creating(WS, 1, "queued"));
    let zero = client
        .ok("workspace_open", json!({"alias": "w0", "wait_seconds": 0}))
        .await;
    assert_eq!(zero["state"], json!("creating"));
    assert!(mock.requests("/api/workspaces/status").is_empty());

    // creating -> running -> ready: returns the final status with ingest progress and skipped.
    mock.push("/api/workspaces", 201, workspace_creating(WS, 1, "queued"));
    mock.push(
        "/api/workspaces/status",
        200,
        workspace_creating(WS, 1, "running"),
    );
    mock.push(
        "/api/workspaces/status",
        200,
        json!({
            "id": WS,
            "name": "issue/328",
            "base_kind": "git",
            "base_repo": "owner/repo",
            "base_ref": "main",
            "base_commit": "abc123",
            "revision": 2,
            "files": 12,
            "bytes": 345,
            "state": "ready",
            "ingest": {
                "kind": "create",
                "state": "done",
                "files_done": 12,
                "bytes_done": 345,
                "skipped": [{"path": "big.bin", "reason": "too_large", "size": 40_000_000}]
            },
            "created_at": "2026-12-31T00:00:00Z",
            "updated_at": "2026-12-31T00:00:02Z"
        }),
    );
    let waited = client
        .ok(
            "workspace_open",
            json!({
                "from": {"kind": "git", "repo": "owner/repo", "ref": "main"},
                "alias": "w2",
                "wait_seconds": 5
            }),
        )
        .await;
    assert_eq!(waited["state"], json!("ready"));
    assert_eq!(waited["revision"], json!(2));
    assert_eq!(waited["files"], json!(12));
    assert_eq!(waited["ingest"]["state"], json!("done"));
    assert_eq!(waited["ingest"]["files_done"], json!(12));
    assert_eq!(waited["skipped"][0]["path"], json!("big.bin"));
    assert!(waited.get("wait_timed_out").is_none(), "{waited}");
    let polls = mock.requests("/api/workspaces/status");
    assert_eq!(polls.len(), 2, "running then ready");

    // failed is returned as a normal result, not a transport error.
    mock.push("/api/workspaces", 201, workspace_creating(WS, 1, "queued"));
    mock.push(
        "/api/workspaces/status",
        200,
        json!({
            "id": WS,
            "name": "issue/328",
            "base_kind": "git",
            "revision": 1,
            "files": 0,
            "bytes": 0,
            "state": "failed",
            "error_code": "workspace_ingest_failed",
            "error_message": "the ingest failed",
            "ingest": {
                "kind": "create",
                "state": "failed",
                "files_done": 0,
                "bytes_done": 0,
                "skipped": [],
                "error_code": "workspace_ingest_failed",
                "error_message": "the ingest failed"
            },
            "created_at": "2026-12-31T00:00:00Z",
            "updated_at": "2026-12-31T00:00:01Z"
        }),
    );
    let failed = client
        .ok(
            "workspace_open",
            json!({
                "from": {"kind": "git", "repo": "owner/repo", "ref": "main"},
                "alias": "w3",
                "wait_seconds": 5
            }),
        )
        .await;
    assert_eq!(failed["state"], json!("failed"));
    assert_eq!(failed["error_code"], json!("workspace_ingest_failed"));
    assert!(failed.get("wait_timed_out").is_none(), "{failed}");

    // Deadline expiry returns the last observed status with wait_timed_out, not an error.
    mock.push("/api/workspaces", 201, workspace_creating(WS, 1, "queued"));
    mock.push(
        "/api/workspaces/status",
        200,
        workspace_creating(WS, 1, "running"),
    );
    let timed_out = client
        .ok(
            "workspace_open",
            json!({
                "from": {"kind": "git", "repo": "owner/repo", "ref": "main"},
                "alias": "w4",
                "wait_seconds": 1
            }),
        )
        .await;
    assert_eq!(timed_out["state"], json!("creating"));
    assert_eq!(timed_out["ingest"]["state"], json!("running"));
    assert_eq!(timed_out["revision"], json!(1));
    assert_eq!(timed_out["wait_timed_out"], json!(true));

    // A negative wait is an invalid argument, not a silent no-op.
    let invalid = client
        .err("workspace_open", json!({"alias": "w5", "wait_seconds": -1}))
        .await;
    assert_eq!(invalid["class"], json!("invalid_argument"));

    // workspace_import honours wait_seconds too, keeping its route fields.
    mock.push(
        "/api/workspaces/import",
        200,
        json!({
            "id": WS,
            "revision": 1,
            "imported": 0,
            "replaced": 0,
            "existing_skipped": 0,
            "skipped": [],
            "files": 0,
            "bytes": 0,
            "state": "creating"
        }),
    );
    mock.push(
        "/api/workspaces/status",
        200,
        json!({
            "id": WS,
            "base_kind": "empty",
            "revision": 2,
            "files": 4,
            "bytes": 40,
            "state": "ready",
            "ingest": {
                "kind": "import",
                "state": "done",
                "files_done": 4,
                "bytes_done": 40,
                "skipped": [{"path": "skip.bin", "reason": "too_large", "size": 10}]
            },
            "created_at": "2026-12-31T00:00:00Z",
            "updated_at": "2026-12-31T00:00:02Z"
        }),
    );
    let imported = client
        .ok(
            "workspace_import",
            json!({
                "workspace": WS,
                "from": {"kind": "git", "repo": "owner/repo", "ref": "sources/a"},
                "prefix": "sources/a",
                "expected_revision": 1,
                "wait_seconds": 5
            }),
        )
        .await;
    assert_eq!(imported["state"], json!("ready"));
    assert_eq!(imported["revision"], json!(2));
    assert_eq!(imported["files"], json!(4));
    assert_eq!(imported["imported"], json!(0));
    assert_eq!(imported["ingest"]["kind"], json!("import"));
    assert_eq!(imported["skipped"][0]["path"], json!("skip.bin"));
    assert!(imported.get("wait_timed_out").is_none(), "{imported}");
    let _ = std::fs::remove_file(&journal);
}

#[tokio::test]
async fn workspace_wait_returns_a_synchronous_import_unchanged() {
    let (mock, url) = spawn_mock().await;
    let journal = temp_journal("wait-sync-import");
    let mut client = Harness::spawn(&url, &journal, None);

    // The workspace was created from git and its ingest skipped big.bin; if the adapter polled
    // `/api/workspaces/status`, it would merge that stale `ingest.skipped` over the import.
    mock.push(
        "/api/workspaces/status",
        200,
        json!({
            "id": WS,
            "base_kind": "git",
            "revision": 2,
            "files": 3,
            "bytes": 30,
            "state": "ready",
            "ingest": {
                "kind": "create",
                "state": "done",
                "files_done": 3,
                "bytes_done": 30,
                "skipped": [{"path": "big.bin", "reason": "too_large", "size": 40_000_000}]
            },
            "created_at": "2026-12-31T00:00:00Z",
            "updated_at": "2026-12-31T00:00:01Z"
        }),
    );
    // A synchronous upload import answers without `state` and with its own `skipped: []`.
    mock.push(
        "/api/workspaces/import",
        200,
        json!({
            "id": WS,
            "revision": 3,
            "imported": 2,
            "replaced": 0,
            "existing_skipped": 0,
            "skipped": [],
            "files": 5,
            "bytes": 50
        }),
    );
    let response = client
        .ok(
            "workspace_import",
            json!({
                "workspace": WS,
                "from": {"kind": "upload", "id": "upload-1"},
                "expected_revision": 2,
                "wait_seconds": 5
            }),
        )
        .await;
    assert_eq!(response["state"], json!(null), "{response}");
    assert_eq!(response["revision"], json!(3));
    assert_eq!(response["imported"], json!(2));
    assert_eq!(response["skipped"], json!([]), "{response}");
    assert!(response.get("wait_timed_out").is_none(), "{response}");
    assert!(response.get("ingest").is_none(), "{response}");
    assert!(mock.requests("/api/workspaces/status").is_empty());
    let _ = std::fs::remove_file(&journal);
}

fn a_retryable_check(expected_class: &str, error: &Value) {
    let expected = expected_class == "infra_transient";
    assert_eq!(
        error["retryable"], expected,
        "{expected_class}: retryable flag"
    );
}

#[tokio::test]
async fn hook_fails_closed_and_allows_coding_mcp() {
    assert_eq!(
        hook_decision(r#"{"tool_name":"mcp__coding__write"}"#),
        "allow"
    );
    assert_eq!(
        hook_decision(r#"{"tool_name":"mcp__coding__workspace_open"}"#),
        "allow"
    );
    for denied in [
        r#"{"tool_name":"Bash"}"#,
        r#"{"tool_name":"Read"}"#,
        r#"{"tool_name":"Edit"}"#,
        r#"{"tool_name":"Write"}"#,
        r#"{"tool_name":"mcp__other__x"}"#,
        r#"{"tool_name":"mcp__coding__"}"#,
        "{}",
        "not json",
    ] {
        assert_eq!(hook_decision(denied), "deny", "input: {denied}");
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // reason: concurrent processes share one journal and mock server.
async fn journal_is_append_only_locked_and_sanitized() {
    const TOKEN: &str = "TOKENSECRET-XYZ";
    const CONTENT: &str = "REPO-CONTENT-MARKER";
    let (mock, url) = spawn_mock().await;
    mock.push("/api/workspaces", 201, meta(WS, None, 1));
    mock.push(
        "/api/workspaces/apply",
        200,
        json!({"id": WS, "revision": 2, "results": []}),
    );
    mock.push("/api/workspaces/status", 200, meta(WS, None, 3));
    let journal = temp_journal("concurrent");

    let mut tasks = Vec::new();
    for index in 0..4 {
        let url = url.clone();
        let journal = journal.clone();
        tasks.push(tokio::spawn(async move {
            let mut client = Harness::spawn(&url, &journal, Some(TOKEN));
            let alias = format!("a{index}");
            client
                .ok(
                    "workspace_open",
                    json!({"from": {"kind": "empty"}, "alias": alias}),
                )
                .await;
            if index == 0 {
                client
                    .ok(
                        "write",
                        json!({"workspace": "a0", "path": "a.txt", "text": CONTENT}),
                    )
                    .await;
            }
        }));
    }
    for task in tasks {
        task.await.expect("concurrent task");
    }

    let text = std::fs::read_to_string(&journal).expect("journal");
    assert!(!text.contains(TOKEN), "journal stored the token");
    assert!(!text.contains(CONTENT), "journal stored repository content");
    let lines: Vec<&str> = text.lines().filter(|line| !line.is_empty()).collect();
    assert_eq!(lines.len(), 18, "records: {text}");
    for line in &lines {
        let value: Value = serde_json::from_str(line).expect("each line is valid JSON");
        assert!(value.get("type").and_then(Value::as_str).is_some());
    }
    let request = mock
        .all_requests()
        .into_iter()
        .find(|request| request.path == "/api/workspaces")
        .expect("open request");
    assert_eq!(
        request.headers.get("authorization").map(String::as_str),
        Some("Bearer TOKENSECRET-XYZ")
    );

    let mut client = Harness::spawn(&url, &journal, Some(TOKEN));
    client.ok("workspace_use", json!({"workspace": "a0"})).await;
    let grown = std::fs::read_to_string(&journal).expect("journal grown");
    assert!(grown.starts_with(&text), "journal is append-only");
    assert!(grown.len() > text.len());
    let _ = std::fs::remove_file(&journal);
}
