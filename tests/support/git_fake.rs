//! Independent git object/pack helpers for the U18 fake GitHub stubs.
//!
//! The fake server computes canonical git object SHAs (tree, commit, blob) and a valid packfile
//! so the tests prove the service's object construction and pack parsing against an independent
//! implementation of the git object format.

#![allow(
    dead_code,
    clippy::similar_names,
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::items_after_statements
)] // reason: shared test helpers; not every helper is used in each binary.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write as _;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::State as AxumState;
use axum::http::{Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use http_body_util::BodyExt;
use serde_json::{Value, json};

use flate2::Compression;
use flate2::write::ZlibEncoder;
use sha1::{Digest, Sha1};

/// Canonical git object SHA-1 for `kind` and raw payload.
#[must_use]
pub fn object_sha(kind: &str, data: &[u8]) -> String {
    let header = format!("{kind} {}\0", data.len());
    let mut raw = Vec::with_capacity(header.len() + data.len());
    raw.extend_from_slice(header.as_bytes());
    raw.extend_from_slice(data);
    hex(&Sha1::digest(&raw))
}

/// Canonical blob SHA-1 for file content.
#[must_use]
pub fn blob_sha(data: &[u8]) -> String {
    object_sha("blob", data)
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn decode_hex(sha: &str) -> [u8; 20] {
    let bytes = sha.as_bytes();
    assert_eq!(bytes.len(), 40, "git sha {sha:?} is not 40 hex chars");
    let mut out = [0u8; 20];
    for (index, slot) in out.iter_mut().enumerate() {
        let text = std::str::from_utf8(&bytes[index * 2..index * 2 + 2]).expect("ascii hex");
        *slot = u8::from_str_radix(text, 16).expect("hex byte");
    }
    out
}

/// Normalize a commit message to exactly one trailing newline (the canonical git form).
#[must_use]
pub fn normalize_message(message: &str) -> String {
    if message.ends_with('\n') {
        message.to_owned()
    } else {
        format!("{message}\n")
    }
}

/// Parse an ISO-8601 UTC timestamp `YYYY-MM-DDTHH:MM:SSZ` into Unix seconds.
#[must_use]
pub fn iso_to_epoch(iso: &str) -> i64 {
    // Tests always format with `format_utc_timestamp`; parse the fixed layout.
    let year: i64 = iso[0..4].parse().expect("year");
    let month: i64 = iso[5..7].parse().expect("month");
    let day: i64 = iso[8..10].parse().expect("day");
    let hour: i64 = iso[11..13].parse().expect("hour");
    let minute: i64 = iso[14..16].parse().expect("minute");
    let second: i64 = iso[17..19].parse().expect("second");
    let days = days_from_civil(year, month, day);
    days * 86_400 + hour * 3_600 + minute * 60 + second
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = (if year >= 0 { year } else { year - 399 }) / 400;
    let yoe = year - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// One stored tree entry: `(mode, type, object sha)`.
pub type TreeEntry = (String, String, String);

/// A stored tree's relative `path -> (mode, type, sha)` leaf entries.
pub type TreeEntries = BTreeMap<String, TreeEntry>;

/// One canonical git tree object: its SHA, raw body and relative leaf entries.
struct BuiltTree {
    sha: String,
    body: Vec<u8>,
    entries: TreeEntries,
}

/// Build the canonical tree objects for nested entries and return the root SHA plus every
/// object (`root` first) with its relative flat leaf entries.
fn build_tree_graph(entries: &[(String, String, String)]) -> (String, Vec<BuiltTree>) {
    #[derive(Default)]
    struct Node {
        files: BTreeMap<String, (String, String)>,
        dirs: BTreeMap<String, Node>,
    }
    let mut root = Node::default();
    for (path, mode, sha) in entries {
        let parts: Vec<&str> = path.split('/').collect();
        let mut node = &mut root;
        for part in &parts[..parts.len() - 1] {
            node = node.dirs.entry((*part).to_owned()).or_default();
        }
        node.files.insert(
            (*parts[parts.len() - 1]).to_owned(),
            (mode.clone(), sha.clone()),
        );
    }
    fn emit(node: &Node, objects: &mut Vec<BuiltTree>) -> (String, TreeEntries) {
        let mut listing: Vec<(Vec<u8>, String, String, String)> = Vec::new();
        let mut relative: TreeEntries = BTreeMap::new();
        for (name, (mode, sha)) in &node.files {
            relative.insert(name.clone(), (mode.clone(), "blob".to_owned(), sha.clone()));
            listing.push((
                name.as_bytes().to_vec(),
                mode.clone(),
                name.clone(),
                sha.clone(),
            ));
        }
        for (name, child) in &node.dirs {
            let (sha, child_entries) = emit(child, objects);
            for (path, entry) in child_entries {
                relative.insert(format!("{name}/{path}"), entry);
            }
            let mut key = name.as_bytes().to_vec();
            key.push(b'/');
            listing.push((key, "40000".to_owned(), name.clone(), sha));
        }
        listing.sort_by(|left, right| left.0.cmp(&right.0));
        let mut body: Vec<u8> = Vec::new();
        for (_, mode, name, sha) in listing {
            body.extend_from_slice(mode.as_bytes());
            body.push(b' ');
            body.extend_from_slice(name.as_bytes());
            body.push(0);
            body.extend_from_slice(&decode_hex(&sha));
        }
        let sha = object_sha("tree", &body);
        objects.push(BuiltTree {
            sha: sha.clone(),
            body,
            entries: relative.clone(),
        });
        (sha, relative)
    }
    let mut objects = Vec::new();
    let (sha, _) = emit(&root, &mut objects);
    (sha, objects)
}

/// Build the canonical tree object bytes for nested entries and return `(sha, raw)`
/// for the root tree plus every subtree.
fn build_tree_objects(entries: &[(String, String, String)]) -> (String, Vec<(String, Vec<u8>)>) {
    let (sha, trees) = build_tree_graph(entries);
    (
        sha,
        trees
            .into_iter()
            .map(|tree| (tree.sha, tree.body))
            .collect(),
    )
}

/// Canonical git tree SHA-1 for a full list of `(path, mode, blob_sha)` entries.
#[must_use]
pub fn tree_sha(entries: &[(String, String, String)]) -> String {
    build_tree_objects(entries).0
}

/// Canonical git commit SHA-1 from the GitHub create-commit fields.
#[must_use]
pub fn commit_sha(
    message: &str,
    tree: &str,
    parents: &[String],
    author_name: &str,
    author_email: &str,
    author_date: &str,
    committer_name: &str,
    committer_email: &str,
    committer_date: &str,
) -> String {
    let mut body = format!("tree {tree}\n");
    for parent in parents {
        let _ = writeln!(body, "parent {parent}");
    }
    let _ = writeln!(
        body,
        "author {author_name} <{author_email}> {} +0000",
        iso_to_epoch(author_date)
    );
    let _ = writeln!(
        body,
        "committer {committer_name} <{committer_email}> {} +0000\n",
        iso_to_epoch(committer_date)
    );
    body.push_str(&normalize_message(message));
    object_sha("commit", body.as_bytes())
}

/// Canonical git commit SHA-1 with explicit epoch seconds (for fixture histories).
#[must_use]
pub fn commit_sha_at(
    message: &str,
    tree: &str,
    parents: &[String],
    author: &str,
    email: &str,
    epoch: i64,
) -> (String, Vec<u8>) {
    let mut body = format!("tree {tree}\n");
    for parent in parents {
        let _ = writeln!(body, "parent {parent}");
    }
    let _ = writeln!(body, "author {author} <{email}> {epoch} +0000");
    let _ = writeln!(body, "committer {author} <{email}> {epoch} +0000\n");
    body.push_str(&normalize_message(message));
    let sha = object_sha("commit", body.as_bytes());
    (sha, body.into_bytes())
}

fn encode_pkt(text: &[u8]) -> Vec<u8> {
    let mut out = format!("{:04x}", text.len() + 4).into_bytes();
    out.extend_from_slice(text);
    out
}

fn pack_entry(kind_code: u8, data: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut size = data.len();
    let mut first = ((kind_code & 7) << 4) | u8::try_from(size & 0x0f).unwrap_or(0);
    size >>= 4;
    while size > 0 {
        out.push(first | 0x80);
        first = u8::try_from(size & 0x7f).unwrap_or(0);
        size >>= 7;
    }
    out.push(first);
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::new(6));
    encoder.write_all(data).expect("zlib write");
    out.extend_from_slice(&encoder.finish().expect("zlib finish"));
    out
}

/// Encode objects as a valid git packfile version 2 (no deltas) with its trailing checksum.
#[must_use]
pub fn packfile(objects: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(b"PACK");
    out.extend_from_slice(&2u32.to_be_bytes());
    out.extend_from_slice(
        &u32::try_from(objects.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    for (code, data) in objects {
        out.extend_from_slice(&pack_entry(*code, data));
    }
    let digest = Sha1::digest(&out);
    out.extend_from_slice(&digest[..]);
    out
}

/// Frame a packfile as a git-upload-pack v2 fetch response (packfile section, sideband 1).
#[must_use]
pub fn upload_pack_response(pack: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(&encode_pkt(b"packfile\n"));
    for chunk in pack.chunks(60_000) {
        let mut payload = Vec::with_capacity(chunk.len() + 1);
        payload.push(1);
        payload.extend_from_slice(chunk);
        out.extend_from_slice(&encode_pkt(&payload));
    }
    out.extend_from_slice(b"0000");
    out
}

/// Build a small fixture history: `(commit_shas)` parents-first with matching trees/blobs.
pub struct FixtureRepo {
    pub files_by_commit: Vec<Vec<(String, String)>>,
    pub commits: Vec<String>,
    pub objects: Vec<(u8, Vec<u8>)>,
    seen_blobs: BTreeMap<String, Vec<u8>>,
}

impl FixtureRepo {
    /// Create a fixture with `count` linear commits, each changing one file.
    #[must_use]
    pub fn linear(count: usize) -> Self {
        let mut repo = Self {
            files_by_commit: Vec::new(),
            commits: Vec::new(),
            objects: Vec::new(),
            seen_blobs: BTreeMap::new(),
        };
        let mut files: Vec<(String, String)> =
            vec![("README.md".to_owned(), "# base\n".to_owned())];
        for index in 0..count {
            files.push(("src/main.py".to_owned(), format!("print({index})\n")));
            let entries: Vec<(String, String, String)> = files
                .iter()
                .map(|(path, text)| {
                    (
                        path.clone(),
                        "100644".to_owned(),
                        repo.blob(text.as_bytes()),
                    )
                })
                .collect();
            let (tree, tree_objects) = build_tree_objects(&entries);
            for (sha, body) in tree_objects {
                if !repo
                    .objects
                    .iter()
                    .any(|(_, existing)| object_sha("tree", existing) == sha)
                {
                    repo.objects.push((2, body));
                }
            }
            let parents: Vec<String> = repo.commits.last().cloned().into_iter().collect();
            let message = format!("fixture commit {index}");
            let (sha, body) = commit_sha_at(
                &message,
                &tree,
                &parents,
                "Fixture Author",
                "fixture@example.com",
                1_700_000_000 + i64::try_from(index).unwrap_or(0) * 60,
            );
            repo.commits.push(sha);
            repo.objects.push((1, body));
            repo.files_by_commit.push(files.clone());
        }
        repo
    }

    fn blob(&mut self, data: &[u8]) -> String {
        let sha = blob_sha(data);
        if !self.seen_blobs.contains_key(&sha) {
            self.seen_blobs.insert(sha.clone(), data.to_vec());
            self.objects.push((3, data.to_vec()));
        }
        sha
    }

    /// The packfile holding every fixture object.
    #[must_use]
    pub fn pack(&self) -> Vec<u8> {
        packfile(&self.objects)
    }

    /// The head (base) commit SHA of the linear fixture.
    #[must_use]
    pub fn head(&self) -> String {
        self.commits.last().cloned().unwrap_or_default()
    }

    /// The files of the head commit.
    #[must_use]
    pub fn head_files(&self) -> Vec<(String, String)> {
        self.files_by_commit.last().cloned().unwrap_or_default()
    }
}

#[derive(Clone, Default)]
struct RemoteObjects {
    trees: BTreeMap<String, TreeEntries>,
    commits: BTreeMap<String, String>,
    parents: BTreeMap<String, Vec<String>>,
    messages: BTreeMap<String, String>,
    blobs: BTreeMap<String, Vec<u8>>,
    /// Behave like GitHub: refuse unknown blobs, a ref that exists and a non-fast-forward update.
    /// Set by [`PushRemote::seed_commit`]; the other fixtures only record what they are sent.
    strict: bool,
}

impl RemoteObjects {
    /// Every known commit reachable from `start`, `start` included, newest first.
    fn reachable(&self, start: &str) -> Vec<String> {
        let mut seen: Vec<String> = Vec::new();
        let mut queue = std::collections::VecDeque::from([start.to_owned()]);
        while let Some(sha) = queue.pop_front() {
            if seen.contains(&sha) {
                continue;
            }
            queue.extend(self.parents.get(&sha).into_iter().flatten().cloned());
            seen.push(sha);
        }
        seen
    }
}

fn refusal(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({"message": message}))).into_response()
}

/// The gzipped tarball GitHub serves for a commit: one root directory, then the files.
fn tarball(root: &str, files: &[(String, Vec<u8>)]) -> Vec<u8> {
    let encoder = flate2::write::GzEncoder::new(Vec::new(), Compression::default());
    let mut builder = tar::Builder::new(encoder);
    for (path, data) in files {
        let mut header = tar::Header::new_gnu();
        header.set_size(u64::try_from(data.len()).expect("size"));
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, format!("{root}/{path}"), data.as_slice())
            .expect("append tar entry");
    }
    let encoder = builder.into_inner().expect("finish tar");
    encoder.finish().expect("finish gzip")
}

#[derive(Clone)]
struct PushRemoteState {
    repo: String,
    requests: Arc<Mutex<Vec<String>>>,
    bodies: Arc<Mutex<Vec<Value>>>,
    refs: Arc<Mutex<BTreeMap<String, String>>>,
    patch_status: Arc<Mutex<Option<u16>>>,
    objects: Arc<Mutex<RemoteObjects>>,
    /// Whether the one pull request was opened.
    pull_open: Arc<Mutex<bool>>,
    race: Race,
}

/// A commit someone else pushes to a branch just before the next ref update.
type Race = Arc<Mutex<Option<(String, String)>>>;

/// A fake GitHub push/fetch API whose blob, tree and commit SHAs are canonical git objects.
#[derive(Clone)]
pub struct PushRemote {
    /// `METHOD /path` for every request received.
    pub requests: Arc<Mutex<Vec<String>>>,
    /// Every JSON request body received.
    pub bodies: Arc<Mutex<Vec<Value>>>,
    /// Remote branch name to head SHA.
    pub refs: Arc<Mutex<BTreeMap<String, String>>>,
    /// When set, PATCH ref updates answer this HTTP status (e.g. 422 ref race).
    pub patch_status: Arc<Mutex<Option<u16>>>,
    objects: Arc<Mutex<RemoteObjects>>,
    race: Race,
}

impl PushRemote {
    /// Spawn a fake GitHub API for `repo` with the given initial remote branch heads whose base
    /// trees carry a single `old.txt` fixture file.
    pub async fn spawn(repo: &str, refs: BTreeMap<String, String>) -> (Self, String) {
        Self::spawn_with_base(repo, refs, &[("old.txt", "old\n")]).await
    }

    /// Spawn a fake GitHub API for `repo` with the given initial remote branch heads, seeding
    /// every head commit's tree with `base_files` (canonical blob and tree SHAs).
    pub async fn spawn_with_base(
        repo: &str,
        refs: BTreeMap<String, String>,
        base_files: &[(&str, &str)],
    ) -> (Self, String) {
        let entries: Vec<(String, String, String)> = base_files
            .iter()
            .map(|(path, text)| {
                (
                    (*path).to_owned(),
                    "100644".to_owned(),
                    blob_sha(text.as_bytes()),
                )
            })
            .collect();
        let (root_tree, graph) = build_tree_graph(&entries);
        let mut objects = RemoteObjects::default();
        for tree in graph {
            objects.trees.insert(tree.sha, tree.entries);
        }
        for sha in refs.values() {
            objects.commits.insert(sha.clone(), root_tree.clone());
        }
        let requests = Arc::new(Mutex::new(Vec::new()));
        let bodies = Arc::new(Mutex::new(Vec::new()));
        let refs = Arc::new(Mutex::new(refs));
        let patch_status = Arc::new(Mutex::new(None));
        let objects = Arc::new(Mutex::new(objects));
        let race = Race::default();
        let state = PushRemoteState {
            repo: repo.to_owned(),
            requests: Arc::clone(&requests),
            bodies: Arc::clone(&bodies),
            refs: Arc::clone(&refs),
            patch_status: Arc::clone(&patch_status),
            objects: Arc::clone(&objects),
            pull_open: Arc::new(Mutex::new(false)),
            race: Arc::clone(&race),
        };
        let router = Router::new().fallback(push_remote_api).with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind push remote");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        (
            Self {
                requests,
                bodies,
                refs,
                patch_status,
                objects,
                race,
            },
            format!("http://{address}"),
        )
    }

    /// Add a commit to the repository's history and return its canonical SHA. From here on the
    /// fake enforces what GitHub enforces.
    pub fn seed_commit(&self, message: &str, files: &[(&str, &str)], parents: &[&str]) -> String {
        let entries: Vec<(String, String, String)> = files
            .iter()
            .map(|(path, text)| {
                (
                    (*path).to_owned(),
                    "100644".to_owned(),
                    blob_sha(text.as_bytes()),
                )
            })
            .collect();
        let (root, graph) = build_tree_graph(&entries);
        let parents: Vec<String> = parents.iter().map(|sha| (*sha).to_owned()).collect();
        let (sha, _) = commit_sha_at(
            message,
            &root,
            &parents,
            "Upstream Author",
            "upstream@example.com",
            1_700_000_000,
        );
        let mut objects = self.objects.lock().expect("objects");
        objects.strict = true;
        for (_, text) in files {
            objects
                .blobs
                .insert(blob_sha(text.as_bytes()), text.as_bytes().to_vec());
        }
        for tree in graph {
            objects.trees.insert(tree.sha, tree.entries);
        }
        objects.commits.insert(sha.clone(), root);
        objects.parents.insert(sha.clone(), parents);
        objects.messages.insert(sha.clone(), message.to_owned());
        sha
    }

    /// Point a remote branch at a commit.
    pub fn set_ref(&self, branch: &str, sha: &str) {
        self.refs
            .lock()
            .expect("refs")
            .insert(branch.to_owned(), sha.to_owned());
    }

    /// Let someone else move `branch` to `sha` just before the next ref update arrives.
    pub fn race(&self, branch: &str, sha: &str) {
        *self.race.lock().expect("race") = Some((branch.to_owned(), sha.to_owned()));
    }

    /// The commit a remote branch points at.
    #[must_use]
    pub fn head(&self, branch: &str) -> Option<String> {
        self.refs.lock().expect("refs").get(branch).cloned()
    }

    /// The history of a commit, itself included.
    #[must_use]
    pub fn history(&self, sha: &str) -> Vec<String> {
        self.objects.lock().expect("objects").reachable(sha)
    }

    /// Whether any request asked GitHub to force a ref.
    #[must_use]
    pub fn forced(&self) -> bool {
        self.bodies
            .lock()
            .expect("bodies")
            .iter()
            .any(|body| body["force"] == true)
    }

    /// Snapshot of a stored tree's relative `path -> (mode, type, sha)` entries.
    #[must_use]
    pub fn tree(&self, tree_sha: &str) -> Option<TreeEntries> {
        self.objects
            .lock()
            .expect("objects")
            .trees
            .get(tree_sha)
            .cloned()
    }

    /// Tree SHA the fake recorded for `commit_sha`, if that commit was seeded or created.
    #[must_use]
    pub fn commit_tree(&self, commit_sha: &str) -> Option<String> {
        self.objects
            .lock()
            .expect("objects")
            .commits
            .get(commit_sha)
            .cloned()
    }
}

async fn push_remote_api(
    AxumState(state): AxumState<PushRemoteState>,
    request: Request<Body>,
) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let body_value = match request.into_body().collect().await {
        Ok(collected) => serde_json::from_slice::<Value>(&collected.to_bytes()).ok(),
        Err(_) => None,
    };
    state
        .requests
        .lock()
        .expect("requests")
        .push(format!("{method} {path}"));
    if let Some(body) = &body_value {
        state.bodies.lock().expect("bodies").push(body.clone());
    }
    if path.starts_with("/app/installations/") {
        return Json(json!({"token": "ghs_push_remote"})).into_response();
    }
    let repo_prefix = format!("/repos/{}", state.repo);
    if method == Method::GET && path == repo_prefix {
        return Json(json!({"private": false, "default_branch": "main"})).into_response();
    }
    if method == Method::GET
        && let Some(reference) = path.strip_prefix(&format!("{repo_prefix}/commits/"))
    {
        let sha = state.refs.lock().expect("refs").get(reference).cloned();
        let sha = sha.unwrap_or_else(|| reference.to_owned());
        let objects = state.objects.lock().expect("objects");
        let Some(tree) = objects.commits.get(&sha) else {
            return refusal(StatusCode::NOT_FOUND, "No commit found for SHA");
        };
        let parents: Vec<Value> = objects
            .parents
            .get(&sha)
            .into_iter()
            .flatten()
            .map(|parent| json!({"sha": parent}))
            .collect();
        let person = json!({
            "name": "Upstream Author",
            "email": "upstream@example.com",
            "date": "2023-11-14T22:13:20Z",
        });
        return Json(json!({
            "sha": sha,
            "parents": parents,
            "commit": {
                "message": objects.messages.get(&sha),
                "author": person,
                "committer": person,
                "tree": {"sha": tree},
            },
        }))
        .into_response();
    }
    if method == Method::GET
        && let Some(sha) = path.strip_prefix(&format!("{repo_prefix}/tarball/"))
    {
        let objects = state.objects.lock().expect("objects");
        let Some(entries) = objects
            .commits
            .get(sha)
            .and_then(|tree| objects.trees.get(tree))
        else {
            return refusal(StatusCode::NOT_FOUND, "Not Found");
        };
        let files: Vec<(String, Vec<u8>)> = entries
            .iter()
            .map(|(path, (_, _, blob))| {
                let data = objects.blobs.get(blob).cloned().expect("seeded blob");
                (path.clone(), data)
            })
            .collect();
        return (
            StatusCode::OK,
            [("content-type", "application/gzip")],
            tarball(&format!("repo-{sha}"), &files),
        )
            .into_response();
    }
    if method == Method::GET
        && let Some((left, right)) = path
            .strip_prefix(&format!("{repo_prefix}/compare/"))
            .and_then(|range| range.split_once("..."))
    {
        let objects = state.objects.lock().expect("objects");
        if !objects.commits.contains_key(left) || !objects.commits.contains_key(right) {
            return refusal(StatusCode::NOT_FOUND, "Not Found");
        }
        let below_right = objects.reachable(right);
        let base = objects
            .reachable(left)
            .into_iter()
            .find(|sha| below_right.contains(sha));
        return match base {
            Some(sha) => Json(json!({"merge_base_commit": {"sha": sha}})).into_response(),
            None => refusal(StatusCode::NOT_FOUND, "No common ancestor"),
        };
    }
    if method == Method::GET
        && let Some(branch) = path.strip_prefix(&format!("{repo_prefix}/git/ref/heads/"))
    {
        let refs = state.refs.lock().expect("refs");
        return match refs.get(branch) {
            Some(sha) => Json(json!({"object": {"sha": sha}})).into_response(),
            None => (StatusCode::NOT_FOUND, Json(json!({"message": "Not Found"}))).into_response(),
        };
    }
    if method == Method::GET
        && let Some(rest) = path.strip_prefix(&format!("{repo_prefix}/git/commits/"))
    {
        let sha = rest.split('?').next().unwrap_or(rest);
        let objects = state.objects.lock().expect("objects");
        return match objects.commits.get(sha) {
            Some(tree) => {
                let parents: Vec<Value> = objects
                    .parents
                    .get(sha)
                    .into_iter()
                    .flatten()
                    .map(|parent| json!({"sha": parent}))
                    .collect();
                Json(json!({"sha": sha, "tree": {"sha": tree}, "parents": parents})).into_response()
            }
            None => (StatusCode::NOT_FOUND, Json(json!({"message": "Not Found"}))).into_response(),
        };
    }
    if method == Method::GET
        && let Some(rest) = path.strip_prefix(&format!("{repo_prefix}/git/trees/"))
    {
        let tree_sha = rest.split('?').next().unwrap_or(rest);
        let objects = state.objects.lock().expect("objects");
        return match objects.trees.get(tree_sha) {
            Some(entries) => {
                let tree: Vec<Value> = entries
                    .iter()
                    .map(|(entry_path, (mode, kind, sha))| {
                        json!({
                            "path": entry_path,
                            "mode": mode,
                            "type": kind,
                            "sha": sha,
                        })
                    })
                    .collect();
                Json(json!({"sha": tree_sha, "truncated": false, "tree": tree})).into_response()
            }
            None => (StatusCode::NOT_FOUND, Json(json!({"message": "Not Found"}))).into_response(),
        };
    }
    if path == format!("{repo_prefix}/pulls") {
        let pull = json!({"number": 7, "html_url": "https://example.test/pull/7", "draft": false});
        if method == Method::POST {
            *state.pull_open.lock().expect("pull") = true;
            return (StatusCode::CREATED, Json(pull)).into_response();
        }
        let open = *state.pull_open.lock().expect("pull");
        return Json(if open { json!([pull]) } else { json!([]) }).into_response();
    }
    if method == Method::PATCH && path == format!("{repo_prefix}/pulls/7") {
        return Json(json!({"number": 7})).into_response();
    }
    if method == Method::POST && path == format!("{repo_prefix}/git/blobs") {
        let content = body_value
            .as_ref()
            .and_then(|body| body["content"].as_str())
            .unwrap_or_default();
        let cleaned: String = content.chars().filter(|ch| !ch.is_whitespace()).collect();
        let data = coding::workspace::base64_decode(&cleaned).unwrap_or_default();
        let sha = blob_sha(&data);
        state
            .objects
            .lock()
            .expect("objects")
            .blobs
            .insert(sha.clone(), data);
        return Json(json!({"sha": sha})).into_response();
    }
    if method == Method::POST && path == format!("{repo_prefix}/git/trees") {
        let body = body_value.as_ref();
        let items: Vec<Value> = body
            .and_then(|body| body["tree"].as_array())
            .cloned()
            .unwrap_or_default();
        let base_tree = body.and_then(|body| body["base_tree"].as_str());
        let mut objects = state.objects.lock().expect("objects");
        let mut merged: TreeEntries = match base_tree {
            Some(base) => match objects.trees.get(base) {
                Some(entries) => entries.clone(),
                None => {
                    return (
                        StatusCode::UNPROCESSABLE_ENTITY,
                        Json(json!({"message": format!("unknown base_tree {base}")})),
                    )
                        .into_response();
                }
            },
            None => TreeEntries::new(),
        };
        for item in &items {
            let Some(entry_path) = item["path"].as_str() else {
                return (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(json!({"message": "tree entry is missing path"})),
                )
                    .into_response();
            };
            if item["sha"].is_null() {
                // GitHub deletion entry: the path (or directory prefix) leaves the tree.
                merged.remove(entry_path);
                let prefix = format!("{entry_path}/");
                merged.retain(|existing, _| !existing.starts_with(prefix.as_str()));
                continue;
            }
            let Some(entry_sha) = item["sha"].as_str() else {
                return (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(json!({"message": format!("tree entry {entry_path} has no sha")})),
                )
                    .into_response();
            };
            let mode = item["mode"].as_str().unwrap_or("100644").to_owned();
            let kind = item["type"].as_str().unwrap_or("blob").to_owned();
            if kind == "tree" {
                // A posted tree entry replaces the directory with a stored subtree's leaves.
                let prefix = format!("{entry_path}/");
                merged.retain(|existing, _| {
                    existing.as_str() != entry_path && !existing.starts_with(prefix.as_str())
                });
                let Some(subtree) = objects.trees.get(entry_sha).cloned() else {
                    return (
                        StatusCode::UNPROCESSABLE_ENTITY,
                        Json(json!({"message": format!("unknown tree {entry_sha}")})),
                    )
                        .into_response();
                };
                for (sub_path, entry) in subtree {
                    merged.insert(format!("{entry_path}/{sub_path}"), entry);
                }
            } else {
                if objects.strict && !objects.blobs.contains_key(entry_sha) {
                    return refusal(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        &format!("tree.sha {entry_sha} is not a valid blob"),
                    );
                }
                merged.insert(entry_path.to_owned(), (mode, kind, entry_sha.to_owned()));
            }
        }
        let leaves: Vec<(String, String, String)> = merged
            .iter()
            .map(|(entry_path, (mode, _, entry_sha))| {
                (entry_path.clone(), mode.clone(), entry_sha.clone())
            })
            .collect();
        let (sha, graph) = build_tree_graph(&leaves);
        for tree in graph {
            objects.trees.insert(tree.sha, tree.entries);
        }
        return Json(json!({"sha": sha})).into_response();
    }
    if method == Method::POST && path == format!("{repo_prefix}/git/commits") {
        let Some(body) = body_value.as_ref() else {
            return (StatusCode::BAD_REQUEST, Json(json!({"message": "no body"}))).into_response();
        };
        let message = body["message"].as_str().unwrap_or_default();
        let tree = body["tree"].as_str().unwrap_or_default();
        let parents: Vec<String> = body["parents"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .filter_map(|value| value.as_str().map(str::to_owned))
            .collect();
        let author = &body["author"];
        let committer = &body["committer"];
        let author_name = author["name"].as_str().unwrap_or("coding");
        let author_email = author["email"]
            .as_str()
            .unwrap_or("coding@nonagenticai.local");
        let author_date = author["date"].as_str().unwrap_or("1970-01-01T00:00:00Z");
        let committer_name = committer["name"].as_str().unwrap_or("coding");
        let committer_email = committer["email"]
            .as_str()
            .unwrap_or("coding@nonagenticai.local");
        let committer_date = committer["date"].as_str().unwrap_or("1970-01-01T00:00:00Z");
        let sha = commit_sha(
            message,
            tree,
            &parents,
            author_name,
            author_email,
            author_date,
            committer_name,
            committer_email,
            committer_date,
        );
        let mut objects = state.objects.lock().expect("objects");
        objects.commits.insert(sha.clone(), tree.to_owned());
        objects.parents.insert(sha.clone(), parents);
        objects.messages.insert(sha.clone(), message.to_owned());
        return Json(json!({"sha": sha})).into_response();
    }
    if path.starts_with(&format!("{repo_prefix}/git/refs"))
        && let Some((branch, sha)) = state.race.lock().expect("race").take()
    {
        state.refs.lock().expect("refs").insert(branch, sha);
    }
    if method == Method::POST && path == format!("{repo_prefix}/git/refs") {
        if let Some(body) = body_value.as_ref()
            && let (Some(reference), Some(sha)) = (body["ref"].as_str(), body["sha"].as_str())
            && let Some(branch) = reference.strip_prefix("refs/heads/")
        {
            if state.objects.lock().expect("objects").strict
                && state.refs.lock().expect("refs").contains_key(branch)
            {
                return refusal(StatusCode::UNPROCESSABLE_ENTITY, "Reference already exists");
            }
            state
                .refs
                .lock()
                .expect("refs")
                .insert(branch.to_owned(), sha.to_owned());
        }
        return Json(json!({"ref": "refs/heads/new"})).into_response();
    }
    if method == Method::PATCH
        && let Some(branch) = path.strip_prefix(&format!("{repo_prefix}/git/refs/heads/"))
    {
        let forced = *state.patch_status.lock().expect("patch status");
        if let Some(status) = forced {
            let code = StatusCode::from_u16(status).unwrap_or(StatusCode::UNPROCESSABLE_ENTITY);
            return (
                code,
                Json(json!({"message": "Update is not a fast forward"})),
            )
                .into_response();
        }
        if let Some(body) = body_value.as_ref()
            && let Some(sha) = body["sha"].as_str()
        {
            let head = state.refs.lock().expect("refs").get(branch).cloned();
            let objects = state.objects.lock().expect("objects");
            if objects.strict
                && body["force"] != true
                && head.is_some_and(|head| !objects.reachable(sha).contains(&head))
            {
                return refusal(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "Update is not a fast forward",
                );
            }
            drop(objects);
            state
                .refs
                .lock()
                .expect("refs")
                .insert(branch.to_owned(), sha.to_owned());
        }
        return Json(json!({"ref": format!("refs/heads/{branch}")})).into_response();
    }
    (
        StatusCode::NOT_FOUND,
        Json(json!({"message": "unexpected stub path"})),
    )
        .into_response()
}
