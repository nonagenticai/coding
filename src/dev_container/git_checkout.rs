//! Server-side bare git mirror and checkout materialisation for the workspace dev container.
//!
//! The container never talks to GitHub with a credential. Coding imports the workspace base tree
//! into a bounded bare mirror (a gzip tar of a real git repository held in Postgres) and
//! materialises a complete checkout archive from it: working-tree files, `.git` loose objects,
//! refs, config and a valid index, plus the bare mirror embedded at `.git/mirror.git` as the
//! `origin` remote. The Pod unpacks that archive into `/workspace`, so `git log`, `git diff`,
//! `git status`, `git merge-base HEAD origin/main` and `git show origin/main` work offline.
//!
//! Everything here is pure Rust (no git binary and no compiler): loose git objects are zlib
//! streams named by their object SHA-1, trees are built from the workspace tree, commits link
//! the workspace revision on top of the base commit, and the index v2 is written directly.

#![allow(clippy::similar_names)] // reason: git tree/commit/base terminology mirrors git itself.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write as _;

use axum::http::StatusCode;
use flate2::Compression;
use flate2::write::{GzEncoder, ZlibEncoder};
use sha1::{Digest, Sha1};

use crate::error::AppError;
use crate::source_archive::{self, ArchiveError, PackFile};
use crate::workspace::{Tree, TreeFile};

/// The mirror remote URL configured inside the checkout (`origin`).
pub const MIRROR_REMOTE_PATH: &str = "/workspace/.git/mirror.git";
/// The author/committer name recorded on synthetic mirror commits.
pub const GIT_AUTHOR_NAME: &str = "coding";
/// The author/committer email recorded on synthetic mirror commits.
pub const GIT_AUTHOR_EMAIL: &str = "coding@nonagenticai.local";
/// The commit message prefix of the workspace revision commit.
pub const WORKSPACE_COMMIT_PREFIX: &str = "workspace revision";

/// A bounded bare git mirror ready to be persisted and materialised into a checkout.
#[derive(Debug, Clone)]
pub struct MirrorData {
    /// Base branch name (the mirror's `HEAD` branch and the checkout local branch).
    pub branch: String,
    /// Object id of the mirror's base commit (`refs/heads/<branch>`).
    pub base_commit: String,
    /// Object id of the base commit's tree.
    pub tree_sha: String,
    /// Gzip tar of the bare repository (bounded by the shared workspace caps).
    pub archive: Vec<u8>,
    /// Number of files inside the bare repository archive.
    pub entries: usize,
    /// Compressed archive size in bytes.
    pub size_bytes: u64,
}

/// One real git object fetched from the base repository (from a packfile).
#[derive(Debug, Clone)]
pub struct HistoryObject {
    /// Git object kind: `commit`, `tree`, `blob` or `tag`.
    pub kind: &'static str,
    /// Canonical git object SHA-1 (40 lowercase hex).
    pub sha: String,
    /// Raw object payload (without the `kind length\0` header).
    pub data: Vec<u8>,
}

/// One workspace commit materialised as a real git commit in the checkout.
#[derive(Debug, Clone)]
pub struct CheckoutCommit {
    /// Workspace commit id as recorded in the workspace git graph.
    pub commit_id: String,
    /// Workspace tree snapshot the commit records.
    pub tree: Tree,
    /// Declared parent commit ids (workspace commits or a base/external SHA).
    pub parents: Vec<String>,
    /// Commit message as composed (trailers included, without a forced trailing newline).
    pub message: String,
    /// Author label (`Name <email>` or a bare name).
    pub author: Option<String>,
    /// Committer label (`Name <email>` or a bare name).
    pub committer: Option<String>,
    /// Commit timestamp (Unix seconds, UTC).
    pub timestamp: i64,
}

/// A commit object built deterministically from its git fields.
#[derive(Debug, Clone)]
pub struct BuiltCommit {
    /// Canonical git commit SHA-1.
    pub sha: String,
    /// Raw commit object payload.
    pub body: String,
    /// Author name parsed from the author label.
    pub author_name: String,
    /// Author email parsed from the author label.
    pub author_email: String,
    /// Committer name parsed from the committer label.
    pub committer_name: String,
    /// Committer email parsed from the committer label.
    pub committer_email: String,
    /// Commit message in its canonical trailing-newline form.
    pub message: String,
}

/// Parse a commit person label into `(name, email)`.
///
/// `Name <email>` keeps both halves; a bare label becomes the name with `default_email`; an
/// absent or blank label yields the defaults.
#[must_use]
pub fn parse_identity(
    label: Option<&str>,
    default_name: &str,
    default_email: &str,
) -> (String, String) {
    let Some(raw) = label.map(str::trim).filter(|value| !value.is_empty()) else {
        return (default_name.to_owned(), default_email.to_owned());
    };
    if let Some(open) = raw.find('<')
        && let Some(close_rel) = raw[open + 1..].find('>')
    {
        let name = raw[..open].trim();
        let email = raw[open + 1..open + 1 + close_rel].trim();
        return (
            if name.is_empty() {
                default_name.to_owned()
            } else {
                name.to_owned()
            },
            if email.is_empty() {
                default_email.to_owned()
            } else {
                email.to_owned()
            },
        );
    }
    (raw.to_owned(), default_email.to_owned())
}

/// Canonical commit message bytes: exactly one trailing newline.
#[must_use]
pub fn normalize_commit_message(message: &str) -> String {
    if message.ends_with('\n') {
        message.to_owned()
    } else {
        format!("{message}\n")
    }
}

/// Build the canonical git commit object for one commit's git fields.
///
/// The author and committer share `timestamp` with a `+0000` zone, matching the ISO-8601 UTC
/// date sent to GitHub when the same commit is created remotely.
///
/// # Errors
///
/// `AppError::Unavailable` when the tree or a parent is not a 40-hex object id.
pub fn build_commit(
    tree_sha: &str,
    parents: &[String],
    message: &str,
    author: Option<&str>,
    committer: Option<&str>,
    timestamp: i64,
) -> Result<BuiltCommit, AppError> {
    decode_sha(tree_sha)?;
    for parent in parents {
        decode_sha(parent)?;
    }
    let (author_name, author_email) = parse_identity(author, GIT_AUTHOR_NAME, GIT_AUTHOR_EMAIL);
    let (committer_name, committer_email) =
        parse_identity(committer.or(author), GIT_AUTHOR_NAME, GIT_AUTHOR_EMAIL);
    let normalized = normalize_commit_message(message);
    let mut body = format!("tree {tree_sha}\n");
    for parent in parents {
        let _ = writeln!(body, "parent {parent}");
    }
    let _ = writeln!(
        body,
        "author {author_name} <{author_email}> {timestamp} +0000"
    );
    let _ = writeln!(
        body,
        "committer {committer_name} <{committer_email}> {timestamp} +0000"
    );
    body.push('\n');
    body.push_str(&normalized);
    let sha = object_sha_hex("commit", body.as_bytes());
    Ok(BuiltCommit {
        sha,
        body,
        author_name,
        author_email,
        committer_name,
        committer_email,
        message: normalized,
    })
}

/// Canonical git object SHA-1 string for `kind` and raw payload.
#[must_use]
pub fn object_sha_hex(kind: &str, data: &[u8]) -> String {
    let header = format!("{kind} {}\0", data.len());
    let mut raw = Vec::with_capacity(header.len() + data.len());
    raw.extend_from_slice(header.as_bytes());
    raw.extend_from_slice(data);
    hex(&Sha1::digest(&raw))
}

/// One flat workspace tree entry: `(path, git mode, blob SHA-1)`.
pub type GitTreeFile = (String, &'static str, String);

/// The root tree SHA-1 and flat `(path, mode, blob sha)` entries of a workspace tree.
///
/// # Errors
///
/// `AppError::Unavailable` when an object cannot be written.
pub fn git_tree_entries(tree: &Tree) -> Result<(String, Vec<GitTreeFile>), AppError> {
    let mut objects = Objects::default();
    let root = objects.write_tree(tree)?;
    let files = tree
        .iter()
        .map(|(path, file)| {
            let mode = if file.symlink {
                "120000"
            } else if file.executable {
                "100755"
            } else {
                "100644"
            };
            (path.clone(), mode, hex(&blob_sha(&file.data)))
        })
        .collect();
    Ok((root, files))
}

/// The canonical git tree SHA-1 of a workspace tree.
///
/// # Errors
///
/// `AppError::Unavailable` when an object cannot be written.
pub fn workspace_tree_sha(tree: &Tree) -> Result<String, AppError> {
    Ok(git_tree_entries(tree)?.0)
}

/// The canonical git tree SHA-1 of a flat metadata listing `(path, git mode, blob SHA-1)`.
///
/// Use this when file contents are not loaded: it builds the same nested tree objects as
/// [`workspace_tree_sha`], taking each entry's git blob SHA-1 as given.
///
/// # Errors
///
/// `AppError::Unavailable` when a blob SHA is not 40 hex characters, or `workspace_invalid` when
/// the tree repeats a path component.
pub fn tree_sha_from_entries(entries: &[GitTreeFile]) -> Result<String, AppError> {
    let mut root: BTreeMap<String, MetaNode> = BTreeMap::new();
    for (path, mode, sha) in entries {
        let parts: Vec<&str> = path.split('/').collect();
        insert_meta_node(&mut root, &parts, *mode, sha)?;
    }
    emit_meta_tree(&root)
}

enum MetaNode {
    File(&'static str, String),
    Dir(BTreeMap<String, MetaNode>),
}

fn insert_meta_node(
    map: &mut BTreeMap<String, MetaNode>,
    parts: &[&str],
    mode: &'static str,
    sha: &str,
) -> Result<(), AppError> {
    let Some((first, rest)) = parts.split_first() else {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "workspace_invalid",
            "workspace path has no tree component".to_owned(),
        ));
    };
    if rest.is_empty() {
        if map.contains_key(*first) {
            return Err(AppError::coded(
                StatusCode::BAD_REQUEST,
                "workspace_invalid",
                format!("workspace tree repeats path component {first:?}"),
            ));
        }
        map.insert((*first).to_owned(), MetaNode::File(mode, sha.to_owned()));
        return Ok(());
    }
    let node = map
        .entry((*first).to_owned())
        .or_insert_with(|| MetaNode::Dir(BTreeMap::new()));
    match node {
        MetaNode::Dir(children) => insert_meta_node(children, rest, mode, sha),
        MetaNode::File(..) => Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "workspace_invalid",
            format!("workspace tree has a file and a directory at {first:?}"),
        )),
    }
}

fn emit_meta_tree(node: &BTreeMap<String, MetaNode>) -> Result<String, AppError> {
    let mut entries: Vec<(String, &str, String, String)> = Vec::with_capacity(node.len());
    for (name, value) in node {
        match value {
            MetaNode::Dir(children) => {
                let sha = emit_meta_tree(children)?;
                entries.push((format!("{name}/"), "40000", name.clone(), sha));
            }
            MetaNode::File(mode, sha) => {
                entries.push((name.clone(), *mode, name.clone(), sha.clone()));
            }
        }
    }
    entries.sort_by(|left, right| left.0.as_bytes().cmp(right.0.as_bytes()));
    let mut body: Vec<u8> = Vec::new();
    for (_, mode, name, sha) in entries {
        body.extend_from_slice(mode.as_bytes());
        body.push(b' ');
        body.extend_from_slice(name.as_bytes());
        body.push(0);
        body.extend_from_slice(&decode_sha(&sha)?);
    }
    Ok(object_sha_hex("tree", &body))
}

/// Build the bounded bare mirror from real fetched git objects.
///
/// # Errors
///
/// `AppError::Unavailable` when an object's SHA does not match its payload or zlib packing
/// fails, and `workspace_too_large` when the archive exceeds the shared workspace caps.
pub fn build_mirror_from_history(
    branch: &str,
    base_commit: &str,
    tree_sha: &str,
    objects: &[HistoryObject],
    shallow: &[String],
) -> Result<MirrorData, AppError> {
    decode_sha(base_commit)?;
    decode_sha(tree_sha)?;
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    files.insert(
        "HEAD".to_owned(),
        format!("ref: refs/heads/{branch}\n").into_bytes(),
    );
    files.insert(
        "config".to_owned(),
        b"[core]\n\trepositoryformatversion = 0\n\tbare = true\n".to_vec(),
    );
    files.insert(
        format!("refs/heads/{branch}"),
        format!("{base_commit}\n").into_bytes(),
    );
    if !shallow.is_empty() {
        let mut text = String::new();
        for sha in shallow {
            decode_sha(sha)?;
            let _ = writeln!(text, "{sha}");
        }
        files.insert("shallow".to_owned(), text.into_bytes());
    }
    for object in objects {
        decode_sha(&object.sha)?;
        let header = format!("{} {}\0", object.kind, object.data.len());
        let mut raw = Vec::with_capacity(header.len() + object.data.len());
        raw.extend_from_slice(header.as_bytes());
        raw.extend_from_slice(&object.data);
        let computed = hex(&Sha1::digest(&raw));
        if computed != object.sha {
            return Err(AppError::Unavailable(format!(
                "fetched git {} object {} hashes to {}",
                object.kind, object.sha, computed
            )));
        }
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::new(6));
        encoder
            .write_all(&raw)
            .map_err(|error| AppError::Unavailable(format!("git object compression: {error}")))?;
        let compressed = encoder
            .finish()
            .map_err(|error| AppError::Unavailable(format!("git object compression: {error}")))?;
        files.insert(
            format!("objects/{}/{}", &object.sha[..2], &object.sha[2..]),
            compressed,
        );
    }
    let archive = pack_files(&files)?;
    let entries = files.len();
    let size_bytes = u64::try_from(archive.len()).unwrap_or(u64::MAX);
    Ok(MirrorData {
        branch: branch.to_owned(),
        base_commit: base_commit.to_owned(),
        tree_sha: tree_sha.to_owned(),
        archive,
        entries,
        size_bytes,
    })
}

/// Build the bounded bare mirror for one base tree.
///
/// # Errors
///
/// `workspace_too_large` (413) when the archive exceeds the shared workspace caps, and
/// `AppError::Unavailable` when zlib encoding or packing fails.
pub fn build_mirror(
    branch: &str,
    base_tree: &Tree,
    source_label: &str,
    timestamp: u64,
) -> Result<MirrorData, AppError> {
    let mut objects = Objects::default();
    let tree_sha = objects.write_tree(base_tree)?;
    let message = format!("base: {source_label}\n");
    let commit = objects.write_commit(&tree_sha, None, &message, timestamp)?;
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    files.insert(
        "HEAD".to_owned(),
        format!("ref: refs/heads/{branch}\n").into_bytes(),
    );
    files.insert(
        "config".to_owned(),
        b"[core]\n\trepositoryformatversion = 0\n\tbare = true\n".to_vec(),
    );
    files.insert(
        format!("refs/heads/{branch}"),
        format!("{commit}\n").into_bytes(),
    );
    for (path, data) in objects.files {
        files.insert(path, data);
    }
    let archive = pack_files(&files)?;
    let entries = files.len();
    let size_bytes = u64::try_from(archive.len()).unwrap_or(u64::MAX);
    Ok(MirrorData {
        branch: branch.to_owned(),
        base_commit: commit,
        tree_sha,
        archive,
        entries,
        size_bytes,
    })
}

/// Materialise the full checkout archive for one workspace tree on top of the mirror.
///
/// The archive holds the working tree, `.git/HEAD`, `.git/config` (remote `origin` pointing at
/// the embedded mirror), the local branch at the workspace head commit (the real workspace
/// commit chain when one exists, else the base commit or a synthetic workspace-revision commit),
/// `origin/<branch>` at the base commit, every git object, the mirror itself under
/// `.git/mirror.git/`, and a valid index v2 matching the working tree.
///
/// # Errors
///
/// `workspace_too_large` (413) when the archive exceeds the shared workspace caps,
/// `workspace_invalid` (400) when the workspace tree carries a reserved `.git` path or a
/// conflicting file/directory path, and `AppError::Unavailable` for packaging failures.
pub fn build_checkout_archive(
    mirror: &MirrorData,
    workspace_tree: &Tree,
    commits: &[CheckoutCommit],
    revision: i64,
    timestamp: u64,
) -> Result<Vec<u8>, AppError> {
    let mirror_files = read_mirror_files(mirror)?;
    let mut objects = Objects::default();
    let base_tree_sha = mirror.tree_sha.clone();
    let head_tree_sha = objects.write_tree(workspace_tree)?;
    let head_commit = if commits.is_empty() {
        if head_tree_sha == base_tree_sha {
            mirror.base_commit.clone()
        } else {
            let message = format!("{WORKSPACE_COMMIT_PREFIX} {revision}\n");
            objects.write_commit(
                &head_tree_sha,
                Some(&mirror.base_commit),
                &message,
                timestamp,
            )?
        }
    } else {
        let mut mapping: BTreeMap<String, String> = BTreeMap::new();
        let mut head = String::new();
        for commit in commits {
            let tree_sha = objects.write_tree(&commit.tree)?;
            let parents: Vec<String> = commit
                .parents
                .iter()
                .map(|parent| {
                    mapping
                        .get(parent)
                        .cloned()
                        .unwrap_or_else(|| parent.clone())
                })
                .filter(|parent| {
                    parent.len() == 40 && parent.bytes().all(|b| b.is_ascii_hexdigit())
                })
                .collect();
            let built = build_commit(
                &tree_sha,
                &parents,
                &commit.message,
                commit.author.as_deref(),
                commit.committer.as_deref(),
                commit.timestamp,
            )?;
            let sha = objects.put("commit", built.body.as_bytes())?;
            mapping.insert(commit.commit_id.clone(), sha.clone());
            head = sha;
        }
        head
    };

    let mut files: BTreeMap<String, PackFile> = BTreeMap::new();
    for (path, file) in workspace_tree {
        if path == ".git" || path.starts_with(".git/") {
            return Err(AppError::coded(
                StatusCode::BAD_REQUEST,
                "workspace_invalid",
                format!("workspace path {path:?} collides with the checkout .git directory"),
            ));
        }
        files.insert(
            path.clone(),
            PackFile {
                path: path.clone(),
                data: file.data.clone(),
                executable: file.executable,
                symlink: file.symlink,
            },
        );
    }

    let branch = &mirror.branch;
    insert_text(
        &mut files,
        ".git/HEAD",
        &format!("ref: refs/heads/{branch}\n"),
    );
    let config = format!(
        "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n[remote \"origin\"]\n\turl = {MIRROR_REMOTE_PATH}\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"{branch}\"]\n\tremote = origin\n\tmerge = refs/heads/{branch}\n"
    );
    insert_text(&mut files, ".git/config", &config);
    insert_text(
        &mut files,
        &format!(".git/refs/heads/{branch}"),
        &format!("{head_commit}\n"),
    );
    let base_commit = mirror.base_commit.as_str();
    insert_text(
        &mut files,
        &format!(".git/refs/remotes/origin/{branch}"),
        &format!("{base_commit}\n"),
    );
    for (path, data) in &mirror_files {
        if path.starts_with("objects/") {
            insert_bytes(&mut files, &format!(".git/{path}"), data.clone());
        }
        if path == "shallow" {
            insert_bytes(&mut files, ".git/shallow", data.clone());
        }
        insert_bytes(&mut files, &format!(".git/mirror.git/{path}"), data.clone());
    }
    for (path, data) in objects.files {
        let checkout_path = format!(".git/{path}");
        if files.contains_key(&checkout_path) {
            continue;
        }
        insert_bytes(&mut files, &checkout_path, data);
    }
    let index = build_index(workspace_tree)?;
    insert_bytes(&mut files, ".git/index", index);

    let entries: Vec<PackFile> = files.into_values().collect();
    source_archive::pack(&entries).map_err(map_archive_error)
}

/// Decode the bare mirror archive back into its repository-relative file map.
///
/// # Errors
///
/// `workspace_invalid` (400) when the stored mirror archive is malformed.
pub fn read_mirror_files(mirror: &MirrorData) -> Result<BTreeMap<String, Vec<u8>>, AppError> {
    let read = source_archive::read_tree(&mirror.archive).map_err(map_archive_error)?;
    Ok(read
        .files
        .into_iter()
        .map(|file| (file.path, file.data))
        .collect())
}

fn insert_text(files: &mut BTreeMap<String, PackFile>, path: &str, text: &str) {
    insert_bytes(files, path, text.as_bytes().to_vec());
}

fn insert_bytes(files: &mut BTreeMap<String, PackFile>, path: &str, data: Vec<u8>) {
    files.insert(
        path.to_owned(),
        PackFile {
            path: path.to_owned(),
            data,
            executable: false,
            symlink: false,
        },
    );
}

fn pack_files(files: &BTreeMap<String, Vec<u8>>) -> Result<Vec<u8>, AppError> {
    let entries: Vec<PackFile> = files
        .iter()
        .map(|(path, data)| PackFile {
            path: path.clone(),
            data: data.clone(),
            executable: false,
            symlink: false,
        })
        .collect();
    source_archive::pack(&entries).map_err(map_archive_error)
}

fn map_archive_error(error: ArchiveError) -> AppError {
    match error {
        ArchiveError::TooLarge { size } => AppError::coded(
            StatusCode::PAYLOAD_TOO_LARGE,
            "workspace_too_large",
            format!("checkout or mirror archive is {size} bytes, over the workspace cap"),
        ),
        ArchiveError::Invalid(message) => {
            AppError::coded(StatusCode::BAD_REQUEST, "workspace_invalid", message)
        }
        ArchiveError::Io(message) => {
            AppError::Unavailable(format!("checkout archive packing failed: {message}"))
        }
    }
}

#[derive(Default)]
struct Objects {
    files: BTreeMap<String, Vec<u8>>,
}

impl Objects {
    fn write_tree(&mut self, tree: &Tree) -> Result<String, AppError> {
        let mut root: BTreeMap<String, Node> = BTreeMap::new();
        for (path, file) in tree {
            let parts: Vec<&str> = path.split('/').collect();
            insert_node(&mut root, &parts, file.clone())?;
        }
        self.emit_tree(&root)
    }

    fn emit_tree(&mut self, node: &BTreeMap<String, Node>) -> Result<String, AppError> {
        let mut entries: Vec<(String, &str, String, String)> = Vec::with_capacity(node.len());
        for (name, value) in node {
            match value {
                Node::Dir(children) => {
                    let sha = self.emit_tree(children)?;
                    entries.push((format!("{name}/"), "40000", name.clone(), sha));
                }
                Node::File(file) => {
                    let sha = self.put("blob", &file.data)?;
                    let mode = if file.symlink {
                        "120000"
                    } else if file.executable {
                        "100755"
                    } else {
                        "100644"
                    };
                    entries.push((name.clone(), mode, name.clone(), sha));
                }
            }
        }
        entries.sort_by(|left, right| left.0.as_bytes().cmp(right.0.as_bytes()));
        let mut body: Vec<u8> = Vec::new();
        for (_, mode, name, sha) in entries {
            body.extend_from_slice(mode.as_bytes());
            body.push(b' ');
            body.extend_from_slice(name.as_bytes());
            body.push(0);
            body.extend_from_slice(&decode_sha(&sha)?);
        }
        self.put("tree", &body)
    }

    fn write_commit(
        &mut self,
        tree_sha: &str,
        parent: Option<&str>,
        message: &str,
        timestamp: u64,
    ) -> Result<String, AppError> {
        let mut body = format!("tree {tree_sha}\n");
        if let Some(parent) = parent {
            let _ = writeln!(body, "parent {parent}");
        }
        let _ = writeln!(
            body,
            "author {GIT_AUTHOR_NAME} <{GIT_AUTHOR_EMAIL}> {timestamp} +0000"
        );
        let _ = writeln!(
            body,
            "committer {GIT_AUTHOR_NAME} <{GIT_AUTHOR_EMAIL}> {timestamp} +0000"
        );
        body.push('\n');
        body.push_str(message);
        if !message.ends_with('\n') {
            body.push('\n');
        }
        self.put("commit", body.as_bytes())
    }

    fn put(&mut self, kind: &str, data: &[u8]) -> Result<String, AppError> {
        let len = data.len();
        let header = format!("{kind} {len}\0");
        let mut raw = Vec::with_capacity(header.len() + len);
        raw.extend_from_slice(header.as_bytes());
        raw.extend_from_slice(data);
        let digest = Sha1::digest(&raw);
        let sha = hex(&digest[..]);
        let path = format!("objects/{}/{}", &sha[..2], &sha[2..]);
        if let std::collections::btree_map::Entry::Vacant(slot) = self.files.entry(path) {
            let mut encoder = ZlibEncoder::new(Vec::new(), Compression::new(6));
            encoder.write_all(&raw).map_err(|error| {
                AppError::Unavailable(format!("git object compression: {error}"))
            })?;
            let compressed = encoder.finish().map_err(|error| {
                AppError::Unavailable(format!("git object compression: {error}"))
            })?;
            slot.insert(compressed);
        }
        Ok(sha)
    }
}

enum Node {
    File(TreeFile),
    Dir(BTreeMap<String, Node>),
}

fn insert_node(
    map: &mut BTreeMap<String, Node>,
    parts: &[&str],
    file: TreeFile,
) -> Result<(), AppError> {
    let Some((first, rest)) = parts.split_first() else {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "workspace_invalid",
            "workspace path has no tree component".to_owned(),
        ));
    };
    if rest.is_empty() {
        if map.contains_key(*first) {
            return Err(AppError::coded(
                StatusCode::BAD_REQUEST,
                "workspace_invalid",
                format!("workspace tree repeats path component {first:?}"),
            ));
        }
        map.insert((*first).to_owned(), Node::File(file));
        return Ok(());
    }
    let node = map
        .entry((*first).to_owned())
        .or_insert_with(|| Node::Dir(BTreeMap::new()));
    match node {
        Node::Dir(children) => insert_node(children, rest, file),
        Node::File(_) => Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "workspace_invalid",
            format!("workspace tree has a file and a directory at {first:?}"),
        )),
    }
}

fn decode_sha(hex_text: &str) -> Result<[u8; 20], AppError> {
    if hex_text.len() != 40 {
        return Err(AppError::Unavailable(format!(
            "git object id {hex_text:?} is not 40 hex characters"
        )));
    }
    let mut out = [0u8; 20];
    for (index, slot) in out.iter_mut().enumerate() {
        let start = index * 2;
        *slot = u8::from_str_radix(&hex_text[start..start + 2], 16)
            .map_err(|_| AppError::Unavailable(format!("git object id {hex_text:?} is invalid")))?;
    }
    Ok(out)
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn blob_sha(data: &[u8]) -> [u8; 20] {
    let len = data.len();
    let header = format!("blob {len}\0");
    let mut hasher = Sha1::new();
    hasher.update(header.as_bytes());
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest[..]);
    out
}

/// Build a git index v2 for the checkout working tree. Stat fields are zeroed, which git treats
/// as racily clean and re-verifies by content; the blob sha, mode and path are exact.
fn build_index(tree: &Tree) -> Result<Vec<u8>, AppError> {
    let mut content: Vec<u8> = Vec::new();
    content.extend_from_slice(b"DIRC");
    content.extend_from_slice(&2u32.to_be_bytes());
    let count = u32::try_from(tree.len()).map_err(|_| {
        AppError::Unavailable("workspace tree has too many files for a git index".to_owned())
    })?;
    content.extend_from_slice(&count.to_be_bytes());
    for (path, file) in tree {
        let mode: u32 = if file.symlink {
            0o120_000
        } else if file.executable {
            0o100_755
        } else {
            0o100_644
        };
        let size = u32::try_from(file.data.len()).unwrap_or(u32::MAX);
        let mut entry: Vec<u8> = Vec::with_capacity(62 + path.len() + 8);
        for value in [0u32, 0, 0, 0, 0, 0, mode, 0, 0, size] {
            entry.extend_from_slice(&value.to_be_bytes());
        }
        entry.extend_from_slice(&blob_sha(&file.data));
        let name_len = u16::try_from(path.len().min(0xFFF)).unwrap_or(0xFFF);
        entry.extend_from_slice(&name_len.to_be_bytes());
        entry.extend_from_slice(path.as_bytes());
        let mut pad = (8 - (entry.len() % 8)) % 8;
        if pad == 0 {
            pad = 8;
        }
        entry.extend(std::iter::repeat_n(0u8, pad));
        content.extend_from_slice(&entry);
    }
    let digest = Sha1::digest(&content);
    let mut checksum = [0u8; 20];
    checksum.copy_from_slice(&digest[..]);
    content.extend_from_slice(&checksum);
    Ok(content)
}

/// Encode bytes as gzip+base64 (the shared sync transport shape).
///
/// # Errors
///
/// `AppError::Unavailable` when gzip compression fails.
pub fn encode_gzip_base64(data: &[u8]) -> Result<String, AppError> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::new(6));
    encoder
        .write_all(data)
        .map_err(|error| AppError::Unavailable(format!("sync gzip encoding: {error}")))?;
    let compressed = encoder
        .finish()
        .map_err(|error| AppError::Unavailable(format!("sync gzip encoding: {error}")))?;
    Ok(crate::workspace::base64_encode(&compressed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn git_blob_ids_match_git_hash_objects() {
        assert_eq!(
            hex(&blob_sha(b"")),
            "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
        );
        assert_eq!(
            hex(&blob_sha(b"hello\n")),
            "ce013625030ba8dba906f756967f9e9ca394464a"
        );
    }

    #[test]
    fn tree_sha_from_entries_matches_the_byte_tree() {
        let mut tree = Tree::new();
        tree.insert(
            "README.md".to_owned(),
            TreeFile::regular(b"# demo\n".to_vec(), false),
        );
        tree.insert(
            "bin/run".to_owned(),
            TreeFile::regular(b"#!/bin/sh\n".to_vec(), true),
        );
        tree.insert("link".to_owned(), TreeFile::link("README.md"));
        tree.insert(
            "src/main.py".to_owned(),
            TreeFile::regular(b"print(1)\n".to_vec(), false),
        );
        let (expected, _) = git_tree_entries(&tree).expect("byte tree entries");
        let entries: Vec<GitTreeFile> = tree
            .iter()
            .map(|(path, file)| {
                let mode = if file.symlink {
                    "120000"
                } else if file.executable {
                    "100755"
                } else {
                    "100644"
                };
                (path.clone(), mode, hex(&blob_sha(&file.data)))
            })
            .collect();
        assert_eq!(
            tree_sha_from_entries(&entries).expect("metadata tree sha"),
            expected
        );
        assert_eq!(expected, workspace_tree_sha(&tree).expect("tree sha"));
        assert_eq!(
            tree_sha_from_entries(&[]).expect("empty tree"),
            "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
        );
    }

    #[test]
    fn mirror_and_checkout_archives_pack_and_decode() {
        let mut tree = Tree::new();
        tree.insert(
            "README.md".to_owned(),
            TreeFile::regular(b"# demo\n".to_vec(), false),
        );
        tree.insert(
            "src/main.py".to_owned(),
            TreeFile::regular(b"print(1)\n".to_vec(), false),
        );
        let mirror = build_mirror("main", &tree, "fixture/id@main", 1_700_000_000).expect("mirror");
        assert_eq!(mirror.branch, "main");
        assert_eq!(mirror.base_commit.len(), 40);
        assert_eq!(mirror.tree_sha.len(), 40);
        let files = read_mirror_files(&mirror).expect("mirror files");
        assert!(files.contains_key("HEAD"));
        assert!(files.contains_key("refs/heads/main"));
        let archive =
            build_checkout_archive(&mirror, &tree, &[], 1, 1_700_000_001).expect("checkout");
        let read = source_archive::read_tree(&archive).expect("read checkout");
        let paths: Vec<&str> = read.files.iter().map(|file| file.path.as_str()).collect();
        assert!(paths.contains(&"README.md"));
        assert!(paths.contains(&".git/HEAD"));
        assert!(paths.contains(&".git/index"));
        assert!(paths.contains(&".git/refs/heads/main"));
        assert!(paths.contains(&".git/refs/remotes/origin/main"));
        assert!(paths.contains(&".git/mirror.git/HEAD"));
        assert!(
            !read
                .files
                .iter()
                .any(|file| file.path == ".git/mirror.git/.git/index")
        );
    }

    #[test]
    fn checkout_rejects_reserved_git_paths() {
        let mirror = build_mirror("main", &Tree::new(), "empty", 1).expect("mirror");
        let mut tree = Tree::new();
        tree.insert(
            ".git/config".to_owned(),
            TreeFile::regular(b"x".to_vec(), false),
        );
        assert!(build_checkout_archive(&mirror, &tree, &[], 1, 1).is_err());
    }

    #[test]
    fn checkout_materialises_workspace_commit_chain() {
        let mut base_tree = Tree::new();
        base_tree.insert(
            "README.md".to_owned(),
            TreeFile::regular(b"# base\n".to_vec(), false),
        );
        let mirror = build_mirror("main", &base_tree, "fixture", 1_700_000_000).expect("mirror");
        let mut workspace = base_tree.clone();
        workspace.insert(
            "src/a.rs".to_owned(),
            TreeFile::regular(b"pub fn a() {}\n".to_vec(), false),
        );
        let parents = vec![mirror.base_commit.clone()];
        let built = build_commit(
            &workspace_tree_sha(&workspace).expect("tree sha"),
            &parents,
            "add a",
            Some("Alice <alice@example.com>"),
            Some("Bob <bob@example.com>"),
            1_700_000_100,
        )
        .expect("commit");
        let commit = CheckoutCommit {
            commit_id: built.sha.clone(),
            tree: workspace.clone(),
            parents,
            message: "add a".to_owned(),
            author: Some("Alice <alice@example.com>".to_owned()),
            committer: Some("Bob <bob@example.com>".to_owned()),
            timestamp: 1_700_000_100,
        };
        let archive = build_checkout_archive(&mirror, &workspace, &[commit], 2, 1_700_000_200)
            .expect("checkout");
        let read = source_archive::read_tree(&archive).expect("read checkout");
        let head = read
            .files
            .iter()
            .find(|file| file.path == ".git/refs/heads/main")
            .expect("head ref");
        assert_eq!(
            String::from_utf8_lossy(&head.data).trim(),
            built.sha.as_str()
        );
        let origin = read
            .files
            .iter()
            .find(|file| file.path == ".git/refs/remotes/origin/main")
            .expect("origin ref");
        assert_eq!(
            String::from_utf8_lossy(&origin.data).trim(),
            mirror.base_commit.as_str()
        );
    }
}
