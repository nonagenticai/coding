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
/// the embedded mirror), the local branch at the workspace commit, `origin/<branch>` at the
/// base commit, every git object, the mirror itself under `.git/mirror.git/`, and a valid
/// index v2 matching the working tree.
///
/// # Errors
///
/// `workspace_too_large` (413) when the archive exceeds the shared workspace caps,
/// `workspace_invalid` (400) when the workspace tree carries a reserved `.git` path or a
/// conflicting file/directory path, and `AppError::Unavailable` for packaging failures.
pub fn build_checkout_archive(
    mirror: &MirrorData,
    workspace_tree: &Tree,
    revision: i64,
    timestamp: u64,
) -> Result<Vec<u8>, AppError> {
    let mirror_files = read_mirror_files(mirror)?;
    let mut objects = Objects::default();
    let base_tree_sha = mirror.tree_sha.clone();
    let head_tree_sha = objects.write_tree(workspace_tree)?;
    let head_commit = if head_tree_sha == base_tree_sha {
        mirror.base_commit.clone()
    } else {
        let message = format!("{WORKSPACE_COMMIT_PREFIX} {revision}\n");
        objects.write_commit(
            &head_tree_sha,
            Some(&mirror.base_commit),
            &message,
            timestamp,
        )?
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
        let archive = build_checkout_archive(&mirror, &tree, 1, 1_700_000_001).expect("checkout");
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
        assert!(build_checkout_archive(&mirror, &tree, 1, 1).is_err());
    }
}
