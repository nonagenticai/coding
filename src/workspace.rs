//! The workspace tree engine: pure operations over an in-memory file map.
//!
//! A workspace is a durable, revisioned, tenant-scoped working tree stored in Postgres
//! ([`crate::workspace_store`]). This module is the logic both the HTTP API and the worker use:
//! edit operations (`write`, `edit`, `patch`, `mkdir`, `delete`, `move`; `delete` and `move` also
//! work on a directory prefix), search, diff and the shared caps. Directories are implicit in a
//! workspace: a directory exists while a file's path lies beneath it, so `mkdir` validates the
//! path and refuses a path occupied by a file rather than storing an empty directory entry.
//! It touches no database and spawns no process, so it is unit-testable without either.
//!
//! Security properties:
//!
//! * every path is validated by [`validate_path`] — relative, `/`-separated, no `..`, no NUL;
//! * every size and count is bounded by the constants below before anything is stored;
//! * a regex is compiled by the `regex` crate (linear time, no backtracking), so an untrusted
//!   pattern cannot stall a request;
//! * `edit` refuses an ambiguous or absent anchor instead of guessing which occurrence the
//!   caller meant, and `patch` applies strict context matching with no fuzz.

use std::collections::{BTreeMap, BTreeSet};

use globset::{Glob, GlobSet, GlobSetBuilder};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use similar::{ChangeTag, TextDiff};
use utoipa::ToSchema;

/// The most files one workspace may hold (shared entry cap).
pub const MAX_WORKSPACE_FILES: usize = crate::limits::MAX_ENTRIES;
/// The most bytes one workspace may hold in total (shared workspace cap).
pub const MAX_WORKSPACE_BYTES: u64 = crate::limits::MAX_WORKSPACE_BYTES;
/// The largest single file a workspace may hold (shared per-file cap).
pub const MAX_WORKSPACE_FILE_BYTES: usize = crate::limits::MAX_FILE_BYTES_USIZE;
/// The stored mode of a symlink entry: the git mode `120000` interpreted as a POSIX file type.
pub const SYMLINK_MODE: i32 = 0o120_000;
/// The most operations one `apply` batch may carry.
pub const MAX_APPLY_OPS: usize = 200;
/// The most hits one search returns.
pub const MAX_SEARCH_RESULTS: usize = 500;
/// The default hit cap when the request does not set one.
pub const DEFAULT_SEARCH_RESULTS: usize = 100;
/// The most bytes of file text one `read` response returns per file.
pub const MAX_READ_FILE_BYTES: usize = 512 * 1024;
/// The most files one batch `read` may name.
pub const MAX_READ_BATCH_FILES: usize = 16;
/// The most bytes one batch `read` response returns in total.
pub const MAX_READ_BATCH_BYTES: usize = 1024 * 1024;
/// The most bytes of unified diff text one `diff` response returns.
pub const MAX_DIFF_BYTES: usize = 1024 * 1024;
/// The longest line text a search hit carries; longer lines are truncated at a char boundary.
pub const MAX_HIT_LINE_BYTES: usize = 500;
/// The bytes a blob read returns when the caller names no length.
pub const DEFAULT_BLOB_BYTES: usize = 64 * 1024;
/// The most context lines a search may ask for before and after a hit.
pub const MAX_CONTEXT_LINES: usize = 20;
/// The most lines, hits and context together, the requested limits of a search may add up to.
/// It keeps a wide context from multiplying the largest response.
pub const MAX_SEARCH_OUTPUT_LINES: usize = 5_500;
/// Directories a search skips unless the caller's include patterns name them explicitly; the
/// user's `exclude` patterns are added to these, never substituted for them.
pub const DEFAULT_EXCLUDES: &[&str] = &[
    "target/**",
    "node_modules/**",
    ".venv/**",
    "dist/**",
    ".git/**",
    "__pycache__/**",
];

/// Path filtering shared by `tree`, `search` and `symbols`: an optional path prefix, optional
/// include globs, and exclude globs (the default excludes are always present).
pub struct PathFilter {
    prefix: Option<String>,
    include: Option<GlobSet>,
    default_exclude: GlobSet,
    exclude: GlobSet,
}

impl PathFilter {
    /// Compile a filter. An empty `exclude` still applies [`DEFAULT_EXCLUDES`].
    ///
    /// # Errors
    ///
    /// `WorkspaceError::Invalid` for a malformed prefix or glob.
    pub fn new(
        prefix: Option<&str>,
        include: &[String],
        exclude: &[String],
    ) -> Result<Self, WorkspaceError> {
        let prefix = match prefix {
            Some(prefix) if !prefix.is_empty() => {
                let trimmed = prefix.trim_end_matches('/');
                validate_path(trimmed).map_err(|_| {
                    WorkspaceError::Invalid(format!(
                        "path_prefix {prefix:?} is not a relative path"
                    ))
                })?;
                Some(trimmed.to_owned())
            }
            _ => None,
        };
        let include = if include.is_empty() {
            None
        } else {
            Some(build_glob_set(include)?)
        };
        let defaults: Vec<String> = DEFAULT_EXCLUDES.iter().map(|p| (*p).to_owned()).collect();
        let default_exclude = build_glob_set(&defaults)?;
        let exclude = build_glob_set(exclude)?;
        Ok(Self {
            prefix,
            include,
            default_exclude,
            exclude,
        })
    }

    /// Compile a delivery filter: only the caller's `include`/`exclude` globs apply, with no
    /// search default excludes (a delivered tree may legitimately contain a `target/` or `dist/`
    /// directory).
    ///
    /// # Errors
    ///
    /// `WorkspaceError::Invalid` for a malformed glob.
    pub fn for_delivery(include: &[String], exclude: &[String]) -> Result<Self, WorkspaceError> {
        Self::for_explicit(include, exclude)
    }

    /// Caller-supplied include/exclude globs only, with no search default excludes: used by
    /// import and delivery, where a committed `dist/` or `target/` is a legitimate tree member.
    ///
    /// # Errors
    ///
    /// `WorkspaceError::Invalid` for a malformed glob.
    pub fn for_explicit(include: &[String], exclude: &[String]) -> Result<Self, WorkspaceError> {
        let include = if include.is_empty() {
            None
        } else {
            Some(build_glob_set(include)?)
        };
        Ok(Self {
            prefix: None,
            include,
            default_exclude: build_glob_set(&[])?,
            exclude: build_glob_set(exclude)?,
        })
    }

    /// Whether `path` passes the filter.
    #[must_use]
    pub fn matches(&self, path: &str) -> bool {
        if let Some(prefix) = &self.prefix
            && !(path == prefix || path.starts_with(&format!("{prefix}/")))
        {
            return false;
        }
        if self.exclude.is_match(path) {
            return false;
        }
        if let Some(include) = &self.include {
            // An explicit include names the paths the caller wants, including directories the
            // search defaults would skip (`dist/**`).
            return include.is_match(path);
        }
        !self.default_exclude.is_match(path)
    }
}

/// One file in a tree: bytes, the executable bit, or a symlink whose target text is `data`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeFile {
    pub data: Vec<u8>,
    pub executable: bool,
    pub symlink: bool,
}

impl TreeFile {
    /// A regular file with the given bytes and executable bit.
    #[must_use]
    pub fn regular(data: Vec<u8>, executable: bool) -> Self {
        Self {
            data,
            executable,
            symlink: false,
        }
    }

    /// A symlink entry whose content is its target text.
    #[must_use]
    pub fn link(target: impl Into<Vec<u8>>) -> Self {
        Self {
            data: target.into(),
            executable: false,
            symlink: true,
        }
    }
}

/// An in-memory working tree, keyed by validated relative path.
pub type Tree = BTreeMap<String, TreeFile>;

/// Why a workspace operation was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WorkspaceError {
    #[error("{0}")]
    PathInvalid(String),
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    TooLarge(String),
    #[error("{0}")]
    EditConflict(String),
    #[error("{0}")]
    PatchInvalid(String),
    #[error("{0}")]
    PathProtected(String),
}

impl WorkspaceError {
    /// The stable error code this refusal renders as.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::PathInvalid(_) => "path_invalid",
            Self::Invalid(_) => "workspace_invalid",
            Self::TooLarge(_) => "workspace_too_large",
            Self::EditConflict(_) => "edit_conflict",
            Self::PatchInvalid(_) => "patch_invalid",
            Self::PathProtected(_) => "path_protected",
        }
    }

    /// The HTTP status this refusal maps to.
    #[must_use]
    pub fn status(&self) -> axum::http::StatusCode {
        match self {
            Self::PathInvalid(_) | Self::Invalid(_) => axum::http::StatusCode::BAD_REQUEST,
            Self::TooLarge(_) => axum::http::StatusCode::PAYLOAD_TOO_LARGE,
            Self::EditConflict(_) | Self::PatchInvalid(_) | Self::PathProtected(_) => {
                axum::http::StatusCode::CONFLICT
            }
        }
    }
}

/// Whether `path` names `root` itself or a file beneath it. An empty root covers the whole tree.
#[must_use]
pub fn path_under_root(path: &str, root: &str) -> bool {
    root.is_empty()
        || path == root
        || (path.len() > root.len()
            && path.starts_with(root)
            && path.as_bytes().get(root.len()) == Some(&b'/'))
}

/// Validate a relative path inside a workspace tree.
///
/// # Errors
///
/// `WorkspaceError::PathInvalid` when the path is empty, too long, absolute, contains a
/// backslash or NUL, or has a `.`, `..` or empty component.
pub fn validate_path(path: &str) -> Result<(), WorkspaceError> {
    if path.is_empty() || path.len() > 512 {
        return Err(WorkspaceError::PathInvalid(
            "file path must be 1..=512 characters".to_owned(),
        ));
    }
    if path.contains('\0') {
        return Err(WorkspaceError::PathInvalid(format!(
            "file path {path:?} contains NUL"
        )));
    }
    if path.starts_with('/') || path.contains('\\') || path.ends_with('/') {
        return Err(WorkspaceError::PathInvalid(format!(
            "file path {path:?} is not a relative file path"
        )));
    }
    for component in path.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return Err(WorkspaceError::PathInvalid(format!(
                "file path {path:?} escapes the workspace tree"
            )));
        }
    }
    Ok(())
}

/// Whether bytes are treated as binary: a NUL byte in the first 8 KiB, or invalid UTF-8.
#[must_use]
pub fn is_binary(data: &[u8]) -> bool {
    data.iter().take(8192).any(|&byte| byte == 0) || std::str::from_utf8(data).is_err()
}

/// Lowercase hex sha256 of bytes.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Whether `target` is a safe in-tree relative symlink target for a link stored at `link_path`.
///
/// Rejects absolute targets, backslashes, NUL, empty components and any `..` that would climb
/// above the tree root. The link is never followed; this only classifies the recorded text.
#[must_use]
pub fn safe_symlink_target(link_path: &str, target: &str) -> bool {
    if link_path.is_empty() || target.is_empty() || target.len() > 4096 {
        return false;
    }
    if target.starts_with('/') || target.contains('\\') || target.contains('\0') {
        return false;
    }
    let mut depth = link_path.split('/').count().saturating_sub(1);
    for component in target.split('/') {
        match component {
            "" => return false,
            "." => {}
            ".." => {
                if depth == 0 {
                    return false;
                }
                depth -= 1;
            }
            _ => depth += 1,
        }
    }
    true
}

/// Encode bytes as standard padded base64.
#[must_use]
pub fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(char::from(TABLE[usize::from(b0 >> 2)]));
        out.push(char::from(
            TABLE[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))],
        ));
        out.push(if chunk.len() > 1 {
            char::from(TABLE[usize::from(((b1 & 0x0f) << 2) | (b2 >> 6))])
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            char::from(TABLE[usize::from(b2 & 0x3f)])
        } else {
            '='
        });
    }
    out
}

/// Decode standard base64 with padding. Whitespace is refused; an empty string is empty bytes.
///
/// # Errors
///
/// `WorkspaceError::Invalid` when the text is not valid padded standard base64.
pub fn base64_decode(text: &str) -> Result<Vec<u8>, WorkspaceError> {
    if text.is_empty() {
        return Ok(Vec::new());
    }
    if !text.len().is_multiple_of(4) {
        return Err(WorkspaceError::Invalid(
            "base64 text length must be a multiple of 4".to_owned(),
        ));
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (index, chunk) in bytes.chunks(4).enumerate() {
        let last = index + 1 == bytes.len() / 4;
        let pad = chunk.iter().rev().take_while(|&&b| b == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return Err(WorkspaceError::Invalid("invalid base64 padding".to_owned()));
        }
        let mut values = [0u8; 4];
        for (slot, &byte) in values.iter_mut().zip(chunk) {
            *slot = match byte {
                b'A'..=b'Z' => byte - b'A',
                b'a'..=b'z' => byte - b'a' + 26,
                b'0'..=b'9' => byte - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                b'=' => 0,
                _ => {
                    return Err(WorkspaceError::Invalid(
                        "invalid base64 character".to_owned(),
                    ));
                }
            };
        }
        let triple = (u32::from(values[0]) << 18)
            | (u32::from(values[1]) << 12)
            | (u32::from(values[2]) << 6)
            | u32::from(values[3]);
        out.push(u8::try_from(triple >> 16).unwrap_or(0));
        if pad < 2 {
            out.push(u8::try_from((triple >> 8) & 0xff).unwrap_or(0));
        }
        if pad < 1 {
            out.push(u8::try_from(triple & 0xff).unwrap_or(0));
        }
    }
    Ok(out)
}

/// Decode a `gzip+base64` payload (the encoding a job's `result.files[]` uses) with a bounded
/// decompressed size, so a compressed bomb cannot exceed [`MAX_WORKSPACE_FILE_BYTES`].
pub(crate) fn decode_gzip_base64(path: &str, encoded: &str) -> Result<Vec<u8>, WorkspaceError> {
    use std::io::Read as _;
    let compressed = base64_decode(encoded)?;
    let mut decoder = flate2::read::GzDecoder::new(compressed.as_slice());
    let mut out = Vec::new();
    let limit = u64::try_from(MAX_WORKSPACE_FILE_BYTES).unwrap_or(u64::MAX) + 1;
    decoder
        .by_ref()
        .take(limit)
        .read_to_end(&mut out)
        .map_err(|error| {
            WorkspaceError::Invalid(format!(
                "write {path}: gzip+base64 payload is not valid gzip: {error}"
            ))
        })?;
    if out.len() > MAX_WORKSPACE_FILE_BYTES {
        return Err(WorkspaceError::TooLarge(format!(
            "write {path}: decoded gzip payload is over the {MAX_WORKSPACE_FILE_BYTES}-byte file cap"
        )));
    }
    Ok(out)
}

/// One edit operation, tagged by `op` so a typo is a parse error.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum EditOp {
    /// Create or replace a file. Exactly one of `text` or `base64` must be supplied. `encoding`
    /// describes how `base64` is encoded: `base64` (default, raw bytes) or `gzip+base64` (the
    /// encoding a job's `result.files[]` uses, so a caller can apply those files directly).
    Write {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        text: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base64: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        encoding: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        executable: Option<bool>,
    },
    /// Replace an exact anchor. Must match exactly once unless `replace_all` is set.
    Edit {
        path: String,
        old_text: String,
        new_text: String,
        #[serde(default)]
        replace_all: bool,
    },
    /// Apply a strict unified diff to an existing text file. No fuzz.
    Patch { path: String, diff: String },
    /// Ensure a directory exists. Workspace directories are implicit in file paths, so this
    /// validates the path and refuses a path occupied by an existing file (or beneath one); it
    /// stores no entry of its own and creates nothing until a file is written beneath it.
    Mkdir { path: String },
    /// Delete a file, or every file beneath a directory when `path` is a directory prefix.
    Delete { path: String },
    /// Rename a file, or every file beneath a directory when `from` is a directory prefix.
    /// The destination must not already exist.
    Move { from: String, to: String },
    /// Copy a file, or every file beneath a directory when `from` is a directory prefix.
    /// File bytes, executable bit and symlink target are preserved; the source is untouched.
    /// The destination must not already exist.
    Copy { from: String, to: String },
}

/// What one operation did.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct OpOutcome {
    pub op: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
}

/// The paths an operation set references, validated.
#[must_use]
pub fn op_paths(op: &EditOp) -> Vec<&str> {
    match op {
        EditOp::Write { path, .. }
        | EditOp::Edit { path, .. }
        | EditOp::Patch { path, .. }
        | EditOp::Mkdir { path }
        | EditOp::Delete { path } => vec![path.as_str()],
        EditOp::Move { from, to } | EditOp::Copy { from, to } => {
            vec![from.as_str(), to.as_str()]
        }
    }
}

/// The result of applying a batch to the referenced subset of a tree.
#[derive(Debug, Clone)]
pub struct ApplyOutcome {
    pub outcomes: Vec<OpOutcome>,
    /// Every referenced path that exists after the batch, with its final content.
    pub writes: BTreeMap<String, TreeFile>,
    /// Paths that exist in the workspace and must be removed (deleted or moved-from).
    pub deletes: Vec<String>,
    /// Files in the whole workspace after the batch.
    pub file_count: i64,
    /// Total bytes in the whole workspace after the batch.
    pub total_bytes: i64,
}

/// Whether `state` holds a file at exactly `path`.
fn file_at(state: &BTreeMap<String, Option<TreeFile>>, path: &str) -> bool {
    state.get(path).is_some_and(Option::is_some)
}

/// Every existing file whose path lies strictly beneath directory `prefix`.
fn children_under(state: &BTreeMap<String, Option<TreeFile>>, prefix: &str) -> Vec<String> {
    let needle = format!("{prefix}/");
    state
        .iter()
        .filter(|(path, slot)| slot.is_some() && path.starts_with(&needle))
        .map(|(path, _)| path.clone())
        .collect()
}

/// The first existing file that is a strict ancestor of `path`, if any (so a directory cannot
/// be created or targeted beneath a file).
fn blocking_file_ancestor(
    state: &BTreeMap<String, Option<TreeFile>>,
    path: &str,
) -> Option<String> {
    for (index, byte) in path.bytes().enumerate() {
        if byte == b'/' {
            let ancestor = &path[..index];
            if file_at(state, ancestor) {
                return Some(ancestor.to_owned());
            }
        }
    }
    None
}

/// Whether `path` is `root` itself or lies beneath it (the reverse of [`path_under_root`]).
fn path_under(prefix: &str, path: &str) -> bool {
    path == prefix
        || (path.len() > prefix.len()
            && path.starts_with(prefix)
            && path.as_bytes().get(prefix.len()) == Some(&b'/'))
}

/// Apply edit operations atomically to the referenced subset of a workspace.
///
/// `initial` must hold the current content of every path the batch references that exists in
/// the workspace (and nothing else is assumed to exist). `base_files`/`base_bytes` are the
/// whole-workspace totals before the batch; caps are checked on the resulting totals, so a batch
/// can never grow a workspace past [`MAX_WORKSPACE_FILES`] or [`MAX_WORKSPACE_BYTES`].
///
/// # Errors
///
/// `WorkspaceError` for an invalid path, an empty or oversized batch, a missing/ambiguous edit
/// anchor, a malformed or non-matching patch, or a cap violation.
pub fn apply_ops(
    initial: &Tree,
    base_files: i64,
    base_bytes: i64,
    ops: &[EditOp],
) -> Result<ApplyOutcome, WorkspaceError> {
    if ops.len() > MAX_APPLY_OPS {
        return Err(WorkspaceError::Invalid(format!(
            "ops carries {} operations, over the {MAX_APPLY_OPS}-operation cap",
            ops.len()
        )));
    }
    apply_bounded_ops(initial, base_files, base_bytes, ops)
}

/// [`apply_ops`] for a batch whose size the caller has already bounded (a job's change set).
///
/// # Errors
///
/// The same refusals as [`apply_ops`], except the operation cap.
#[allow(clippy::too_many_lines)] // reason: one sequential op loop; splitting scatters the atomic batch.
pub(crate) fn apply_bounded_ops(
    initial: &Tree,
    base_files: i64,
    base_bytes: i64,
    ops: &[EditOp],
) -> Result<ApplyOutcome, WorkspaceError> {
    if ops.is_empty() {
        return Err(WorkspaceError::Invalid(
            "ops must carry at least one operation".to_owned(),
        ));
    }
    for op in ops {
        for path in op_paths(op) {
            validate_path(path)?;
        }
    }

    // `state` covers every path that existed initially (Some) and every path the batch creates or
    // deletes. A path not in `state` is simply absent from the workspace.
    let mut state: BTreeMap<String, Option<TreeFile>> = initial
        .iter()
        .map(|(path, file)| (path.clone(), Some(file.clone())))
        .collect();
    let mut outcomes = Vec::with_capacity(ops.len());

    for op in ops {
        match op {
            EditOp::Write {
                path,
                text,
                base64,
                encoding,
                executable,
            } => {
                if text.is_some() && encoding.is_some() {
                    return Err(WorkspaceError::Invalid(format!(
                        "write {path}: encoding is only valid with base64"
                    )));
                }
                let data = match (text, base64) {
                    (Some(text), None) => text.as_bytes().to_vec(),
                    (None, Some(encoded)) => match encoding.as_deref().unwrap_or("base64") {
                        "base64" => base64_decode(encoded)?,
                        "gzip+base64" => decode_gzip_base64(path, encoded)?,
                        other => {
                            return Err(WorkspaceError::Invalid(format!(
                                "write {path}: encoding {other:?} is not supported (use base64 or gzip+base64)"
                            )));
                        }
                    },
                    (Some(_), Some(_)) => {
                        return Err(WorkspaceError::Invalid(format!(
                            "write {path}: supply text or base64, not both"
                        )));
                    }
                    (None, None) => {
                        return Err(WorkspaceError::Invalid(format!(
                            "write {path}: supply text or base64"
                        )));
                    }
                };
                if data.len() > MAX_WORKSPACE_FILE_BYTES {
                    return Err(WorkspaceError::TooLarge(format!(
                        "write {path}: {} bytes is over the {MAX_WORKSPACE_FILE_BYTES}-byte file cap",
                        data.len()
                    )));
                }
                let prior_exec = state
                    .get(path)
                    .and_then(|slot| slot.as_ref())
                    .is_some_and(|file| !file.symlink && file.executable);
                let file = TreeFile::regular(data, executable.unwrap_or(prior_exec));
                let sha = sha256_hex(&file.data);
                let bytes = u64::try_from(file.data.len()).unwrap_or(u64::MAX);
                state.insert(path.clone(), Some(file));
                outcomes.push(OpOutcome {
                    op: "write".to_owned(),
                    path: path.clone(),
                    from: None,
                    sha256: Some(sha),
                    bytes: Some(bytes),
                });
            }
            EditOp::Edit {
                path,
                old_text,
                new_text,
                replace_all,
            } => {
                if old_text.is_empty() {
                    return Err(WorkspaceError::Invalid(format!(
                        "edit {path}: old_text must not be empty"
                    )));
                }
                let file = existing_file(&state, path)?;
                if file.symlink {
                    return Err(WorkspaceError::Invalid(format!(
                        "edit {path}: the path is a symlink; write replaces it instead"
                    )));
                }
                let text = utf8_text(path, &file.data)?;
                let count = text.matches(old_text.as_str()).count();
                if count == 0 {
                    return Err(WorkspaceError::EditConflict(format!(
                        "edit {path}: old_text was not found"
                    )));
                }
                if !*replace_all && count > 1 {
                    return Err(WorkspaceError::EditConflict(format!(
                        "edit {path}: old_text matches {count} times; extend the anchor or set \
                         replace_all"
                    )));
                }
                let updated = if *replace_all {
                    text.replace(old_text.as_str(), new_text.as_str())
                } else {
                    text.replacen(old_text.as_str(), new_text.as_str(), 1)
                };
                let data = updated.into_bytes();
                if data.len() > MAX_WORKSPACE_FILE_BYTES {
                    return Err(WorkspaceError::TooLarge(format!(
                        "edit {path}: result is {} bytes, over the {MAX_WORKSPACE_FILE_BYTES}-byte cap",
                        data.len()
                    )));
                }
                let sha = sha256_hex(&data);
                let bytes = u64::try_from(data.len()).unwrap_or(u64::MAX);
                state.insert(path.clone(), Some(TreeFile::regular(data, file.executable)));
                outcomes.push(OpOutcome {
                    op: "edit".to_owned(),
                    path: path.clone(),
                    from: None,
                    sha256: Some(sha),
                    bytes: Some(bytes),
                });
            }
            EditOp::Patch { path, diff } => {
                let file = existing_file(&state, path)?;
                if file.symlink {
                    return Err(WorkspaceError::Invalid(format!(
                        "patch {path}: the path is a symlink; write replaces it instead"
                    )));
                }
                let text = utf8_text(path, &file.data)?;
                let updated = apply_unified_patch(text, diff).map_err(|message| {
                    WorkspaceError::PatchInvalid(format!("patch {path}: {message}"))
                })?;
                let data = updated.into_bytes();
                if data.len() > MAX_WORKSPACE_FILE_BYTES {
                    return Err(WorkspaceError::TooLarge(format!(
                        "patch {path}: result is {} bytes, over the {MAX_WORKSPACE_FILE_BYTES}-byte cap",
                        data.len()
                    )));
                }
                let sha = sha256_hex(&data);
                let bytes = u64::try_from(data.len()).unwrap_or(u64::MAX);
                state.insert(path.clone(), Some(TreeFile::regular(data, file.executable)));
                outcomes.push(OpOutcome {
                    op: "patch".to_owned(),
                    path: path.clone(),
                    from: None,
                    sha256: Some(sha),
                    bytes: Some(bytes),
                });
            }
            EditOp::Mkdir { path } => {
                if file_at(&state, path) {
                    return Err(WorkspaceError::EditConflict(format!(
                        "mkdir {path}: the path is an existing file"
                    )));
                }
                if let Some(file) = blocking_file_ancestor(&state, path) {
                    return Err(WorkspaceError::EditConflict(format!(
                        "mkdir {path}: ancestor {file:?} is a file"
                    )));
                }
                outcomes.push(OpOutcome {
                    op: "mkdir".to_owned(),
                    path: path.clone(),
                    from: None,
                    sha256: None,
                    bytes: None,
                });
            }
            EditOp::Delete { path } => {
                if file_at(&state, path) {
                    state.insert(path.clone(), None);
                } else {
                    let children = children_under(&state, path);
                    if children.is_empty() {
                        return Err(WorkspaceError::EditConflict(format!(
                            "path {path:?} does not exist in the workspace"
                        )));
                    }
                    for child in children {
                        state.insert(child, None);
                    }
                }
                outcomes.push(OpOutcome {
                    op: "delete".to_owned(),
                    path: path.clone(),
                    from: None,
                    sha256: None,
                    bytes: None,
                });
            }
            EditOp::Move { from, to } => {
                if from == to {
                    return Err(WorkspaceError::Invalid(format!(
                        "move {from}: source and destination are the same path"
                    )));
                }
                if file_at(&state, from) {
                    if file_at(&state, to)
                        || !children_under(&state, to).is_empty()
                        || blocking_file_ancestor(&state, to).is_some()
                    {
                        return Err(WorkspaceError::EditConflict(format!(
                            "move {from} -> {to}: destination already exists"
                        )));
                    }
                    let file = existing_file(&state, from)?;
                    state.insert(from.clone(), None);
                    state.insert(to.clone(), Some(file));
                    outcomes.push(OpOutcome {
                        op: "move".to_owned(),
                        path: to.clone(),
                        from: Some(from.clone()),
                        sha256: None,
                        bytes: None,
                    });
                } else {
                    let children = children_under(&state, from);
                    if children.is_empty() {
                        return Err(WorkspaceError::EditConflict(format!(
                            "path {from:?} does not exist in the workspace"
                        )));
                    }
                    if path_under(from, to) || path_under(to, from) {
                        return Err(WorkspaceError::Invalid(format!(
                            "move {from} -> {to}: a directory cannot be moved into itself, its \
                             descendant or its ancestor"
                        )));
                    }
                    if file_at(&state, to)
                        || !children_under(&state, to).is_empty()
                        || blocking_file_ancestor(&state, to).is_some()
                    {
                        return Err(WorkspaceError::EditConflict(format!(
                            "move {from} -> {to}: destination already exists"
                        )));
                    }
                    let mut moved = Vec::with_capacity(children.len());
                    for child in children {
                        let suffix = &child[from.len() + 1..];
                        let target = format!("{to}/{suffix}");
                        if file_at(&state, &target) {
                            return Err(WorkspaceError::EditConflict(format!(
                                "move {from} -> {to}: destination {target:?} already exists"
                            )));
                        }
                        let file = existing_file(&state, &child)?;
                        moved.push((child, target, file));
                    }
                    for (source, target, file) in moved {
                        state.insert(source, None);
                        state.insert(target, Some(file));
                    }
                    outcomes.push(OpOutcome {
                        op: "move".to_owned(),
                        path: to.clone(),
                        from: Some(from.clone()),
                        sha256: None,
                        bytes: None,
                    });
                }
            }
            EditOp::Copy { from, to } => {
                if from == to {
                    return Err(WorkspaceError::Invalid(format!(
                        "copy {from}: source and destination are the same path"
                    )));
                }
                if file_at(&state, from) {
                    if file_at(&state, to)
                        || !children_under(&state, to).is_empty()
                        || blocking_file_ancestor(&state, to).is_some()
                    {
                        return Err(WorkspaceError::EditConflict(format!(
                            "copy {from} -> {to}: destination already exists"
                        )));
                    }
                    let file = existing_file(&state, from)?;
                    let sha = sha256_hex(&file.data);
                    let bytes = u64::try_from(file.data.len()).unwrap_or(u64::MAX);
                    state.insert(to.clone(), Some(file));
                    outcomes.push(OpOutcome {
                        op: "copy".to_owned(),
                        path: to.clone(),
                        from: Some(from.clone()),
                        sha256: Some(sha),
                        bytes: Some(bytes),
                    });
                } else {
                    let children = children_under(&state, from);
                    if children.is_empty() {
                        return Err(WorkspaceError::EditConflict(format!(
                            "path {from:?} does not exist in the workspace"
                        )));
                    }
                    if path_under(from, to) {
                        return Err(WorkspaceError::Invalid(format!(
                            "copy {from} -> {to}: a directory cannot be copied into itself or its \
                             descendant"
                        )));
                    }
                    if path_under(to, from) {
                        return Err(WorkspaceError::Invalid(format!(
                            "copy {from} -> {to}: a directory cannot be copied into its ancestor"
                        )));
                    }
                    if file_at(&state, to)
                        || !children_under(&state, to).is_empty()
                        || blocking_file_ancestor(&state, to).is_some()
                    {
                        return Err(WorkspaceError::EditConflict(format!(
                            "copy {from} -> {to}: destination already exists"
                        )));
                    }
                    let mut copied = Vec::with_capacity(children.len());
                    for child in children {
                        let suffix = &child[from.len() + 1..];
                        let target = format!("{to}/{suffix}");
                        if file_at(&state, &target) {
                            return Err(WorkspaceError::EditConflict(format!(
                                "copy {from} -> {to}: destination {target:?} already exists"
                            )));
                        }
                        copied.push((target, existing_file(&state, &child)?));
                    }
                    for (target, file) in copied {
                        state.insert(target, Some(file));
                    }
                    outcomes.push(OpOutcome {
                        op: "copy".to_owned(),
                        path: to.clone(),
                        from: Some(from.clone()),
                        sha256: None,
                        bytes: None,
                    });
                }
            }
        }
    }

    let mut writes = BTreeMap::new();
    let mut deletes = Vec::new();
    let mut removed_count: i64 = 0;
    let mut removed_bytes: i64 = 0;
    let mut added_count: i64 = 0;
    let mut added_bytes: i64 = 0;
    for (path, slot) in &state {
        let existed = initial.contains_key(path);
        match slot {
            Some(file) => {
                let bytes = i64::try_from(file.data.len()).unwrap_or(i64::MAX);
                // An untouched file (identical to its initial bytes) need not be rewritten.
                if initial.get(path) != Some(file) {
                    writes.insert(path.clone(), file.clone());
                }
                if existed {
                    removed_count += 1;
                    removed_bytes +=
                        i64::try_from(initial.get(path).map_or(0, |old| old.data.len()))
                            .unwrap_or(0);
                }
                added_count += 1;
                added_bytes += bytes;
            }
            None => {
                if existed {
                    deletes.push(path.clone());
                    removed_count += 1;
                    removed_bytes +=
                        i64::try_from(initial.get(path).map_or(0, |old| old.data.len()))
                            .unwrap_or(0);
                }
            }
        }
    }
    let file_count = base_files - removed_count + added_count;
    let total_bytes = base_bytes - removed_bytes + added_bytes;
    if file_count > i64::try_from(MAX_WORKSPACE_FILES).unwrap_or(i64::MAX) {
        return Err(WorkspaceError::TooLarge(format!(
            "the workspace would carry {file_count} files, over the {MAX_WORKSPACE_FILES}-file cap"
        )));
    }
    if total_bytes > i64::try_from(MAX_WORKSPACE_BYTES).unwrap_or(i64::MAX) {
        return Err(WorkspaceError::TooLarge(format!(
            "the workspace would carry {total_bytes} bytes, over the {MAX_WORKSPACE_BYTES}-byte cap"
        )));
    }
    Ok(ApplyOutcome {
        outcomes,
        writes,
        deletes,
        file_count,
        total_bytes,
    })
}

/// [`apply_ops`] over a whole tree in memory (used by the worker's ephemeral overlay).
///
/// # Errors
///
/// The same classes as [`apply_ops`].
pub fn apply_ops_full(
    tree: &Tree,
    ops: &[EditOp],
) -> Result<(Tree, Vec<OpOutcome>), WorkspaceError> {
    let base_files = i64::try_from(tree.len()).unwrap_or(i64::MAX);
    let base_bytes = tree
        .values()
        .map(|file| i64::try_from(file.data.len()).unwrap_or(i64::MAX))
        .fold(0i64, i64::saturating_add);
    let outcome = apply_ops(tree, base_files, base_bytes, ops)?;
    let mut next = tree.clone();
    for path in &outcome.deletes {
        next.remove(path);
    }
    for (path, file) in outcome.writes {
        next.insert(path, file);
    }
    Ok((next, outcome.outcomes))
}

fn existing_file(
    state: &BTreeMap<String, Option<TreeFile>>,
    path: &str,
) -> Result<TreeFile, WorkspaceError> {
    match state.get(path) {
        Some(Some(file)) => Ok(file.clone()),
        _ => Err(WorkspaceError::EditConflict(format!(
            "path {path:?} does not exist in the workspace"
        ))),
    }
}

fn utf8_text<'a>(path: &str, data: &'a [u8]) -> Result<&'a str, WorkspaceError> {
    if is_binary(data) {
        return Err(WorkspaceError::Invalid(format!(
            "{path:?} is binary; edit and patch only apply to UTF-8 text (use write with base64)"
        )));
    }
    std::str::from_utf8(data).map_err(|_| WorkspaceError::Invalid(format!("{path:?} is not UTF-8")))
}

// ─────────────────────────────────────────────────────────────────────────────
// Unified diff: strict apply and generation
// ─────────────────────────────────────────────────────────────────────────────

/// Apply a unified diff to a UTF-8 text with strict context matching (no fuzz, no offset).
///
/// # Errors
///
/// A message naming the hunk that did not match or the malformed diff line.
#[allow(clippy::too_many_lines)] // reason: the hunk parser and applier share one cursor state.
pub fn apply_unified_patch(text: &str, diff: &str) -> Result<String, String> {
    let mut lines: Vec<String> = split_lines(text);
    let mut trailing_newline = text.is_empty() || text.ends_with('\n');
    let mut saw_hunk = false;
    let mut last_old_end: Option<usize> = None; // end of the previous hunk in original coordinates
    let mut delta: i64 = 0; // lines added by earlier hunks minus lines removed
    let diff_lines: Vec<&str> = diff.split('\n').collect();
    let mut index = 0usize;

    while index < diff_lines.len() {
        let line = diff_lines[index];
        if !line.starts_with("@@") {
            index += 1;
            continue;
        }
        saw_hunk = true;
        let header = parse_hunk_header(line)?;
        index += 1;
        let mut old_block: Vec<String> = Vec::new();
        let mut new_block: Vec<String> = Vec::new();
        let mut new_no_newline = false;
        let mut last_side: Option<char> = None;
        while index < diff_lines.len() && !diff_lines[index].starts_with("@@") {
            let raw = diff_lines[index];
            let counts_done =
                old_block.len() == header.old_count && new_block.len() == header.new_count;
            // A `\ No newline at end of file` marker belongs to the line just before it and may
            // follow the hunk's last counted line; consume it before stopping at the counts.
            if let Some(marker) = raw.strip_prefix('\\') {
                if marker.trim().starts_with("No newline at end of file") {
                    if matches!(last_side, Some('+' | ' ')) {
                        new_no_newline = true;
                    }
                    index += 1;
                    if counts_done {
                        break;
                    }
                    continue;
                }
                return Err(format!("unknown diff marker line {raw:?}"));
            }
            if counts_done {
                break;
            }
            // No header sniffing inside a hunk: a removed line whose content starts with `--`
            // is a line of the patch (`--- ...`), not a file header. The hunk's own line counts
            // say when it ends.
            let Some(prefix) = raw.chars().next() else {
                // An empty diff line is only valid as the trailing split artifact.
                if index + 1 == diff_lines.len() {
                    index += 1;
                    continue;
                }
                return Err("malformed diff line (empty)".to_owned());
            };
            let content = &raw[prefix.len_utf8()..];
            match prefix {
                ' ' => {
                    old_block.push(content.to_owned());
                    new_block.push(content.to_owned());
                    last_side = Some(' ');
                }
                '-' => {
                    old_block.push(content.to_owned());
                    last_side = Some('-');
                }
                '+' => {
                    new_block.push(content.to_owned());
                    last_side = Some('+');
                }
                _ => {
                    if old_block.is_empty() && new_block.is_empty() {
                        break;
                    }
                    return Err(format!("unexpected diff line {raw:?}"));
                }
            }
            index += 1;
        }
        if old_block.len() != header.old_count {
            return Err(format!(
                "hunk @@ -{},{} +{},{} @@ has {} old-side lines",
                header.old_start,
                header.old_count,
                header.new_start,
                header.new_count,
                old_block.len()
            ));
        }
        if new_block.len() != header.new_count {
            return Err(format!(
                "hunk @@ -{},{} +{},{} @@ has {} new-side lines",
                header.old_start,
                header.old_count,
                header.new_start,
                header.new_count,
                new_block.len()
            ));
        }
        let old_index = if header.old_count == 0 {
            header.old_start
        } else {
            header.old_start.saturating_sub(1)
        };
        if let Some(expected) = last_old_end
            && old_index < expected
        {
            return Err("hunks are overlapping or out of order".to_owned());
        }
        last_old_end = Some(old_index + header.old_count);
        let shifted = i64::try_from(old_index)
            .unwrap_or(i64::MAX)
            .saturating_add(delta);
        let start = usize::try_from(shifted).map_err(|_| "hunk position underflowed".to_owned())?;
        if start + old_block.len() > lines.len() {
            return Err(format!(
                "hunk at old line {} runs past the {} lines of the file",
                header.old_start,
                lines.len()
            ));
        }
        for (offset, expected) in old_block.iter().enumerate() {
            if &lines[start + offset] != expected {
                return Err(format!(
                    "hunk at old line {} does not match the file at line {} (expected {:?}, found {:?})",
                    header.old_start,
                    start + offset + 1,
                    expected,
                    lines[start + offset]
                ));
            }
        }
        let new_len = new_block.len();
        let old_len = old_block.len();
        lines.splice(start..start + old_len, new_block);
        delta = delta
            .saturating_add(i64::try_from(new_len).unwrap_or(i64::MAX))
            .saturating_sub(i64::try_from(old_len).unwrap_or(i64::MAX));
        // A hunk that reaches the end of the resulting file decides the trailing newline: its
        // new-side last line lacks one exactly when the diff says so.
        if start + new_len == lines.len() && new_len > 0 && last_side.is_some() {
            trailing_newline = !new_no_newline;
        }
    }
    if !saw_hunk {
        return Err("diff carries no hunk header (@@ ... @@)".to_owned());
    }
    Ok(join_lines(&lines, trailing_newline))
}

struct HunkHeader {
    old_start: usize,
    old_count: usize,
    new_start: usize,
    new_count: usize,
}

fn parse_hunk_header(line: &str) -> Result<HunkHeader, String> {
    let rest = line
        .strip_prefix("@@")
        .ok_or_else(|| format!("not a hunk header: {line:?}"))?;
    let Some(end) = rest.find("@@") else {
        return Err(format!("hunk header has no closing @@: {line:?}"));
    };
    let range_part = rest[..end].trim();
    let mut pieces = range_part.split_whitespace();
    let old = pieces
        .next()
        .and_then(|part| part.strip_prefix('-'))
        .ok_or_else(|| format!("hunk header has no old range: {line:?}"))?;
    let new = pieces
        .next()
        .and_then(|part| part.strip_prefix('+'))
        .ok_or_else(|| format!("hunk header has no new range: {line:?}"))?;
    let (old_start, old_count) = parse_range(old)?;
    let (new_start, new_count) = parse_range(new)?;
    Ok(HunkHeader {
        old_start,
        old_count,
        new_start,
        new_count,
    })
}

fn parse_range(range: &str) -> Result<(usize, usize), String> {
    if let Some((start, count)) = range.split_once(',') {
        let start: usize = start
            .parse()
            .map_err(|_| format!("bad range start in {range:?}"))?;
        let count: usize = count
            .parse()
            .map_err(|_| format!("bad range count in {range:?}"))?;
        Ok((start, count))
    } else {
        let start: usize = range
            .parse()
            .map_err(|_| format!("bad range start in {range:?}"))?;
        Ok((start, 1))
    }
}

fn split_lines(text: &str) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut lines: Vec<String> = text.split('\n').map(str::to_owned).collect();
    if text.ends_with('\n') {
        lines.pop();
    }
    lines
}

fn join_lines(lines: &[String], trailing_newline: bool) -> String {
    let mut out = lines.join("\n");
    if trailing_newline && !lines.is_empty() {
        out.push('\n');
    }
    out
}

/// The diff result for one workspace tree against its base snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DiffSummary {
    pub files_changed: u64,
    pub insertions: u64,
    pub deletions: u64,
    pub added: Vec<String>,
    pub modified: Vec<String>,
    pub removed: Vec<String>,
    pub diff: String,
    pub truncated: bool,
}

/// Diff two maps of path → bytes. Only non-binary pairs produce text hunks; binary changes are
/// counted and listed but carry no textual diff.
#[must_use]
#[allow(clippy::too_many_lines)] // reason: add/modify/remove share one path loop and cap.
pub fn diff_trees(
    base: &BTreeMap<String, Vec<u8>>,
    current: &BTreeMap<String, Vec<u8>>,
    filter: Option<&BTreeSet<String>>,
) -> DiffSummary {
    let mut added = Vec::new();
    let mut modified = Vec::new();
    let mut removed = Vec::new();
    let mut insertions = 0u64;
    let mut deletions = 0u64;
    let mut diff_text = String::new();
    let mut truncated = false;

    let mut paths: BTreeSet<&String> = BTreeSet::new();
    paths.extend(base.keys());
    paths.extend(current.keys());
    for path in paths {
        if let Some(filter) = filter
            && !filter.contains(path)
        {
            continue;
        }
        match (base.get(path), current.get(path)) {
            (None, Some(new)) => {
                added.push(path.clone());
                let text = std::str::from_utf8(new).ok();
                if let Some(text) = text
                    && !is_binary(new)
                {
                    let piece = TextDiff::from_lines("", text)
                        .unified_diff()
                        .context_radius(3)
                        .header(&format!("a/{path}"), &format!("b/{path}"))
                        .to_string();
                    for line in piece.lines() {
                        if line.starts_with('+') && !line.starts_with("+++") {
                            insertions += 1;
                        }
                    }
                    append_capped(&mut diff_text, &piece, &mut truncated);
                }
            }
            (Some(old), None) => {
                removed.push(path.clone());
                if !is_binary(old)
                    && let Ok(text) = std::str::from_utf8(old)
                {
                    {
                        let piece = TextDiff::from_lines(text, "")
                            .unified_diff()
                            .context_radius(3)
                            .header(&format!("a/{path}"), &format!("b/{path}"))
                            .to_string();
                        for line in piece.lines() {
                            if line.starts_with('-') && !line.starts_with("---") {
                                deletions += 1;
                            }
                        }
                        append_capped(&mut diff_text, &piece, &mut truncated);
                    }
                }
            }
            (Some(old), Some(new)) if old != new => {
                modified.push(path.clone());
                let old_text = std::str::from_utf8(old).ok().filter(|_| !is_binary(old));
                let new_text = std::str::from_utf8(new).ok().filter(|_| !is_binary(new));
                if let (Some(old_text), Some(new_text)) = (old_text, new_text) {
                    let diff = TextDiff::from_lines(old_text, new_text);
                    for change in diff.iter_all_changes() {
                        match change.tag() {
                            ChangeTag::Insert => insertions += 1,
                            ChangeTag::Delete => deletions += 1,
                            ChangeTag::Equal => {}
                        }
                    }
                    let piece = diff
                        .unified_diff()
                        .context_radius(3)
                        .header(&format!("a/{path}"), &format!("b/{path}"))
                        .to_string();
                    append_capped(&mut diff_text, &piece, &mut truncated);
                }
            }
            _ => {}
        }
    }
    added.sort();
    modified.sort();
    removed.sort();
    DiffSummary {
        files_changed: (added.len() + modified.len() + removed.len()) as u64,
        insertions,
        deletions,
        added,
        modified,
        removed,
        diff: diff_text,
        truncated,
    }
}

fn append_capped(buffer: &mut String, piece: &str, truncated: &mut bool) {
    if *truncated {
        return;
    }
    if buffer.len() + piece.len() <= MAX_DIFF_BYTES {
        buffer.push_str(piece);
        return;
    }
    let remaining = MAX_DIFF_BYTES.saturating_sub(buffer.len());
    let mut cut = remaining.min(piece.len());
    while cut > 0 && !piece.is_char_boundary(cut) {
        cut -= 1;
    }
    buffer.push_str(&piece[..cut]);
    *truncated = true;
}

/// Merge a batch diff into an aggregate, keeping the [`MAX_DIFF_BYTES`] text cap.
pub fn merge_diff(into: &mut DiffSummary, mut piece: DiffSummary) {
    into.files_changed += piece.files_changed;
    into.insertions += piece.insertions;
    into.deletions += piece.deletions;
    into.added.append(&mut piece.added);
    into.modified.append(&mut piece.modified);
    into.removed.append(&mut piece.removed);
    if !piece.truncated && !into.truncated {
        append_capped(&mut into.diff, &piece.diff, &mut into.truncated);
    } else {
        into.truncated = true;
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Search
// ─────────────────────────────────────────────────────────────────────────────

/// Compiled size a regular expression may reach. Matching costs at most this times the line
/// length, so both are bounded: a larger program may only see shorter lines.
const MAX_REGEX_BYTES: usize = 1024 * 1024;
const SMALL_REGEX_BYTES: usize = 256 * 1024;
/// Longest line a regular expression within `SMALL_REGEX_BYTES` is matched against.
const MAX_REGEX_LINE_BYTES: usize = 512 * 1024;
/// Longest line a larger regular expression is matched against.
const MAX_LARGE_REGEX_LINE_BYTES: usize = 64 * 1024;

/// One search request. `pattern` is a fixed string unless `regex` is true.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchQuery {
    pub pattern: String,
    #[serde(default)]
    pub regex: bool,
    #[serde(default)]
    pub case_sensitive: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_lines: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_results: Option<usize>,
}

/// One search hit: one matching line per hit.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SearchHit {
    pub path: String,
    pub line: u64,
    pub column: u64,
    pub text: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context: Vec<String>,
}

/// A compiled search: the pattern and the path filters.
pub struct CompiledSearch {
    matcher: Regex,
    /// Longer lines are reported as skipped, not matched.
    max_line_bytes: usize,
    paths: PathFilter,
    context_lines: usize,
    max_results: usize,
}

/// What [`CompiledSearch::scan_lines`] did with one file.
#[derive(Debug, Default)]
pub struct LineScan {
    pub hits: Vec<SearchHit>,
    /// Lines too long to match the regular expression against within bounds.
    pub lines_skipped: u64,
    /// Set when `stop` ended the scan before the last line: the number of finished lines.
    pub stopped_after: Option<u64>,
}

impl CompiledSearch {
    /// Compile a query, rejecting an invalid pattern, glob or over-range option.
    ///
    /// # Errors
    ///
    /// `WorkspaceError::Invalid` naming the bad field.
    pub fn compile(query: &SearchQuery) -> Result<Self, WorkspaceError> {
        if query.pattern.is_empty() {
            return Err(WorkspaceError::Invalid(
                "search pattern must not be empty".to_owned(),
            ));
        }
        if query.pattern.len() > 4096 {
            return Err(WorkspaceError::Invalid(
                "search pattern is over the 4096-byte cap".to_owned(),
            ));
        }
        let case_insensitive = !query.case_sensitive.unwrap_or(true);
        let (matcher, max_line_bytes) = if query.regex {
            let build = |size_limit| {
                RegexBuilder::new(&query.pattern)
                    .case_insensitive(case_insensitive)
                    .size_limit(size_limit)
                    .build()
            };
            match build(SMALL_REGEX_BYTES) {
                Ok(matcher) => (matcher, MAX_REGEX_LINE_BYTES),
                Err(regex::Error::CompiledTooBig(_)) => {
                    let matcher = build(MAX_REGEX_BYTES).map_err(|err| {
                        WorkspaceError::Invalid(format!("invalid regular expression: {err}"))
                    })?;
                    (matcher, MAX_LARGE_REGEX_LINE_BYTES)
                }
                Err(err) => {
                    return Err(WorkspaceError::Invalid(format!(
                        "invalid regular expression: {err}"
                    )));
                }
            }
        } else {
            let matcher = RegexBuilder::new(&regex::escape(&query.pattern))
                .case_insensitive(case_insensitive)
                .build()
                .map_err(|err| WorkspaceError::Invalid(format!("invalid search: {err}")))?;
            (matcher, usize::MAX)
        };
        let context_lines = query.context_lines.unwrap_or(0);
        if context_lines > MAX_CONTEXT_LINES {
            return Err(WorkspaceError::Invalid(format!(
                "context_lines must be 0..={MAX_CONTEXT_LINES}"
            )));
        }
        let max_results = query.max_results.unwrap_or(DEFAULT_SEARCH_RESULTS);
        if max_results == 0 || max_results > MAX_SEARCH_RESULTS {
            return Err(WorkspaceError::Invalid(format!(
                "max_results must be 1..={MAX_SEARCH_RESULTS}"
            )));
        }
        let widest = MAX_SEARCH_OUTPUT_LINES / (2 * context_lines + 1);
        if max_results > widest {
            return Err(WorkspaceError::Invalid(format!(
                "with context_lines {context_lines}, max_results must be at most {widest}"
            )));
        }
        let paths = PathFilter::new(query.path_prefix.as_deref(), &query.include, &query.exclude)?;
        Ok(Self {
            matcher,
            max_line_bytes,
            paths,
            context_lines,
            max_results,
        })
    }

    /// Whether `path` passes the path filters.
    #[must_use]
    pub fn matches_path(&self, path: &str) -> bool {
        self.paths.matches(path)
    }

    /// The requested hit cap.
    #[must_use]
    pub fn max_results(&self) -> usize {
        self.max_results
    }

    /// Scan one text file and collect hits until `remaining` hits exist.
    #[must_use]
    pub fn search_text(&self, path: &str, text: &str, remaining: usize) -> Vec<SearchHit> {
        self.scan_lines(path, text, 0, remaining, |_| false).hits
    }

    /// Scan one text file from line `after_line + 1` until `remaining` hits exist or `stop`,
    /// called with the size of each finished line, returns true. At least one line is finished.
    #[must_use]
    pub fn scan_lines(
        &self,
        path: &str,
        text: &str,
        after_line: u64,
        remaining: usize,
        mut stop: impl FnMut(usize) -> bool,
    ) -> LineScan {
        let lines: Vec<&str> = text.split('\n').collect();
        let skip = usize::try_from(after_line).unwrap_or(usize::MAX);
        let mut scan = LineScan::default();
        for (index, line) in lines.iter().enumerate().skip(skip) {
            if scan.hits.len() >= remaining {
                break;
            }
            if line.len() > self.max_line_bytes {
                scan.lines_skipped += 1;
            } else if let Some(found) = self.matcher.find(line) {
                scan.hits.push(self.hit(path, &lines, index, found.start()));
            }
            if stop(line.len() + 1) && index + 1 < lines.len() {
                scan.stopped_after = Some(u64::try_from(index + 1).unwrap_or(u64::MAX));
                break;
            }
        }
        scan
    }

    fn hit(&self, path: &str, lines: &[&str], index: usize, start: usize) -> SearchHit {
        let mut context = Vec::new();
        if self.context_lines > 0 {
            let first = index.saturating_sub(self.context_lines);
            let end = (index + self.context_lines + 1).min(lines.len());
            for (ctx_index, ctx_line) in lines.iter().enumerate().take(end).skip(first) {
                if ctx_index != index {
                    context.push(truncate_hit_line(ctx_line));
                }
            }
        }
        SearchHit {
            path: path.to_owned(),
            line: u64::try_from(index + 1).unwrap_or(u64::MAX),
            column: u64::try_from(start + 1).unwrap_or(u64::MAX),
            text: truncate_hit_line(lines[index]),
            context,
        }
    }
}

fn truncate_hit_line(line: &str) -> String {
    let trimmed = line.trim_end_matches('\r');
    if trimmed.len() <= MAX_HIT_LINE_BYTES {
        return trimmed.to_owned();
    }
    let mut cut = MAX_HIT_LINE_BYTES;
    while cut > 0 && !trimmed.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}…", &trimmed[..cut])
}

fn build_glob_set(patterns: &[String]) -> Result<GlobSet, WorkspaceError> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        let glob = Glob::new(pattern)
            .map_err(|err| WorkspaceError::Invalid(format!("invalid glob {pattern:?}: {err}")))?;
        builder.add(glob);
    }
    builder
        .build()
        .map_err(|err| WorkspaceError::Invalid(format!("invalid glob set: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(files: &[(&str, &str)]) -> Tree {
        files
            .iter()
            .map(|(path, text)| {
                (
                    (*path).to_owned(),
                    TreeFile::regular(text.as_bytes().to_vec(), false),
                )
            })
            .collect()
    }

    #[test]
    fn a_wide_context_is_allowed_but_cannot_multiply_the_response() {
        let query = |context_lines: usize, max_results: Option<usize>| SearchQuery {
            pattern: "x".to_owned(),
            regex: false,
            case_sensitive: None,
            path_prefix: None,
            include: Vec::new(),
            exclude: Vec::new(),
            context_lines: Some(context_lines),
            max_results,
        };
        for (context, results) in [(5, Some(500)), (20, None), (20, Some(134))] {
            assert!(CompiledSearch::compile(&query(context, results)).is_ok());
        }
        for (context, results) in [(21, None), (20, Some(135)), (6, Some(500))] {
            assert!(CompiledSearch::compile(&query(context, results)).is_err());
        }
    }

    #[test]
    fn base64_encode_round_trips_and_rejects_junk() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"hi"), "aGk=");
        assert_eq!(base64_encode(b"hello"), "aGVsbG8=");
        assert_eq!(base64_encode(&[0, 1, 2, 3]), "AAECAw==");
        assert_eq!(
            base64_decode(&base64_encode(&[0, 255, 128, 7, 9])).unwrap(),
            vec![0, 255, 128, 7, 9]
        );
    }

    #[test]
    fn symlink_targets_stay_inside_the_tree() {
        for (link, target) in [
            ("link.txt", "target.txt"),
            ("dir/link.txt", "../target.txt"),
            ("a/b/link", "../../c/d"),
        ] {
            assert!(safe_symlink_target(link, target), "{link} -> {target}");
        }
        for (link, target) in [
            ("link", "../escape"),
            ("dir/link", "../../escape"),
            ("link", "/etc/passwd"),
            ("link", ""),
            ("link", "a//b"),
            ("link", "a/"),
            ("link", "a\\b"),
            ("link", "a\0b"),
        ] {
            assert!(!safe_symlink_target(link, target), "{link} -> {target}");
        }
    }

    #[test]
    fn symlinks_are_not_edited_in_place_but_move_and_delete_work() {
        let mut initial = tree(&[("keep.txt", "x\n")]);
        initial.insert("link.txt".to_owned(), TreeFile::link("keep.txt"));
        let err = apply_ops(
            &initial,
            2,
            8,
            &[EditOp::Edit {
                path: "link.txt".to_owned(),
                old_text: "keep".to_owned(),
                new_text: "other".to_owned(),
                replace_all: false,
            }],
        )
        .unwrap_err();
        assert!(matches!(err, WorkspaceError::Invalid(_)), "{err}");
        let outcome = apply_ops(
            &initial,
            2,
            8,
            &[EditOp::Move {
                from: "link.txt".to_owned(),
                to: "moved.txt".to_owned(),
            }],
        )
        .unwrap();
        assert!(outcome.writes["moved.txt"].symlink);
        assert_eq!(outcome.writes["moved.txt"].data, b"keep.txt");
    }

    #[test]
    fn paths_that_escape_are_refused() {
        for bad in ["", "/abs", "a/../b", "a//b", "a/./b", "a/", "a\\b", "a\0b"] {
            assert!(
                matches!(validate_path(bad), Err(WorkspaceError::PathInvalid(_))),
                "{bad:?}"
            );
        }
        for good in ["Cargo.toml", "src/lib.rs", "a/b/c.txt"] {
            assert!(validate_path(good).is_ok(), "{good}");
        }
    }

    #[test]
    fn base64_round_trips_and_rejects_junk() {
        assert_eq!(base64_decode("").unwrap(), b"");
        assert_eq!(base64_decode("aGk=").unwrap(), b"hi");
        assert_eq!(base64_decode("aGVsbG8=").unwrap(), b"hello");
        assert!(base64_decode("aGk").is_err());
        assert!(base64_decode("a*==").is_err());
    }

    #[test]
    fn write_edit_delete_move_compose_in_one_batch() {
        let initial = tree(&[("a.txt", "hello world\n"), ("b.txt", "keep\n")]);
        let ops = vec![
            EditOp::Write {
                path: "c.txt".to_owned(),
                text: Some("new file\n".to_owned()),
                base64: None,
                encoding: None,
                executable: None,
            },
            EditOp::Edit {
                path: "a.txt".to_owned(),
                old_text: "world".to_owned(),
                new_text: "there".to_owned(),
                replace_all: false,
            },
            EditOp::Move {
                from: "b.txt".to_owned(),
                to: "moved.txt".to_owned(),
            },
            EditOp::Delete {
                path: "c.txt".to_owned(),
            },
        ];
        let outcome = apply_ops(&initial, 2, 18, &ops).unwrap();
        assert_eq!(outcome.file_count, 2);
        assert_eq!(outcome.writes["a.txt"].data, b"hello there\n");
        assert!(outcome.writes.contains_key("moved.txt"));
        assert!(outcome.deletes.contains(&"b.txt".to_owned()));
        assert!(!outcome.writes.contains_key("c.txt"));
    }

    #[test]
    fn edit_refuses_absent_or_ambiguous_anchor() {
        let initial = tree(&[("a.txt", "x x\n")]);
        let absent = apply_ops(
            &initial,
            1,
            4,
            &[EditOp::Edit {
                path: "a.txt".to_owned(),
                old_text: "y".to_owned(),
                new_text: "z".to_owned(),
                replace_all: false,
            }],
        )
        .unwrap_err();
        assert!(matches!(absent, WorkspaceError::EditConflict(_)));
        let ambiguous = apply_ops(
            &initial,
            1,
            4,
            &[EditOp::Edit {
                path: "a.txt".to_owned(),
                old_text: "x".to_owned(),
                new_text: "z".to_owned(),
                replace_all: false,
            }],
        )
        .unwrap_err();
        assert!(matches!(ambiguous, WorkspaceError::EditConflict(_)));
        let all = apply_ops(
            &initial,
            1,
            4,
            &[EditOp::Edit {
                path: "a.txt".to_owned(),
                old_text: "x".to_owned(),
                new_text: "z".to_owned(),
                replace_all: true,
            }],
        )
        .unwrap();
        assert_eq!(all.writes["a.txt"].data, b"z z\n");
    }

    #[test]
    fn patch_applies_strict_hunks() {
        let file = "line1\nline2\nline3\nline4\n";
        let diff = "--- a/f.txt\n+++ b/f.txt\n@@ -2,3 +2,3 @@\n line2\n-line3\n+LINE3\n line4\n";
        let out = apply_unified_patch(file, diff).unwrap();
        assert_eq!(out, "line1\nline2\nLINE3\nline4\n");
        let bad = "--- a/f.txt\n+++ b/f.txt\n@@ -2,3 +2,3 @@\n line2\n-lineX\n+LINE3\n line4\n";
        assert!(apply_unified_patch(file, bad).is_err());
    }

    #[test]
    fn patch_removes_double_dash_line() {
        let file = "-- old comment\nkeep\n";
        let diff = "--- a/f.sql\n+++ b/f.sql\n@@ -1,2 +1,1 @@\n--- old comment\n keep\n";
        let out = apply_unified_patch(file, diff).unwrap();
        assert_eq!(out, "keep\n");
    }

    #[test]
    fn patch_inserts_at_start_and_handles_missing_newline() {
        let out = apply_unified_patch(
            "b\n",
            "--- a/f\n+++ b/f\n@@ -0,0 +1 @@\n+a\n@@ -1 +1,2 @@\n b\n+c\n",
        )
        .unwrap();
        assert_eq!(out, "a\nb\nc\n");
        let out = apply_unified_patch(
            "a\nb\n",
            "--- a/f\n+++ b/f\n@@ -1,2 +1,2 @@\n a\n-b\n\\ No newline at end of file\n+B\n\\ No newline at end of file\n",
        )
        .unwrap();
        assert_eq!(out, "a\nB");
    }

    #[test]
    fn diff_reports_added_modified_removed_and_counts() {
        let mut base = BTreeMap::new();
        base.insert("a.txt".to_owned(), b"one\ntwo\n".to_vec());
        base.insert("gone.txt".to_owned(), b"bye\n".to_vec());
        let mut current = BTreeMap::new();
        current.insert("a.txt".to_owned(), b"one\nTWO\n".to_vec());
        current.insert("new.txt".to_owned(), b"hi\n".to_vec());
        let summary = diff_trees(&base, &current, None);
        assert_eq!(summary.added, vec!["new.txt"]);
        assert_eq!(summary.modified, vec!["a.txt"]);
        assert_eq!(summary.removed, vec!["gone.txt"]);
        assert_eq!(summary.insertions, 2);
        assert_eq!(summary.deletions, 2);
        assert!(!summary.truncated);
    }

    #[test]
    fn search_handles_literal_regex_globs_limits_and_binary() {
        let query = |pattern: &str| SearchQuery {
            pattern: pattern.to_owned(),
            regex: false,
            case_sensitive: Some(true),
            path_prefix: None,
            include: vec![],
            exclude: vec![],
            context_lines: None,
            max_results: None,
        };
        let literal = CompiledSearch::compile(&query("a.c")).unwrap();
        assert!(literal.matches_path("src/a.rs"));
        assert!(!literal.matches_path("target/a.rs"));
        assert!(!literal.matches_path("node_modules/a.js"));
        let hits = literal.search_text("src/a.rs", "x a.c y\nno\na.c a.c\n", 10);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].line, 1);
        assert_eq!(hits[0].column, 3);

        let mut regex_query = query("^fn\\s+main");
        regex_query.regex = true;
        let regex = CompiledSearch::compile(&regex_query).unwrap();
        assert_eq!(regex.search_text("x.rs", "fn main() {}\n", 10).len(), 1);
        assert_eq!(regex.search_text("x.rs", "fn  main() {}\n", 10).len(), 1);

        let mut globbed = query("hit");
        globbed.include = vec!["src/**/*.rs".to_owned()];
        let compiled = CompiledSearch::compile(&globbed).unwrap();
        assert!(compiled.matches_path("src/lib.rs"));
        assert!(!compiled.matches_path("tests/lib.rs"));

        let mut limited = query("x");
        limited.max_results = Some(1);
        let compiled = CompiledSearch::compile(&limited).unwrap();
        assert_eq!(compiled.max_results(), 1);

        let bad = CompiledSearch::compile(&SearchQuery {
            pattern: "(".to_owned(),
            regex: true,
            ..query("x")
        });
        assert!(bad.is_err());
        let bad_glob = CompiledSearch::compile(&SearchQuery {
            include: vec!["[".to_owned()],
            ..query("x")
        });
        assert!(bad_glob.is_err());
    }

    #[test]
    fn workspace_entry_and_byte_caps_accept_the_boundary_and_refuse_one_over() {
        let write = || {
            vec![EditOp::Write {
                path: "a.txt".to_owned(),
                text: Some("x".to_owned()),
                base64: None,
                encoding: None,
                executable: None,
            }]
        };
        let max_files = i64::try_from(MAX_WORKSPACE_FILES).expect("fits");
        let err = apply_ops(&Tree::new(), max_files, 0, &write()).unwrap_err();
        assert!(matches!(err, WorkspaceError::TooLarge(_)), "{err}");
        let boundary = apply_ops(&Tree::new(), max_files - 1, 0, &write()).unwrap();
        assert_eq!(boundary.file_count, max_files);

        let max_bytes = i64::try_from(MAX_WORKSPACE_BYTES).expect("fits");
        let err = apply_ops(&Tree::new(), 0, max_bytes, &write()).unwrap_err();
        assert!(matches!(err, WorkspaceError::TooLarge(_)), "{err}");
        let boundary = apply_ops(&Tree::new(), 0, max_bytes - 1, &write()).unwrap();
        assert_eq!(boundary.total_bytes, max_bytes);
    }

    #[test]
    fn caps_refuse_growth_past_the_file_cap() {
        let initial = tree(&[("a.txt", "x")]);
        let ops: Vec<EditOp> = vec![EditOp::Write {
            path: "big.txt".to_owned(),
            text: Some("y".repeat(MAX_WORKSPACE_FILE_BYTES + 1)),
            base64: None,
            encoding: None,
            executable: None,
        }];
        let err = apply_ops(&initial, 1, 1, &ops).unwrap_err();
        assert!(matches!(err, WorkspaceError::TooLarge(_)));
    }

    #[test]
    fn write_accepts_gzip_base64_payloads_from_job_results() {
        use std::io::Write as _;
        let text = "formatted source\n";
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(text.as_bytes()).unwrap();
        let compressed = gz.finish().unwrap();
        let payload = {
            const TABLE: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut out = String::new();
            for chunk in compressed.chunks(3) {
                let b = [
                    chunk[0],
                    *chunk.get(1).unwrap_or(&0),
                    *chunk.get(2).unwrap_or(&0),
                ];
                out.push(TABLE[(b[0] >> 2) as usize] as char);
                out.push(TABLE[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
                out.push(if chunk.len() > 1 {
                    TABLE[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char
                } else {
                    '='
                });
                out.push(if chunk.len() > 2 {
                    TABLE[(b[2] & 63) as usize] as char
                } else {
                    '='
                });
            }
            out
        };
        let ops = vec![EditOp::Write {
            path: "src/main.rs".to_owned(),
            text: None,
            base64: Some(payload.clone()),
            encoding: Some("gzip+base64".to_owned()),
            executable: None,
        }];
        let outcome = apply_ops(&Tree::new(), 0, 0, &ops).unwrap();
        assert_eq!(outcome.writes["src/main.rs"].data, text.as_bytes());
        // A corrupt gzip payload is a workspace_invalid refusal.
        let bad = vec![EditOp::Write {
            path: "src/main.rs".to_owned(),
            text: None,
            base64: Some("aGk=".to_owned()),
            encoding: Some("gzip+base64".to_owned()),
            executable: None,
        }];
        assert!(matches!(
            apply_ops(&Tree::new(), 0, 0, &bad),
            Err(WorkspaceError::Invalid(_))
        ));
        assert!(apply_ops(&Tree::new(), 0, 0, &ops).is_ok());
        let _ = payload;
    }

    #[test]
    fn mkdir_directory_move_and_directory_delete_work_in_one_batch() {
        let initial = tree(&[
            ("docs/guide.md", "guide\n"),
            ("docs/api/ref.md", "ref\n"),
            ("keep.txt", "keep\n"),
        ]);
        let ops = vec![
            EditOp::Mkdir {
                path: "docs/gen".to_owned(),
            },
            EditOp::Move {
                from: "docs/api".to_owned(),
                to: "reference".to_owned(),
            },
            EditOp::Delete {
                path: "docs/guide.md".to_owned(),
            },
        ];
        let outcome = apply_ops(&initial, 3, 17, &ops).unwrap();
        assert_eq!(outcome.file_count, 2);
        assert!(outcome.writes.contains_key("reference/ref.md"));
        assert!(!outcome.writes.contains_key("docs/api/ref.md"));
        assert!(outcome.deletes.contains(&"docs/api/ref.md".to_owned()));
        assert!(outcome.deletes.contains(&"docs/guide.md".to_owned()));
        assert_eq!(outcome.outcomes[0].op, "mkdir");
        assert_eq!(outcome.outcomes[1].op, "move");
        assert_eq!(outcome.outcomes[1].from.as_deref(), Some("docs/api"));
        assert_eq!(outcome.outcomes[1].path, "reference");

        // Whole-directory delete removes every file beneath it.
        let after: Tree = initial
            .iter()
            .map(|(path, file)| (path.replace("docs/api", "reference"), file.clone()))
            .filter(|(path, _)| path.as_str() != "docs/guide.md")
            .collect();
        let deleted = apply_ops(
            &after,
            2,
            9,
            &[EditOp::Delete {
                path: "reference".to_owned(),
            }],
        )
        .unwrap();
        assert_eq!(deleted.file_count, 1);
        assert!(deleted.deletes.contains(&"reference/ref.md".to_owned()));
        assert!(deleted.writes.is_empty());
    }

    #[test]
    fn directory_ops_stay_confined_and_refuse_conflicts() {
        let initial = tree(&[("src/a.rs", "a\n"), ("src/sub/b.rs", "b\n")]);
        // mkdir occupied by a file or beneath one is a conflict.
        assert!(matches!(
            apply_ops(
                &initial,
                2,
                4,
                &[EditOp::Mkdir {
                    path: "src/a.rs".to_owned()
                }]
            ),
            Err(WorkspaceError::EditConflict(_))
        ));
        assert!(matches!(
            apply_ops(
                &initial,
                2,
                4,
                &[EditOp::Mkdir {
                    path: "src/a.rs/inner".to_owned()
                }]
            ),
            Err(WorkspaceError::EditConflict(_))
        ));
        // Moving a directory into itself or onto an existing directory is refused.
        assert!(matches!(
            apply_ops(
                &initial,
                2,
                4,
                &[EditOp::Move {
                    from: "src".to_owned(),
                    to: "src/inner".to_owned(),
                }]
            ),
            Err(WorkspaceError::Invalid(_))
        ));
        assert!(matches!(
            apply_ops(
                &initial,
                2,
                4,
                &[EditOp::Move {
                    from: "src/sub".to_owned(),
                    to: "src".to_owned(),
                }]
            ),
            Err(WorkspaceError::Invalid(_))
        ));
        assert!(matches!(
            apply_ops(
                &initial,
                2,
                4,
                &[EditOp::Delete {
                    path: "missing".to_owned(),
                }]
            ),
            Err(WorkspaceError::EditConflict(_))
        ));
        // Path escape is still rejected by validate_path.
        assert!(matches!(
            apply_ops(
                &initial,
                2,
                4,
                &[EditOp::Mkdir {
                    path: "../escape".to_owned(),
                }]
            ),
            Err(WorkspaceError::PathInvalid(_))
        ));
    }
    #[test]
    fn copy_preserves_bytes_mode_and_symlinks_and_keeps_source() {
        let mut initial = tree(&[("a.txt", "hello\n")]);
        let mut exec = initial["a.txt"].clone();
        exec.executable = true;
        initial.insert("run.sh".to_owned(), exec);
        initial.insert("link".to_owned(), TreeFile::link("a.txt"));
        let outcome = apply_ops(
            &initial,
            3,
            11,
            &[
                EditOp::Copy {
                    from: "a.txt".to_owned(),
                    to: "copy.txt".to_owned(),
                },
                EditOp::Copy {
                    from: "run.sh".to_owned(),
                    to: "bin/run.sh".to_owned(),
                },
                EditOp::Copy {
                    from: "link".to_owned(),
                    to: "copy-link".to_owned(),
                },
            ],
        )
        .unwrap();
        assert_eq!(outcome.writes["copy.txt"].data, b"hello\n");
        assert!(!outcome.writes["copy.txt"].executable);
        assert!(outcome.writes["bin/run.sh"].executable);
        assert!(outcome.writes["copy-link"].symlink);
        assert_eq!(outcome.writes["copy-link"].data, b"a.txt");
        assert_eq!(initial["a.txt"].data, b"hello\n");
        assert_eq!(outcome.deletes.len(), 0);
        assert_eq!(outcome.file_count, 6);
    }

    #[test]
    fn copy_directory_and_conflicts_are_checked() {
        let initial = tree(&[("src/a.rs", "fn a() {}\n"), ("src/sub/b.rs", "fn b() {}\n")]);
        let outcome = apply_ops(
            &initial,
            2,
            22,
            &[EditOp::Copy {
                from: "src".to_owned(),
                to: "dst".to_owned(),
            }],
        )
        .unwrap();
        assert_eq!(outcome.writes["dst/a.rs"].data, b"fn a() {}\n");
        assert_eq!(outcome.writes["dst/sub/b.rs"].data, b"fn b() {}\n");
        assert!(matches!(
            apply_ops(
                &initial,
                2,
                22,
                &[EditOp::Copy {
                    from: "src".to_owned(),
                    to: "src/inner".to_owned(),
                }]
            ),
            Err(WorkspaceError::Invalid(_))
        ));
        assert!(matches!(
            apply_ops(
                &initial,
                2,
                22,
                &[EditOp::Copy {
                    from: "src/a.rs".to_owned(),
                    to: "src/sub/b.rs".to_owned(),
                }]
            ),
            Err(WorkspaceError::EditConflict(_))
        ));
    }
}
