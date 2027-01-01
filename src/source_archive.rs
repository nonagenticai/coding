//! The source archive: a gzip-compressed tar of a working tree.
//!
//! One module for both directions on purpose. The client packs, the API validates what arrived,
//! the workspace importer reads entries, and the Pod validates again before it unpacks — so the
//! limits and the path rules live in one place ([`crate::limits`]) and cannot drift apart.
//!
//! What this module refuses whole, because the archive is malformed:
//!
//! * anything over [`MAX_COMPRESSED_BYTES`] on the wire or [`MAX_UNCOMPRESSED_BYTES`] emitted by
//!   the decompressor — the cap is on emitted bytes, never on a tar header's claim;
//! * more entries than [`MAX_ENTRIES`];
//! * absolute paths, `..` components, empty components, duplicate paths, non-UTF-8 paths, and a
//!   truncated or corrupt gzip/tar stream.
//!
//! What it keeps per-entry instead of failing the whole archive:
//!
//! * a regular file over [`MAX_FILE_BYTES`] is skipped as `too_large`;
//! * hardlinks, devices and other non-regular entries are skipped as `unsupported_type`;
//! * a symlink is never followed: an in-tree relative target is recorded as a link entry
//!   (target text, git mode `120000`), and an absolute/escaping target is skipped as
//!   `unsafe_symlink`.

use std::collections::HashSet;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};

use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

pub use crate::limits::{
    MAX_COMPRESSED_BYTES, MAX_ENTRIES, MAX_FILE_BYTES, MAX_UNCOMPRESSED_BYTES,
};

/// Skip reason: a file entry claims more than [`MAX_FILE_BYTES`].
pub const REASON_TOO_LARGE: &str = "too_large";
/// Skip reason: a non-regular entry type (hardlink, device, fifo, ...).
pub const REASON_UNSUPPORTED_TYPE: &str = "unsupported_type";
/// Skip reason: a symlink whose target is absolute or escapes the tree.
pub const REASON_UNSAFE_SYMLINK: &str = "unsafe_symlink";

/// Why an archive was refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ArchiveError {
    /// The archive breaks a rule. The message is shown to the caller.
    #[error("{0}")]
    Invalid(String),
    /// The compressed body is over [`MAX_COMPRESSED_BYTES`].
    #[error("source archive is {size} bytes, over the {MAX_COMPRESSED_BYTES}-byte cap")]
    TooLarge { size: usize },
    /// Reading or writing the tree failed.
    #[error("{0}")]
    Io(String),
}

impl ArchiveError {
    fn invalid(message: impl Into<String>) -> Self {
        Self::Invalid(message.into())
    }
}

/// One entry the importer skipped, with the reason and declared byte size.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SkippedEntry {
    pub path: String,
    pub reason: String,
    pub size: u64,
}

/// What an archive holds, after it has been validated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Manifest {
    /// Number of landed entries (regular files and safe symlinks).
    pub files: usize,
    /// Total bytes of landed content (a symlink's target text counts as its content).
    pub bytes: u64,
}

/// What [`read_tree`] found: the entries to land and the entries skipped per-entry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArchiveTree {
    pub files: Vec<PackFile>,
    pub skipped: Vec<SkippedEntry>,
}

/// One file the client puts into an archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackFile {
    /// Relative path, `/`-separated.
    pub path: String,
    /// File bytes, or the target text for a symlink entry.
    pub data: Vec<u8>,
    /// Preserve the executable bit; everything else is normalised.
    pub executable: bool,
    /// Whether this entry is a symlink (target text in `data`, git mode `120000`).
    pub symlink: bool,
}

/// A streaming counterpart to [`pack`]: entries are appended one at a time to a gzip tar writing
/// into `W`, so a caller can pack a tree it never holds in memory.
///
/// The header layout, path and symlink rules and entry/file/total caps are the same code as
/// [`pack`], and for the same entries in path order the bytes are identical. The caller sorts by
/// path (a stream cannot reorder entries already written); [`pack`] sorts its input first.
pub struct PackStream<W: std::io::Write> {
    builder: tar::Builder<GzEncoder<W>>,
    entries: usize,
    total: u64,
}

impl<W: std::io::Write> PackStream<W> {
    /// Start a gzip-compressed tar stream writing into `writer`.
    #[must_use]
    pub fn new(writer: W) -> Self {
        Self {
            builder: tar::Builder::new(GzEncoder::new(writer, Compression::new(6))),
            entries: 0,
            total: 0,
        }
    }

    /// Append one entry, applying the same path, symlink and size rules as [`pack`].
    ///
    /// # Errors
    ///
    /// `ArchiveError::Invalid` for an unsafe path or symlink target or a cap exceeded, and
    /// `ArchiveError::Io` when the tar stream cannot be written.
    pub fn append(
        &mut self,
        path: &str,
        data: &[u8],
        executable: bool,
        symlink: bool,
    ) -> Result<(), ArchiveError> {
        self.entries += 1;
        if !crate::limits::entries_fit(self.entries) {
            return Err(ArchiveError::invalid(format!(
                "source tree carries {} entries, over the {MAX_ENTRIES}-entry cap",
                self.entries
            )));
        }
        validate_inner_path(path)?;
        let size = u64::try_from(data.len()).unwrap_or(u64::MAX);
        if !crate::limits::file_fits(size) {
            return Err(ArchiveError::invalid(format!(
                "file {path:?} is {size} bytes, over the {MAX_FILE_BYTES}-byte per-file cap"
            )));
        }
        self.total = self.total.saturating_add(size);
        if !crate::limits::workspace_fits(self.total) {
            return Err(ArchiveError::invalid(format!(
                "source tree carries {} bytes, over the {}-byte cap",
                self.total,
                crate::limits::MAX_WORKSPACE_BYTES
            )));
        }
        let mut header = tar::Header::new_gnu();
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        if symlink {
            let target = std::str::from_utf8(data).map_err(|_| {
                ArchiveError::invalid(format!("symlink {path:?} has a non-UTF-8 target"))
            })?;
            if !crate::workspace::safe_symlink_target(path, target) {
                return Err(ArchiveError::invalid(format!(
                    "symlink {path:?} -> {target:?} is absolute or escapes the tree"
                )));
            }
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_mode(0o777);
            header.set_link_name(target).map_err(|err| {
                ArchiveError::Io(format!("cannot set link target for {path:?}: {err}"))
            })?;
            self.builder
                .append_data(&mut header, path, std::io::empty())
                .map_err(|err| ArchiveError::Io(format!("cannot pack {path:?}: {err}")))?;
        } else {
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(size);
            header.set_mode(if executable { 0o755 } else { 0o644 });
            self.builder
                .append_data(&mut header, path, data)
                .map_err(|err| ArchiveError::Io(format!("cannot pack {path:?}: {err}")))?;
        }
        Ok(())
    }

    /// Finish the tar and gzip streams and return the underlying writer.
    ///
    /// # Errors
    ///
    /// `ArchiveError::Io` when the tar or gzip stream cannot be finished.
    pub fn finish(self) -> Result<W, ArchiveError> {
        let encoder = self
            .builder
            .into_inner()
            .map_err(|err| ArchiveError::Io(format!("cannot finish the tar stream: {err}")))?;
        encoder
            .finish()
            .map_err(|err| ArchiveError::Io(format!("cannot finish the gzip stream: {err}")))
    }
}

/// Pack files into a reproducible gzip tar.
///
/// Reproducible on purpose: paths are sorted, and mtime, uid, gid and every mode other than the
/// executable bit (or the symlink type) are normalised, so the sha256 of the bytes identifies the
/// tree and nothing else.
///
/// # Errors
///
/// `ArchiveError::Invalid` when a path is not a safe relative path, a symlink target escapes the
/// tree, or the tree exceeds the shared entry/file/byte caps; `ArchiveError::Io` when the tar or
/// gzip stream cannot be written; and `ArchiveError::TooLarge` when the compressed blob exceeds
/// the cap.
pub fn pack(files: &[PackFile]) -> Result<Vec<u8>, ArchiveError> {
    if !crate::limits::entries_fit(files.len()) {
        return Err(ArchiveError::invalid(format!(
            "source tree carries {} entries, over the {MAX_ENTRIES}-entry cap",
            files.len()
        )));
    }
    let mut sorted: Vec<&PackFile> = files.iter().collect();
    sorted.sort_by(|a, b| a.path.cmp(&b.path));
    let mut stream = PackStream::new(Vec::new());
    for file in sorted {
        stream.append(&file.path, &file.data, file.executable, file.symlink)?;
    }
    let blob = stream.finish()?;
    if !crate::limits::compressed_fits(blob.len()) {
        return Err(ArchiveError::TooLarge { size: blob.len() });
    }
    Ok(blob)
}

/// Check an archive without keeping its file bytes in memory. Used by the API before it stores
/// anything. Per-entry oversize/unsupported entries are skipped; malformed archives fail whole.
///
/// # Errors
///
/// `ArchiveError::TooLarge` when the blob exceeds the compressed cap, `ArchiveError::Invalid`
/// when the archive is malformed or carries no valid files, and `ArchiveError::Io` when an entry
/// cannot be read.
pub fn validate(blob: &[u8]) -> Result<Manifest, ArchiveError> {
    validate_with_landmarks(blob).map(|(manifest, _)| manifest)
}

/// [`validate`], and the archive's [landmarks](crate::submission::is_marker_path): the marker
/// files and symlinks a job's profile and root are checked against when it is submitted.
///
/// # Errors
///
/// The errors of [`validate`].
pub fn validate_with_landmarks(blob: &[u8]) -> Result<(Manifest, Vec<String>), ArchiveError> {
    let mut landmarks: Vec<String> = Vec::new();
    let summary = walk_scanned(Cursor::new(blob), Some(blob.len()), |entry, path, class| {
        if matches!(class, EntryClass::Symlink { .. })
            || (matches!(class, EntryClass::File { .. }) && crate::submission::is_marker_path(path))
        {
            landmarks.push(path.to_owned());
        }
        if let EntryClass::File { size, .. } = class {
            let mut sink = std::io::sink();
            let copied = std::io::copy(entry, &mut sink).map_err(|err| {
                ArchiveError::invalid(format!("corrupt tar entry {path:?}: {err}"))
            })?;
            if copied != *size {
                return Err(ArchiveError::invalid(format!(
                    "source archive entry {path:?} is truncated"
                )));
            }
        }
        Ok(())
    })?;
    if summary.files == 0 {
        return Err(ArchiveError::invalid("source archive contains no files"));
    }
    Ok((
        Manifest {
            files: summary.files,
            bytes: summary.bytes,
        },
        landmarks,
    ))
}

/// Validate an archive and unpack it under `dir`. Safe symlink entries are materialised as
/// relative symlinks; skipped entries are left out.
///
/// # Errors
///
/// `ArchiveError::TooLarge` when the blob exceeds the compressed cap, `ArchiveError::Invalid`
/// when the archive is malformed or carries no valid files, and `ArchiveError::Io` when `dir`
/// cannot be created or an entry cannot be written.
pub fn unpack(blob: &[u8], dir: &Path) -> Result<Manifest, ArchiveError> {
    std::fs::create_dir_all(dir)
        .map_err(|err| ArchiveError::Io(format!("cannot create {:?}: {err}", dir.display())))?;

    let summary = walk_scanned(Cursor::new(blob), Some(blob.len()), |entry, path, class| {
        let target_path = dir.join(path);
        match class {
            EntryClass::Directory => {
                std::fs::create_dir_all(&target_path)
                    .map_err(|err| ArchiveError::Io(format!("cannot create {path:?}: {err}")))?;
            }
            EntryClass::File { size, executable } => {
                if let Some(parent) = target_path.parent() {
                    std::fs::create_dir_all(parent).map_err(|err| {
                        ArchiveError::Io(format!("cannot create {path:?}: {err}"))
                    })?;
                }
                let mut file = std::fs::File::create(&target_path)
                    .map_err(|err| ArchiveError::Io(format!("cannot create {path:?}: {err}")))?;
                let copied = std::io::copy(entry, &mut file)
                    .map_err(|err| ArchiveError::Io(format!("cannot write {path:?}: {err}")))?;
                drop(file);
                if copied != *size {
                    return Err(ArchiveError::invalid(format!(
                        "source archive entry {path:?} is truncated"
                    )));
                }
                #[cfg(unix)]
                if *executable {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(
                        &target_path,
                        std::fs::Permissions::from_mode(0o755),
                    );
                }
            }
            EntryClass::Symlink { target } => {
                if let Some(parent) = target_path.parent() {
                    std::fs::create_dir_all(parent).map_err(|err| {
                        ArchiveError::Io(format!("cannot create {path:?}: {err}"))
                    })?;
                }
                #[cfg(unix)]
                std::os::unix::fs::symlink(target, &target_path)
                    .map_err(|err| ArchiveError::Io(format!("cannot link {path:?}: {err}")))?;
                #[cfg(not(unix))]
                {
                    let _ = target;
                    return Err(ArchiveError::Io(format!(
                        "symlink {path:?} cannot be created on this platform"
                    )));
                }
            }
            EntryClass::Skipped(_) => {}
        }
        Ok(())
    })?;
    if summary.files == 0 {
        return Err(ArchiveError::invalid("source archive contains no files"));
    }
    Ok(Manifest {
        files: summary.files,
        bytes: summary.bytes,
    })
}

/// Validate an archive and return every landed entry in memory with the skipped-entry report.
/// Used by the workspace importer (upload and git tarball).
///
/// # Errors
///
/// The same classes as [`validate`], except an archive whose entries were all skipped returns an
/// empty `files` list with the `skipped` report rather than failing.
pub fn read_tree(blob: &[u8]) -> Result<ArchiveTree, ArchiveError> {
    let mut files = Vec::new();
    let summary = walk_scanned(Cursor::new(blob), Some(blob.len()), |entry, path, class| {
        match class {
            EntryClass::File { size, executable } => {
                let mut data = Vec::with_capacity(usize::try_from(*size).unwrap_or(0));
                entry
                    .read_to_end(&mut data)
                    .map_err(|err| ArchiveError::Io(format!("cannot read {path:?}: {err}")))?;
                if u64::try_from(data.len()).unwrap_or(u64::MAX) != *size {
                    return Err(ArchiveError::invalid(format!(
                        "source archive entry {path:?} is truncated"
                    )));
                }
                files.push(PackFile {
                    path: path.to_owned(),
                    data,
                    executable: *executable,
                    symlink: false,
                });
            }
            EntryClass::Symlink { target } => files.push(PackFile {
                path: path.to_owned(),
                data: target.as_bytes().to_vec(),
                executable: false,
                symlink: true,
            }),
            EntryClass::Directory | EntryClass::Skipped(_) => {}
        }
        Ok(())
    })?;
    Ok(ArchiveTree {
        files,
        skipped: summary.skipped,
    })
}

/// Validate an archive and return every landed regular/symlink entry's contents in memory.
/// Compatibility wrapper over [`read_tree`].
///
/// # Errors
///
/// The same classes as [`validate`], plus `ArchiveError::Io` when an entry's bytes cannot be read.
pub fn read_entries(blob: &[u8]) -> Result<Vec<PackFile>, ArchiveError> {
    let tree = read_tree(blob)?;
    if tree.files.is_empty() {
        return Err(ArchiveError::invalid("source archive contains no files"));
    }
    Ok(tree.files)
}

/// The sha256 of the archive bytes, as lowercase hex. This is what a Pod verifies before it
/// unpacks, and what the API reports to the client.
#[must_use]
pub fn sha256_hex(blob: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;
    let digest = Sha256::digest(blob);
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// A path proven to stay under `dir`: relative, no `..`, no absolute component.
///
/// # Errors
///
/// `ArchiveError::Invalid` when `path` is empty, absolute, contains a backslash or NUL, or has
/// a `.`, `..` or empty component.
pub fn safe_target(dir: &Path, path: &str) -> Result<PathBuf, ArchiveError> {
    validate_inner_path(path)?;
    Ok(dir.join(path))
}

/// The concrete reader stack an archive is read from: the compressed source behind a gzip
/// decoder behind the emitted-byte cap.
type ArchiveReader<R> = CappedReader<GzDecoder<R>>;

/// How one archive entry is classified before it is landed or skipped. Public to the crate so
/// the workspace importer can drive the same streaming walk over a GitHub tarball.
pub(crate) enum EntryClass {
    Directory,
    File { size: u64, executable: bool },
    Symlink { target: String },
    Skipped(SkippedEntry),
}

/// What one walk over an archive found: entry count, landed files/bytes and the skipped report.
pub(crate) struct ScanTotals {
    pub(crate) entries: usize,
    pub(crate) files: usize,
    pub(crate) bytes: u64,
    pub(crate) skipped: Vec<SkippedEntry>,
}

/// Walk the entries of an archive read from `source` (the compressed gzip stream), applying the
/// shared rules and handing each landed entry to `visit`; skipped entries are recorded and
/// malformed input fails the whole walk.
///
/// `source` is consumed one entry at a time, so a caller streaming an HTTP body never buffers
/// the archive. `compressed_len` is the compressed byte count when it is already known (the
/// in-memory upload path); a streaming caller enforces the compressed cap as bytes arrive and
/// passes `None`. `E` is the caller's error type: every [`ArchiveError`] converts into it.
#[allow(clippy::too_many_lines)] // reason: one streaming pass with explicit per-entry classification.
pub(crate) fn walk_scanned<R: Read, E: From<ArchiveError>>(
    source: R,
    compressed_len: Option<usize>,
    mut visit: impl FnMut(&mut dyn Read, &str, &EntryClass) -> Result<(), E>,
) -> Result<ScanTotals, E> {
    if let Some(size) = compressed_len
        && !crate::limits::compressed_fits(size)
    {
        return Err(ArchiveError::TooLarge { size }.into());
    }
    let decoder = GzDecoder::new(source);
    let capped = CappedReader::new(decoder, MAX_UNCOMPRESSED_BYTES);
    let mut archive = tar::Archive::new(capped);
    let entries = archive
        .entries()
        .map_err(|err| ArchiveError::invalid(format!("not a tar archive: {err}")))?;
    let mut totals = ScanTotals {
        entries: 0,
        files: 0,
        bytes: 0,
        skipped: Vec::new(),
    };
    let mut seen = HashSet::new();
    for entry in entries {
        let mut entry =
            entry.map_err(|err| ArchiveError::invalid(format!("corrupt tar entry: {err}")))?;
        let kind = entry.header().entry_type();
        // GitHub's codeload tarballs carry a pax global header (`pax_global_header`) before the
        // real entries. It is metadata, not a file: skip it (and any other pax/GNU header entry)
        // rather than refusing a repository tarball GitHub produced.
        if kind.is_pax_global_extensions()
            || kind.is_pax_local_extensions()
            || kind.is_gnu_longname()
            || kind.is_gnu_longlink()
        {
            continue;
        }
        totals.entries += 1;
        if !crate::limits::entries_fit(totals.entries) {
            return Err(ArchiveError::invalid(format!(
                "source archive carries more than {MAX_ENTRIES} entries"
            ))
            .into());
        }
        let path = entry_path(&mut entry)?;
        if !seen.insert(path.clone()) {
            return Err(
                ArchiveError::invalid(format!("source archive repeats path {path:?}")).into(),
            );
        }
        let class = classify_entry(&mut entry, &path)?;
        match &class {
            EntryClass::Directory => visit(&mut entry as &mut dyn Read, &path, &class)?,
            EntryClass::File { size, .. } => {
                totals.files += 1;
                totals.bytes = totals.bytes.saturating_add(*size);
                visit(&mut entry as &mut dyn Read, &path, &class)?;
            }
            EntryClass::Symlink { target } => {
                totals.files += 1;
                totals.bytes = totals
                    .bytes
                    .saturating_add(u64::try_from(target.len()).unwrap_or(u64::MAX));
                visit(&mut entry as &mut dyn Read, &path, &class)?;
            }
            EntryClass::Skipped(skipped) => totals.skipped.push(skipped.clone()),
        }
    }
    Ok(totals)
}

fn classify_entry<R: Read>(
    entry: &mut tar::Entry<'_, ArchiveReader<R>>,
    path: &str,
) -> Result<EntryClass, ArchiveError> {
    let kind = entry.header().entry_type();
    if kind.is_dir() {
        return Ok(EntryClass::Directory);
    }
    if kind.is_file() {
        let size = entry
            .header()
            .size()
            .map_err(|err| ArchiveError::invalid(format!("corrupt entry size: {err}")))?;
        if !crate::limits::file_fits(size) {
            return Ok(EntryClass::Skipped(SkippedEntry {
                path: path.to_owned(),
                reason: REASON_TOO_LARGE.to_owned(),
                size,
            }));
        }
        let executable = entry.header().mode().unwrap_or(0o644) & 0o111 != 0;
        return Ok(EntryClass::File { size, executable });
    }
    if kind.is_symlink() {
        let target = match entry.link_name() {
            Ok(Some(target)) => target,
            Ok(None) => {
                return Ok(EntryClass::Skipped(SkippedEntry {
                    path: path.to_owned(),
                    reason: REASON_UNSAFE_SYMLINK.to_owned(),
                    size: 0,
                }));
            }
            Err(err) => {
                return Err(ArchiveError::invalid(format!(
                    "corrupt symlink target for {path:?}: {err}"
                )));
            }
        };
        let Some(text) = target.to_str() else {
            let size = u64::try_from(target.to_string_lossy().len()).unwrap_or(u64::MAX);
            return Ok(EntryClass::Skipped(SkippedEntry {
                path: path.to_owned(),
                reason: REASON_UNSAFE_SYMLINK.to_owned(),
                size,
            }));
        };
        let size = u64::try_from(text.len()).unwrap_or(u64::MAX);
        if !crate::workspace::safe_symlink_target(path, text) {
            return Ok(EntryClass::Skipped(SkippedEntry {
                path: path.to_owned(),
                reason: REASON_UNSAFE_SYMLINK.to_owned(),
                size,
            }));
        }
        return Ok(EntryClass::Symlink {
            target: text.to_owned(),
        });
    }
    let size = entry.header().size().unwrap_or(0);
    Ok(EntryClass::Skipped(SkippedEntry {
        path: path.to_owned(),
        reason: REASON_UNSUPPORTED_TYPE.to_owned(),
        size,
    }))
}

/// The validated, `/`-trimmed path of one entry.
fn entry_path<R: Read>(
    entry: &mut tar::Entry<'_, ArchiveReader<R>>,
) -> Result<String, ArchiveError> {
    let path = entry
        .path()
        .map_err(|err| ArchiveError::invalid(format!("corrupt entry path: {err}")))?;
    let text = path
        .to_str()
        .ok_or_else(|| ArchiveError::invalid("source archive carries a non-UTF-8 path"))?
        .trim_end_matches('/')
        .to_owned();
    validate_inner_path(&text)?;
    Ok(text)
}

/// A relative file path with no way out of the tree.
fn validate_inner_path(path: &str) -> Result<(), ArchiveError> {
    if path.is_empty() || path.len() > 512 {
        return Err(ArchiveError::invalid(format!(
            "source archive path {path:?} must be 1..=512 characters"
        )));
    }
    if path.starts_with('/') || path.contains('\\') || path.contains('\0') {
        return Err(ArchiveError::invalid(format!(
            "source archive path {path:?} is not a relative path"
        )));
    }
    for component in path.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return Err(ArchiveError::invalid(format!(
                "source archive path {path:?} escapes the source tree"
            )));
        }
    }
    Ok(())
}

/// A reader that refuses to emit more than `limit` bytes. This is how a decompression bomb is
/// stopped: the cap counts what the decompressor actually produced, not what a header claims.
struct CappedReader<R> {
    inner: R,
    remaining: u64,
}

impl<R> CappedReader<R> {
    fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            remaining: limit,
        }
    }
}

impl<R: Read> Read for CappedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        // The cap is orders of magnitude below `usize::MAX`; the checked conversion makes a
        // 32-bit target fail loudly instead of truncating.
        let want = buf
            .len()
            .min(usize::try_from(self.remaining).expect("the byte cap fits in usize") + 1);
        let read = self.inner.read(&mut buf[..want])?;
        if read as u64 > self.remaining {
            return Err(std::io::Error::other(format!(
                "source archive expands past the {MAX_UNCOMPRESSED_BYTES}-byte cap"
            )));
        }
        self.remaining -= read as u64;
        Ok(read)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn pack_file(path: &str, data: &str) -> PackFile {
        PackFile {
            path: path.to_owned(),
            data: data.as_bytes().to_vec(),
            executable: false,
            symlink: false,
        }
    }

    #[test]
    fn round_trips_a_tree() {
        let files = vec![
            pack_file("Cargo.toml", "[package]\nname = \"x\"\n"),
            pack_file("src/lib.rs", "pub fn f() {}\n"),
        ];
        let blob = pack(&files).expect("pack");
        let manifest = validate(&blob).expect("validate");
        assert_eq!(manifest.files, 2);
        assert_eq!(
            manifest.bytes,
            files.iter().map(|f| f.data.len() as u64).sum::<u64>()
        );

        let dir = std::env::temp_dir().join(format!("coding-unpack-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let manifest = unpack(&blob, &dir).expect("unpack");
        assert_eq!(manifest.files, 2);
        assert_eq!(
            std::fs::read_to_string(dir.join("src/lib.rs")).unwrap(),
            "pub fn f() {}\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn packing_is_reproducible_regardless_of_input_order() {
        let a = pack(&[pack_file("a.txt", "a"), pack_file("b.txt", "b")]).expect("pack");
        let b = pack(&[pack_file("b.txt", "b"), pack_file("a.txt", "a")]).expect("pack");
        assert_eq!(a, b);
        assert_eq!(sha256_hex(&a), sha256_hex(&b));
    }

    #[test]
    fn streaming_pack_is_byte_identical_to_pack() {
        let files = vec![
            pack_file("b.txt", "beta\n"),
            PackFile {
                path: "bin/tool".to_owned(),
                data: b"#!/bin/sh\n".to_vec(),
                executable: true,
                symlink: false,
            },
            PackFile {
                path: "link".to_owned(),
                data: b"b.txt".to_vec(),
                executable: false,
                symlink: true,
            },
            pack_file("a.txt", "alpha\n"),
        ];
        let expected = pack(&files).expect("pack");
        let mut sorted: Vec<&PackFile> = files.iter().collect();
        sorted.sort_by(|a, b| a.path.cmp(&b.path));
        let mut stream = PackStream::new(Vec::new());
        for file in sorted {
            stream
                .append(&file.path, &file.data, file.executable, file.symlink)
                .expect("append");
        }
        let streamed = stream.finish().expect("finish");
        assert_eq!(streamed, expected);
        assert_eq!(sha256_hex(&streamed), sha256_hex(&expected));
    }

    #[test]
    fn streaming_pack_applies_the_same_refusals_as_pack() {
        for bad in [
            pack_file("../escape.txt", "x"),
            PackFile {
                path: "link".to_owned(),
                data: b"/etc/passwd".to_vec(),
                executable: false,
                symlink: true,
            },
        ] {
            let expected = pack(std::slice::from_ref(&bad)).expect_err("pack refuses");
            let mut stream = PackStream::new(Vec::<u8>::new());
            let streamed = stream
                .append(&bad.path, &bad.data, bad.executable, bad.symlink)
                .expect_err("stream refuses");
            assert_eq!(streamed, expected);
        }
    }

    #[test]
    fn the_compressed_cap_boundary_is_exact() {
        assert!(crate::limits::compressed_fits(MAX_COMPRESSED_BYTES));
        let blob = vec![0u8; MAX_COMPRESSED_BYTES + 1];
        assert!(matches!(
            validate(&blob),
            Err(ArchiveError::TooLarge { .. })
        ));
    }

    #[test]
    fn an_empty_archive_is_refused() {
        let blob = pack(&[]).expect("pack");
        let error = validate(&blob).expect_err("no files");
        assert!(error.to_string().contains("no files"), "{error}");
    }

    /// A tar written by hand, because `pack` refuses to make a hostile one — which is the point.
    /// The name goes straight into the header bytes: `Header::set_path` correctly rejects the
    /// paths this test needs to express.
    fn hostile_tar(entries: &[(&str, tar::EntryType, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, kind, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(*kind);
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(0);
            {
                let gnu = header.as_gnu_mut().expect("gnu header");
                let name = path.as_bytes();
                gnu.name[..name.len()].copy_from_slice(name);
                if matches!(*kind, tar::EntryType::Symlink | tar::EntryType::Link) {
                    let link = b"/etc/passwd";
                    gnu.linkname[..link.len()].copy_from_slice(link);
                }
            }
            header.set_cksum();
            builder.append(&header, *data).expect("hostile entry");
        }
        builder.into_inner().expect("tar")
    }

    fn gzip(raw: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(raw).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn path_traversal_is_refused() {
        let blob = gzip(&hostile_tar(&[(
            "../escape.txt",
            tar::EntryType::Regular,
            b"x",
        )]));
        let error = validate(&blob).expect_err("traversal");
        assert!(error.to_string().contains("escapes"), "{error}");
    }

    #[test]
    fn absolute_paths_are_refused() {
        let blob = gzip(&hostile_tar(&[(
            "/etc/evil",
            tar::EntryType::Regular,
            b"x",
        )]));
        let error = validate(&blob).expect_err("absolute");
        assert!(error.to_string().contains("relative"), "{error}");
    }

    #[test]
    fn a_pax_global_header_is_skipped_not_refused() {
        let blob = gzip(&hostile_tar(&[
            ("pax_global_header", tar::EntryType::XGlobalHeader, b""),
            ("src/lib.rs", tar::EntryType::Regular, b"pub fn f() {}\n"),
        ]));
        let entries = read_entries(&blob).expect("a codeload-style tarball is accepted");
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].path, "src/lib.rs");
    }

    #[test]
    fn symlinks_and_hardlinks_are_classified_not_aborting_the_archive() {
        for kind in [tar::EntryType::Symlink, tar::EntryType::Link] {
            let blob = gzip(&hostile_tar(&[
                ("ok.txt", tar::EntryType::Regular, b"ok"),
                ("link", kind, b""),
            ]));
            let tree = read_tree(&blob).expect("per-entry skip");
            assert_eq!(tree.files.len(), 1, "{kind:?}: {tree:?}");
            assert_eq!(tree.files[0].path, "ok.txt");
            assert_eq!(tree.skipped.len(), 1, "{kind:?}: {tree:?}");
            assert_eq!(tree.skipped[0].path, "link");
            let expected = if kind == tar::EntryType::Symlink {
                REASON_UNSAFE_SYMLINK
            } else {
                REASON_UNSUPPORTED_TYPE
            };
            assert_eq!(tree.skipped[0].reason, expected, "{kind:?}");
        }
    }

    #[test]
    fn safe_relative_symlinks_round_trip_as_link_entries() {
        let files = vec![
            pack_file("target.txt", "hola\n"),
            PackFile {
                path: "dir/link.txt".to_owned(),
                data: b"../target.txt".to_vec(),
                executable: false,
                symlink: true,
            },
        ];
        let blob = pack(&files).expect("pack");
        let manifest = validate(&blob).expect("validate");
        assert_eq!(manifest.files, 2);
        let tree = read_tree(&blob).expect("read");
        let link = tree
            .files
            .iter()
            .find(|file| file.path == "dir/link.txt")
            .expect("link entry");
        assert!(link.symlink);
        assert_eq!(link.data, b"../target.txt");
        assert!(!link.executable);

        let dir = std::env::temp_dir().join(format!("coding-unpack-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        unpack(&blob, &dir).expect("unpack");
        #[cfg(unix)]
        assert_eq!(
            std::fs::read_link(dir.join("dir/link.txt")).unwrap(),
            PathBuf::from("../target.txt")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn escaping_symlinks_are_skipped_and_reported() {
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        header.set_mode(0o777);
        header.set_mtime(0);
        header.set_link_name("../outside").expect("link target");
        builder
            .append_data(&mut header, "link.txt", std::io::empty())
            .expect("link");
        let mut ok = tar::Header::new_gnu();
        ok.set_entry_type(tar::EntryType::Regular);
        ok.set_size(2);
        ok.set_mode(0o644);
        ok.set_mtime(0);
        builder
            .append_data(&mut ok, "ok.txt", &b"ok"[..])
            .expect("ok");
        let blob = gzip(&builder.into_inner().expect("tar"));
        let tree = read_tree(&blob).expect("valid archive");
        assert_eq!(tree.files.len(), 1);
        assert_eq!(tree.skipped.len(), 1);
        assert_eq!(tree.skipped[0].reason, REASON_UNSAFE_SYMLINK);
        assert_eq!(tree.skipped[0].size, 10);
        let unpacked = validate(&blob).expect("validate skips the link");
        assert_eq!(unpacked.files, 1);
    }

    #[test]
    fn files_over_the_per_file_cap_are_skipped_at_the_boundary() {
        let big = vec![0u8; usize::try_from(MAX_FILE_BYTES).expect("fits") + 1];
        let mut builder = tar::Builder::new(Vec::new());
        let mut ok = tar::Header::new_gnu();
        ok.set_entry_type(tar::EntryType::Regular);
        ok.set_size(2);
        ok.set_mode(0o644);
        ok.set_mtime(0);
        builder
            .append_data(&mut ok, "ok.txt", &b"ok"[..])
            .expect("ok");
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(u64::try_from(big.len()).expect("fits"));
        header.set_mode(0o644);
        header.set_mtime(0);
        builder
            .append_data(&mut header, "big.bin", big.as_slice())
            .expect("big");
        let blob = gzip(&builder.into_inner().expect("tar"));
        assert!(
            blob.len() < MAX_COMPRESSED_BYTES,
            "the fixture must fit the compressed cap"
        );
        let tree = read_tree(&blob).expect("per-entry skip");
        assert_eq!(tree.files.len(), 1);
        assert_eq!(tree.skipped.len(), 1);
        assert_eq!(tree.skipped[0].path, "big.bin");
        assert_eq!(tree.skipped[0].reason, REASON_TOO_LARGE);
        assert_eq!(tree.skipped[0].size, MAX_FILE_BYTES + 1);
        assert_eq!(validate(&blob).expect("validate").files, 1);
    }

    #[test]
    fn a_file_at_exactly_the_per_file_cap_is_accepted_and_one_byte_more_is_skipped() {
        let exact = vec![0u8; usize::try_from(MAX_FILE_BYTES).expect("fits")];
        let files = vec![PackFile {
            path: "exact.bin".to_owned(),
            data: exact.clone(),
            executable: false,
            symlink: false,
        }];
        let blob = pack(&files).expect("pack at the cap");
        assert_eq!(validate(&blob).expect("validate").files, 1);
        let over = vec![PackFile {
            path: "over.bin".to_owned(),
            data: vec![0u8; exact.len() + 1],
            executable: false,
            symlink: false,
        }];
        let error = pack(&over).expect_err("one byte over");
        assert!(error.to_string().contains("per-file cap"), "{error}");
    }

    #[test]
    fn duplicate_paths_are_refused() {
        let blob = gzip(&hostile_tar(&[
            ("a.txt", tar::EntryType::Regular, b"x"),
            ("a.txt", tar::EntryType::Regular, b"y"),
        ]));
        let error = validate(&blob).expect_err("duplicate");
        assert!(error.to_string().contains("repeats path"), "{error}");
    }

    #[test]
    fn a_decompression_bomb_is_refused_by_emitted_bytes() {
        // Five entries that each claim — and carry — a fifth of the total cap plus a little:
        // together they run past what the decompressor may emit. The archive itself is tiny once
        // compressed: that is the bomb. The zero payload is streamed straight into the gzip
        // encoder, so the fixture never holds the uncompressed gigabyte in memory.
        let chunk_len = MAX_UNCOMPRESSED_BYTES / 5 + 1024;
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        {
            let mut builder = tar::Builder::new(&mut encoder);
            for index in 0..5 {
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Regular);
                header.set_size(chunk_len);
                header.set_mode(0o644);
                header.set_uid(0);
                header.set_gid(0);
                header.set_mtime(0);
                builder
                    .append_data(
                        &mut header,
                        format!("big-{index}.bin"),
                        std::io::Read::take(std::io::repeat(0), chunk_len),
                    )
                    .expect("bomb entry");
            }
        }
        let blob = encoder.finish().expect("gzip");
        assert!(
            blob.len() < MAX_COMPRESSED_BYTES,
            "the bomb must fit the compressed cap, or this tests the wrong limit"
        );
        let error = validate(&blob).expect_err("bomb");
        assert!(
            error.to_string().contains("cap") || error.to_string().contains("tar"),
            "{error}"
        );
    }

    #[test]
    fn a_truncated_archive_is_refused_not_ignored() {
        let blob = pack(&[pack_file("a.txt", &"hello".repeat(2000))]).expect("pack");
        let cut = &blob[..blob.len() / 2];
        assert!(validate(cut).is_err(), "a truncated archive must not pass");
    }

    #[test]
    fn safe_target_stays_inside_the_tree() {
        let dir = Path::new("/tmp/src");
        assert_eq!(
            safe_target(dir, "src/main.rs").unwrap(),
            Path::new("/tmp/src/src/main.rs")
        );
        for bad in ["../x", "/etc/passwd", "a/../../b", ""] {
            assert!(safe_target(dir, bad).is_err(), "{bad:?}");
        }
    }
}
