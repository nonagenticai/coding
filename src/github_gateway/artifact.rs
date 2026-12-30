//! Workflow artifacts: ranged archive download, and one named file read out of the archive.
//!
//! The archive is untrusted. An entry is addressed by its exact name and never unpacked to disk;
//! the archive, the entry count and the decompressed size are all bounded, and symlinks,
//! encrypted entries, ambiguous names and size or checksum mismatches are refused.

use std::io::Read as _;

use reqwest::StatusCode;
use serde_json::{Value, json};

use super::{
    Api, GithubRequest, bad, base64_encode, download_failed, need, validate_relative_path,
};
use crate::ci_bridge::{read_le_u16, read_le_u32, zip_eocd_offset};
use crate::error::AppError;

/// Largest archive part one `actions_artifact_download` returns.
const MAX_CHUNK_BYTES: usize = super::MAX_ARTIFACT_DOWNLOAD_BYTES;
/// Most bytes skipped when the storage host ignores the `Range` header.
const MAX_SKIP_BYTES: u64 = 256 * 1024 * 1024;
/// Largest archive read to reach one file in it.
const MAX_ARCHIVE_BYTES: usize = 32 * 1024 * 1024;
/// Largest decompressed file accepted.
const MAX_FILE_BYTES: usize = 16 * 1024 * 1024;
const MAX_ARCHIVE_ENTRIES: usize = 20_000;
/// Most entries named by a listing.
const MAX_LISTED_ENTRIES: usize = 1_000;
const DEFAULT_FILE_CHUNK_BYTES: usize = 64 * 1024;
const MAX_WORKSPACE_ID_BYTES: usize = 64;

/// One downloaded part of a larger body.
struct Part {
    bytes: Vec<u8>,
    content_type: String,
    /// Size of the whole body, when the server said so.
    total: Option<u64>,
    truncated: bool,
}

/// Check the fields of the artifact operations.
pub(super) fn validate(req: &GithubRequest) -> Result<(), AppError> {
    if req.artifact_id.is_none() {
        return Err(bad("artifact_id is required and must be >= 1".to_owned()));
    }
    if let Some(path) = req.path.as_deref() {
        validate_relative_path(path)?;
    }
    Ok(())
}

/// Check the fields only `actions_artifact_extract` takes.
pub(super) fn validate_extract(req: &GithubRequest) -> Result<(), AppError> {
    validate(req)?;
    need(req.path.as_deref(), "path")?;
    let workspace_id = need(req.workspace_id.as_deref(), "workspace_id")?;
    if workspace_id.is_empty()
        || workspace_id.len() > MAX_WORKSPACE_ID_BYTES
        || !workspace_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(bad("workspace_id is not a workspace id".to_owned()));
    }
    if let Some(path) = req.workspace_path.as_deref() {
        validate_relative_path(path)?;
    }
    Ok(())
}

/// `actions_artifact_download`: one part of the archive, starting at `offset`.
pub(super) async fn download(api: &Api<'_>, req: &GithubRequest) -> Result<Value, AppError> {
    let artifact_id = need(req.artifact_id, "artifact_id")?;
    let offset = req.offset.unwrap_or(0);
    let part = fetch(
        api,
        &req.repo,
        artifact_id,
        offset,
        chunk_cap(req, MAX_CHUNK_BYTES),
    )
    .await?;
    Ok(json!({
        "repo": req.repo,
        "artifact_id": artifact_id,
        "encoding": "base64",
        "content_type": part.content_type,
        "offset": offset,
        "bytes": part.bytes.len(),
        "total_bytes": part.total,
        "next_offset": part.truncated.then(|| offset.saturating_add(len_u64(&part.bytes))),
        "content": base64_encode(&part.bytes),
        "truncated": part.truncated,
    }))
}

/// `actions_artifact_file_get`: the archive's file list, or one part of the file at `path`.
pub(super) async fn read_file(api: &Api<'_>, req: &GithubRequest) -> Result<Value, AppError> {
    let artifact_id = need(req.artifact_id, "artifact_id")?;
    let archive = fetch_archive(api, &req.repo, artifact_id).await?;
    let entries = read_directory(&archive)?;
    let Some(path) = req.path.as_deref() else {
        let files: Vec<&Entry> = entries
            .iter()
            .filter(|entry| !entry.is_directory())
            .collect();
        return Ok(json!({
            "repo": req.repo,
            "artifact_id": artifact_id,
            "files": files
                .iter()
                .take(MAX_LISTED_ENTRIES)
                .map(|entry| json!({"path": entry.name, "bytes": entry.size}))
                .collect::<Vec<_>>(),
            "total_files": files.len(),
            "truncated": files.len() > MAX_LISTED_ENTRIES,
        }));
    };
    let data = extract(&archive, &entries, path)?;
    let offset = usize::try_from(req.offset.unwrap_or(0)).unwrap_or(usize::MAX);
    if offset > data.len() {
        return Err(bad(format!(
            "offset {offset} is past the end of {path:?} ({} bytes)",
            data.len()
        )));
    }
    let rest = &data[offset..];
    let (part, text) = text_or_bytes(rest, chunk_cap(req, DEFAULT_FILE_CHUNK_BYTES));
    let end = offset + part.len();
    Ok(json!({
        "repo": req.repo,
        "artifact_id": artifact_id,
        "path": path,
        "offset": offset,
        "bytes": part.len(),
        "total_bytes": data.len(),
        "next_offset": (end < data.len()).then_some(end),
        "encoding": if text.is_some() { "utf-8" } else { "base64" },
        "content": text.map_or_else(|| base64_encode(part), str::to_owned),
        "truncated": end < data.len(),
    }))
}

/// `actions_artifact_extract`: the whole file at `path`, base64-encoded for the workspace write
/// that `POST /api/github` performs.
pub(super) async fn extract_file(api: &Api<'_>, req: &GithubRequest) -> Result<Value, AppError> {
    let artifact_id = need(req.artifact_id, "artifact_id")?;
    let path = need(req.path.as_deref(), "path")?;
    let archive = fetch_archive(api, &req.repo, artifact_id).await?;
    let data = extract(&archive, &read_directory(&archive)?, path)?;
    Ok(json!({
        "repo": req.repo,
        "artifact_id": artifact_id,
        "path": path,
        "bytes": data.len(),
        "encoding": "base64",
        "content": base64_encode(&data),
    }))
}

fn chunk_cap(req: &GithubRequest, default: usize) -> usize {
    req.max_bytes.map_or(default, |value| {
        usize::try_from(value).map_or(MAX_CHUNK_BYTES, |value| value.min(MAX_CHUNK_BYTES))
    })
}

fn len_u64(bytes: &[u8]) -> u64 {
    u64::try_from(bytes.len()).unwrap_or(u64::MAX)
}

/// The first `cap` bytes of `data`, as text when they are UTF-8. A character split by the cap is
/// left for the next part.
fn text_or_bytes(data: &[u8], cap: usize) -> (&[u8], Option<&str>) {
    let part = &data[..data.len().min(cap)];
    match std::str::from_utf8(part) {
        Ok(text) => (part, Some(text)),
        Err(error) if error.error_len().is_none() && error.valid_up_to() > 0 => {
            let whole = &part[..error.valid_up_to()];
            (whole, std::str::from_utf8(whole).ok())
        }
        Err(_) => (part, None),
    }
}

async fn fetch_archive(api: &Api<'_>, repo: &str, artifact_id: u64) -> Result<Vec<u8>, AppError> {
    let part = fetch(api, repo, artifact_id, 0, MAX_ARCHIVE_BYTES).await?;
    if part.truncated {
        return Err(AppError::coded(
            StatusCode::PAYLOAD_TOO_LARGE,
            "artifact_too_large",
            format!(
                "the artifact archive is over the {MAX_ARCHIVE_BYTES}-byte cap for reading a file \
                 out of it; page the archive with actions_artifact_download"
            ),
        ));
    }
    Ok(part.bytes)
}

async fn fetch(
    api: &Api<'_>,
    repo: &str,
    artifact_id: u64,
    offset: u64,
    cap: usize,
) -> Result<Part, AppError> {
    let what = "artifact download";
    let last = offset.saturating_add(u64::try_from(cap).unwrap_or(u64::MAX)) - 1;
    let mut response = api
        .open_download(
            &format!("/repos/{repo}/actions/artifacts/{artifact_id}/zip"),
            what,
            Some(&format!("bytes={offset}-{last}")),
        )
        .await
        .map_err(|error| match error {
            AppError::Coded { status, .. } if status == StatusCode::RANGE_NOT_SATISFIABLE => {
                bad(format!("offset {offset} is past the end of the artifact"))
            }
            other => other,
        })?;
    let header = |name: &str| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    let content_type = header("content-type").unwrap_or_default();
    let partial = response.status() == StatusCode::PARTIAL_CONTENT;
    let (mut skip, total) = if partial {
        let range = header("content-range").and_then(|value| parse_content_range(&value));
        let Some((_, total)) = range.filter(|(start, _)| *start == offset) else {
            return Err(AppError::coded_retryable(
                StatusCode::BAD_GATEWAY,
                "github_api_error",
                format!("the {what} answered with a different range than asked for"),
            ));
        };
        (0, total)
    } else {
        // The storage host ignored the range and sends the whole body.
        if offset > MAX_SKIP_BYTES {
            return Err(AppError::coded(
                StatusCode::BAD_GATEWAY,
                "github_api_error",
                format!("the {what} does not support ranges, so offset {offset} is unreachable"),
            ));
        }
        (offset, response.content_length())
    };
    let mut bytes: Vec<u8> = Vec::new();
    let mut more = false;
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| download_failed(what, &err))?
    {
        let dropped = skip.min(len_u64(&chunk));
        skip -= dropped;
        let chunk = &chunk[usize::try_from(dropped).unwrap_or(chunk.len())..];
        let room = cap - bytes.len();
        bytes.extend_from_slice(&chunk[..chunk.len().min(room)]);
        if chunk.len() > room {
            more = true;
            break;
        }
    }
    if skip > 0 || (bytes.is_empty() && offset > 0) {
        return Err(bad(format!(
            "offset {offset} is past the end of the artifact"
        )));
    }
    let end = offset.saturating_add(len_u64(&bytes));
    let truncated = more || total.map_or(partial && bytes.len() == cap, |total| end < total);
    Ok(Part {
        bytes,
        content_type,
        total,
        truncated,
    })
}

/// `bytes 0-99/1234` as the start and the total (`None` for `*`).
fn parse_content_range(value: &str) -> Option<(u64, Option<u64>)> {
    let (range, total) = value.trim().strip_prefix("bytes ")?.split_once('/')?;
    let (start, _) = range.split_once('-')?;
    Some((start.trim().parse().ok()?, total.trim().parse().ok()))
}

/// One central-directory record.
struct Entry {
    name: String,
    encrypted: bool,
    symlink: bool,
    method: u16,
    checksum: u32,
    compressed: usize,
    size: usize,
    local_offset: usize,
}

impl Entry {
    fn is_directory(&self) -> bool {
        self.name.ends_with('/')
    }
}

fn invalid_archive(reason: &str) -> AppError {
    AppError::coded(
        StatusCode::UNPROCESSABLE_ENTITY,
        "artifact_invalid",
        format!("the artifact archive cannot be read: {reason}"),
    )
}

fn read_directory(archive: &[u8]) -> Result<Vec<Entry>, AppError> {
    let end = zip_eocd_offset(archive).ok_or_else(|| invalid_archive("it is not a zip archive"))?;
    let count = read_le_u16(archive, end + 10);
    let start = read_le_u32(archive, end + 16);
    let (Some(count), Some(start)) = (count, start) else {
        return Err(invalid_archive("its directory is incomplete"));
    };
    if count == u16::MAX || start == u32::MAX {
        return Err(invalid_archive("zip64 archives are not supported"));
    }
    if usize::from(count) > MAX_ARCHIVE_ENTRIES {
        return Err(invalid_archive("it has too many entries"));
    }
    let mut cursor = to_usize(start);
    let mut entries = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let (entry, next) = read_entry(archive, cursor)
            .ok_or_else(|| invalid_archive("its directory is damaged"))?;
        entries.push(entry);
        cursor = next;
    }
    Ok(entries)
}

fn to_usize(value: u32) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

/// The record at `at` and the offset of the next one.
fn read_entry(archive: &[u8], at: usize) -> Option<(Entry, usize)> {
    if read_le_u32(archive, at)? != 0x0201_4b50 {
        return None;
    }
    let short = |offset: usize| read_le_u16(archive, at.checked_add(offset)?);
    let long = |offset: usize| read_le_u32(archive, at.checked_add(offset)?);
    let name_start = at.checked_add(46)?;
    let name_end = name_start.checked_add(usize::from(short(28)?))?;
    let name = std::str::from_utf8(archive.get(name_start..name_end)?).ok()?;
    let next = name_end
        .checked_add(usize::from(short(30)?))?
        .checked_add(usize::from(short(32)?))?;
    Some((
        Entry {
            name: name.to_owned(),
            encrypted: short(8)? & 1 != 0,
            // The Unix file type sits in the high half of the external attributes.
            symlink: (long(38)? >> 16) & 0o170_000 == 0o120_000,
            method: short(10)?,
            checksum: long(16)?,
            compressed: to_usize(long(20)?),
            size: to_usize(long(24)?),
            local_offset: to_usize(long(42)?),
        },
        next,
    ))
}

/// Decompress the one entry named `path`.
fn extract(archive: &[u8], entries: &[Entry], path: &str) -> Result<Vec<u8>, AppError> {
    validate_relative_path(path)?;
    let mut named = entries.iter().filter(|entry| entry.name == path);
    let Some(entry) = named.next() else {
        return Err(AppError::coded(
            StatusCode::NOT_FOUND,
            "artifact_file_not_found",
            format!("the artifact has no file {path:?}; omit path to list its files"),
        ));
    };
    if named.next().is_some() {
        return Err(invalid_archive("it has more than one file at this path"));
    }
    if entry.symlink {
        return Err(invalid_archive("the entry is a symbolic link"));
    }
    if entry.encrypted {
        return Err(invalid_archive("the entry is encrypted"));
    }
    if entry.size > MAX_FILE_BYTES {
        return Err(AppError::coded(
            StatusCode::PAYLOAD_TOO_LARGE,
            "artifact_too_large",
            format!(
                "{path:?} is {} bytes, over the {MAX_FILE_BYTES}-byte cap",
                entry.size
            ),
        ));
    }
    let data = entry_data(archive, entry).ok_or_else(|| invalid_archive("the entry is damaged"))?;
    let mut decoded = Vec::new();
    match entry.method {
        0 => decoded.extend_from_slice(data),
        8 => {
            // One byte over the declared size is enough to notice a decompression bomb.
            let limit = u64::try_from(entry.size)
                .unwrap_or(u64::MAX)
                .saturating_add(1);
            flate2::read::DeflateDecoder::new(data)
                .take(limit)
                .read_to_end(&mut decoded)
                .map_err(|_| invalid_archive("the entry does not decompress"))?;
        }
        _ => return Err(invalid_archive("the entry's compression is not supported")),
    }
    let mut checksum = flate2::Crc::new();
    checksum.update(&decoded);
    if decoded.len() != entry.size || checksum.sum() != entry.checksum {
        return Err(invalid_archive(
            "the entry does not match its declared size and checksum",
        ));
    }
    Ok(decoded)
}

fn entry_data<'a>(archive: &'a [u8], entry: &Entry) -> Option<&'a [u8]> {
    let at = entry.local_offset;
    if read_le_u32(archive, at)? != 0x0403_4b50 {
        return None;
    }
    let start = at
        .checked_add(30)?
        .checked_add(usize::from(read_le_u16(archive, at.checked_add(26)?)?))?
        .checked_add(usize::from(read_le_u16(archive, at.checked_add(28)?)?))?;
    archive.get(start..start.checked_add(entry.compressed)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ci_bridge::build_zip;

    fn refusal(archive: &[u8], path: &str) -> (&'static str, String) {
        let outcome = read_directory(archive).and_then(|entries| extract(archive, &entries, path));
        match outcome {
            Err(AppError::Coded { code, message, .. }) => (code, message),
            Err(AppError::BadRequest(message)) => ("invalid_request", message),
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    fn position(archive: &[u8], signature: &[u8]) -> usize {
        archive
            .windows(signature.len())
            .position(|window| window == signature)
            .expect("signature")
    }

    #[test]
    fn a_named_file_is_read_stored_or_deflated() {
        for deflate in [false, true] {
            let archive = build_zip(&[
                ("reports/", b"", false),
                ("reports/junit.xml", b"<testsuite/>", deflate),
                ("log.txt", b"hello", deflate),
            ]);
            let entries = read_directory(&archive).expect("directory");
            assert_eq!(entries.len(), 3);
            assert!(entries[0].is_directory());
            assert_eq!(
                extract(&archive, &entries, "reports/junit.xml").expect("file"),
                b"<testsuite/>"
            );
        }
    }

    #[test]
    fn missing_escaping_and_ambiguous_paths_are_refused() {
        let archive = build_zip(&[
            ("a", b"1", false),
            ("a", b"2", false),
            ("../up", b"3", false),
        ]);
        assert_eq!(refusal(&archive, "b").0, "artifact_file_not_found");
        assert_eq!(refusal(&archive, "a").0, "artifact_invalid");
        // Named exactly as the archive spells it, a traversal path is still refused.
        for path in ["../up", "/a", "x/../a", "a\\b", ""] {
            assert_eq!(refusal(&archive, path).0, "invalid_request", "{path:?}");
        }
    }

    #[test]
    fn damaged_encrypted_linked_and_lying_entries_are_refused() {
        let archive = build_zip(&[("f", &[b'x'; 4_096], true)]);
        let record = position(&archive, b"PK\x01\x02");
        let patched = |offset: usize, bytes: &[u8]| {
            let mut copy = archive.clone();
            copy[record + offset..record + offset + bytes.len()].copy_from_slice(bytes);
            copy
        };
        // Declared as 10 bytes, it inflates to 4096: reading stops at the 11th.
        let bomb = patched(24, &10u32.to_le_bytes());
        assert!(refusal(&bomb, "f").1.contains("declared size"));
        assert!(refusal(&patched(16, &[0; 4]), "f").1.contains("checksum"));
        assert!(refusal(&patched(8, &[1, 0]), "f").1.contains("encrypted"));
        assert!(
            refusal(&patched(10, &[99, 0]), "f")
                .1
                .contains("compression")
        );
        let link = patched(38, &(0o120_777u32 << 16).to_le_bytes());
        assert!(refusal(&link, "f").1.contains("symbolic link"));
        let huge = patched(24, &(17u32 * 1024 * 1024).to_le_bytes());
        assert_eq!(refusal(&huge, "f").0, "artifact_too_large");
        assert_eq!(
            refusal(b"not a zip at all, really", "f").0,
            "artifact_invalid"
        );
        assert_eq!(refusal(&archive[1..], "f").0, "artifact_invalid");
    }

    #[test]
    fn content_ranges_parse_and_text_is_cut_between_characters() {
        assert_eq!(parse_content_range("bytes 5-9/20"), Some((5, Some(20))));
        assert_eq!(parse_content_range("bytes 5-9/*"), Some((5, None)));
        assert_eq!(parse_content_range("bytes */20"), None);
        let data = "aé".as_bytes();
        assert_eq!(text_or_bytes(data, 2), (&data[..1], Some("a")));
        assert_eq!(text_or_bytes(data, 3), (data, Some("aé")));
        assert_eq!(text_or_bytes(&[0xff, 0xfe], 9), (&[0xff, 0xfe][..], None));
    }
}
