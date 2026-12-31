//! Seed a workspace from a GitHub repository: one tarball request with the App installation
//! token, bounded and validated through the same archive rules a Pod uses.
//!
//! The repository must be on `CODING_SOURCE_REPOS` — the read allowlist (`owner/name` or
//! `owner/*`) — checked before any GitHub call. Delivery's write allowlist and the create-org
//! list are different authorities and are never consulted here. The tarball is
//! streamed with a hard byte cap; redirects are followed only to GitHub's own hosts, with the
//! installation token re-attached explicitly (the HTTP client strips credentials across hosts).

#[path = "git/state.rs"]
pub mod state;

#[path = "git/remote.rs"]
pub mod remote;

#[path = "git/fetch.rs"]
pub mod fetch;

#[path = "git/lineage.rs"]
pub(crate) mod lineage;

#[path = "git/import_check.rs"]
pub mod import_check;

#[path = "git/remote_heads.rs"]
pub(crate) mod remote_heads;

#[path = "git/switch.rs"]
mod switch;

#[path = "git/ancestry.rs"]
pub(crate) mod ancestry;

#[path = "git/tree_rows.rs"]
pub(crate) mod tree_rows;

#[path = "git/merge.rs"]
pub mod merge;

#[path = "git/pr_validation.rs"]
pub mod pr_validation;

use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::time::Duration;

use axum::http::StatusCode;
use reqwest::{Method, StatusCode as HttpStatus, redirect};
use serde_json::Value;
use sha1::{Digest, Sha1};
use tokio::sync::mpsc;

use crate::dev_container::git_checkout::{HistoryObject, object_sha_hex};
use crate::error::AppError;
use crate::github_app::{GitHubApp, TokenError};
use crate::github_refusal::{Outage, Refusal};
use crate::limits;
use crate::source_archive::{self, REASON_UNSAFE_SYMLINK, SkippedEntry};
use crate::workspace::{Tree, TreeFile, validate_path};

/// The largest tarball accepted from GitHub (compressed), matching the upload archive cap.
pub const MAX_GIT_TARBALL_BYTES: usize = limits::MAX_COMPRESSED_BYTES;

/// Deepest base history fetched into the bounded mirror (commits).
pub const MAX_HISTORY_DEPTH: u32 = 50;
/// Largest framed `git-upload-pack` response accepted while fetching base history.
pub const MAX_HISTORY_RESPONSE_BYTES: usize = 28 * 1024 * 1024;
/// Most objects accepted in one fetched history pack.
pub const MAX_HISTORY_OBJECTS: usize = 50_000;
/// Largest total uncompressed object bytes decoded from one history pack.
pub const MAX_HISTORY_UNCOMPRESSED_BYTES: u64 = limits::MAX_UNCOMPRESSED_BYTES;

/// Total deadline for a GitHub API request whose response is a small JSON document (commit
/// resolution, tree listing, blob read) and for waiting for the response headers of a streamed
/// body.
const GITHUB_REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
/// How long a streamed response body may go without a chunk from the network before the
/// download is treated as stalled. A streamed body is paced by its consumer (blob inserts take
/// seconds per batch), so it carries no total request timeout; only a stall fails it.
const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// A base branch's real git history fetched into the bounded bare mirror.
pub struct FetchedHistory {
    /// Real base commit SHA-1 (the branch head or the recorded import commit).
    pub commit: String,
    /// Root tree SHA-1 of the base commit.
    pub tree_sha: String,
    /// Every real git object needed for the base commit and its bounded ancestry.
    pub objects: Vec<HistoryObject>,
    /// Boundary commits the server marked shallow when the history was deepened.
    pub shallow: Vec<String>,
}

/// Derive the git smart-HTTP base URL from the GitHub API base.
fn git_remote_base(api: &str) -> String {
    let trimmed = api.trim_end_matches('/');
    if let Some(rest) = trimmed.strip_prefix("https://api.github.com") {
        return format!("https://github.com{rest}");
    }
    if let Some(rest) = trimmed.strip_suffix("/api/v3") {
        return rest.to_owned();
    }
    trimmed.to_owned()
}

fn pkt_line(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = format!("{:04x}", bytes.len() + 4).into_bytes();
    out.extend_from_slice(bytes);
    out
}

fn pack_error(message: impl Into<String>) -> AppError {
    git_error(
        "workspace_git_unavailable",
        StatusCode::BAD_GATEWAY,
        format!("base history pack: {}", message.into()),
    )
}

/// Fetch a repository's base branch history (bounded depth/size) via the git smart-HTTP
/// protocol (v2) with the tenant App installation token.
///
/// # Errors
///
/// The same classes as [`fetch_tree`], plus `workspace_too_large` when the bounded pack exceeds
/// the history caps.
#[allow(clippy::too_many_lines)] // reason: auth, request framing, bounded stream and pack decode in one flow.
pub async fn fetch_history(
    github_app: Option<&GitHubApp>,
    allowlist: &[String],
    repo: &str,
    git_ref: &str,
    commit: Option<&str>,
) -> Result<FetchedHistory, AppError> {
    validate_repo(repo)?;
    if !crate::allowlist::repo_allowed(allowlist, repo) {
        return Err(git_error(
            "source_repo_not_allowed",
            StatusCode::BAD_REQUEST,
            format!(
                "{repo} is not on {}; a workspace may only import an allowlisted repository",
                crate::allowlist::SOURCE_REPOS_ENV
            ),
        ));
    }
    if git_ref.len() > 255 || crate::ref_name::problem(git_ref).is_some() {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "workspace_invalid",
            "input.from.ref must be a valid git ref of 1..=255 bytes",
        ));
    }
    let app = github_app.ok_or_else(|| {
        git_error(
            "workspace_git_not_configured",
            StatusCode::SERVICE_UNAVAILABLE,
            "the GitHub App is not configured, so base history cannot be fetched",
        )
    })?;
    let (token, api) = app.token_and_api_for(repo).await.map_err(token_error)?;
    let client = streaming_client()?;
    let want = match commit
        .filter(|value| value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        Some(value) => value.to_ascii_lowercase(),
        None => {
            api_deadline(
                resolve_commit(&client, &api, &token, repo, git_ref),
                &format!("resolving {repo}@{git_ref}"),
            )
            .await?
        }
    };
    let mut body = Vec::new();
    body.extend(pkt_line("command=fetch\n"));
    body.extend(pkt_line("agent=coding/1.0\n"));
    body.extend_from_slice(b"0001");
    body.extend(pkt_line("no-progress\n"));
    body.extend(pkt_line("ofs-delta\n"));
    body.extend(pkt_line(&format!("want {want}\n")));
    body.extend(pkt_line(&format!("deepen {MAX_HISTORY_DEPTH}\n")));
    body.extend(pkt_line("done\n"));
    body.extend_from_slice(b"0000");
    let git_base = git_remote_base(&api);
    let url = format!("{git_base}/{repo}.git/git-upload-pack");
    let auth = format!(
        "Basic {}",
        crate::workspace::base64_encode(format!("x-access-token:{token}").as_bytes())
    );
    let response = tokio::time::timeout(
        GITHUB_REQUEST_TIMEOUT,
        client
            .post(&url)
            .header("Authorization", auth)
            .header("Git-Protocol", "version=2")
            .header("Content-Type", "application/x-git-upload-pack-request")
            .header("Accept", "application/x-git-upload-pack-result")
            .header("User-Agent", "coding-git")
            .body(body)
            .send(),
    )
    .await
    .map_err(|_| {
        git_unavailable(format!(
            "could not fetch base history for {repo}: no response within {}s",
            GITHUB_REQUEST_TIMEOUT.as_secs()
        ))
    })?
    .map_err(|err| git_unavailable(format!("could not fetch base history for {repo}: {err}")))?;
    if !response.status().is_success() {
        return Err(refused(
            &Refusal::read(response).await,
            &format!("the history pack of {repo}"),
        ));
    }
    let mut raw: Vec<u8> = Vec::new();
    let mut response = response;
    let what = format!("the history pack download for {repo}");
    while let Some(chunk) =
        next_chunk_with_idle(response.chunk(), STREAM_IDLE_TIMEOUT, &what).await?
    {
        if raw.len() + chunk.len() > MAX_HISTORY_RESPONSE_BYTES {
            return Err(AppError::coded(
                StatusCode::PAYLOAD_TOO_LARGE,
                "workspace_too_large",
                format!(
                    "the history pack for {repo} is over the {MAX_HISTORY_RESPONSE_BYTES}-byte cap"
                ),
            ));
        }
        raw.extend_from_slice(&chunk);
    }
    let (pack, mut shallow) = parse_upload_pack_response(&raw)?;
    let objects = parse_pack(&pack)?;
    let Some(commit_object) = objects
        .iter()
        .find(|object| object.kind == "commit" && object.sha == want)
    else {
        return Err(pack_error(format!(
            "the fetched pack does not contain commit {want}"
        )));
    };
    let tree_sha = commit_tree_sha(&commit_object.data)
        .ok_or_else(|| pack_error(format!("commit {want} carries no tree header")))?;
    shallow.sort();
    shallow.dedup();
    Ok(FetchedHistory {
        commit: want,
        tree_sha,
        objects,
        shallow,
    })
}

fn parse_upload_pack_response(raw: &[u8]) -> Result<(Vec<u8>, Vec<String>), AppError> {
    let mut offset = 0usize;
    let mut pack: Vec<u8> = Vec::new();
    let mut shallow: Vec<String> = Vec::new();
    while offset < raw.len() {
        if offset + 4 > raw.len() {
            return Err(pack_error("truncated pkt-line header"));
        }
        let header = std::str::from_utf8(&raw[offset..offset + 4])
            .map_err(|_| pack_error("invalid pkt-line header"))?;
        let len =
            usize::from_str_radix(header, 16).map_err(|_| pack_error("invalid pkt-line length"))?;
        offset += 4;
        if len < 4 {
            // flush (0), delimiter (1) and response-end (2) packets carry no payload.
            continue;
        }
        let end = offset + (len - 4);
        if end > raw.len() {
            return Err(pack_error("truncated pkt-line payload"));
        }
        let payload = &raw[offset..end];
        offset = end;
        if let Some((&band, data)) = payload.split_first() {
            match band {
                1 => {
                    if pack.len() + data.len() > MAX_HISTORY_RESPONSE_BYTES {
                        return Err(AppError::coded(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "workspace_too_large",
                            format!(
                                "the history pack is over the {MAX_HISTORY_RESPONSE_BYTES}-byte cap"
                            ),
                        ));
                    }
                    pack.extend_from_slice(data);
                    continue;
                }
                2 => continue,
                3 => {
                    return Err(pack_error(format!(
                        "git upload-pack reported: {}",
                        String::from_utf8_lossy(data).trim()
                    )));
                }
                _ => {}
            }
        }
        let text = String::from_utf8_lossy(payload);
        let line = text.trim_end_matches('\n');
        if let Some(rest) = line.strip_prefix("shallow ") {
            shallow.push(rest.trim().to_owned());
        } else if let Some(rest) = line.strip_prefix("ERR ") {
            return Err(pack_error(rest.trim().to_owned()));
        }
    }
    if pack.is_empty() {
        return Err(pack_error("the upload-pack response carried no packfile"));
    }
    Ok((pack, shallow))
}

fn commit_tree_sha(commit: &[u8]) -> Option<String> {
    let line_end = commit.iter().position(|&byte| byte == b'\n')?;
    let line = std::str::from_utf8(&commit[..line_end]).ok()?;
    let rest = line.strip_prefix("tree ")?;
    (rest.len() == 40 && rest.bytes().all(|byte| byte.is_ascii_hexdigit())).then(|| rest.to_owned())
}

fn inflate_at(pack: &[u8], start: usize, budget: u64) -> Result<(Vec<u8>, usize), AppError> {
    if start >= pack.len() {
        return Err(pack_error("pack object starts past the end"));
    }
    let mut decoder = flate2::bufread::ZlibDecoder::new(&pack[start..]);
    let mut out: Vec<u8> = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        let read = decoder
            .read(&mut buffer)
            .map_err(|err| pack_error(format!("zlib: {err}")))?;
        if read == 0 {
            break;
        }
        let read_u64 = u64::try_from(read).unwrap_or(u64::MAX);
        if u64::try_from(out.len()).unwrap_or(u64::MAX) + read_u64 > budget {
            return Err(AppError::coded(
                StatusCode::PAYLOAD_TOO_LARGE,
                "workspace_too_large",
                "the history pack decompresses over the uncompressed cap".to_owned(),
            ));
        }
        out.extend_from_slice(&buffer[..read]);
    }
    let consumed =
        usize::try_from(decoder.total_in()).map_err(|_| pack_error("invalid compressed length"))?;
    if consumed == 0 || start + consumed > pack.len() {
        return Err(pack_error("zlib stream did not consume pack bytes"));
    }
    Ok((out, consumed))
}

fn read_delta_varint(delta: &[u8], cursor: &mut usize) -> Result<u64, AppError> {
    let mut value: u64 = 0;
    let mut shift = 0u32;
    loop {
        let Some(&byte) = delta.get(*cursor) else {
            return Err(pack_error("truncated delta varint"));
        };
        *cursor += 1;
        if shift > 60 {
            return Err(pack_error("delta varint is too large"));
        }
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        shift += 7;
    }
}

fn apply_delta(base: &[u8], delta: &[u8]) -> Result<Vec<u8>, AppError> {
    let mut cursor = 0usize;
    let source_size = read_delta_varint(delta, &mut cursor)?;
    let target_size = read_delta_varint(delta, &mut cursor)?;
    if usize::try_from(source_size).ok() != Some(base.len()) {
        return Err(pack_error("delta source size does not match its base"));
    }
    let target = usize::try_from(target_size).map_err(|_| pack_error("delta target too large"))?;
    let mut out: Vec<u8> = Vec::with_capacity(target.min(1024 * 1024));
    while cursor < delta.len() {
        let op = delta[cursor];
        cursor += 1;
        if op & 0x80 != 0 {
            let mut offset: u32 = 0;
            let mut size: u32 = 0;
            for (index, bit) in [0x01u8, 0x02, 0x04, 0x08].into_iter().enumerate() {
                if op & bit != 0 {
                    let Some(&byte) = delta.get(cursor) else {
                        return Err(pack_error("truncated delta copy offset"));
                    };
                    cursor += 1;
                    offset |= u32::from(byte) << (index * 8);
                }
            }
            for (index, bit) in [0x10u8, 0x20, 0x40].into_iter().enumerate() {
                if op & bit != 0 {
                    let Some(&byte) = delta.get(cursor) else {
                        return Err(pack_error("truncated delta copy size"));
                    };
                    cursor += 1;
                    size |= u32::from(byte) << (index * 8);
                }
            }
            if size == 0 {
                size = 0x1_0000;
            }
            let start =
                usize::try_from(offset).map_err(|_| pack_error("delta offset too large"))?;
            let len = usize::try_from(size).map_err(|_| pack_error("delta size too large"))?;
            let Some(end) = start.checked_add(len) else {
                return Err(pack_error("delta copy overflows"));
            };
            let Some(slice) = base.get(start..end) else {
                return Err(pack_error("delta copy is out of the base bounds"));
            };
            if out.len() + slice.len() > target {
                return Err(pack_error("delta copy exceeds the target size"));
            }
            out.extend_from_slice(slice);
        } else if op != 0 {
            let count = usize::from(op);
            let Some(end) = cursor.checked_add(count) else {
                return Err(pack_error("delta insert overflows"));
            };
            let Some(slice) = delta.get(cursor..end) else {
                return Err(pack_error("truncated delta literal"));
            };
            cursor = end;
            if out.len() + slice.len() > target {
                return Err(pack_error("delta insert exceeds the target size"));
            }
            out.extend_from_slice(slice);
        } else {
            return Err(pack_error("delta opcode 0 is reserved"));
        }
    }
    if out.len() != target {
        return Err(pack_error("delta output size does not match its header"));
    }
    Ok(out)
}

struct PendingDelta {
    base_sha: String,
    delta: Vec<u8>,
}

/// Decode a git packfile (version 2/3) into its git objects, resolving deltas.
///
/// # Errors
///
/// `AppError::Unavailable` for malformed packs, `workspace_too_large` over the bounded caps.
#[allow(clippy::too_many_lines)] // reason: one sequential pack parser with delta resolution.
fn parse_pack(pack: &[u8]) -> Result<Vec<HistoryObject>, AppError> {
    if pack.len() < 12 || &pack[..4] != b"PACK" {
        return Err(pack_error("missing PACK header"));
    }
    let version = u32::from_be_bytes([pack[4], pack[5], pack[6], pack[7]]);
    if version != 2 && version != 3 {
        return Err(pack_error(format!("unsupported pack version {version}")));
    }
    let count = usize::try_from(u32::from_be_bytes([pack[8], pack[9], pack[10], pack[11]]))
        .unwrap_or(usize::MAX);
    if count > MAX_HISTORY_OBJECTS {
        return Err(pack_error(format!(
            "pack carries {count} objects, over the {MAX_HISTORY_OBJECTS}-object cap"
        )));
    }
    let mut pos = 12usize;
    let mut objects: Vec<HistoryObject> = Vec::with_capacity(count.min(4096));
    let mut by_offset: HashMap<u64, usize> = HashMap::new();
    let mut pending: Vec<PendingDelta> = Vec::new();
    let mut total_uncompressed: u64 = 0;
    for _ in 0..count {
        let entry_offset = u64::try_from(pos).map_err(|_| pack_error("pack offset overflow"))?;
        let Some(&first) = pack.get(pos) else {
            return Err(pack_error("truncated object header"));
        };
        pos += 1;
        let type_code = (first >> 4) & 7;
        let mut size = u64::from(first & 0x0f);
        let mut shift = 4u32;
        let mut byte = first;
        while byte & 0x80 != 0 {
            let Some(&next) = pack.get(pos) else {
                return Err(pack_error("truncated object size"));
            };
            pos += 1;
            if shift > 60 {
                return Err(pack_error("object size varint is too large"));
            }
            size |= u64::from(next & 0x7f) << shift;
            shift += 7;
            byte = next;
        }
        let remaining = MAX_HISTORY_UNCOMPRESSED_BYTES.saturating_sub(total_uncompressed);
        match type_code {
            1..=4 => {
                let (data, used) = inflate_at(pack, pos, remaining)?;
                if u64::try_from(data.len()).ok() != Some(size) {
                    return Err(pack_error("object size does not match its header"));
                }
                pos += used;
                let kind = match type_code {
                    1 => "commit",
                    2 => "tree",
                    3 => "blob",
                    _ => "tag",
                };
                let sha = object_sha_hex(kind, &data);
                total_uncompressed = total_uncompressed.saturating_add(size);
                by_offset.insert(entry_offset, objects.len());
                objects.push(HistoryObject { kind, sha, data });
            }
            6 => {
                let Some(&first_offset) = pack.get(pos) else {
                    return Err(pack_error("truncated delta offset"));
                };
                pos += 1;
                let mut c = first_offset;
                let mut ofs = u64::from(c & 0x7f);
                while c & 0x80 != 0 {
                    let Some(&next) = pack.get(pos) else {
                        return Err(pack_error("truncated delta offset"));
                    };
                    pos += 1;
                    ofs = ofs
                        .checked_add(1)
                        .and_then(|value| value.checked_shl(7))
                        .map(|value| value | u64::from(next & 0x7f))
                        .ok_or_else(|| pack_error("delta offset overflow"))?;
                    c = next;
                }
                if ofs == 0 || ofs > entry_offset {
                    return Err(pack_error("delta offset points before the pack"));
                }
                let (delta, used) = inflate_at(pack, pos, remaining)?;
                if u64::try_from(delta.len()).ok() != Some(size) {
                    return Err(pack_error("delta size does not match its header"));
                }
                pos += used;
                let Some(&base_index) = by_offset.get(&(entry_offset - ofs)) else {
                    return Err(pack_error("offset delta base is missing"));
                };
                let base_kind = objects[base_index].kind;
                let data = apply_delta(&objects[base_index].data, &delta)?;
                let sha = object_sha_hex(base_kind, &data);
                total_uncompressed = total_uncompressed
                    .saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
                if total_uncompressed > MAX_HISTORY_UNCOMPRESSED_BYTES {
                    return Err(AppError::coded(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "workspace_too_large",
                        "the history pack decompresses over the uncompressed cap".to_owned(),
                    ));
                }
                by_offset.insert(entry_offset, objects.len());
                objects.push(HistoryObject {
                    kind: base_kind,
                    sha,
                    data,
                });
            }
            7 => {
                let end = pos
                    .checked_add(20)
                    .ok_or_else(|| pack_error("ref delta offset overflow"))?;
                let Some(base_bytes) = pack.get(pos..end) else {
                    return Err(pack_error("truncated ref delta base"));
                };
                pos = end;
                let base_sha = hex_bytes(base_bytes);
                let (delta, used) = inflate_at(pack, pos, remaining)?;
                if u64::try_from(delta.len()).ok() != Some(size) {
                    return Err(pack_error("delta size does not match its header"));
                }
                pos += used;
                pending.push(PendingDelta { base_sha, delta });
            }
            _ => return Err(pack_error(format!("unknown pack object type {type_code}"))),
        }
    }
    if pos + 20 != pack.len() {
        return Err(pack_error("pack length does not match its trailer"));
    }
    let digest = Sha1::digest(&pack[..pos]);
    if digest[..] != pack[pos..pos + 20] {
        return Err(pack_error("pack checksum mismatch"));
    }
    if !pending.is_empty() {
        let mut by_sha: HashMap<String, usize> = objects
            .iter()
            .enumerate()
            .map(|(index, object)| (object.sha.clone(), index))
            .collect();
        while !pending.is_empty() {
            let mut unresolved: Vec<PendingDelta> = Vec::new();
            let mut progressed = false;
            for delta in pending {
                let Some(&base_index) = by_sha.get(&delta.base_sha) else {
                    unresolved.push(delta);
                    continue;
                };
                let base_kind = objects[base_index].kind;
                let data = apply_delta(&objects[base_index].data, &delta.delta)?;
                let sha = object_sha_hex(base_kind, &data);
                total_uncompressed = total_uncompressed
                    .saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
                if total_uncompressed > MAX_HISTORY_UNCOMPRESSED_BYTES {
                    return Err(AppError::coded(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "workspace_too_large",
                        "the history pack decompresses over the uncompressed cap".to_owned(),
                    ));
                }
                let index = objects.len();
                by_sha.insert(sha.clone(), index);
                objects.push(HistoryObject {
                    kind: base_kind,
                    sha,
                    data,
                });
                progressed = true;
            }
            if !progressed {
                return Err(pack_error("ref delta base is missing"));
            }
            pending = unresolved;
        }
    }
    Ok(objects)
}

fn hex_bytes(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// A validated repository tree with the entries skipped per entry (oversize, unsupported, or
/// unsafe symlinks).
pub struct FetchedTree {
    pub commit: String,
    pub tree: Tree,
    pub skipped: Vec<SkippedEntry>,
}

/// Validate an `owner/name` repository shape.
fn validate_repo(repo: &str) -> Result<(), AppError> {
    let mut parts = repo.split('/');
    let (Some(owner), Some(name), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "workspace_invalid",
            "input.from.repo must be exactly `owner/name`",
        ));
    };
    let owner_ok = !owner.is_empty()
        && owner.len() <= 39
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !owner.starts_with('-')
        && !owner.ends_with('-');
    let name_ok = !name.is_empty()
        && name.len() <= 100
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && name != "."
        && name != "..";
    if owner_ok && name_ok && !repo.contains("..") {
        Ok(())
    } else {
        Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "workspace_invalid",
            format!("input.from.repo {repo:?} is not a valid owner/name repository"),
        ))
    }
}

fn git_error(code: &'static str, status: StatusCode, message: impl Into<String>) -> AppError {
    AppError::coded(status, code, message)
}

/// A transport failure or an unusable answer from GitHub: nothing is known about the repository
/// or ref, so the caller may repeat the request.
fn git_unavailable(message: impl Into<String>) -> AppError {
    AppError::coded_retryable(
        StatusCode::BAD_GATEWAY,
        "workspace_git_unavailable",
        message,
    )
}

/// The typed error for a refused GitHub request. `what` names the thing asked for; GitHub's own
/// text is never quoted.
fn refused(refusal: &Refusal, what: &str) -> AppError {
    let status = refusal.status;
    if let Some(outage) = refusal.outage() {
        return outage_error(
            outage,
            format!("GitHub is unavailable or rate limiting: it answered {status} for {what}"),
        );
    }
    if matches!(status, HttpStatus::UNAUTHORIZED | HttpStatus::FORBIDDEN) {
        return git_error(
            "github_permission_denied",
            StatusCode::FORBIDDEN,
            format!(
                "GitHub refused access to {what} (GitHub answered {status}); the GitHub App \
                 installation needs Contents: read on the repository"
            ),
        );
    }
    git_error(
        "workspace_git_unavailable",
        StatusCode::BAD_GATEWAY,
        format!("GitHub answered {status} for {what}"),
    )
}

/// The one retryable shape of a GitHub outage, whichever request of an import met it.
fn outage_error(outage: Outage, message: String) -> AppError {
    let error = AppError::coded_retryable(outage.status, "workspace_git_unavailable", message);
    match outage.retry_after {
        Some(seconds) => error.with_retry_after(seconds),
        None => error,
    }
}

/// A failed installation token: an outage is the same retryable error as for any other request;
/// a refused or misconfigured App stays `github_app_error`.
fn token_error(error: TokenError) -> AppError {
    match error.outage {
        Some(outage) => outage_error(outage, error.message),
        None => git_error("github_app_error", StatusCode::BAD_GATEWAY, error.message),
    }
}

/// Build the GitHub client for a request whose response body is streamed (the repository
/// tarball, the history pack). It keeps only the connect timeout: a total request timeout would
/// cover the body and abort a download that is merely paced by a slow consumer.
fn streaming_client() -> Result<reqwest::Client, AppError> {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .redirect(redirect::Policy::none())
        .build()
        .map_err(|err| git_unavailable(format!("could not build the GitHub client: {err}")))
}

/// Await a GitHub request under the total API deadline (headers or a small JSON body), mapping
/// an elapsed deadline to `workspace_git_unavailable` like any other transport failure.
async fn api_deadline<T>(
    future: impl std::future::Future<Output = Result<T, AppError>>,
    what: &str,
) -> Result<T, AppError> {
    tokio::time::timeout(GITHUB_REQUEST_TIMEOUT, future)
        .await
        .map_err(|_| {
            git_unavailable(format!(
                "{what} did not complete within {}s",
                GITHUB_REQUEST_TIMEOUT.as_secs()
            ))
        })?
}

/// Await the next chunk of a streamed body under the idle deadline: a stream that keeps
/// delivering chunks never times out, however long the consumer takes between reads, while a
/// stream that sits idle for `idle_timeout` fails as `workspace_git_unavailable`. Transport
/// errors map to the same class.
async fn next_chunk_with_idle<T, E>(
    future: impl std::future::Future<Output = Result<T, E>>,
    idle_timeout: Duration,
    what: &str,
) -> Result<T, AppError>
where
    E: std::fmt::Display,
{
    tokio::time::timeout(idle_timeout, future)
        .await
        .map_err(|_| {
            git_unavailable(format!(
                "{what} stalled: no data for {}s",
                idle_timeout.as_secs()
            ))
        })?
        .map_err(|err| git_unavailable(format!("{what} failed: {err}")))
}

/// One commit as GitHub reports it: the real object id and the real parents, plus the metadata a
/// workspace shows for it. Only `sha` is guaranteed; the other fields are display data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamCommit {
    pub sha: String,
    pub parents: Vec<String>,
    pub message: Option<String>,
    pub author: Option<String>,
    pub committer: Option<String>,
    /// Committer date, `YYYY-MM-DDTHH:MM:SSZ`.
    pub committed_at: Option<String>,
}

/// Whether `value` is a full git object id.
pub(crate) fn is_commit_sha(value: &str) -> bool {
    value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// One file, symlink or submodule in the tree of a commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ListedLeaf {
    pub(crate) mode: String,
    pub(crate) sha: String,
    /// The declared blob size when GitHub reports one (a symlink's target length for a link).
    pub(crate) size: Option<u64>,
}

/// One path that differs between two commits, as GitHub's compare API reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ChangedFile {
    pub(crate) path: String,
    pub(crate) previous_path: Option<String>,
    pub(crate) status: String,
}

/// An authenticated, allowlisted read session on one source repository.
#[derive(Clone)]
pub struct UpstreamRepo {
    client: reqwest::Client,
    api: String,
    token: String,
    repo: String,
}

impl UpstreamRepo {
    /// Validate the repository and ref, then authenticate against the repository.
    ///
    /// # Errors
    ///
    /// `source_repo_not_allowed`/`workspace_invalid` (400), `workspace_git_not_configured` (503)
    /// or a token failure.
    pub async fn open(
        github_app: Option<&GitHubApp>,
        allowlist: &[String],
        repo: &str,
        git_ref: &str,
    ) -> Result<Self, AppError> {
        validate_repo(repo)?;
        if !crate::allowlist::repo_allowed(allowlist, repo) {
            return Err(git_error(
                "source_repo_not_allowed",
                StatusCode::BAD_REQUEST,
                format!(
                    "{repo} is not on {}; a workspace may only import an allowlisted repository",
                    crate::allowlist::SOURCE_REPOS_ENV
                ),
            ));
        }
        if git_ref.len() > 255 || crate::ref_name::problem(git_ref).is_some() {
            return Err(AppError::coded(
                StatusCode::BAD_REQUEST,
                "workspace_invalid",
                "input.from.ref must be a valid git ref of 1..=255 bytes",
            ));
        }
        let app = github_app.ok_or_else(|| {
            git_error(
                "workspace_git_not_configured",
                StatusCode::SERVICE_UNAVAILABLE,
                "the GitHub App is not configured, so a repository cannot be imported",
            )
        })?;
        let (token, api) = app.token_and_api_for(repo).await.map_err(token_error)?;
        Ok(Self {
            client: streaming_client()?,
            api,
            token,
            repo: repo.to_owned(),
        })
    }

    /// A read session on `repo` for a caller that already holds a token for it.
    pub(crate) fn with_token(client: &reqwest::Client, api: &str, token: &str, repo: &str) -> Self {
        Self {
            client: client.clone(),
            api: api.to_owned(),
            token: token.to_owned(),
            repo: repo.to_owned(),
        }
    }

    /// `owner/name`.
    pub(crate) fn name(&self) -> &str {
        &self.repo
    }

    pub(crate) fn is_repo(&self, repo: &str) -> bool {
        self.repo.eq_ignore_ascii_case(repo)
    }

    /// GET one JSON document below the repository.
    async fn read_json(&self, path: &str, what: &str) -> Result<Value, AppError> {
        api_deadline(
            async {
                let response = self
                    .client
                    .get(format!("{}/repos/{}/{path}", self.api, self.repo))
                    .bearer_auth(&self.token)
                    .header("Accept", "application/vnd.github+json")
                    .header("User-Agent", "coding")
                    .send()
                    .await
                    .map_err(|err| git_unavailable(format!("could not read {what}: {err}")))?;
                if !response.status().is_success() {
                    return Err(refused(&Refusal::read(response).await, what));
                }
                response.json().await.map_err(|err| {
                    git_unavailable(format!("GitHub returned an unreadable {what}: {err}"))
                })
            },
            what,
        )
        .await
    }

    /// The branches whose head is `commit`.
    ///
    /// # Errors
    ///
    /// The same classes as [`fetch_tree`].
    pub(crate) async fn branches_at(&self, commit: &str) -> Result<Vec<String>, AppError> {
        let what = format!("the branches at {commit} of {}", self.repo);
        let body = self
            .read_json(&format!("commits/{commit}/branches-where-head"), &what)
            .await?;
        body.as_array()
            .and_then(|branches| {
                let names = branches.iter().map(|branch| branch["name"].as_str());
                names.map(|name| name.map(str::to_owned)).collect()
            })
            .ok_or_else(|| git_unavailable(format!("GitHub returned an unreadable {what}")))
    }

    /// The tree id of one commit.
    ///
    /// # Errors
    ///
    /// The same classes as [`fetch_tree`].
    pub(crate) async fn tree_of(&self, commit: &str) -> Result<String, AppError> {
        let what = format!("commit {commit} of {}", self.repo);
        let body = self
            .read_json(&format!("git/commits/{commit}"), &what)
            .await?;
        body["tree"]["sha"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| git_unavailable(format!("GitHub returned no tree for {what}")))
    }

    /// Every file, symlink and submodule of a tree by path, and whether GitHub cut the list.
    ///
    /// # Errors
    ///
    /// The same classes as [`fetch_tree`]; an incomplete entry is never left out silently.
    pub(crate) async fn leaves(
        &self,
        tree: &str,
    ) -> Result<(BTreeMap<String, ListedLeaf>, bool), AppError> {
        let what = format!("tree {tree} of {}", self.repo);
        let body = self
            .read_json(&format!("git/trees/{tree}?recursive=1"), &what)
            .await?;
        let incomplete = || git_unavailable(format!("GitHub returned an incomplete {what}"));
        let mut leaves = BTreeMap::new();
        for item in body["tree"].as_array().ok_or_else(incomplete)? {
            if item["type"] == "tree" {
                continue;
            }
            let (Some(path), Some(mode), Some(sha)) = (
                item["path"].as_str(),
                item["mode"].as_str(),
                item["sha"].as_str(),
            ) else {
                return Err(incomplete());
            };
            leaves.insert(
                path.to_owned(),
                ListedLeaf {
                    mode: mode.to_owned(),
                    sha: sha.to_owned(),
                    size: item.get("size").and_then(Value::as_u64),
                },
            );
        }
        Ok((leaves, body["truncated"].as_bool().unwrap_or(false)))
    }

    /// The files that differ between `base` and `head`, or `None` when GitHub does not return a
    /// usable list (the diff is too large and `files` was cut, or an entry is malformed).
    ///
    /// # Errors
    ///
    /// The same classes as [`fetch_tree`].
    pub(crate) async fn compare_files(
        &self,
        base: &str,
        head: &str,
    ) -> Result<Option<Vec<ChangedFile>>, AppError> {
        let what = format!("comparing {base} with {head} in {}", self.repo);
        let body = self
            .read_json(&format!("compare/{base}...{head}"), &what)
            .await?;
        let Some(entries) = body.get("files").and_then(Value::as_array) else {
            return Ok(None);
        };
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            let (Some(path), Some(status)) = (
                entry.get("filename").and_then(Value::as_str),
                entry.get("status").and_then(Value::as_str),
            ) else {
                return Ok(None);
            };
            let previous_path = entry
                .get("previous_filename")
                .and_then(Value::as_str)
                .map(str::to_owned);
            out.push(ChangedFile {
                path: path.to_owned(),
                previous_path,
                status: status.to_owned(),
            });
        }
        Ok(Some(out))
    }

    /// One blob's raw bytes by its git SHA-1. The caller verifies the id against the bytes.
    ///
    /// # Errors
    ///
    /// The same classes as [`fetch_tree`].
    pub(crate) async fn blob(&self, sha: &str) -> Result<Vec<u8>, AppError> {
        let what = format!("blob {sha} of {}", self.repo);
        let body = self.read_json(&format!("git/blobs/{sha}"), &what).await?;
        if body.get("encoding").and_then(Value::as_str) != Some("base64") {
            return Err(git_unavailable(format!(
                "GitHub returned {what} in an encoding this service cannot read"
            )));
        }
        let content = body
            .get("content")
            .and_then(Value::as_str)
            .ok_or_else(|| git_unavailable(format!("GitHub returned no content for {what}")))?;
        let cleaned: String = content.chars().filter(|ch| !ch.is_whitespace()).collect();
        crate::workspace::base64_decode(&cleaned)
            .map_err(|error| git_unavailable(format!("GitHub returned unreadable {what}: {error}")))
    }

    /// Resolve a ref (or commit id) to its commit, real parents included.
    ///
    /// # Errors
    ///
    /// The same classes as [`fetch_tree`].
    pub async fn resolve(&self, git_ref: &str) -> Result<UpstreamCommit, AppError> {
        api_deadline(
            resolve_upstream(&self.client, &self.api, &self.token, &self.repo, git_ref),
            &format!("resolving {}@{git_ref}", self.repo),
        )
        .await
    }

    /// Download and validate the tree of one commit.
    ///
    /// # Errors
    ///
    /// The same classes as [`fetch_tree`].
    pub async fn tree(&self, commit: &str) -> Result<FetchedTree, AppError> {
        let repo = self.repo.as_str();
        let response = api_deadline(
            open_tarball(&self.client, &self.api, &self.token, repo, commit),
            &format!("opening the tarball for {repo}@{commit}"),
        )
        .await?;
        let (tree, walk) = run_tarball_walk(
            response,
            repo,
            commit,
            Tree::new(),
            |tree: &mut Tree, path: &str, data: Vec<u8>, executable: bool, symlink: bool| {
                tree.insert(
                    path.to_owned(),
                    TreeFile {
                        data,
                        executable,
                        symlink,
                    },
                );
                Ok(())
            },
        )
        .await?;
        Ok(FetchedTree {
            commit: commit.to_owned(),
            tree,
            skipped: walk.skipped,
        })
    }

    /// Open the tarball of one commit and stream it through the archive validator, one file at a
    /// time, so a repository far larger than memory never materialises.
    ///
    /// # Errors
    ///
    /// The same classes as [`fetch_tree`]; a failure after the stream opened arrives on it.
    pub async fn tree_stream(&self, commit: &str) -> Result<TarballStream, AppError> {
        let repo = self.repo.as_str();
        let response = api_deadline(
            open_tarball(&self.client, &self.api, &self.token, repo, commit),
            &format!("opening the tarball for {repo}@{commit}"),
        )
        .await?;
        let (tx, receiver) = mpsc::channel::<Result<TarballItem, AppError>>(TARBALL_STREAM_DEPTH);
        let item_tx = tx.clone();
        let repo_owned = repo.to_owned();
        let commit_owned = commit.to_owned();
        let task = tokio::spawn(async move {
            let walked = run_tarball_walk(
                response,
                &repo_owned,
                &commit_owned,
                item_tx,
                |tx: &mut mpsc::Sender<Result<TarballItem, AppError>>,
                 path: &str,
                 data: Vec<u8>,
                 executable: bool,
                 symlink: bool| {
                    tx.blocking_send(Ok(TarballItem::File {
                        path: path.to_owned(),
                        data,
                        executable,
                        symlink,
                    }))
                    .map_err(|_| {
                        git_error(
                            "workspace_git_unavailable",
                            StatusCode::BAD_GATEWAY,
                            "the tarball stream was closed by its consumer",
                        )
                    })
                },
            )
            .await;
            let terminal = match walked {
                Ok((_sender, walk)) => Ok(TarballItem::Finished {
                    skipped: walk.skipped,
                }),
                Err(error) => Err(error),
            };
            let _ = tx.send(terminal).await;
        });
        Ok(TarballStream {
            upstream: self.clone(),
            commit: commit.to_owned(),
            receiver,
            task,
        })
    }

    /// The merge base of two commits as GitHub computes it over the full history. `None` when the
    /// repository does not know one of them, or they share no history.
    ///
    /// # Errors
    ///
    /// `workspace_git_unavailable` or `github_permission_denied` when GitHub does not answer the
    /// question; an unanswered question is never reported as "no common history".
    pub async fn merge_base(&self, left: &str, right: &str) -> Result<Option<String>, AppError> {
        let what = format!("comparing {left} with {right} in {}", self.repo);
        api_deadline(
            async {
                // Page 2 with one commit per page: the changed-file list is only sent on page 1.
                let url = format!(
                    "{}/repos/{}/compare/{left}...{right}?per_page=1&page=2",
                    self.api, self.repo
                );
                let response = self
                    .client
                    .get(&url)
                    .bearer_auth(&self.token)
                    .header("Accept", "application/vnd.github+json")
                    .header("User-Agent", "coding")
                    .send()
                    .await
                    .map_err(|err| git_unavailable(format!("{what} failed: {err}")))?;
                if response.status() == HttpStatus::NOT_FOUND {
                    return Ok(None);
                }
                if !response.status().is_success() {
                    return Err(refused(&Refusal::read(response).await, &what));
                }
                let body: Value = response.json().await.map_err(|err| {
                    git_unavailable(format!("{what} returned an unreadable document: {err}"))
                })?;
                body["merge_base_commit"]["sha"]
                    .as_str()
                    .filter(|sha| is_commit_sha(sha))
                    .map(|sha| Some(sha.to_owned()))
                    .ok_or_else(|| git_unavailable(format!("{what} returned no merge base")))
            },
            &what,
        )
        .await
    }
}

/// Fetch a repository at a ref and return its commit, tree and skipped-entry report.
///
/// # Errors
///
/// `source_repo_not_allowed` (400), `workspace_git_not_configured` (503),
/// `workspace_git_not_found` (404, only when GitHub says the repository or ref does not exist),
/// `github_permission_denied` (403), `workspace_git_unavailable` (502, or 429/503 when GitHub rate
/// limits; retryable for a rate limit, a 5xx or a transport failure, with GitHub's `Retry-After`
/// passed on), and `workspace_invalid`/`workspace_too_large` for a tree that breaks a rule.
pub async fn fetch_tree(
    github_app: Option<&GitHubApp>,
    allowlist: &[String],
    repo: &str,
    git_ref: &str,
) -> Result<FetchedTree, AppError> {
    let upstream = UpstreamRepo::open(github_app, allowlist, repo, git_ref).await?;
    let commit = upstream.resolve(git_ref).await?;
    upstream.tree(&commit.sha).await
}

/// One item from a streamed repository tarball: a validated file to store, or the end of the
/// archive with its per-entry skipped report.
pub enum TarballItem {
    /// A landed file, its path already stripped of the tarball's root directory.
    File {
        path: String,
        data: Vec<u8>,
        executable: bool,
        symlink: bool,
    },
    /// The archive ended cleanly; `skipped` is the per-entry skipped report.
    Finished { skipped: Vec<SkippedEntry> },
}

/// A repository tarball being streamed and validated: `receiver` yields one landed file at a
/// time and then one terminal item ([`TarballItem::Finished`] or an error), and `task` drives
/// the background download and parse to completion.
pub struct TarballStream {
    /// The repository session it came from, to compare the stored files with the commit.
    pub upstream: UpstreamRepo,
    /// The commit the tarball was fetched at.
    pub commit: String,
    /// Landed files and the terminal item, one at a time.
    pub receiver: mpsc::Receiver<Result<TarballItem, AppError>>,
    /// The background pump and parser; await it after the receiver is drained or dropped.
    pub task: tokio::task::JoinHandle<()>,
}

/// The channel depth between the tarball parser and its consumer: at most two landed files are
/// buffered, so a repository far larger than memory streams through without materialising.
const TARBALL_STREAM_DEPTH: usize = 2;

/// Resolve a repository ref, open its tarball response and stream it through the archive
/// validator. Returns as soon as the commit is resolved and the tarball response is open; the
/// files arrive on [`TarballStream::receiver`] one at a time.
///
/// # Errors
///
/// The same classes as [`fetch_tree`].
pub async fn stream_tarball(
    github_app: Option<&GitHubApp>,
    allowlist: &[String],
    repo: &str,
    git_ref: &str,
) -> Result<TarballStream, AppError> {
    let upstream = UpstreamRepo::open(github_app, allowlist, repo, git_ref).await?;
    let commit = upstream.resolve(git_ref).await?;
    upstream.tree_stream(&commit.sha).await
}

/// A selectively materialised repository tree: every blob path from the git-tree listing is
/// present (so existence checks are exact), while contents are fetched only for the named paths
/// plus the issue templates.
pub struct SelectiveTree {
    pub commit: String,
    pub tree: Tree,
    /// The listing was truncated by GitHub, or a needed content blob was skipped by a cap.
    pub truncated: bool,
}

struct ListedBlob {
    path: String,
    sha: String,
    size: u64,
    executable: bool,
    symlink: bool,
}

/// The most concurrent blob reads for a selective tree.
const SELECTIVE_CONTENT_CONCURRENCY: usize = 4;

/// Fetch the repository's complete path list at `git_ref` and only the contents of
/// `content_paths` and `.github/ISSUE_TEMPLATE/**`, instead of downloading the whole tarball.
///
/// # Errors
///
/// The same classes as [`fetch_tree`], plus `workspace_git_unavailable` for a failed blob read.
#[allow(clippy::too_many_lines)]
pub async fn fetch_tree_with_paths(
    github_app: Option<&GitHubApp>,
    allowlist: &[String],
    repo: &str,
    git_ref: &str,
    content_paths: &[String],
) -> Result<SelectiveTree, AppError> {
    validate_repo(repo)?;
    if !crate::allowlist::repo_allowed(allowlist, repo) {
        return Err(git_error(
            "source_repo_not_allowed",
            StatusCode::BAD_REQUEST,
            format!(
                "{repo} is not on {}; a workspace may only import an allowlisted repository",
                crate::allowlist::SOURCE_REPOS_ENV
            ),
        ));
    }
    if git_ref.len() > 255 || crate::ref_name::problem(git_ref).is_some() {
        return Err(AppError::coded(
            StatusCode::BAD_REQUEST,
            "workspace_invalid",
            "input.from.ref must be a valid git ref of 1..=255 bytes",
        ));
    }
    let app = github_app.ok_or_else(|| {
        git_error(
            "workspace_git_not_configured",
            StatusCode::SERVICE_UNAVAILABLE,
            "the GitHub App is not configured, so a repository cannot be imported",
        )
    })?;
    let (token, api) = app.token_and_api_for(repo).await.map_err(token_error)?;
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(120))
        .redirect(redirect::Policy::none())
        .build()
        .map_err(|err| git_unavailable(format!("could not build the GitHub client: {err}")))?;
    let commit = resolve_commit(&client, &api, &token, repo, git_ref).await?;
    let url = format!("{api}/repos/{repo}/git/trees/{commit}?recursive=1");
    let response = client
        .get(&url)
        .bearer_auth(&token)
        .header("Accept", "application/vnd.github+json")
        .header("User-Agent", "coding")
        .send()
        .await
        .map_err(|err| {
            git_unavailable(format!(
                "could not list the tree for {repo}@{commit}: {err}"
            ))
        })?;
    if !response.status().is_success() {
        return Err(refused(
            &Refusal::read(response).await,
            &format!("the tree of {repo}@{commit}"),
        ));
    }
    let body: Value = response.json().await.map_err(|err| {
        git_unavailable(format!(
            "GitHub returned an unreadable tree for {repo}@{commit}: {err}"
        ))
    })?;
    let mut truncated = body["truncated"].as_bool().unwrap_or(false);
    let mut entries: Vec<ListedBlob> = Vec::new();
    if let Some(items) = body["tree"].as_array() {
        for item in items {
            if item["type"].as_str() != Some("blob") {
                continue;
            }
            let Some(path) = item["path"].as_str() else {
                continue;
            };
            let mode = item["mode"].as_str().unwrap_or("100644");
            entries.push(ListedBlob {
                path: path.to_owned(),
                sha: item["sha"].as_str().unwrap_or_default().to_owned(),
                size: item["size"].as_u64().unwrap_or(0),
                executable: mode == "100755",
                symlink: mode == "120000",
            });
        }
    }
    entries.sort_by(|left, right| left.path.cmp(&right.path));
    let by_path: std::collections::BTreeMap<&str, &ListedBlob> = entries
        .iter()
        .map(|entry| (entry.path.as_str(), entry))
        .collect();
    let wanted_owned: std::collections::BTreeSet<String> = content_paths
        .iter()
        .cloned()
        .chain(
            entries
                .iter()
                .filter(|entry| entry.path.starts_with(".github/ISSUE_TEMPLATE/"))
                .map(|entry| entry.path.clone()),
        )
        .collect();
    let mut wanted: Vec<(String, String)> = Vec::new();
    let mut total: u64 = 0;
    for path in wanted_owned {
        let Some(entry) = by_path.get(path.as_str()) else {
            continue;
        };
        if entry.symlink || entry.sha.is_empty() {
            continue;
        }
        if !limits::file_fits(entry.size) {
            truncated = true;
            continue;
        }
        total = total.saturating_add(entry.size);
        if total > u64::try_from(limits::MAX_COMPRESSED_BYTES).unwrap_or(u64::MAX) {
            truncated = true;
            break;
        }
        wanted.push((entry.path.clone(), entry.sha.clone()));
    }
    let mut contents: std::collections::BTreeMap<String, Vec<u8>> =
        std::collections::BTreeMap::new();
    let mut queue = wanted.into_iter();
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..SELECTIVE_CONTENT_CONCURRENCY {
        let Some((path, sha)) = queue.next() else {
            break;
        };
        spawn_blob(&mut set, &client, &api, &token, repo, path, sha);
    }
    while let Some(joined) = set.join_next().await {
        let (path, data) = joined.map_err(|err| {
            git_error(
                "workspace_git_unavailable",
                StatusCode::BAD_GATEWAY,
                format!("a blob reader task failed: {err}"),
            )
        })??;
        contents.insert(path, data);
        if let Some((path, sha)) = queue.next() {
            spawn_blob(&mut set, &client, &api, &token, repo, path, sha);
        }
    }
    let mut tree = Tree::new();
    for entry in entries {
        let data = contents.remove(&entry.path).unwrap_or_default();
        tree.insert(
            entry.path,
            TreeFile {
                data,
                executable: entry.executable && !entry.symlink,
                symlink: entry.symlink,
            },
        );
    }
    Ok(SelectiveTree {
        commit,
        tree,
        truncated,
    })
}

fn spawn_blob(
    set: &mut tokio::task::JoinSet<Result<(String, Vec<u8>), AppError>>,
    client: &reqwest::Client,
    api: &str,
    token: &str,
    repo: &str,
    path: String,
    sha: String,
) {
    let client = client.clone();
    let api = api.to_owned();
    let token = token.to_owned();
    let repo = repo.to_owned();
    set.spawn(async move {
        let data = fetch_blob(&client, &api, &token, &repo, &sha).await?;
        Ok::<(String, Vec<u8>), AppError>((path, data))
    });
}

async fn fetch_blob(
    client: &reqwest::Client,
    api: &str,
    token: &str,
    repo: &str,
    sha: &str,
) -> Result<Vec<u8>, AppError> {
    let url = format!("{api}/repos/{repo}/git/blobs/{sha}");
    let response = client
        .get(&url)
        .bearer_auth(token)
        .header("Accept", "application/vnd.github+json")
        .header("User-Agent", "coding")
        .send()
        .await
        .map_err(|err| git_unavailable(format!("could not read blob {sha} of {repo}: {err}")))?;
    if !response.status().is_success() {
        return Err(refused(
            &Refusal::read(response).await,
            &format!("blob {sha} of {repo}"),
        ));
    }
    let body: Value = response.json().await.map_err(|err| {
        git_unavailable(format!(
            "GitHub returned an unreadable blob {sha} of {repo}: {err}"
        ))
    })?;
    let encoded = body["content"].as_str().ok_or_else(|| {
        git_error(
            "workspace_git_unavailable",
            StatusCode::BAD_GATEWAY,
            format!("GitHub returned no content for blob {sha} of {repo}"),
        )
    })?;
    let cleaned: String = encoded.chars().filter(|ch| !ch.is_whitespace()).collect();
    crate::github_app::base64_decode(&cleaned).map_err(|err| {
        git_error(
            "workspace_git_unavailable",
            StatusCode::BAD_GATEWAY,
            format!("blob {sha} of {repo} is not valid base64: {err}"),
        )
    })
}

/// The validated result of one repository tarball, before its commit is known.
pub struct ImportedTarball {
    pub tree: Tree,
    pub skipped: Vec<SkippedEntry>,
}

impl std::fmt::Debug for ImportedTarball {
    /// Bounded: reports counts and sizes, never the file contents.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let bytes: usize = self.tree.values().map(|file| file.data.len()).sum();
        f.debug_struct("ImportedTarball")
            .field("files", &self.tree.len())
            .field("bytes", &bytes)
            .field("skipped", &self.skipped.len())
            .finish()
    }
}

async fn resolve_commit(
    client: &reqwest::Client,
    api: &str,
    token: &str,
    repo: &str,
    git_ref: &str,
) -> Result<String, AppError> {
    let commit = resolve_upstream(client, api, token, repo, git_ref).await?;
    Ok(commit.sha)
}

/// `Name <email>` of one GitHub commit signature, when it names anyone.
fn signature_label(signature: &Value) -> Option<String> {
    let name = signature["name"].as_str().unwrap_or("").trim();
    let email = signature["email"].as_str().unwrap_or("").trim();
    match (name.is_empty(), email.is_empty()) {
        (true, true) => None,
        (false, true) => Some(name.to_owned()),
        _ => Some(format!("{name} <{email}>").trim().to_owned()),
    }
}

async fn resolve_upstream(
    client: &reqwest::Client,
    api: &str,
    token: &str,
    repo: &str,
    git_ref: &str,
) -> Result<UpstreamCommit, AppError> {
    // A branch name may carry `#` or `%`; unencoded they would ask GitHub about another ref.
    let url = format!(
        "{api}/repos/{repo}/commits/{}",
        crate::read::encode_path(git_ref)
    );
    let response = client
        .get(&url)
        .bearer_auth(token)
        .header("Accept", "application/vnd.github+json")
        .header("User-Agent", "coding")
        .send()
        .await
        .map_err(|err| git_unavailable(format!("could not resolve {repo}@{git_ref}: {err}")))?;
    if !response.status().is_success() {
        let refusal = Refusal::read(response).await;
        if refusal.names_a_missing_ref() {
            return Err(git_error(
                "workspace_git_not_found",
                StatusCode::NOT_FOUND,
                format!(
                    "repository or ref not found: {repo}@{git_ref} (GitHub answered {})",
                    refusal.status
                ),
            ));
        }
        return Err(refused(
            &refusal,
            &format!("the commit of {repo}@{git_ref}"),
        ));
    }
    let body: Value = response.json().await.map_err(|err| {
        git_unavailable(format!(
            "GitHub returned an unreadable commit document: {err}"
        ))
    })?;
    let sha = body["sha"]
        .as_str()
        .filter(|sha| is_commit_sha(sha))
        .map(str::to_owned)
        .ok_or_else(|| {
            git_error(
                "workspace_git_unavailable",
                StatusCode::BAD_GATEWAY,
                format!("GitHub returned no commit sha for {repo}@{git_ref}"),
            )
        })?;
    let parents = body["parents"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|parent| parent["sha"].as_str())
        .filter(|parent| is_commit_sha(parent))
        .map(str::to_owned)
        .collect();
    let commit = &body["commit"];
    Ok(UpstreamCommit {
        sha,
        parents,
        message: commit["message"].as_str().map(str::to_owned),
        author: signature_label(&commit["author"]),
        committer: signature_label(&commit["committer"]),
        committed_at: commit["committer"]["date"].as_str().map(str::to_owned),
    })
}

fn host_of(url: &str) -> &str {
    url.split("://")
        .nth(1)
        .unwrap_or("")
        .split('/')
        .next()
        .unwrap_or("")
}

/// Whether an installation token may be sent to this URL: the API host itself or a GitHub host.
fn allowed_redirect(location: &str, api: &str) -> bool {
    let host = host_of(location);
    let api_host = host_of(api);
    !host.is_empty()
        && (host == api_host
            || host == "codeload.github.com"
            || host == "github.com"
            || host.ends_with(".github.com"))
}

/// Open the repository tarball response for `commit`: follow GitHub's redirect to codeload only
/// when it stays on GitHub's own hosts (re-attaching the token explicitly), and return the
/// successful response whose body the caller streams.
async fn open_tarball(
    client: &reqwest::Client,
    api: &str,
    token: &str,
    repo: &str,
    commit: &str,
) -> Result<reqwest::Response, AppError> {
    let url = format!("{api}/repos/{repo}/tarball/{commit}");
    let response = client
        .get(&url)
        .bearer_auth(token)
        .header("User-Agent", "coding")
        .send()
        .await
        .map_err(|err| {
            git_unavailable(format!(
                "could not download the tarball for {repo}@{commit}: {err}"
            ))
        })?;
    let response = if response.status() == HttpStatus::FOUND
        || response.status() == HttpStatus::MOVED_PERMANENTLY
        || response.status() == HttpStatus::TEMPORARY_REDIRECT
        || response.status() == HttpStatus::PERMANENT_REDIRECT
    {
        let location = response
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .ok_or_else(|| {
                git_error(
                    "workspace_git_unavailable",
                    StatusCode::BAD_GATEWAY,
                    format!("GitHub redirected the tarball for {repo} without a Location"),
                )
            })?
            .to_owned();
        if !allowed_redirect(&location, api) {
            return Err(git_error(
                "workspace_git_unavailable",
                StatusCode::BAD_GATEWAY,
                format!(
                    "GitHub redirected the tarball to an unexpected host: {}",
                    host_of(&location)
                ),
            ));
        }
        let request = client
            .request(Method::GET, &location)
            .header("User-Agent", "coding")
            .bearer_auth(token);
        request.send().await.map_err(|err| {
            git_unavailable(format!(
                "could not follow the tarball redirect for {repo}: {}",
                // The redirect target carries a signed query; keep it out of the message.
                err.without_url()
            ))
        })?
    } else {
        response
    };
    if !response.status().is_success() {
        return Err(refused(
            &Refusal::read(response).await,
            &format!("the tarball of {repo}@{commit}"),
        ));
    }
    Ok(response)
}

/// Stream one tarball response body into `tx` in bounded chunks, counting compressed bytes so
/// the cap is enforced on what arrives instead of after buffering the whole tarball. Each read
/// is bounded by [`STREAM_IDLE_TIMEOUT`], not by a total request timeout: the pump pauses
/// while the consumer inserts a blob batch, and a stream that keeps delivering chunks must not
/// fail however long the import takes.
async fn pump_tarball(
    mut response: reqwest::Response,
    repo: &str,
    commit: &str,
    tx: mpsc::Sender<Vec<u8>>,
) -> Result<(), AppError> {
    let mut received: usize = 0;
    let what = format!("the tarball download for {repo}@{commit}");
    loop {
        let Some(chunk) =
            next_chunk_with_idle(response.chunk(), STREAM_IDLE_TIMEOUT, &what).await?
        else {
            break;
        };
        received = received.saturating_add(chunk.len());
        if received > MAX_GIT_TARBALL_BYTES {
            return Err(git_error(
                "workspace_too_large",
                StatusCode::PAYLOAD_TOO_LARGE,
                format!(
                    "the tarball for {repo}@{commit} is over the {MAX_GIT_TARBALL_BYTES}-byte cap"
                ),
            ));
        }
        if tx.send(chunk.to_vec()).await.is_err() {
            break;
        }
    }
    Ok(())
}

/// A blocking [`std::io::Read`] over the chunk channel a [`pump_tarball`] task fills, so the
/// synchronous gzip/tar decoder consumes the HTTP body without the tarball being buffered.
struct StreamReader {
    rx: mpsc::Receiver<Vec<u8>>,
    current: Vec<u8>,
    pos: usize,
}

impl StreamReader {
    fn new(rx: mpsc::Receiver<Vec<u8>>) -> Self {
        Self {
            rx,
            current: Vec::new(),
            pos: 0,
        }
    }
}

impl std::io::Read for StreamReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            let remaining = self.current.len().saturating_sub(self.pos);
            if remaining > 0 {
                let take = remaining.min(buf.len());
                buf[..take].copy_from_slice(&self.current[self.pos..self.pos + take]);
                self.pos += take;
                return Ok(take);
            }
            let Some(next) = self.rx.blocking_recv() else {
                return Ok(0);
            };
            self.current = next;
            self.pos = 0;
        }
    }
}

/// Errors inside one tarball walk: the shared archive validator's refusals and the importer's
/// own typed errors (path rules, caps, a closed stream).
enum TarballError {
    Archive(source_archive::ArchiveError),
    App(AppError),
}

impl From<source_archive::ArchiveError> for TarballError {
    fn from(error: source_archive::ArchiveError) -> Self {
        Self::Archive(error)
    }
}

impl From<AppError> for TarballError {
    fn from(error: AppError) -> Self {
        Self::App(error)
    }
}

impl TarballError {
    fn into_app(self) -> AppError {
        match self {
            Self::Archive(error) => archive_error(&error),
            Self::App(error) => error,
        }
    }
}

/// A malformed or rule-breaking repository tarball, as the route's `workspace_invalid`.
fn archive_error(error: &source_archive::ArchiveError) -> AppError {
    AppError::coded(
        StatusCode::BAD_REQUEST,
        "workspace_invalid",
        format!("the repository tarball is not a valid source archive: {error}"),
    )
}

/// A tarball that breaks the single-root rule, as the route's `workspace_invalid`.
fn archive_invalid(message: &str) -> AppError {
    AppError::coded(
        StatusCode::BAD_REQUEST,
        "workspace_invalid",
        message.to_owned(),
    )
}

/// What one streamed repository tarball produced after its root directory was stripped.
struct TarballWalk {
    skipped: Vec<SkippedEntry>,
}

/// Walk one repository tarball from a compressed stream: apply the shared archive rules, strip
/// the single top-level directory (`owner-repo-sha/`), re-check symlinks against their final
/// path, and hand each landed file to `visit` one entry at a time. Nothing larger than one file
/// (at most [`limits::MAX_FILE_BYTES`]) is ever held in memory.
#[allow(clippy::too_many_lines)] // reason: one streaming pass with explicit per-entry classification.
fn walk_tarball<R: Read, S, F>(
    source: R,
    compressed_len: Option<usize>,
    mut state: S,
    mut visit: F,
) -> Result<(S, TarballWalk), AppError>
where
    F: FnMut(&mut S, &str, Vec<u8>, bool, bool) -> Result<(), AppError>,
{
    let mut root: Option<String> = None;
    let mut extra_skipped: Vec<SkippedEntry> = Vec::new();
    let mut landed: usize = 0;
    let mut total: u64 = 0;
    let summary = source_archive::walk_scanned(
        source,
        compressed_len,
        |entry: &mut dyn std::io::Read,
         path: &str,
         class: &source_archive::EntryClass|
         -> Result<(), TarballError> {
            if let source_archive::EntryClass::Directory = class {
                return Ok(());
            }
            // The prefix comes from the first landed entry, or from the first skipped entry
            // when nothing lands — the same source the in-memory path used.
            if root.is_none() {
                let Some((prefix, _)) = path.split_once('/') else {
                    return Err(archive_invalid(
                        "the repository tarball carries no root directory",
                    )
                    .into());
                };
                root = Some(format!("{prefix}/"));
            }
            let root_ref = root.as_deref().unwrap_or_default();
            match class {
                source_archive::EntryClass::File { size, executable } => {
                    let Some(rest) = path.strip_prefix(root_ref) else {
                        return Err(archive_invalid(
                            "the repository tarball does not share one root directory",
                        )
                        .into());
                    };
                    if rest.is_empty() {
                        return Ok(());
                    }
                    validate_path(rest).map_err(|err| {
                        AppError::coded(StatusCode::BAD_REQUEST, err.code(), err.to_string())
                    })?;
                    let mut data = Vec::with_capacity(usize::try_from(*size).unwrap_or(0));
                    entry.read_to_end(&mut data).map_err(|err| {
                        source_archive::ArchiveError::Io(format!("cannot read {path:?}: {err}"))
                    })?;
                    if u64::try_from(data.len()).unwrap_or(u64::MAX) != *size {
                        return Err(source_archive::ArchiveError::Invalid(format!(
                            "source archive entry {path:?} is truncated"
                        ))
                        .into());
                    }
                    total = total.saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
                    landed += 1;
                    visit(&mut state, rest, data, *executable, false)?;
                    Ok(())
                }
                source_archive::EntryClass::Symlink { target } => {
                    let Some(rest) = path.strip_prefix(root_ref) else {
                        return Err(archive_invalid(
                            "the repository tarball does not share one root directory",
                        )
                        .into());
                    };
                    if rest.is_empty() {
                        return Ok(());
                    }
                    validate_path(rest).map_err(|err| {
                        AppError::coded(StatusCode::BAD_REQUEST, err.code(), err.to_string())
                    })?;
                    // The archive's top-level directory is stripped here, which changes the
                    // link's depth in the workspace: re-check the target against its final path.
                    if !crate::workspace::safe_symlink_target(rest, target) {
                        extra_skipped.push(SkippedEntry {
                            path: rest.to_owned(),
                            reason: REASON_UNSAFE_SYMLINK.to_owned(),
                            size: u64::try_from(target.len()).unwrap_or(u64::MAX),
                        });
                        return Ok(());
                    }
                    total = total.saturating_add(u64::try_from(target.len()).unwrap_or(u64::MAX));
                    landed += 1;
                    visit(&mut state, rest, target.as_bytes().to_vec(), false, true)?;
                    Ok(())
                }
                // `walk_scanned` records skipped entries in its totals rather than handing them
                // to the visitor; they are reported from `summary.skipped` below. Directories
                // were already returned above and carry no payload.
                source_archive::EntryClass::Directory | source_archive::EntryClass::Skipped(_) => {
                    Ok(())
                }
            }
        },
    )
    .map_err(TarballError::into_app)?;
    let root = match root {
        Some(root) => root,
        None => match summary.skipped.first() {
            Some(entry) => {
                let Some((prefix, _)) = entry.path.split_once('/') else {
                    return Err(archive_invalid(
                        "the repository tarball carries no root directory",
                    ));
                };
                format!("{prefix}/")
            }
            None => {
                return Err(archive_invalid(
                    "the repository tarball carries no root directory",
                ));
            }
        },
    };
    if !crate::limits::entries_fit(landed) {
        return Err(AppError::coded(
            StatusCode::PAYLOAD_TOO_LARGE,
            "workspace_too_large",
            format!(
                "the repository carries {landed} files, over the {}-file cap",
                limits::MAX_ENTRIES
            ),
        ));
    }
    if !crate::limits::workspace_fits(total) {
        return Err(AppError::coded(
            StatusCode::PAYLOAD_TOO_LARGE,
            "workspace_too_large",
            format!(
                "the repository carries {total} bytes, over the {}-byte cap",
                limits::MAX_WORKSPACE_BYTES
            ),
        ));
    }
    let mut skipped: Vec<SkippedEntry> = summary
        .skipped
        .into_iter()
        .map(|mut entry| {
            if let Some(rest) = entry.path.strip_prefix(&root) {
                entry.path = rest.to_owned();
            }
            entry
        })
        .collect();
    skipped.extend(extra_skipped);
    skipped.sort_by(|left, right| left.path.cmp(&right.path));
    skipped.dedup_by(|left, right| left.path == right.path);
    Ok((state, TarballWalk { skipped }))
}

/// Spawn the body pump and the blocking tar walk over one open tarball response. The walk hands
/// each landed file to `visit` on a blocking thread; the compressed cap is enforced as bytes
/// arrive, and a pump error (cap exceeded, transport failure) wins over the decoder's own
/// truncated-archive complaint.
async fn run_tarball_walk<S, F>(
    response: reqwest::Response,
    repo: &str,
    commit: &str,
    state: S,
    visit: F,
) -> Result<(S, TarballWalk), AppError>
where
    S: Send + 'static,
    F: FnMut(&mut S, &str, Vec<u8>, bool, bool) -> Result<(), AppError> + Send + 'static,
{
    let (chunk_sender, chunk_stream) = mpsc::channel::<Vec<u8>>(16);
    let repo_owned = repo.to_owned();
    let commit_owned = commit.to_owned();
    let pump = tokio::spawn(async move {
        pump_tarball(response, &repo_owned, &commit_owned, chunk_sender).await
    });
    let reader = StreamReader::new(chunk_stream);
    let parse = tokio::task::spawn_blocking(move || walk_tarball(reader, None, state, visit));
    let parsed = parse.await.map_err(|err| {
        git_error(
            "workspace_git_unavailable",
            StatusCode::BAD_GATEWAY,
            format!("the tarball reader task failed: {err}"),
        )
    })?;
    let pumped = pump.await.map_err(|err| {
        git_error(
            "workspace_git_unavailable",
            StatusCode::BAD_GATEWAY,
            format!("the tarball download task failed: {err}"),
        )
    })?;
    pumped?;
    parsed
}

/// Validate a GitHub tarball, strip its single top-level directory (`owner-repo-sha/`), and
/// return the landed tree with the per-entry skipped report. Streams the archive through the
/// same walker as [`stream_tarball`], so the in-memory and streaming results cannot drift.
///
/// # Errors
///
/// `workspace_invalid` for an archive that breaks the shared archive rules, and
/// `workspace_too_large` when the tree exceeds the workspace caps.
pub fn tree_from_tarball(blob: &[u8]) -> Result<ImportedTarball, AppError> {
    let (tree, walk) = walk_tarball(
        std::io::Cursor::new(blob),
        Some(blob.len()),
        Tree::new(),
        |tree: &mut Tree, path: &str, data: Vec<u8>, executable: bool, symlink: bool| {
            tree.insert(
                path.to_owned(),
                TreeFile {
                    data,
                    executable,
                    symlink,
                },
            );
            Ok(())
        },
    )?;
    Ok(ImportedTarball {
        tree,
        skipped: walk.skipped,
    })
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::*;

    fn zlib_encode(data: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::new(6));
        encoder.write_all(data).expect("zlib write");
        encoder.finish().expect("zlib finish")
    }

    fn entry_header(type_code: u8, size: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut remaining = size;
        let mut first = ((type_code & 7) << 4) | u8::try_from(remaining & 0x0f).unwrap_or(0);
        remaining >>= 4;
        while remaining > 0 {
            out.push(first | 0x80);
            first = u8::try_from(remaining & 0x7f).unwrap_or(0);
            remaining >>= 7;
        }
        out.push(first);
        out
    }

    fn offset_varint(mut value: u64) -> Vec<u8> {
        let mut bytes = vec![u8::try_from(value & 0x7f).unwrap_or(0)];
        value >>= 7;
        while value > 0 {
            value -= 1;
            bytes.push(0x80 | u8::try_from(value & 0x7f).unwrap_or(0));
            value >>= 7;
        }
        bytes.reverse();
        bytes
    }

    #[test]
    fn apply_delta_reconstructs_the_target() {
        let base = b"hello world\n";
        let mut delta = vec![12u8, 12u8];
        delta.push(0x80 | 0x10);
        delta.push(6);
        delta.push(6);
        delta.extend_from_slice(b"there\n");
        let out = apply_delta(base, &delta).expect("delta");
        assert_eq!(out, b"hello there\n");
        let mut copy_all = vec![12u8, 12u8, 0x80 | 0x10, 12];
        assert_eq!(apply_delta(base, &copy_all).expect("copy"), base);
        copy_all.push(0);
        assert!(apply_delta(base, &copy_all).is_err());
    }

    #[test]
    fn parse_pack_resolves_offset_deltas() {
        let base = b"hello world\n".to_vec();
        let mut delta = vec![12u8, 12u8, 0x80 | 0x10, 6, 6];
        delta.extend_from_slice(b"there\n");
        let mut pack = Vec::new();
        pack.extend_from_slice(b"PACK");
        pack.extend_from_slice(&2u32.to_be_bytes());
        pack.extend_from_slice(&2u32.to_be_bytes());
        let base_offset = pack.len();
        pack.extend_from_slice(&entry_header(3, base.len()));
        pack.extend_from_slice(&zlib_encode(&base));
        let delta_offset = pack.len();
        pack.extend_from_slice(&entry_header(6, delta.len()));
        pack.extend_from_slice(&offset_varint(
            u64::try_from(delta_offset - base_offset).expect("ofs"),
        ));
        pack.extend_from_slice(&zlib_encode(&delta));
        let digest = Sha1::digest(&pack);
        pack.extend_from_slice(&digest);
        let objects = parse_pack(&pack).expect("pack");
        assert_eq!(objects.len(), 2);
        assert_eq!(objects[1].kind, "blob");
        assert_eq!(objects[1].data, b"hello there\n");
        assert_eq!(objects[0].sha, object_sha_hex("blob", &base));
        assert_eq!(objects[1].sha, object_sha_hex("blob", b"hello there\n"));
    }

    #[test]
    fn git_remote_base_maps_api_and_stub_hosts() {
        assert_eq!(
            git_remote_base("https://api.github.com"),
            "https://github.com"
        );
        assert_eq!(
            git_remote_base("https://api.github.com/"),
            "https://github.com"
        );
        assert_eq!(
            git_remote_base("https://ghe.example/api/v3"),
            "https://ghe.example"
        );
        assert_eq!(
            git_remote_base("http://127.0.0.1:1234"),
            "http://127.0.0.1:1234"
        );
    }

    /// The in-memory implementation of `tree_from_tarball` before the streaming rewrite, kept as
    /// the equivalence oracle: the streaming path must produce the same tree and skipped report
    /// for the same archive.
    #[allow(clippy::too_many_lines)] // reason: the previous in-memory implementation, kept verbatim as the oracle.
    fn reference_tree_from_tarball(blob: &[u8]) -> Result<ImportedTarball, AppError> {
        let archive = source_archive::read_tree(blob).map_err(|err| {
            AppError::coded(
                StatusCode::BAD_REQUEST,
                "workspace_invalid",
                format!("the repository tarball is not a valid source archive: {err}"),
            )
        })?;
        let first_path = archive
            .files
            .first()
            .map(|entry| entry.path.as_str())
            .or_else(|| archive.skipped.first().map(|entry| entry.path.as_str()));
        let prefix = first_path
            .and_then(|path| path.split_once('/'))
            .map(|(prefix, _)| prefix.to_owned());
        let Some(prefix) = prefix else {
            return Err(AppError::coded(
                StatusCode::BAD_REQUEST,
                "workspace_invalid",
                "the repository tarball carries no root directory",
            ));
        };
        let root = format!("{prefix}/");
        let mut tree = Tree::new();
        let mut total: u64 = 0;
        let mut extra_skipped: Vec<SkippedEntry> = Vec::new();
        for entry in archive.files {
            let Some(rest) = entry.path.strip_prefix(&root) else {
                return Err(AppError::coded(
                    StatusCode::BAD_REQUEST,
                    "workspace_invalid",
                    "the repository tarball does not share one root directory",
                ));
            };
            if rest.is_empty() {
                continue;
            }
            validate_path(rest).map_err(|err| {
                AppError::coded(StatusCode::BAD_REQUEST, err.code(), err.to_string())
            })?;
            if entry.symlink {
                let safe = std::str::from_utf8(&entry.data)
                    .is_ok_and(|target| crate::workspace::safe_symlink_target(rest, target));
                if !safe {
                    extra_skipped.push(SkippedEntry {
                        path: rest.to_owned(),
                        reason: REASON_UNSAFE_SYMLINK.to_owned(),
                        size: u64::try_from(entry.data.len()).unwrap_or(u64::MAX),
                    });
                    continue;
                }
            }
            total = total.saturating_add(u64::try_from(entry.data.len()).unwrap_or(u64::MAX));
            tree.insert(
                rest.to_owned(),
                TreeFile {
                    data: entry.data,
                    executable: entry.executable,
                    symlink: entry.symlink,
                },
            );
        }
        if !crate::limits::entries_fit(tree.len()) {
            return Err(AppError::coded(
                StatusCode::PAYLOAD_TOO_LARGE,
                "workspace_too_large",
                format!(
                    "the repository carries {} files, over the {}-file cap",
                    tree.len(),
                    limits::MAX_ENTRIES
                ),
            ));
        }
        if !crate::limits::workspace_fits(total) {
            return Err(AppError::coded(
                StatusCode::PAYLOAD_TOO_LARGE,
                "workspace_too_large",
                format!(
                    "the repository carries {total} bytes, over the {}-byte cap",
                    limits::MAX_WORKSPACE_BYTES
                ),
            ));
        }
        let mut skipped: Vec<SkippedEntry> = archive
            .skipped
            .into_iter()
            .map(|mut entry| {
                if let Some(rest) = entry.path.strip_prefix(&root) {
                    entry.path = rest.to_owned();
                }
                entry
            })
            .collect();
        skipped.extend(extra_skipped);
        skipped.sort_by(|left, right| left.path.cmp(&right.path));
        skipped.dedup_by(|left, right| left.path == right.path);
        Ok(ImportedTarball { tree, skipped })
    }

    /// A tar written by hand, because `source_archive::pack` refuses hostile entries — the name
    /// and link target go straight into the gnu header bytes.
    fn raw_gzip_tar(entries: &[(&str, tar::EntryType, Option<&str>, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, kind, link, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(*kind);
            header.set_size(u64::try_from(data.len()).expect("fits"));
            header.set_mode(0o644);
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(0);
            {
                let gnu = header.as_gnu_mut().expect("gnu header");
                let name = path.as_bytes();
                gnu.name[..name.len()].copy_from_slice(name);
                if let Some(link) = link {
                    let link = link.as_bytes();
                    gnu.linkname[..link.len()].copy_from_slice(link);
                }
            }
            header.set_cksum();
            builder.append(&header, *data).expect("raw entry");
        }
        let raw = builder.into_inner().expect("tar");
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&raw).expect("gzip raw tar");
        encoder.finish().expect("gzip")
    }

    fn pack_file(path: &str, data: &[u8], executable: bool) -> source_archive::PackFile {
        source_archive::PackFile {
            path: path.to_owned(),
            data: data.to_vec(),
            executable,
            symlink: false,
        }
    }

    fn coded(error: &AppError) -> (&'static str, String) {
        match error {
            AppError::Coded { code, message, .. } => (*code, message.clone()),
            other => ("<other>", other.to_string()),
        }
    }

    #[test]
    fn streaming_tree_from_tarball_matches_the_reference_implementation() {
        let mut fixtures: Vec<Vec<u8>> = Vec::new();
        // A plain multi-file repository tarball, with an executable file.
        fixtures.push(
            source_archive::pack(&[
                pack_file("repo-abc/Cargo.toml", b"[package]\nname = \"x\"\n", false),
                pack_file("repo-abc/src/main.rs", b"fn main() {}\n", false),
                pack_file("repo-abc/run.sh", b"#!/bin/sh\n", true),
            ])
            .expect("pack"),
        );
        // A raw tarball with a pax global header, directory entries, a safe symlink, an unsafe
        // symlink, an absolute symlink and a hardlink.
        fixtures.push(raw_gzip_tar(&[
            (
                "pax_global_header",
                tar::EntryType::XGlobalHeader,
                None,
                b"",
            ),
            ("repo-abc", tar::EntryType::Directory, None, b""),
            ("repo-abc/ok.txt", tar::EntryType::Regular, None, b"ok\n"),
            ("repo-abc/dir", tar::EntryType::Directory, None, b""),
            (
                "repo-abc/dir/link.txt",
                tar::EntryType::Symlink,
                Some("../ok.txt"),
                b"",
            ),
            (
                "repo-abc/escape",
                tar::EntryType::Symlink,
                Some("../outside"),
                b"",
            ),
            (
                "repo-abc/abs",
                tar::EntryType::Symlink,
                Some("/etc/passwd"),
                b"",
            ),
            ("repo-abc/hard", tar::EntryType::Link, Some("ok.txt"), b""),
        ]));
        // A skipped entry before the first landed entry: the root prefix comes from the landed
        // file, and the skipped path outside the root is kept verbatim.
        fixtures.push(raw_gzip_tar(&[
            ("stray/hard", tar::EntryType::Link, Some("ok.txt"), b""),
            ("repo-xyz/a.txt", tar::EntryType::Regular, None, b"a\n"),
            (
                "repo-xyz/nested/b.txt",
                tar::EntryType::Regular,
                None,
                b"b\n",
            ),
        ]));
        // Only skipped entries: the root prefix comes from the first skipped entry.
        fixtures.push(raw_gzip_tar(&[(
            "repo-only/hard",
            tar::EntryType::Link,
            Some("x"),
            b"",
        )]));
        for (index, blob) in fixtures.iter().enumerate() {
            let streamed =
                tree_from_tarball(blob).unwrap_or_else(|err| panic!("fixture {index}: {err}"));
            let reference = reference_tree_from_tarball(blob)
                .unwrap_or_else(|err| panic!("fixture {index} reference: {err}"));
            assert_eq!(streamed.tree, reference.tree, "fixture {index} tree");
            assert_eq!(
                streamed.skipped, reference.skipped,
                "fixture {index} skipped"
            );
        }
    }

    #[test]
    fn streaming_tree_from_tarball_keeps_the_reference_errors() {
        let fixtures: Vec<Vec<u8>> = vec![
            b"not a gzip archive".to_vec(),
            source_archive::pack(&[pack_file("no-root.txt", b"x", false)]).expect("pack"),
            raw_gzip_tar(&[
                ("root-a/a.txt", tar::EntryType::Regular, None, b"a"),
                ("root-b/b.txt", tar::EntryType::Regular, None, b"b"),
            ]),
            raw_gzip_tar(&[("root/../escape.txt", tar::EntryType::Regular, None, b"x")]),
            source_archive::pack(&[]).expect("pack"),
        ];
        for (index, blob) in fixtures.iter().enumerate() {
            let streamed = tree_from_tarball(blob).expect_err("streamed error");
            let reference = reference_tree_from_tarball(blob).expect_err("reference error");
            assert_eq!(coded(&streamed), coded(&reference), "fixture {index}");
        }
    }

    /// A `Read` that records how many compressed bytes have been pulled from the archive.
    struct CountingReader<'a> {
        inner: std::io::Cursor<&'a [u8]>,
        read: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl std::io::Read for CountingReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let count = std::io::Read::read(&mut self.inner, buf)?;
            self.read
                .fetch_add(count, std::sync::atomic::Ordering::Relaxed);
            Ok(count)
        }
    }

    #[test]
    fn walk_tarball_visits_files_before_the_archive_is_fully_read() {
        let files: Vec<source_archive::PackFile> = (0..256u64)
            .map(|index| {
                let mut state = 0x9e37_79b9_7f4a_7c15u64 ^ index;
                let mut data = Vec::with_capacity(4096);
                for _ in 0..4096 {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    data.push(u8::try_from(state & 0xff).expect("byte"));
                }
                pack_file(
                    &format!("repo-sha/dir{}/file{index}.bin", index % 16),
                    &data,
                    false,
                )
            })
            .collect();
        let blob = source_archive::pack(&files).expect("pack");
        let total = blob.len();
        let read = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let positions = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let read_at_visit = std::sync::Arc::clone(&read);
        let positions_at_visit = std::sync::Arc::clone(&positions);
        let mut visited = 0usize;
        let ((), walk) = walk_tarball(
            CountingReader {
                inner: std::io::Cursor::new(&blob),
                read: std::sync::Arc::clone(&read),
            },
            Some(blob.len()),
            (),
            |_state, _path, data, _executable, _symlink| {
                assert_eq!(data.len(), 4096);
                visited += 1;
                positions_at_visit
                    .lock()
                    .expect("lock")
                    .push(read_at_visit.load(std::sync::atomic::Ordering::Relaxed));
                Ok(())
            },
        )
        .expect("walk");
        assert_eq!(visited, 256);
        assert_eq!(walk.skipped.len(), 0);
        let positions = positions.lock().expect("lock");
        let first = positions.first().copied().unwrap_or(total);
        assert!(
            first * 2 < total,
            "the first file is visited after {first} of {total} compressed bytes: the walk buffered the archive"
        );
    }

    #[tokio::test]
    async fn idle_timeout_allows_a_stream_whose_chunks_keep_arriving() {
        // Each chunk takes 150 ms while the idle deadline is 500 ms, and the four chunks
        // together outlast the deadline: only a total timeout would fail this stream.
        let idle = Duration::from_millis(500);
        let mut received = 0usize;
        for _ in 0..4 {
            let chunk = next_chunk_with_idle(
                async {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    Ok::<Option<Vec<u8>>, &'static str>(Some(vec![7u8; 8]))
                },
                idle,
                "the test stream",
            )
            .await
            .expect("a stream whose chunks keep arriving must not time out");
            received += chunk.map_or(0, |chunk| chunk.len());
        }
        assert_eq!(received, 32);
    }

    #[tokio::test]
    async fn idle_timeout_fails_a_stalled_stream_as_git_unavailable() {
        let error = next_chunk_with_idle(
            std::future::pending::<Result<Option<Vec<u8>>, &'static str>>(),
            Duration::from_millis(50),
            "the tarball download for owner/repo@deadbeef",
        )
        .await
        .expect_err("an idle stream must fail");
        let (code, message) = coded(&error);
        assert_eq!(code, "workspace_git_unavailable");
        assert!(message.contains("stalled"), "message: {message}");
        match &error {
            AppError::Coded { status, .. } => assert_eq!(*status, StatusCode::BAD_GATEWAY),
            other => panic!("expected a coded error, got {other}"),
        }
    }
}
