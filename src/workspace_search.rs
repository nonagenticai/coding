//! Search over a whole workspace, whatever its size.
//!
//! Contents live in Postgres, across a slow link, so a search does not fetch them to find out
//! that most files do not match. It works through the file list in path order, one bounded chunk
//! at a time:
//!
//! 1. derive byte strings that every match must contain ([`Prefilter`]);
//! 2. let Postgres test those against the blobs of the chunk, returning one flag per hash;
//! 3. fetch only the flagged contents and run the real pattern over them.
//!
//! The prefilter may flag a file that does not match, never the reverse. A pattern without a
//! required literal (`\d+`) has no prefilter, and its files are fetched.
//!
//! A response that does not cover everything says so: `complete: false`, a reason, and a
//! `next_cursor` that continues at the exact line it stopped at, on the revision it started on.
//!
//! The API pod and the database serve others too, so a search may not hold either. Matching runs
//! on blocking threads, a few at a time, and looks at the clock within a file; the prefilter runs
//! under a statement timeout, a few at a time.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use regex_syntax::hir::{Hir, HirKind};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use utoipa::ToSchema;

use crate::error::AppError;
use crate::workspace::{
    CompiledSearch, SearchHit, SearchQuery, WorkspaceError, base64_decode, base64_encode,
    sha256_hex,
};
use crate::workspace_store::{self, FileMeta};
use crate::workspace_view::{self, Content, Manifest};

/// Most alternatives a prefilter tests; a pattern with more is searched without one.
const MAX_NEEDLES: usize = 8;
const CURSOR_VERSION: u8 = 1;
/// Batches matched at once by this process; the pod has few cores and serves other requests.
const MATCH_SLOTS: usize = 2;
/// Prefilter statements this process runs at once; each holds a pooled connection.
const FILTER_SLOTS: usize = 2;
/// `query_canceled`: what Postgres answers when `statement_timeout` expires.
const QUERY_CANCELED: &str = "57014";

/// The bounds of one search response.
#[derive(Debug, Clone, Copy)]
pub struct SearchBudget {
    /// The response ends at the first check after this long. The first step always runs, so
    /// every response makes progress unless the service is busy.
    pub time: Duration,
    /// Bytes matched between two looks at the clock.
    pub check_bytes: usize,
    /// Longest one prefilter statement may run in Postgres.
    pub statement_timeout: Duration,
    /// Files and bytes one prefilter query covers.
    pub scan_files: usize,
    pub scan_bytes: u64,
    /// Files and bytes fetched and searched at once.
    pub fetch_files: usize,
    pub fetch_bytes: u64,
}

impl Default for SearchBudget {
    fn default() -> Self {
        Self {
            time: Duration::from_secs(25),
            check_bytes: 64 * 1024,
            statement_timeout: Duration::from_secs(5),
            scan_files: 1024,
            scan_bytes: 32 * 1024 * 1024,
            fetch_files: 64,
            fetch_bytes: 4 * 1024 * 1024,
        }
    }
}

/// Why a search response does not cover every file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IncompleteReason {
    /// `max_results` hits were returned and at least one more exists.
    MaxResults,
    /// The time budget of one response ran out.
    TimeBudget,
    /// The database stopped filtering a batch at its statement timeout.
    DatabaseTimeout,
    /// Other searches held every search slot until the time budget ran out.
    Busy,
    /// Every file was covered, except lines too long for this regular expression.
    LineTooLong,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SearchResponse {
    /// The revision that was searched.
    pub revision: i64,
    pub hits: Vec<SearchHit>,
    /// Whether every matching line from the start (or the cursor) to the end was returned.
    pub complete: bool,
    /// The opposite of `complete`.
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub incomplete_reason: Option<IncompleteReason>,
    /// Text files the path filters select.
    pub files_total: u64,
    /// Files this response covered, and their size.
    pub files_searched: u64,
    pub bytes_searched: u64,
    /// Selected files that are not finished yet.
    pub files_remaining: u64,
    /// Lines that were not matched because they are too long for this regular expression. A
    /// literal search has no such limit.
    pub lines_skipped: u64,
    /// Pass as `cursor`, with the same query, to continue.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    /// How to get the rest, in words.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

// ─────────────────────────────────────────────────────────────────────────────
// Prefilter
// ─────────────────────────────────────────────────────────────────────────────

/// Byte strings of which every matching file contains at least one.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Prefilter {
    needles: Vec<Vec<u8>>,
    /// Compare ASCII letters without case.
    ignore_case: bool,
    /// Without case, `s` also matches U+017F and `k` U+212A: also accept files holding those.
    folds_beyond_ascii: bool,
}

impl Prefilter {
    fn new(query: &SearchQuery) -> Option<Self> {
        let needles = if query.regex {
            // Parsed as case-sensitive: a case-insensitive match still spells these literals up
            // to case. An inline `(?i)` turns its letters into classes, which yield no literal.
            required_literals(&regex_syntax::Parser::new().parse(&query.pattern).ok()?)?
        } else {
            vec![query.pattern.as_bytes().to_vec()]
        };
        if query.case_sensitive.unwrap_or(true) {
            return Some(Self {
                needles,
                ignore_case: false,
                folds_beyond_ascii: false,
            });
        }
        let needles: Vec<Vec<u8>> = needles
            .iter()
            .map(|needle| longest_ascii_run(needle))
            .collect::<Option<_>>()?;
        let folds_beyond_ascii = needles
            .iter()
            .flatten()
            .any(|byte| matches!(byte.to_ascii_lowercase(), b's' | b'k'));
        Some(Self {
            needles,
            ignore_case: true,
            folds_beyond_ascii,
        })
    }
}

fn longest_ascii_run(needle: &[u8]) -> Option<Vec<u8>> {
    needle
        .split(|byte| !byte.is_ascii())
        .max_by_key(|run| run.len())
        .filter(|run| !run.is_empty())
        .map(<[u8]>::to_vec)
}

/// Literals of which every match of `hir` contains at least one, or `None` when there are none.
fn required_literals(hir: &Hir) -> Option<Vec<Vec<u8>>> {
    match hir.kind() {
        HirKind::Literal(literal) => Some(vec![literal.0.to_vec()]),
        HirKind::Capture(capture) => required_literals(&capture.sub),
        HirKind::Repetition(repetition) if repetition.min >= 1 => {
            required_literals(&repetition.sub)
        }
        // Every part of a concatenation is required: keep the most selective one.
        HirKind::Concat(parts) => parts
            .iter()
            .filter_map(required_literals)
            .max_by_key(|needles| needles.iter().map(Vec::len).min().unwrap_or(0)),
        HirKind::Alternation(branches) => {
            let mut all = Vec::new();
            for branch in branches {
                all.extend(required_literals(branch)?);
            }
            (all.len() <= MAX_NEEDLES).then_some(all)
        }
        HirKind::Empty | HirKind::Class(_) | HirKind::Look(_) | HirKind::Repetition(_) => None,
    }
}

/// Test blobs inside Postgres: one flag per hash that has a stored blob, or `None` when the
/// statement ran into `timeout`.
async fn flag_blobs(
    pool: &PgPool,
    tenant: &str,
    prefilter: &Prefilter,
    shas: &[String],
    timeout: Duration,
) -> Result<Option<HashMap<String, bool>>, AppError> {
    let mut tx = pool.begin().await?;
    // The transaction-local form of SET, with a bind. Zero would mean "no timeout".
    sqlx::query("SELECT set_config('statement_timeout', $1, true)")
        .bind(timeout.as_millis().max(1).to_string())
        .execute(&mut *tx)
        .await?;
    let rows: Result<Vec<(String, bool)>, sqlx::Error> = if prefilter.ignore_case {
        sqlx::query_as(
            r#"
            SELECT b.sha256,
                   EXISTS (
                       SELECT 1 FROM unnest($3::bytea[]) AS n(needle)
                       WHERE strpos(
                           lower(encode(b.bytes, 'escape') COLLATE "C"),
                           lower(encode(n.needle, 'escape') COLLATE "C")
                       ) > 0
                   )
                   OR ($4 AND (position('\xc5bf'::bytea IN b.bytes) > 0
                               OR position('\xe284aa'::bytea IN b.bytes) > 0))
            FROM workspace_blobs b
            WHERE b.tenant_id = $1 AND b.sha256 = ANY($2)
            "#,
        )
        .bind(tenant)
        .bind(shas)
        .bind(&prefilter.needles)
        .bind(prefilter.folds_beyond_ascii)
        .fetch_all(&mut *tx)
        .await
    } else {
        sqlx::query_as(
            r"
            SELECT b.sha256,
                   EXISTS (
                       SELECT 1 FROM unnest($3::bytea[]) AS n(needle)
                       WHERE position(n.needle IN b.bytes) > 0
                   )
            FROM workspace_blobs b
            WHERE b.tenant_id = $1 AND b.sha256 = ANY($2)
            ",
        )
        .bind(tenant)
        .bind(shas)
        .bind(&prefilter.needles)
        .fetch_all(&mut *tx)
        .await
    };
    tx.rollback().await?;
    match rows {
        Ok(rows) => Ok(Some(rows.into_iter().collect())),
        Err(sqlx::Error::Database(error)) if error.code().as_deref() == Some(QUERY_CANCELED) => {
            Ok(None)
        }
        Err(error) => Err(error.into()),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Cursor
// ─────────────────────────────────────────────────────────────────────────────

/// Where the next response starts: in `path`, after its first `line` lines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Cursor {
    v: u8,
    search: String,
    revision: i64,
    path: String,
    line: u64,
}

impl Cursor {
    fn encode(&self) -> String {
        base64_encode(&serde_json::to_vec(self).unwrap_or_default())
    }

    fn decode(raw: &str, search: &str) -> Result<Self, WorkspaceError> {
        let cursor: Self = base64_decode(raw)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .ok_or_else(|| {
                WorkspaceError::Invalid(
                    "cursor is not a next_cursor from a search response".to_owned(),
                )
            })?;
        if cursor.v != CURSOR_VERSION || cursor.search != search {
            return Err(WorkspaceError::Invalid(
                "cursor belongs to another search: repeat the same workspace, pattern and path \
                 filters, or start again without a cursor"
                    .to_owned(),
            ));
        }
        Ok(cursor)
    }
}

/// Identifies what a cursor continues. The result and context limits may change between pages.
fn search_identity(id: &str, query: &SearchQuery) -> String {
    let query = SearchQuery {
        context_lines: None,
        max_results: None,
        ..query.clone()
    };
    let body = serde_json::to_vec(&(id.to_ascii_lowercase(), query)).unwrap_or_default();
    sha256_hex(&body)
}

// ─────────────────────────────────────────────────────────────────────────────
// Search
// ─────────────────────────────────────────────────────────────────────────────

fn invalid(error: &WorkspaceError) -> AppError {
    AppError::coded(error.status(), error.code(), error.to_string())
}

/// The length of the leading run of `files` within a file count and a byte total; at least one.
fn batch_len(files: &[&FileMeta], max_files: usize, max_bytes: u64) -> usize {
    let mut bytes: u64 = 0;
    files
        .iter()
        .take(max_files.max(1))
        .enumerate()
        .take_while(|(index, file)| {
            bytes = bytes.saturating_add(workspace_view::file_size(file));
            *index == 0 || bytes <= max_bytes
        })
        .count()
}

/// Where a response stopped, and why.
struct Stop {
    index: usize,
    line: u64,
    /// Whether part of the file at `index` was searched.
    partial: bool,
    reason: IncompleteReason,
}

impl Stop {
    /// Stop before the file at `index`.
    fn before(index: usize, reason: IncompleteReason) -> Self {
        Self {
            index,
            line: 0,
            partial: false,
            reason,
        }
    }
}

/// A slot from `slots`, or `None` when none came free before `deadline`. A free slot is granted
/// even after the deadline. The permit moves with the work, so work whose request was dropped
/// still counts.
async fn slot(
    slots: &'static OnceLock<Arc<Semaphore>>,
    size: usize,
    deadline: Instant,
) -> Option<OwnedSemaphorePermit> {
    let slots = Arc::clone(slots.get_or_init(|| Arc::new(Semaphore::new(size))));
    tokio::time::timeout_at(deadline.into(), slots.acquire_owned())
        .await
        .ok()?
        .ok()
}

static MATCHING: OnceLock<Arc<Semaphore>> = OnceLock::new();
static FILTERING: OnceLock<Arc<Semaphore>> = OnceLock::new();

/// Looks at the clock once per `check_bytes` of matched text.
struct Pace {
    deadline: Instant,
    check_bytes: usize,
    unchecked: usize,
    expired: bool,
}

impl Pace {
    fn expired_after(&mut self, bytes: usize) -> bool {
        self.unchecked = self.unchecked.saturating_add(bytes);
        if self.unchecked >= self.check_bytes {
            self.unchecked = 0;
            self.expired = Instant::now() >= self.deadline;
        }
        self.expired
    }
}

/// One file to match on a blocking thread.
struct Target {
    index: usize,
    path: String,
    content: Content,
    after_line: u64,
}

#[derive(Default)]
struct Matched {
    hits: Vec<SearchHit>,
    lines_skipped: u64,
    stop: Option<Stop>,
}

/// Match `targets` in order, returning at most `room` hits.
fn match_targets(
    compiled: &CompiledSearch,
    targets: &[Target],
    room: usize,
    mut pace: Pace,
) -> Matched {
    let mut matched = Matched::default();
    for target in targets {
        if pace.expired {
            matched.stop = Some(Stop::before(target.index, IncompleteReason::TimeBudget));
            break;
        }
        let Ok(text) = std::str::from_utf8(&target.content) else {
            continue;
        };
        let room = room - matched.hits.len();
        // One hit more than fits tells "exactly enough" from "more exist".
        let mut scan =
            compiled.scan_lines(&target.path, text, target.after_line, room + 1, |bytes| {
                pace.expired_after(bytes)
            });
        matched.lines_skipped += scan.lines_skipped;
        let more = scan.hits.len() > room;
        scan.hits.truncate(room);
        let last_hit = scan.hits.last().map_or(target.after_line, |hit| hit.line);
        matched.hits.append(&mut scan.hits);
        let stop = |line, reason| Stop {
            index: target.index,
            line,
            partial: true,
            reason,
        };
        if more {
            matched.stop = Some(stop(last_hit, IncompleteReason::MaxResults));
            break;
        }
        if let Some(line) = scan.stopped_after {
            matched.stop = Some(stop(line, IncompleteReason::TimeBudget));
            break;
        }
    }
    matched
}

/// What the prefilter said about a chunk.
enum Filtered<'f> {
    /// The hashes that cannot match.
    RuledOut(BTreeSet<&'f str>),
    Gave(IncompleteReason),
}

/// Search the workspace's text files, from the start or from `cursor`.
///
/// # Errors
///
/// `workspace_not_found` (404), `workspace_invalid` (400) for a bad pattern, glob or cursor,
/// `revision_not_found` (404) when the cursor's revision is gone, `workspace_blob_missing` (409)
/// when a listed file has no stored content, or a database failure.
pub async fn search(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    query: &SearchQuery,
    cursor: Option<&str>,
    budget: SearchBudget,
) -> Result<SearchResponse, AppError> {
    let deadline = Instant::now() + budget.time;
    let compiled = Arc::new(CompiledSearch::compile(query).map_err(|error| invalid(&error))?);
    let identity = search_identity(id, query);
    let resume = cursor
        .map(|raw| Cursor::decode(raw, &identity))
        .transpose()
        .map_err(|error| invalid(&error))?;
    let mut manifest = workspace_view::load_manifest(pool, tenant, id).await?;
    if let Some(cursor) = &resume
        && cursor.revision != manifest.revision
    {
        manifest = workspace_view::load_manifest_at(pool, tenant, id, cursor.revision).await?;
    }
    let files: Vec<&FileMeta> = manifest
        .files
        .iter()
        .filter(|file| !file.binary && !file.is_symlink() && compiled.matches_path(&file.path))
        .collect();
    let first = resume.as_ref().map_or(0, |cursor| {
        files.partition_point(|file| file.path < cursor.path)
    });
    let scan = Scan {
        pool,
        tenant,
        id,
        compiled: Arc::clone(&compiled),
        prefilter: Prefilter::new(query),
        files: &files,
        resume: resume.as_ref(),
        budget,
        deadline,
    };
    let matched = scan.run(first).await?;
    Ok(respond(&manifest, &files, first, matched, identity))
}

/// The paths of the files whose content holds at least one of the texts they are listed under,
/// found inside Postgres without fetching a content. It takes one filter slot and does not wait
/// for it: `None` when none is free or the search did not finish within `time`.
///
/// # Errors
///
/// A database failure.
pub async fn files_holding(
    pool: &PgPool,
    tenant: &str,
    groups: &BTreeMap<&[&str], Vec<&FileMeta>>,
    time: Duration,
) -> Result<Option<BTreeSet<String>>, AppError> {
    let slots = Arc::clone(FILTERING.get_or_init(|| Arc::new(Semaphore::new(FILTER_SLOTS))));
    let Ok(_permit) = slots.try_acquire_owned() else {
        return Ok(None);
    };
    let budget = SearchBudget::default();
    let deadline = Instant::now() + time;
    let mut holding = BTreeSet::new();
    for (needles, files) in groups {
        let prefilter = Prefilter {
            needles: needles
                .iter()
                .map(|needle| needle.as_bytes().to_vec())
                .collect(),
            ignore_case: false,
            folds_beyond_ascii: false,
        };
        let mut rest = files.as_slice();
        while !rest.is_empty() {
            let (chunk, after) =
                rest.split_at(batch_len(rest, budget.scan_files, budget.scan_bytes));
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(None);
            }
            let shas: BTreeSet<&str> = chunk.iter().map(|file| file.sha256.as_str()).collect();
            let shas: Vec<String> = shas.into_iter().map(str::to_owned).collect();
            let timeout = budget.statement_timeout.min(left);
            let Some(flags) = flag_blobs(pool, tenant, &prefilter, &shas, timeout).await? else {
                return Ok(None);
            };
            // A content that is not stored is left for the load to report.
            let held = chunk
                .iter()
                .filter(|file| flags.get(&file.sha256) != Some(&false));
            holding.extend(held.map(|file| file.path.clone()));
            rest = after;
        }
    }
    Ok(Some(holding))
}

struct Scan<'a> {
    pool: &'a PgPool,
    tenant: &'a str,
    id: &'a str,
    compiled: Arc<CompiledSearch>,
    prefilter: Option<Prefilter>,
    files: &'a [&'a FileMeta],
    resume: Option<&'a Cursor>,
    budget: SearchBudget,
    deadline: Instant,
}

impl Scan<'_> {
    async fn run(&self, first: usize) -> Result<Matched, AppError> {
        let mut all = Matched::default();
        let mut index = first;
        let mut chunk_files = self.budget.scan_files.max(1);
        while index < self.files.len() {
            if index > first && self.out_of_time() {
                all.stop = Some(Stop::before(index, IncompleteReason::TimeBudget));
                return Ok(all);
            }
            let rest = &self.files[index..];
            let mut chunk = &rest[..batch_len(rest, chunk_files, self.budget.scan_bytes)];
            let skip = match self.ruled_out(chunk).await? {
                Filtered::RuledOut(skip) => {
                    chunk_files = (chunk_files * 2).min(self.budget.scan_files.max(1));
                    skip
                }
                Filtered::Gave(reason) if index > first => {
                    all.stop = Some(Stop::before(index, reason));
                    return Ok(all);
                }
                // Nothing is finished yet, and a cursor that stands still helps nobody: try a
                // smaller chunk, and in the end search one file without the prefilter.
                Filtered::Gave(_) if chunk.len() > 1 && !self.out_of_time() => {
                    chunk_files = (chunk.len() / 8).max(1);
                    continue;
                }
                Filtered::Gave(_) => {
                    chunk = &chunk[..1];
                    BTreeSet::new()
                }
            };
            let mut done = 0;
            while done < chunk.len() {
                if index + done > first && self.out_of_time() {
                    all.stop = Some(Stop::before(index + done, IncompleteReason::TimeBudget));
                    return Ok(all);
                }
                let (len, candidates) = self.next_fetch(&chunk[done..], &skip);
                let room = self.compiled.max_results().saturating_sub(all.hits.len());
                let mut matched = self
                    .match_files(
                        index + done,
                        &chunk[done..done + len],
                        candidates,
                        &skip,
                        room,
                    )
                    .await?;
                all.hits.append(&mut matched.hits);
                all.lines_skipped += matched.lines_skipped;
                if matched.stop.is_some() {
                    all.stop = matched.stop;
                    return Ok(all);
                }
                done += len;
            }
            index += chunk.len();
        }
        Ok(all)
    }

    /// Fetch `candidates`, the files of `files` not in `skip`, and match them off the runtime.
    async fn match_files(
        &self,
        index: usize,
        files: &[&FileMeta],
        candidates: Vec<&FileMeta>,
        skip: &BTreeSet<&str>,
        room: usize,
    ) -> Result<Matched, AppError> {
        if candidates.is_empty() {
            return Ok(Matched::default());
        }
        // Taken before the fetch, so that waiting searches hold no contents.
        let Some(permit) = slot(&MATCHING, MATCH_SLOTS, self.deadline).await else {
            return Ok(Matched {
                stop: Some(Stop::before(index, IncompleteReason::Busy)),
                ..Matched::default()
            });
        };
        let contents = workspace_view::load_contents(self.pool, self.tenant, candidates).await?;
        let mut targets = Vec::with_capacity(contents.len());
        for (offset, file) in files.iter().enumerate() {
            if skip.contains(file.sha256.as_str()) {
                continue;
            }
            let content = contents.get(&file.sha256).ok_or_else(|| {
                workspace_store::blob_missing(self.id, Some(&file.sha256), &file.path)
            })?;
            targets.push(Target {
                index: index + offset,
                path: file.path.clone(),
                content: Arc::clone(content),
                after_line: self
                    .resume
                    .filter(|cursor| cursor.path == file.path)
                    .map_or(0, |cursor| cursor.line),
            });
        }
        let compiled = Arc::clone(&self.compiled);
        let pace = Pace {
            deadline: self.deadline,
            check_bytes: self.budget.check_bytes,
            unchecked: 0,
            expired: false,
        };
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            match_targets(&compiled, &targets, room, pace)
        })
        .await
        .map_err(|error| AppError::Unavailable(format!("search did not finish: {error}")))
    }

    fn out_of_time(&self) -> bool {
        Instant::now() >= self.deadline
    }

    /// The hashes in `chunk` that cannot match. Cached contents are not tested here: searching
    /// them costs no query.
    async fn ruled_out<'f>(&self, chunk: &[&'f FileMeta]) -> Result<Filtered<'f>, AppError> {
        let Some(prefilter) = &self.prefilter else {
            return Ok(Filtered::RuledOut(BTreeSet::new()));
        };
        let unknown: Vec<&'f FileMeta> = chunk
            .iter()
            .copied()
            .filter(|file| workspace_view::cached(self.tenant, file).is_none())
            .collect();
        if unknown.is_empty() {
            return Ok(Filtered::RuledOut(BTreeSet::new()));
        }
        let shas: BTreeSet<String> = unknown.iter().map(|file| file.sha256.clone()).collect();
        let shas: Vec<String> = shas.into_iter().collect();
        let Some(permit) = slot(&FILTERING, FILTER_SLOTS, self.deadline).await else {
            return Ok(Filtered::Gave(IncompleteReason::Busy));
        };
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        let timeout = self
            .budget
            .statement_timeout
            .min(remaining.max(Duration::from_secs(1)));
        let flags = flag_blobs(self.pool, self.tenant, prefilter, &shas, timeout).await?;
        drop(permit);
        let Some(flags) = flags else {
            return Ok(Filtered::Gave(IncompleteReason::DatabaseTimeout));
        };
        let mut ruled_out = BTreeSet::new();
        for file in unknown {
            match flags.get(&file.sha256) {
                Some(true) => {}
                Some(false) => {
                    ruled_out.insert(file.sha256.as_str());
                }
                None => {
                    return Err(workspace_store::blob_missing(
                        self.id,
                        Some(&file.sha256),
                        &file.path,
                    ));
                }
            }
        }
        Ok(Filtered::RuledOut(ruled_out))
    }

    /// How many leading files the next fetch covers, and which of them have to be read.
    fn next_fetch<'f>(
        &self,
        files: &[&'f FileMeta],
        skip: &BTreeSet<&str>,
    ) -> (usize, Vec<&'f FileMeta>) {
        let mut wanted: Vec<&'f FileMeta> = Vec::new();
        let mut bytes: u64 = 0;
        for (index, file) in files.iter().copied().enumerate() {
            if skip.contains(file.sha256.as_str()) {
                continue;
            }
            bytes = bytes.saturating_add(workspace_view::file_size(file));
            if !wanted.is_empty()
                && (wanted.len() >= self.budget.fetch_files || bytes > self.budget.fetch_bytes)
            {
                return (index, wanted);
            }
            wanted.push(file);
        }
        (files.len(), wanted)
    }
}

fn respond(
    manifest: &Manifest,
    files: &[&FileMeta],
    first: usize,
    matched: Matched,
    identity: String,
) -> SearchResponse {
    let Matched {
        hits,
        lines_skipped,
        stop,
    } = matched;
    let end = stop.as_ref().map_or(files.len(), |stop| stop.index);
    // A file that was stopped halfway is counted as searched and as remaining.
    let partial = stop.as_ref().is_some_and(|stop| stop.partial);
    let covered = &files[first..end + usize::from(partial)];
    let remaining = files.len() - end;
    let next_cursor = stop.as_ref().map(|stop| {
        Cursor {
            v: CURSOR_VERSION,
            search: identity,
            revision: manifest.revision,
            path: files[stop.index].path.clone(),
            line: stop.line,
        }
        .encode()
    });
    let reason = stop
        .as_ref()
        .map(|stop| stop.reason)
        .or((lines_skipped > 0).then_some(IncompleteReason::LineTooLong));
    let hint = reason.map(|reason| hint(reason, remaining, files.len(), lines_skipped));
    SearchResponse {
        revision: manifest.revision,
        hits,
        complete: reason.is_none(),
        truncated: reason.is_some(),
        incomplete_reason: reason,
        files_total: count(files.len()),
        files_searched: count(covered.len()),
        bytes_searched: covered
            .iter()
            .map(|file| workspace_view::file_size(file))
            .sum(),
        files_remaining: count(remaining),
        lines_skipped,
        next_cursor,
        hint,
    }
}

fn hint(reason: IncompleteReason, remaining: usize, total: usize, lines_skipped: u64) -> String {
    let why = match reason {
        IncompleteReason::MaxResults => "max_results was reached and more matches exist",
        IncompleteReason::TimeBudget => "the time budget of one response ran out",
        IncompleteReason::DatabaseTimeout => "the database stopped a filter step at its time limit",
        IncompleteReason::Busy => "other searches kept the service busy",
        IncompleteReason::LineTooLong => "some lines are too long for this regular expression",
    };
    let mut hint = format!("Incomplete: {why}.");
    if reason != IncompleteReason::LineTooLong {
        let _ = write!(
            hint,
            " {remaining} of {total} files are not finished. Repeat the same search with cursor \
             set to next_cursor, or narrow it with path_prefix or include."
        );
    }
    if lines_skipped > 0 {
        let _ = write!(
            hint,
            " {lines_skipped} lines were not matched because of their length: search a literal, \
             or read those files."
        );
    }
    hint
}

fn count(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(pattern: &str, regex: bool, case_sensitive: bool) -> SearchQuery {
        SearchQuery {
            pattern: pattern.to_owned(),
            regex,
            case_sensitive: Some(case_sensitive),
            path_prefix: None,
            include: Vec::new(),
            exclude: Vec::new(),
            context_lines: None,
            max_results: None,
        }
    }

    fn needles(pattern: &str, regex: bool, case_sensitive: bool) -> Option<Vec<String>> {
        Prefilter::new(&query(pattern, regex, case_sensitive)).map(|prefilter| {
            prefilter
                .needles
                .into_iter()
                .map(|needle| String::from_utf8(needle).expect("utf-8"))
                .collect()
        })
    }

    #[test]
    fn a_literal_search_requires_its_own_text() {
        assert_eq!(needles("a.b", false, true), Some(vec!["a.b".to_owned()]));
        assert_eq!(
            needles("é-name", false, false),
            Some(vec!["-name".to_owned()])
        );
        assert_eq!(needles("éü", false, false), None);
    }

    #[test]
    fn a_regex_requires_its_longest_mandatory_literal() {
        assert_eq!(
            needles(r"fn\s+load_tree\(", true, true),
            Some(vec!["load_tree(".to_owned()])
        );
        assert_eq!(
            needles(r"(?:foo|barbar)\d", true, true),
            Some(vec!["foo".to_owned(), "barbar".to_owned()])
        );
        // Optional parts are not required.
        assert_eq!(needles("(?:abc)?", true, true), None);
        assert_eq!(needles("(?:abc)*x", true, true), Some(vec!["x".to_owned()]));
        assert_eq!(needles(r"\d+", true, true), None);
        assert_eq!(needles(r"abc|\d", true, true), None);
        assert_eq!(needles("(?i)abc", true, true), None);
    }

    #[test]
    fn letters_with_a_non_ascii_case_variant_are_marked() {
        let marked = |pattern| {
            Prefilter::new(&query(pattern, false, false))
                .expect("prefilter")
                .folds_beyond_ascii
        };
        assert!(marked("Task"));
        assert!(!marked("name"));
    }

    #[test]
    fn a_cursor_continues_only_its_own_search() {
        let identity = search_identity("WS", &query("x", false, true));
        let cursor = Cursor {
            v: CURSOR_VERSION,
            search: identity.clone(),
            revision: 3,
            path: "src/ü.rs".to_owned(),
            line: 7,
        };
        let raw = cursor.encode();
        assert_eq!(Cursor::decode(&raw, &identity).expect("decode"), cursor);
        let mut wider = query("x", false, true);
        wider.max_results = Some(5);
        assert_eq!(search_identity("ws", &wider), identity);
        assert!(Cursor::decode(&raw, &search_identity("ws", &query("y", false, true))).is_err());
        assert!(Cursor::decode("bm90IGpzb24=", &identity).is_err());
        assert!(Cursor::decode("%%%", &identity).is_err());
    }
}
