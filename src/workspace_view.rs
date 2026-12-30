//! Metadata-first access to a workspace tree, with contents loaded on demand.
//!
//! [`crate::workspace_store::load_snapshot`] reads every blob of a workspace. That is right for a
//! job that ships the whole tree to a Pod, and wrong for an interactive request that needs the
//! path list or a bounded selection: on a 561 MB workspace it moves 561 MB from Postgres to
//! answer a question about one file. This module splits the two halves:
//!
//! - [`load_manifest`] reads paths, hashes, sizes and modes only.
//! - [`load_view`] takes a *plan* (which of those paths will be read) and loads just their
//!   contents. Every other path is still present in the resulting [`Tree`], holding
//!   [`UNLOADED`] instead of its bytes.
//! - [`load_contents`] fetches contents in bounded batches through a process-wide cache keyed by
//!   tenant and sha256, so a later call or a later revision reuses what it already read.
//!
//! **Tenant separation.** Callers name content only through [`FileMeta`] rows, which every query
//! here reads for one `(tenant, workspace)`; the cache key carries the tenant as well, so even an
//! identical hash is never served from another tenant's entry.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use axum::http::StatusCode;
use sqlx::PgPool;

use crate::error::AppError;
use crate::intelligence::Scope;
use crate::workspace::{Tree, TreeFile};
use crate::workspace_store::{self, FileMeta};

/// What an unread file holds in a partially loaded tree.
///
/// It is deliberately not valid UTF-8: a consumer that reads a file its plan did not name sees
/// an unreadable file, never an empty text file it could draw a wrong conclusion from.
pub const UNLOADED: &[u8] = &[0xFF];

/// Default budget of the content cache. The API pod is limited to 2 GiB and one request may hold
/// a bounded selection (32 MiB of sources) beside it.
const DEFAULT_CACHE_MB: usize = 256;
/// Files fetched by one content query.
const FETCH_FILES: usize = 512;
/// Bytes one content query aims for (a single larger file is fetched alone).
const FETCH_BYTES: u64 = 8 * 1024 * 1024;

/// Most content bytes one view may carry, counted per path. The bounded selections stay below
/// it; it stops a plan that is not bounded by itself (every Python file, every manifest).
const MAX_VIEW_BYTES: u64 = 96 * 1024 * 1024;
/// Most content bytes one view may read, including files read only to find they are not text.
const MAX_VIEW_READ_BYTES: u64 = 256 * 1024 * 1024;

/// One file's bytes, shared between the cache and its readers.
pub type Content = Arc<Vec<u8>>;

// ─────────────────────────────────────────────────────────────────────────────
// Content cache
// ─────────────────────────────────────────────────────────────────────────────

type CacheKey = (String, String);

#[derive(Default)]
struct CacheState {
    entries: HashMap<CacheKey, (Content, u64)>,
    /// Least recently used first.
    order: BTreeMap<u64, CacheKey>,
    bytes: usize,
    clock: u64,
}

/// A least-recently-used cache of file contents, bounded by the bytes it holds.
pub struct ContentCache {
    budget: usize,
    state: Mutex<CacheState>,
}

impl ContentCache {
    /// A cache holding at most `budget` content bytes; `0` disables it.
    #[must_use]
    pub fn new(budget: usize) -> Self {
        Self {
            budget,
            state: Mutex::new(CacheState::default()),
        }
    }

    /// The content `tenant` stored under `sha256`, marking it as recently used.
    #[must_use]
    pub fn get(&self, tenant: &str, sha256: &str) -> Option<Content> {
        let key = (tenant.to_owned(), sha256.to_owned());
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let state = &mut *guard;
        let (content, used) = state.entries.get_mut(&key)?;
        state.clock += 1;
        state.order.remove(&*used);
        *used = state.clock;
        let content = Arc::clone(content);
        state.order.insert(state.clock, key);
        Some(content)
    }

    /// Keep `content` for `tenant`, evicting the least recently used entries over the budget.
    /// Content larger than the whole budget is not kept.
    pub fn insert(&self, tenant: &str, sha256: &str, content: &Content) {
        if content.len() > self.budget {
            return;
        }
        let key = (tenant.to_owned(), sha256.to_owned());
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let state = &mut *guard;
        if state.entries.contains_key(&key) {
            return;
        }
        state.clock += 1;
        state.bytes += content.len();
        state.order.insert(state.clock, key.clone());
        state
            .entries
            .insert(key, (Arc::clone(content), state.clock));
        while state.bytes > self.budget {
            let Some((_, oldest)) = state.order.pop_first() else {
                break;
            };
            if let Some((evicted, _)) = state.entries.remove(&oldest) {
                state.bytes -= evicted.len();
            }
        }
    }

    /// Bytes currently held.
    #[must_use]
    pub fn bytes(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .bytes
    }
}

fn cache_budget(raw: Option<&str>) -> usize {
    raw.and_then(|value| value.trim().parse::<usize>().ok())
        .unwrap_or(DEFAULT_CACHE_MB)
        .saturating_mul(1024 * 1024)
}

/// The process-wide content cache, sized by `CODING_API_CONTENT_CACHE_MB`.
fn cache() -> &'static ContentCache {
    static CACHE: OnceLock<ContentCache> = OnceLock::new();
    CACHE.get_or_init(|| {
        ContentCache::new(cache_budget(
            std::env::var("CODING_API_CONTENT_CACHE_MB").ok().as_deref(),
        ))
    })
}

/// The cached content of one listed file, without touching the database.
#[must_use]
pub fn cached(tenant: &str, file: &FileMeta) -> Option<Content> {
    cache().get(tenant, &file.sha256)
}

/// Load the contents of `files`, keyed by sha256: from the cache where possible, otherwise in
/// bounded batches from Postgres. A hash with no stored blob is absent from the map; turn that
/// into [`workspace_store::blob_missing`] where the path is known.
///
/// The caller holds everything returned, so the caller bounds `files`.
///
/// # Errors
///
/// `AppError::Database` when a query fails.
pub async fn load_contents<'a>(
    pool: &PgPool,
    tenant: &str,
    files: impl IntoIterator<Item = &'a FileMeta>,
) -> Result<HashMap<String, Content>, AppError> {
    let mut loaded: HashMap<String, Content> = HashMap::new();
    let mut missing: BTreeMap<&str, u64> = BTreeMap::new();
    for file in files {
        if loaded.contains_key(&file.sha256) || missing.contains_key(file.sha256.as_str()) {
            continue;
        }
        if let Some(content) = cached(tenant, file) {
            loaded.insert(file.sha256.clone(), content);
        } else {
            missing.insert(&file.sha256, file_size(file));
        }
    }
    // One bulk read may fill at most half the budget: a scan larger than the cache would
    // otherwise evict everything other requests (and its own next run) could reuse.
    let mut admit = cache().budget / 2;
    let mut batch: Vec<String> = Vec::new();
    let mut batch_bytes: u64 = 0;
    let mut pending = missing.into_iter().peekable();
    while let Some((sha, size)) = pending.next() {
        batch.push(sha.to_owned());
        batch_bytes = batch_bytes.saturating_add(size);
        let full = batch.len() >= FETCH_FILES
            || pending
                .peek()
                .is_none_or(|(_, next)| batch_bytes.saturating_add(*next) > FETCH_BYTES);
        if !full {
            continue;
        }
        let rows: Vec<(String, Vec<u8>)> = sqlx::query_as(
            "SELECT sha256, bytes FROM workspace_blobs WHERE tenant_id = $1 AND sha256 = ANY($2)",
        )
        .bind(tenant)
        .bind(&batch)
        .fetch_all(pool)
        .await?;
        for (sha, bytes) in rows {
            let content = Arc::new(bytes);
            if content.len() <= admit {
                admit -= content.len();
                cache().insert(tenant, &sha, &content);
            }
            loaded.insert(sha, content);
        }
        batch.clear();
        batch_bytes = 0;
    }
    Ok(loaded)
}

/// A listed file's size as an unsigned byte count.
#[must_use]
pub fn file_size(file: &FileMeta) -> u64 {
    u64::try_from(file.size).unwrap_or(0)
}

// ─────────────────────────────────────────────────────────────────────────────
// Manifests
// ─────────────────────────────────────────────────────────────────────────────

/// A workspace's file list at one revision: metadata only, in byte order of the path (the order
/// a [`Tree`] iterates in, whatever collation the database uses).
#[derive(Debug, Clone)]
pub struct Manifest {
    pub revision: i64,
    pub files: Vec<FileMeta>,
}

fn invalid_id(error: sqlx::Error, id: &str) -> AppError {
    match error {
        sqlx::Error::Database(ref db) if db.code().as_deref() == Some("22P02") => {
            AppError::BadRequest(format!("invalid workspace id: {id}"))
        }
        other => AppError::Database(other),
    }
}

type ManifestRow = (
    String,
    i64,
    Option<String>,
    Option<String>,
    Option<i64>,
    Option<i32>,
    Option<bool>,
);

/// Read the current file list and the revision it belongs to, without any content.
///
/// Both come from one statement, so they are one consistent snapshot without a row lock: a
/// concurrent apply is either wholly visible or not at all. Like a full snapshot, the read
/// touches `updated_at` so the reaper keeps a workspace that is in use, and skips a row that a
/// writer holds.
///
/// # Errors
///
/// `workspace_not_found` (404) for a missing or foreign workspace, `AppError::BadRequest` for a
/// malformed id and `AppError::Database` when a query fails.
pub async fn load_manifest(pool: &PgPool, tenant: &str, id: &str) -> Result<Manifest, AppError> {
    let rows: Vec<ManifestRow> = sqlx::query_as(
        r"
        SELECT w.state, w.revision, f.path, f.sha256, f.size, f.mode, f.is_binary
        FROM workspaces w
        LEFT JOIN workspace_files f ON f.tenant_id = w.tenant_id AND f.workspace_id = w.id
        WHERE w.tenant_id = $1 AND w.id = $2::uuid
        ",
    )
    .bind(tenant)
    .bind(id)
    .fetch_all(pool)
    .await
    .map_err(|error| invalid_id(error, id))?;
    let Some((state, revision)) = rows.first().map(|row| (row.0.clone(), row.1)) else {
        return Err(AppError::coded(
            StatusCode::NOT_FOUND,
            "workspace_not_found",
            format!("workspace {id}"),
        ));
    };
    if state != "ready" {
        return Err(crate::workspace_store::workspace_not_ready(id, &state));
    }
    let mut files: Vec<FileMeta> = rows
        .into_iter()
        .filter_map(|(_, _, path, sha256, size, mode, binary)| {
            Some(FileMeta {
                path: path?,
                sha256: sha256?,
                size: size?,
                mode: mode?,
                binary: binary?,
            })
        })
        .collect();
    files.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    sqlx::query(
        r"
        WITH locked AS (
            SELECT id FROM workspaces
            WHERE id = $2::uuid AND tenant_id = $1
            FOR NO KEY UPDATE SKIP LOCKED
        )
        UPDATE workspaces w SET updated_at = now()
        FROM locked l WHERE w.id = l.id
        ",
    )
    .bind(tenant)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(Manifest { revision, files })
}

/// Read a recorded revision's file list, without any content.
///
/// # Errors
///
/// As [`workspace_store::list_revision_files`].
pub async fn load_manifest_at(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    revision: i64,
) -> Result<Manifest, AppError> {
    let mut files = workspace_store::list_revision_files(pool, tenant, id, revision).await?;
    files.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    Ok(Manifest { revision, files })
}

/// Read the metadata of the named paths only, currently or at a recorded revision. A path that
/// is not in the tree is absent from the result.
///
/// # Errors
///
/// `revision_not_found` (404) when a requested revision was never recorded,
/// `AppError::BadRequest` for a malformed id and `AppError::Database` when a query fails.
pub async fn files_at(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    revision: Option<i64>,
    paths: &[String],
) -> Result<Vec<FileMeta>, AppError> {
    let Some(revision) = revision else {
        return sqlx::query_as(
            r#"SELECT path, sha256, size, mode, is_binary AS "binary" FROM workspace_files
               WHERE tenant_id = $1 AND workspace_id = $2::uuid AND path = ANY($3)"#,
        )
        .bind(tenant)
        .bind(id)
        .bind(paths)
        .fetch_all(pool)
        .await
        .map_err(|error| invalid_id(error, id));
    };
    let files: Vec<FileMeta> = sqlx::query_as(
        r#"SELECT path, sha256, size, mode, is_binary AS "binary" FROM workspace_revision_files
           WHERE tenant_id = $1 AND workspace_id = $2::uuid AND revision = $3
             AND path = ANY($4)"#,
    )
    .bind(tenant)
    .bind(id)
    .bind(revision)
    .bind(paths)
    .fetch_all(pool)
    .await
    .map_err(|error| invalid_id(error, id))?;
    if files.is_empty() {
        let recorded: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM workspace_revisions \
             WHERE tenant_id = $1 AND workspace_id = $2::uuid AND revision = $3)",
        )
        .bind(tenant)
        .bind(id)
        .bind(revision)
        .fetch_one(pool)
        .await?;
        if !recorded {
            return Err(AppError::coded(
                StatusCode::NOT_FOUND,
                "revision_not_found",
                format!("workspace {id} has no revision {revision}"),
            ));
        }
    }
    Ok(files)
}

// ─────────────────────────────────────────────────────────────────────────────
// Partially loaded trees
// ─────────────────────────────────────────────────────────────────────────────

/// A workspace at one revision: its full file list, and a tree in which only the planned files
/// carry their contents (see [`UNLOADED`]).
#[derive(Debug)]
pub struct WorkspaceView {
    pub revision: i64,
    pub files: Vec<FileMeta>,
    pub tree: Tree,
}

/// Paths whose loaded content turned out not to be text (a NUL byte or invalid UTF-8) although
/// the metadata does not mark them binary.
pub type NotText = BTreeSet<String>;

/// Load the workspace with the contents of the paths `plan` names.
///
/// `plan` sees the whole file list in path order. A selection that stops at a file or byte cap
/// depends on which files count, and the stored `binary` flag only looks for a NUL in the first
/// 8 KiB, so the plan is repeated with the paths found not to be text until it is stable.
///
/// # Errors
///
/// As [`load_manifest`], plus `workspace_blob_missing` (409) when a planned file has no blob and
/// `workspace_selection_too_large` (413) when the plan is over a byte cap.
pub async fn load_view<P>(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    plan: P,
) -> Result<WorkspaceView, AppError>
where
    P: Fn(&[FileMeta], &NotText) -> BTreeSet<String> + Send + Sync,
{
    let manifest = load_manifest(pool, tenant, id).await?;
    let mut held = HeldContents::default();
    let mut planned = plan(&manifest.files, &held.not_text);
    loop {
        let batch = held.next_batch(id, &manifest.files, &planned)?;
        if batch.is_empty() {
            break;
        }
        let loaded = load_contents(pool, tenant, batch.iter().copied()).await?;
        if held.store(id, &manifest.files, &batch, loaded)? {
            planned = plan(&manifest.files, &held.not_text);
        }
    }
    let tree = partial_tree(&manifest.files, &planned, &held.contents);
    Ok(WorkspaceView {
        revision: manifest.revision,
        files: manifest.files,
        tree,
    })
}

/// The contents a view holds while it loads. Only contents the current plan names are kept: of
/// a file the plan dropped as not text, just its path in `not_text` remains.
#[derive(Default)]
struct HeldContents {
    contents: HashMap<String, Content>,
    not_text: NotText,
    read_bytes: u64,
}

impl HeldContents {
    /// Drop what `planned` no longer names and return the next bounded batch to load, empty when
    /// the plan is complete.
    fn next_batch<'f>(
        &mut self,
        id: &str,
        files: &'f [FileMeta],
        planned: &BTreeSet<String>,
    ) -> Result<Vec<&'f FileMeta>, AppError> {
        let named: Vec<&FileMeta> = files
            .iter()
            .filter(|file| planned.contains(&file.path))
            .collect();
        let total = named
            .iter()
            .fold(0_u64, |sum, file| sum.saturating_add(file_size(file)));
        if total > MAX_VIEW_BYTES {
            return Err(too_large(id, "needs", total, MAX_VIEW_BYTES));
        }
        let shas: HashSet<&str> = named.iter().map(|file| file.sha256.as_str()).collect();
        self.contents.retain(|sha, _| shas.contains(sha.as_str()));
        let mut batch: Vec<&FileMeta> = Vec::new();
        let mut bytes: u64 = 0;
        for file in named {
            if self.contents.contains_key(&file.sha256) {
                continue;
            }
            bytes = bytes.saturating_add(file_size(file));
            if !batch.is_empty() && (batch.len() >= FETCH_FILES || bytes > FETCH_BYTES) {
                break;
            }
            batch.push(file);
        }
        if !batch.is_empty() && self.read_bytes > MAX_VIEW_READ_BYTES {
            return Err(too_large(
                id,
                "had to read",
                self.read_bytes,
                MAX_VIEW_READ_BYTES,
            ));
        }
        Ok(batch)
    }

    /// Keep a loaded batch. True when it held files that are not text, so the plan may change.
    fn store(
        &mut self,
        id: &str,
        files: &[FileMeta],
        batch: &[&FileMeta],
        loaded: HashMap<String, Content>,
    ) -> Result<bool, AppError> {
        let mut rejected: HashSet<&str> = HashSet::new();
        for file in batch {
            let content = loaded
                .get(&file.sha256)
                .ok_or_else(|| workspace_store::blob_missing(id, Some(&file.sha256), &file.path))?;
            if content.contains(&0) || std::str::from_utf8(content).is_err() {
                rejected.insert(&file.sha256);
            }
        }
        for content in loaded.values() {
            self.read_bytes = self
                .read_bytes
                .saturating_add(u64::try_from(content.len()).unwrap_or(u64::MAX));
        }
        if !rejected.is_empty() {
            self.not_text.extend(
                files
                    .iter()
                    .filter(|file| rejected.contains(file.sha256.as_str()))
                    .map(|file| file.path.clone()),
            );
        }
        self.contents.extend(loaded);
        Ok(!rejected.is_empty())
    }
}

fn too_large(id: &str, verb: &str, bytes: u64, cap: u64) -> AppError {
    AppError::coded(
        StatusCode::PAYLOAD_TOO_LARGE,
        "workspace_selection_too_large",
        format!(
            "workspace {id}: this request {verb} {bytes} bytes of file contents, over the \
             {cap}-byte cap; narrow it to fewer files"
        ),
    )
}

/// Load exactly what [`Scope::select`] would pick from the full tree, plus every path `also`
/// accepts. An invalid scope loads nothing: the document built from the view reports it.
///
/// # Errors
///
/// As [`load_view`].
pub async fn load_scoped<A>(
    pool: &PgPool,
    tenant: &str,
    id: &str,
    scope: &Scope,
    also: A,
) -> Result<WorkspaceView, AppError>
where
    A: Fn(&str) -> bool + Send + Sync,
{
    load_view(pool, tenant, id, |files, not_text| {
        let mut reads = scope.plan_reads(files, not_text).unwrap_or_default();
        reads.extend(paths_where(files, &also));
        reads
    })
    .await
}

/// The listed paths `accept` accepts.
#[must_use]
pub fn paths_where(files: &[FileMeta], accept: impl Fn(&str) -> bool) -> BTreeSet<String> {
    files
        .iter()
        .filter(|file| accept(&file.path))
        .map(|file| file.path.clone())
        .collect()
}

/// Every listed path; only the planned ones carry contents. An unplanned path that happens to
/// share a loaded hash does not get a copy: thousands of paths may share one large blob.
fn partial_tree(
    files: &[FileMeta],
    planned: &BTreeSet<String>,
    contents: &HashMap<String, Content>,
) -> Tree {
    files
        .iter()
        .map(|file| {
            let data = contents
                .get(&file.sha256)
                .filter(|_| planned.contains(&file.path))
                .map_or_else(|| UNLOADED.to_vec(), |content| content.as_ref().clone());
            (
                file.path.clone(),
                TreeFile {
                    data,
                    executable: file.executable(),
                    symlink: file.is_symlink(),
                },
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intelligence::{MAX_INTELLIGENCE_BYTES, MAX_INTELLIGENCE_FILES};
    use crate::workspace::{is_binary, sha256_hex};

    fn metas(tree: &Tree) -> Vec<FileMeta> {
        tree.iter()
            .map(|(path, file)| FileMeta {
                path: path.clone(),
                sha256: sha256_hex(&file.data),
                size: i64::try_from(file.data.len()).expect("size"),
                mode: if file.symlink {
                    crate::workspace::SYMLINK_MODE
                } else {
                    420
                },
                binary: !file.symlink && is_binary(&file.data),
            })
            .collect()
    }

    /// What `load_view` does, over an in-memory "database". Returns the tree, how many files
    /// it carries, and the most bytes held at once.
    fn view_of(full: &Tree, scope: &Scope) -> (Tree, usize, usize) {
        let files = metas(full);
        let stored: HashMap<String, Content> = files
            .iter()
            .map(|file| {
                let data = full[&file.path].data.clone();
                (file.sha256.clone(), Arc::new(data))
            })
            .collect();
        let mut held = HeldContents::default();
        let mut peak = 0;
        let mut planned = scope.plan_reads(&files, &held.not_text).expect("plan");
        loop {
            let batch = held.next_batch("ws", &files, &planned).expect("batch");
            if batch.is_empty() {
                break;
            }
            let loaded = batch
                .iter()
                .map(|file| (file.sha256.clone(), Arc::clone(&stored[&file.sha256])))
                .collect();
            let replan = held.store("ws", &files, &batch, loaded).expect("store");
            peak = peak.max(held.contents.values().map(|content| content.len()).sum());
            if replan {
                planned = scope.plan_reads(&files, &held.not_text).expect("plan");
            }
        }
        let tree = partial_tree(&files, &planned, &held.contents);
        (tree, held.contents.len(), peak)
    }

    fn assert_same_selection(full: &Tree, scope: &Scope) -> usize {
        let (partial, loaded, _) = view_of(full, scope);
        let expected = scope.select_reported(full).expect("full");
        let actual = scope.select_reported(&partial).expect("partial");
        assert_eq!(
            actual.files.keys().collect::<Vec<_>>(),
            expected.files.keys().collect::<Vec<_>>()
        );
        assert!(actual.files == expected.files, "contents differ");
        assert_eq!(actual.truncated, expected.truncated);
        assert_eq!(actual.reason, expected.reason);
        assert_eq!(partial.len(), full.len(), "every path stays listed");
        loaded
    }

    #[test]
    fn a_partial_tree_selects_what_the_full_tree_selects() {
        let mut tree = Tree::new();
        for (path, data) in [
            ("a.rs", b"fn a() {}\n".to_vec()),
            ("blob.bin", vec![0, 1, 2]),
            ("docs/x.md", b"# x\n".to_vec()),
            ("src/b.py", b"import os\n".to_vec()),
        ] {
            tree.insert(path.to_owned(), TreeFile::regular(data, false));
        }
        tree.insert("link".to_owned(), TreeFile::link("a.rs"));
        assert_eq!(assert_same_selection(&tree, &Scope::default()), 3);
        let python = Scope {
            languages: vec!["python".to_owned()],
            ..Scope::default()
        };
        assert_eq!(assert_same_selection(&tree, &python), 1);
        let (partial, _, _) = view_of(&tree, &python);
        assert_eq!(partial["a.rs"].data, UNLOADED);
    }

    #[test]
    fn the_file_cap_and_a_late_nul_keep_the_selection_identical() {
        let mut tree = Tree::new();
        for index in 0..MAX_INTELLIGENCE_FILES + 20 {
            tree.insert(
                format!("f{index:05}.txt"),
                TreeFile::regular(format!("file {index}\n").into_bytes(), false),
            );
        }
        // Not flagged binary (the NUL is past 8 KiB) but skipped by the selection, so the file
        // after the first plan's last one is selected instead.
        let mut late_nul = vec![b'x'; 9_000];
        late_nul.push(0);
        assert!(!is_binary(&late_nul));
        tree.insert("f00003.txt".to_owned(), TreeFile::regular(late_nul, false));
        let loaded = assert_same_selection(&tree, &Scope::default());
        assert!(loaded <= MAX_INTELLIGENCE_FILES + 3, "loaded {loaded}");
    }

    #[test]
    fn the_byte_cap_keeps_the_selection_identical_and_skips_the_overflow() {
        let chunk = usize::try_from(MAX_INTELLIGENCE_BYTES / 4).expect("chunk");
        let mut tree = Tree::new();
        for index in 0..8_u8 {
            let mut data = vec![b'a' + index; chunk - 1];
            data.push(b'\n');
            tree.insert(format!("big{index}.txt"), TreeFile::regular(data, false));
        }
        // 4 files fill the cap; one more proves the truncation; the other 3 are never read.
        assert_eq!(assert_same_selection(&tree, &Scope::default()), 5);
    }

    /// 100 files of 1 MiB that only their contents reveal as not text, then one text file.
    #[test]
    fn rejected_files_are_not_held() {
        let mut tree = Tree::new();
        for index in 0..100_u8 {
            let mut data = vec![b'x'; 1024 * 1024];
            data[9_000] = index;
            data[9_001] = 0;
            tree.insert(
                format!("late{index:03}.txt"),
                TreeFile::regular(data, false),
            );
        }
        tree.insert(
            "z.txt".to_owned(),
            TreeFile::regular(b"text\n".to_vec(), false),
        );
        let (partial, carried, peak) = view_of(&tree, &Scope::default());
        assert_eq!(carried, 1);
        assert_eq!(partial["z.txt"].data, b"text\n");
        assert_eq!(partial["late000.txt"].data, UNLOADED);
        assert!(peak <= 9 * 1024 * 1024, "held {peak} bytes at once");
    }

    fn listed(path: &str, sha: &str, size: u64) -> FileMeta {
        FileMeta {
            path: path.to_owned(),
            sha256: sha.to_owned(),
            size: i64::try_from(size).expect("size"),
            mode: 420,
            binary: false,
        }
    }

    #[test]
    fn a_plan_over_the_byte_cap_is_refused_before_anything_is_read() {
        let half = MAX_VIEW_BYTES / 2;
        // Two paths of one blob count twice: the tree holds a copy for each.
        let files = [
            listed("a.py", "same", half),
            listed("b.py", "same", half),
            listed("c.py", "other", 1),
        ];
        let mut held = HeldContents::default();
        let two = BTreeSet::from(["a.py".to_owned(), "b.py".to_owned()]);
        assert!(held.next_batch("ws", &files, &two).is_ok());
        let all = paths_where(&files, |_| true);
        let refused = held
            .next_batch("ws", &files, &all)
            .expect_err("over the cap");
        assert!(matches!(
            refused,
            AppError::Coded {
                code: "workspace_selection_too_large",
                ..
            }
        ));
    }

    #[test]
    fn reading_too_much_to_find_text_is_refused() {
        let files = [listed("a.txt", "a", 1)];
        let mut held = HeldContents {
            read_bytes: MAX_VIEW_READ_BYTES + 1,
            ..HeldContents::default()
        };
        let planned = paths_where(&files, |_| true);
        assert!(held.next_batch("ws", &files, &planned).is_err());
        // A finished view is not refused for what it took to get there.
        assert!(
            held.next_batch("ws", &files, &BTreeSet::new())
                .expect("nothing left")
                .is_empty()
        );
    }

    #[test]
    fn a_path_outside_the_plan_gets_no_copy_of_a_shared_blob() {
        let files = [listed("a", "same", 4), listed("b", "same", 4)];
        let contents = HashMap::from([("same".to_owned(), Arc::new(b"data".to_vec()))]);
        let tree = partial_tree(&files, &BTreeSet::from(["a".to_owned()]), &contents);
        assert_eq!(tree["a"].data, b"data");
        assert_eq!(tree["b"].data, UNLOADED);
    }

    #[test]
    fn the_cache_stays_within_its_budget_and_evicts_the_least_recently_used() {
        let cache = ContentCache::new(10);
        let four = Arc::new(vec![1_u8; 4]);
        cache.insert("t", "a", &four);
        cache.insert("t", "b", &four);
        assert!(cache.get("t", "a").is_some());
        cache.insert("t", "c", &four);
        assert_eq!(cache.bytes(), 8);
        assert!(cache.get("t", "a").is_some());
        assert!(cache.get("t", "b").is_none(), "b was used least recently");
        assert!(cache.get("t", "c").is_some());
        cache.insert("t", "huge", &Arc::new(vec![0; 11]));
        assert!(cache.get("t", "huge").is_none());
        assert_eq!(cache.bytes(), 8);
    }

    #[test]
    fn the_cache_never_answers_another_tenant() {
        let cache = ContentCache::new(1024);
        cache.insert("tenant-a", "sha", &Arc::new(b"secret".to_vec()));
        assert!(cache.get("tenant-a", "sha").is_some());
        assert!(cache.get("tenant-b", "sha").is_none());
    }

    #[test]
    fn the_cache_budget_reads_megabytes_and_falls_back() {
        assert_eq!(cache_budget(Some("3")), 3 * 1024 * 1024);
        assert_eq!(cache_budget(Some("0")), 0);
        assert_eq!(cache_budget(Some("lots")), DEFAULT_CACHE_MB * 1024 * 1024);
        assert_eq!(cache_budget(None), DEFAULT_CACHE_MB * 1024 * 1024);
    }
}
