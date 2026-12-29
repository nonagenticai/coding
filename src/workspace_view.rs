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

use std::collections::{BTreeMap, BTreeSet, HashMap};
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
        SELECT w.revision, f.path, f.sha256, f.size, f.mode, f.is_binary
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
    let Some(revision) = rows.first().map(|row| row.0) else {
        return Err(AppError::coded(
            StatusCode::NOT_FOUND,
            "workspace_not_found",
            format!("workspace {id}"),
        ));
    };
    let mut files: Vec<FileMeta> = rows
        .into_iter()
        .filter_map(|(_, path, sha256, size, mode, binary)| {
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
/// As [`load_manifest`], plus `workspace_blob_missing` (409) when a planned file has no blob.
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
    let mut contents: HashMap<String, Content> = HashMap::new();
    let mut not_text = NotText::new();
    let mut not_text_shas: BTreeSet<String> = BTreeSet::new();
    loop {
        let planned = plan(&manifest.files, &not_text);
        let wanted: Vec<&FileMeta> = manifest
            .files
            .iter()
            .filter(|file| planned.contains(&file.path) && !contents.contains_key(&file.sha256))
            .collect();
        let settled = wanted.is_empty();
        let loaded = load_contents(pool, tenant, wanted.iter().copied()).await?;
        for file in wanted {
            let content = loaded
                .get(&file.sha256)
                .ok_or_else(|| workspace_store::blob_missing(id, Some(&file.sha256), &file.path))?;
            if content.contains(&0) || std::str::from_utf8(content).is_err() {
                not_text_shas.insert(file.sha256.clone());
            }
        }
        contents.extend(loaded);
        let known = not_text.len();
        not_text.extend(
            manifest
                .files
                .iter()
                .filter(|file| not_text_shas.contains(&file.sha256))
                .map(|file| file.path.clone()),
        );
        if settled && not_text.len() == known {
            break;
        }
    }
    let tree = partial_tree(&manifest.files, &contents);
    Ok(WorkspaceView {
        revision: manifest.revision,
        files: manifest.files,
        tree,
    })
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

fn partial_tree(files: &[FileMeta], contents: &HashMap<String, Content>) -> Tree {
    files
        .iter()
        .map(|file| {
            let data = contents
                .get(&file.sha256)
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

    /// What `load_view` does, over an in-memory "database".
    fn view_of(full: &Tree, scope: &Scope) -> (Tree, usize) {
        let files = metas(full);
        let mut not_text = NotText::new();
        let mut contents: HashMap<String, Content> = HashMap::new();
        loop {
            let planned = scope.plan_reads(&files, &not_text).expect("plan");
            let mut grew = false;
            for file in files.iter().filter(|file| planned.contains(&file.path)) {
                let data = &full[&file.path].data;
                if contents
                    .insert(file.sha256.clone(), Arc::new(data.clone()))
                    .is_none()
                {
                    grew = true;
                    if data.contains(&0) {
                        not_text.insert(file.path.clone());
                    }
                }
            }
            if !grew {
                break;
            }
        }
        (partial_tree(&files, &contents), contents.len())
    }

    fn assert_same_selection(full: &Tree, scope: &Scope) -> usize {
        let (partial, loaded) = view_of(full, scope);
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
        let (partial, _) = view_of(&tree, &python);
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
