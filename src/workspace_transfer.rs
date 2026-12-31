//! How a workspace tree travels from Postgres to a job, without moving all of it every time.
//!
//! * [`PinnedRevision`] reads one immutable workspace revision. Its blobs come from the worker's
//!   disk cache ([`crate::blob_cache`]) and only the missing ones from Postgres.
//! * [`Transfer::publish`] makes the packed archive available to the runner: from the worker's
//!   memory ([`crate::source_relay`]) when the API can reach it, else as a `sources` row.
//!
//! # Locks
//!
//! Reading a large tree can take minutes, so it must not hold a lock that others wait for.
//! [`PinnedRevision`] takes neither the blob-GC advisory lock nor a lock on the `workspaces` row.
//! It is safe because a recorded revision never changes and the blob GC never deletes a blob a
//! row of `workspace_revision_files` references. Those rows disappear only when the workspace is
//! deleted, and a `FOR KEY SHARE` lock on one of them makes that delete, and with it the
//! collection of its blobs, wait until the read is finished. Edits add rows for a new revision
//! and are not blocked.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use serde_json::Value;
use sqlx::PgPool;

use crate::blob_cache::{BlobCache, CacheSession};
use crate::error::AppError;
use crate::source_relay::Relay;
use crate::workspace::Tree;
use crate::workspace_store::{self, FileMeta};

const CACHE_DIR_ENV: &str = "CODING_WORKER_BLOB_CACHE_DIR";
const CACHE_BYTES_ENV: &str = "CODING_WORKER_BLOB_CACHE_BYTES";
const CACHE_MAX_AGE_ENV: &str = "CODING_WORKER_BLOB_CACHE_MAX_AGE_SECONDS";
const RELAY_BYTES_ENV: &str = "CODING_WORKER_RELAY_BYTES";
/// Fits the largest estate tree (`nonagenticai/conveyor`: about 220 MiB of compressed entries in
/// whole blocks) and stays under half of the deployment's 512 MiB `/tmp`, whose size limit evicts
/// the Pod.
const DEFAULT_CACHE_BYTES: u64 = 240 * 1024 * 1024;
/// Three days without a use, so a weekend does not empty the cache.
const DEFAULT_CACHE_MAX_AGE_SECONDS: u64 = 3 * 24 * 60 * 60;
/// Archives held in memory for running jobs: four of about 111 MiB, one per default job slot.
const DEFAULT_RELAY_BYTES: u64 = 512 * 1024 * 1024;
/// Blobs per request when a whole tree is loaded.
const TREE_BATCH_FILES: usize = 256;

/// The worker's transfer state, shared by every job slot.
#[derive(Clone, Default)]
pub struct Transfer {
    cache: Option<Arc<BlobCache>>,
    relay: Option<Arc<Relay>>,
}

/// One packed source tree, and the job it is for.
pub struct PackedArchive<'a> {
    pub tenant: &'a str,
    pub job_id: &'a str,
    /// Lowercase hex sha256 of `data`.
    pub sha256: &'a str,
    /// Number of entries in the archive.
    pub files: usize,
    pub data: Vec<u8>,
}

/// Where a packed archive went.
pub enum Published {
    /// A complete upload source, with its URL, token and hash.
    Relayed(Value),
    /// The id of a `sources` row that still needs a token.
    Stored(String),
}

/// Releases a job's relayed archives when the job ends, on every path.
pub struct HeldArchives {
    relay: Option<Arc<Relay>>,
    job_id: String,
}

impl Drop for HeldArchives {
    fn drop(&mut self) {
        if let Some(relay) = &self.relay {
            relay.release(&self.job_id);
        }
    }
}

impl Transfer {
    /// Use the given parts; `None` turns one off.
    #[must_use]
    pub fn new(cache: Option<Arc<BlobCache>>, relay: Option<Arc<Relay>>) -> Self {
        Self { cache, relay }
    }

    /// Build the worker's transfer state from the environment. A part that cannot start is
    /// logged and left out: jobs then run as they did without it.
    pub async fn from_env(api_url: Option<&str>) -> Self {
        let cache_bytes = number_from(CACHE_BYTES_ENV, DEFAULT_CACHE_BYTES);
        let cache = if cache_bytes == 0 {
            None
        } else {
            let root = std::env::var_os(CACHE_DIR_ENV)
                .filter(|dir| !dir.is_empty())
                .map_or_else(
                    || std::env::temp_dir().join("coding-blob-cache"),
                    PathBuf::from,
                );
            let opened =
                tokio::task::spawn_blocking(move || BlobCache::open(&root, cache_bytes)).await;
            match opened.map_err(std::io::Error::other).flatten() {
                Ok(cache) => {
                    let cache = Arc::new(cache);
                    let max_age = number_from(CACHE_MAX_AGE_ENV, DEFAULT_CACHE_MAX_AGE_SECONDS);
                    if max_age > 0 {
                        expire_regularly(&cache, Duration::from_secs(max_age));
                    }
                    Some(cache)
                }
                Err(error) => {
                    tracing::warn!(error = %error, "worker: no blob cache");
                    None
                }
            }
        };
        let relay_bytes = usize::try_from(number_from(RELAY_BYTES_ENV, DEFAULT_RELAY_BYTES))
            .unwrap_or(usize::MAX);
        let relay = match api_url {
            Some(api_url) if relay_bytes > 0 => match Relay::start(api_url, relay_bytes).await {
                Ok(relay) => Some(Arc::new(relay)),
                Err(error) => {
                    tracing::warn!(error = %error, "worker: no source relay");
                    None
                }
            },
            _ => None,
        };
        tracing::info!(
            cache_bytes,
            relay_bytes,
            cache = cache.is_some(),
            relay = relay.is_some(),
            "worker: workspace transfer"
        );
        Self { cache, relay }
    }

    /// Keep the archives published for `job_id` until the returned guard is dropped.
    #[must_use]
    pub fn hold(&self, job_id: &str) -> HeldArchives {
        HeldArchives {
            relay: self.relay.clone(),
            job_id: job_id.to_owned(),
        }
    }

    /// Pin the workspace's current revision for reading.
    ///
    /// # Errors
    ///
    /// `workspace_not_found` for a missing or foreign workspace, `AppError::BadRequest` for a
    /// malformed id, and `AppError::Database` when a query fails.
    pub async fn open(
        &self,
        pool: &PgPool,
        tenant: &str,
        id: &str,
        revision: Option<i64>,
    ) -> Result<PinnedRevision, AppError> {
        let session = self
            .cache
            .as_ref()
            .map(|cache| CacheSession::new(cache, tenant));
        PinnedRevision::open(pool, tenant, id, revision, session).await
    }

    /// Load the number and the whole tree of a recorded revision, by default the current one.
    ///
    /// # Errors
    ///
    /// The errors of [`Transfer::open`], and `workspace_blob_missing` when a listed blob is gone.
    pub async fn load_tree(
        &self,
        pool: &PgPool,
        tenant: &str,
        id: &str,
        revision: Option<i64>,
    ) -> Result<(i64, Tree), AppError> {
        let mut pinned = self.open(pool, tenant, id, revision).await?;
        let files = std::mem::take(&mut pinned.files);
        let shas: Vec<String> = files
            .iter()
            .map(|file| file.sha256.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut blobs = HashMap::with_capacity(shas.len());
        for batch in shas.chunks(TREE_BATCH_FILES) {
            blobs.extend(pinned.load_blobs(batch).await?);
        }
        let revision = pinned.revision;
        pinned.finish().await?;
        Ok((
            revision,
            workspace_store::tree_from_files(id, files, blobs)?,
        ))
    }

    /// Make a packed archive available to the runner of its job.
    ///
    /// # Errors
    ///
    /// `AppError::Database` when the archive must be stored and the insert fails.
    pub async fn publish(
        &self,
        pool: &PgPool,
        api_url: Option<&str>,
        archive: PackedArchive<'_>,
    ) -> Result<Published, AppError> {
        let started = Instant::now();
        let PackedArchive {
            tenant,
            job_id,
            sha256,
            files,
            data,
        } = archive;
        let archive = Bytes::from(data);
        let bytes = archive.len();
        let (published, route) = if let (Some(relay), Some(api_url)) = (&self.relay, api_url)
            && let Some(source) = relay
                .offer(pool, api_url, tenant, job_id, sha256, archive.clone())
                .await
        {
            (Published::Relayed(source), "relay")
        } else if let Some(id) = copy_source(pool, tenant, sha256).await? {
            (Published::Stored(id), "copy")
        } else {
            let id = crate::store::create_source(
                pool,
                tenant,
                sha256,
                i64::try_from(bytes).unwrap_or(i64::MAX),
                i32::try_from(files).unwrap_or(i32::MAX),
                &archive,
            )
            .await?;
            (Published::Stored(id), "store")
        };
        tracing::info!(
            job_id,
            route,
            bytes,
            elapsed_ms = started.elapsed().as_millis(),
            "workspace transfer: archive published"
        );
        Ok(published)
    }
}

/// Copy the tenant's identical stored archive inside Postgres, so an unchanged tree is not sent
/// again. A copy and not the same row: a row carries the token of one job.
async fn copy_source(
    pool: &PgPool,
    tenant: &str,
    sha256: &str,
) -> Result<Option<String>, AppError> {
    let row: Option<(String,)> = sqlx::query_as(
        r"
        INSERT INTO sources (tenant_id, sha256, bytes, files, blob)
        SELECT tenant_id, sha256, bytes, files, blob FROM sources
        WHERE tenant_id = $1 AND sha256 = $2
        LIMIT 1
        RETURNING id::text
        ",
    )
    .bind(tenant)
    .bind(sha256)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|(id,)| id))
}

/// Remove unused cache entries now and then regularly, until the cache is dropped.
fn expire_regularly(cache: &Arc<BlobCache>, max_age: Duration) {
    let cache = Arc::downgrade(cache);
    let period = (max_age / 10).clamp(Duration::from_secs(1), Duration::from_hours(1));
    tokio::spawn(async move {
        let mut ticks = tokio::time::interval(period);
        loop {
            ticks.tick().await;
            let Some(cache) = cache.upgrade() else {
                return;
            };
            match tokio::task::spawn_blocking(move || cache.expire(max_age)).await {
                Ok(0) => {}
                Ok(removed) => tracing::info!(removed, "blob cache: removed unused entries"),
                Err(error) => tracing::warn!(error = %error, "blob cache: the expiry failed"),
            }
        }
    });
}

fn number_from(name: &str, default: u64) -> u64 {
    match std::env::var(name) {
        Ok(raw) if !raw.trim().is_empty() => raw.trim().parse().unwrap_or_else(|_| {
            tracing::warn!(
                env = name,
                value = raw,
                "not a whole number; using the default"
            );
            default
        }),
        _ => default,
    }
}

/// One workspace revision, held readable until [`finish`](Self::finish) or drop. See the module
/// documentation for the locks.
pub struct PinnedRevision {
    pool: PgPool,
    tx: sqlx::Transaction<'static, sqlx::Postgres>,
    tenant: String,
    workspace_id: String,
    cache: Option<CacheSession>,
    /// The hashes this revision lists: the only ones [`load_blobs`](Self::load_blobs) looks up.
    listed: HashSet<String>,
    started: Instant,
    cached: usize,
    fetched: usize,
    fetched_bytes: usize,
    pub revision: i64,
    /// File metadata sorted by path in Rust byte order, the order
    /// [`crate::source_archive::pack`] uses.
    pub files: Vec<FileMeta>,
}

impl PinnedRevision {
    async fn open(
        pool: &PgPool,
        tenant: &str,
        id: &str,
        revision: Option<i64>,
        cache: Option<CacheSession>,
    ) -> Result<Self, AppError> {
        let started = Instant::now();
        let mut tx = pool.begin().await?;
        let row: Option<(i64, String)> = sqlx::query_as(
            "SELECT revision, state FROM workspaces WHERE id = $2::uuid AND tenant_id = $1",
        )
        .bind(tenant)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|error| workspace_store::map_uuid(error, "workspace", id))?;
        let Some((current, state)) = row else {
            return Err(workspace_store::workspace_not_found(id));
        };
        if state != "ready" {
            return Err(workspace_store::workspace_not_ready(id, &state));
        }
        let requested = revision;
        let revision = revision.unwrap_or(current);
        let pinned = sqlx::query(
            r"
            SELECT 1 FROM workspace_revisions
            WHERE tenant_id = $1 AND workspace_id = $2::uuid AND revision = $3
            LIMIT 1
            FOR KEY SHARE
            ",
        )
        .bind(tenant)
        .bind(id)
        .bind(revision)
        .fetch_optional(&mut *tx)
        .await?;
        if pinned.is_none() && !workspace_store::exists(pool, tenant, id).await? {
            // Not an empty workspace: a delete committed while this waited for the row.
            return Err(workspace_store::workspace_not_found(id));
        }
        if pinned.is_none() && requested.is_some() {
            // Without its row a revision reads as an empty tree.
            return Err(AppError::coded(
                axum::http::StatusCode::NOT_FOUND,
                "revision_not_found",
                format!("workspace {id} has no revision {revision}"),
            ));
        }
        let mut files: Vec<FileMeta> = sqlx::query_as(
            r#"
            SELECT path, sha256, size, mode, is_binary AS "binary"
            FROM workspace_revision_tree($1, $2::uuid, $3)
            "#,
        )
        .bind(tenant)
        .bind(id)
        .bind(revision)
        .fetch_all(&mut *tx)
        .await?;
        files.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(Self {
            pool: pool.clone(),
            tx,
            tenant: tenant.to_owned(),
            workspace_id: id.to_owned(),
            cache,
            listed: files.iter().map(|file| file.sha256.clone()).collect(),
            started,
            cached: 0,
            fetched: 0,
            fetched_bytes: 0,
            revision,
            files,
        })
    }

    /// Load the content of `shas`: from the cache, and from Postgres what the cache misses. A
    /// hash this revision does not list, or whose blob is gone, is absent from the result.
    ///
    /// # Errors
    ///
    /// `AppError::Database` when the query fails.
    pub async fn load_blobs(
        &mut self,
        shas: &[String],
    ) -> Result<HashMap<String, Vec<u8>>, AppError> {
        let wanted: Vec<String> = shas
            .iter()
            .filter(|sha| self.listed.contains(*sha))
            .cloned()
            .collect();
        let mut blobs = HashMap::new();
        if let Some(session) = self.cache.clone() {
            let lookup = wanted.clone();
            blobs = tokio::task::spawn_blocking(move || session.get_many(&lookup))
                .await
                .unwrap_or_default();
        }
        self.cached += blobs.len();
        let missing: Vec<String> = wanted
            .into_iter()
            .filter(|sha| !blobs.contains_key(sha))
            .collect();
        if missing.is_empty() {
            return Ok(blobs);
        }
        let rows: Vec<(String, Vec<u8>)> = sqlx::query_as(
            "SELECT sha256, bytes FROM workspace_blobs WHERE tenant_id = $1 AND sha256 = ANY($2)",
        )
        .bind(&self.tenant)
        .bind(&missing)
        .fetch_all(&mut *self.tx)
        .await?;
        self.fetched += rows.len();
        self.fetched_bytes += rows.iter().map(|(_, bytes)| bytes.len()).sum::<usize>();
        let fetched: Arc<HashMap<String, Vec<u8>>> = Arc::new(rows.into_iter().collect());
        if let Some(session) = self.cache.clone() {
            let stored = Arc::clone(&fetched);
            if let Err(error) =
                tokio::task::spawn_blocking(move || session.insert_many(&stored)).await
            {
                tracing::warn!(error = %error, "blob cache: the insert task failed");
            }
        }
        blobs.extend(Arc::unwrap_or_clone(fetched));
        Ok(blobs)
    }

    /// How many blobs came from the cache and how many from Postgres so far.
    #[must_use]
    pub fn counts(&self) -> (usize, usize) {
        (self.cached, self.fetched)
    }

    /// Release the revision and mark the workspace as used, so the reaper leaves it alone.
    ///
    /// # Errors
    ///
    /// `AppError::Database` when the commit or the touch fails.
    pub async fn finish(self) -> Result<(), AppError> {
        self.tx.commit().await?;
        tracing::info!(
            workspace_id = %self.workspace_id,
            revision = self.revision,
            cached_blobs = self.cached,
            fetched_blobs = self.fetched,
            fetched_bytes = self.fetched_bytes,
            elapsed_ms = self.started.elapsed().as_millis(),
            "workspace transfer: revision read"
        );
        workspace_store::touch_workspace(&self.pool, &self.tenant, &self.workspace_id).await
    }
}
