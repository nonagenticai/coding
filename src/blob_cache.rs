//! A size-bounded disk cache for workspace blob contents, keyed by tenant and sha256.
//!
//! The worker reads a workspace's blobs from Postgres, which can be in another site. Blobs are
//! content-addressed and never change, so a copy on the worker's disk stays valid for ever and a
//! job after a small edit needs only the changed ones.
//!
//! * **Integrity.** An entry is decompressed and hashed on every read. An entry that does not
//!   match its own name is removed and reported as a miss, so the caller reads Postgres again.
//! * **Tenant separation.** Entries live under a directory per tenant, and a [`CacheSession`] can
//!   only reach the directory of the tenant it was opened for. The caller additionally asks only
//!   for hashes its own workspace revision lists.
//! * **Bound.** Usage is counted in whole disk blocks and kept under the limit by removing the
//!   least recently used entries. A session never removes entries it used itself: a tree larger
//!   than the limit then keeps a stable part cached, instead of replacing everything on every
//!   pass and never hitting.
//! * **Age.** [`BlobCache::expire`] removes entries nobody used for a given time. Only a workspace
//!   that lists a blob can use it, so deleted source leaves the disk after that time even when
//!   the cache never fills. The file's modification time carries the last use over a restart.
//!
//! The cache is an optimisation only: every I/O failure is a miss or a skipped insert.

use std::collections::{BTreeMap, HashMap};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;

use crate::workspace::sha256_hex;

/// Files occupy whole blocks, and a source tree is mostly files smaller than one block.
const BLOCK_BYTES: u64 = 4096;
/// How far a file's modification time may lag behind its last use. It saves a write per read.
const TOUCH_INTERVAL: Duration = Duration::from_hours(1);

/// `(tenant directory, sha256)`.
type Key = (String, String);

struct Entry {
    /// Disk usage, rounded up to whole blocks.
    bytes: u64,
    /// The tick of the last use, which is also this entry's key in [`State::order`].
    tick: u64,
    used_at: SystemTime,
}

#[derive(Default)]
struct State {
    entries: HashMap<Key, Entry>,
    /// Entries by last use, oldest first.
    order: BTreeMap<u64, Key>,
    used: u64,
    tick: u64,
}

impl State {
    fn touch(&mut self, key: &Key) {
        if let Some(entry) = self.entries.get_mut(key) {
            self.tick += 1;
            self.order.remove(&entry.tick);
            entry.tick = self.tick;
            entry.used_at = SystemTime::now();
            self.order.insert(self.tick, key.clone());
        }
    }

    fn add(&mut self, key: Key, bytes: u64, used_at: SystemTime) {
        self.remove(&key);
        self.tick += 1;
        self.used = self.used.saturating_add(bytes);
        self.order.insert(self.tick, key.clone());
        self.entries.insert(
            key,
            Entry {
                bytes,
                tick: self.tick,
                used_at,
            },
        );
    }

    fn remove(&mut self, key: &Key) {
        if let Some(entry) = self.entries.remove(key) {
            self.order.remove(&entry.tick);
            self.used = self.used.saturating_sub(entry.bytes);
        }
    }
}

/// The cache of one worker process. All methods that touch the disk block.
pub struct BlobCache {
    root: PathBuf,
    limit: u64,
    state: Mutex<State>,
    temp_seq: AtomicU64,
}

impl BlobCache {
    /// Open the cache at `root`, which this cache owns: entries left by an earlier process are
    /// indexed (oldest first) and anything else in the directory is removed.
    ///
    /// # Errors
    ///
    /// The I/O error when `root` cannot be created or listed.
    pub fn open(root: &Path, limit: u64) -> std::io::Result<Self> {
        std::fs::create_dir_all(root)?;
        let mut found: Vec<(SystemTime, Key, u64)> = Vec::new();
        for tenant in std::fs::read_dir(root)? {
            let tenant = tenant?;
            let Ok(shards) = std::fs::read_dir(tenant.path()) else {
                // Not a tenant directory: a temporary file an earlier process left behind.
                let _ = std::fs::remove_file(tenant.path());
                continue;
            };
            let tenant_dir = tenant.file_name().to_string_lossy().into_owned();
            for shard in shards.flatten() {
                let Ok(files) = std::fs::read_dir(shard.path()) else {
                    continue;
                };
                for file in files.flatten() {
                    let sha = file.file_name().to_string_lossy().into_owned();
                    match file.metadata() {
                        Ok(meta) if meta.is_file() && is_sha256(&sha) => found.push((
                            meta.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                            (tenant_dir.clone(), sha),
                            disk_usage(meta.len()),
                        )),
                        _ => {
                            let _ = std::fs::remove_file(file.path());
                        }
                    }
                }
            }
        }
        found.sort_by_key(|(modified, _, _)| *modified);
        let mut state = State::default();
        for (modified, key, bytes) in found {
            state.add(key, bytes, modified);
        }
        let cache = Self {
            root: root.to_path_buf(),
            limit,
            state: Mutex::new(state),
            temp_seq: AtomicU64::new(0),
        };
        {
            let mut state = cache.state();
            let newest = state.tick;
            cache.make_room(&mut state, 0, newest);
        }
        Ok(cache)
    }

    /// Bytes of disk the cached entries occupy.
    #[must_use]
    pub fn used_bytes(&self) -> u64 {
        self.state().used
    }

    /// Number of cached entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.state().entries.len()
    }

    /// Whether nothing is cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn path(&self, key: &Key) -> PathBuf {
        self.root.join(&key.0).join(&key.1[..2]).join(&key.1)
    }

    /// Remove the least recently used entries until `need` more bytes fit. Only entries last used
    /// at or before `since` may go. Returns whether the bytes fit.
    fn make_room(&self, state: &mut State, need: u64, since: u64) -> bool {
        while state.used.saturating_add(need) > self.limit {
            let Some((&tick, key)) = state.order.first_key_value() else {
                return false;
            };
            if tick > since {
                return false;
            }
            let key = key.clone();
            let _ = std::fs::remove_file(self.path(&key));
            state.remove(&key);
        }
        true
    }

    /// Remove every entry that was not used for `max_age`. Returns how many. Blocks on disk I/O.
    pub fn expire(&self, max_age: Duration) -> usize {
        let Some(oldest) = SystemTime::now().checked_sub(max_age) else {
            return 0;
        };
        let mut state = self.state();
        let expired: Vec<Key> = state
            .entries
            .iter()
            .filter(|(_, entry)| entry.used_at < oldest)
            .map(|(key, _)| key.clone())
            .collect();
        for key in &expired {
            let _ = std::fs::remove_file(self.path(key));
            state.remove(key);
        }
        expired.len()
    }

    fn forget(&self, key: &Key) {
        let mut state = self.state();
        let _ = std::fs::remove_file(self.path(key));
        state.remove(key);
    }

    fn read(&self, key: &Key) -> Option<Vec<u8>> {
        if !self.state().entries.contains_key(key) {
            return None;
        }
        let data = std::fs::File::open(self.path(key))
            .ok()
            .and_then(|file| {
                keep_young(&file);
                decode(file).ok()
            })
            .filter(|data| sha256_hex(data) == key.1);
        if data.is_some() {
            self.state().touch(key);
        } else {
            tracing::warn!(sha256 = %key.1, "blob cache: dropped an unreadable entry");
            self.forget(key);
        }
        data
    }

    fn write(&self, key: Key, data: &[u8], since: u64) -> std::io::Result<()> {
        if self.state().entries.contains_key(&key) {
            return Ok(());
        }
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(data)?;
        let packed = encoder.finish()?;
        let need = disk_usage(u64::try_from(packed.len()).unwrap_or(u64::MAX));
        // Make room before the temporary file exists, so the disk never holds more than the limit
        // plus one entry.
        if !self.make_room(&mut self.state(), need, since) {
            return Ok(());
        }
        let temp = self.root.join(format!(
            "tmp-{}",
            self.temp_seq.fetch_add(1, Ordering::Relaxed)
        ));
        let path = self.path(&key);
        let written = std::fs::write(&temp, &packed).and_then(|()| {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let mut state = self.state();
            // Another session may have used the room in the meantime.
            if self.make_room(&mut state, need, since) {
                std::fs::rename(&temp, &path)?;
                state.add(key, need, SystemTime::now());
            } else {
                std::fs::remove_file(&temp)?;
            }
            Ok(())
        });
        if written.is_err() {
            let _ = std::fs::remove_file(&temp);
        }
        written
    }
}

/// One job's view of the cache: bound to one tenant, and protecting what it used from its own
/// inserts.
#[derive(Clone)]
pub struct CacheSession {
    cache: Arc<BlobCache>,
    tenant_dir: String,
    since: u64,
}

impl CacheSession {
    /// Start a session for `tenant`.
    #[must_use]
    pub fn new(cache: &Arc<BlobCache>, tenant: &str) -> Self {
        Self {
            cache: Arc::clone(cache),
            // Hashed, so a tenant name can never be a path of its own.
            tenant_dir: sha256_hex(tenant.as_bytes()),
            since: cache.state().tick,
        }
    }

    fn key(&self, sha256: &str) -> Option<Key> {
        is_sha256(sha256).then(|| (self.tenant_dir.clone(), sha256.to_owned()))
    }

    /// The cached content of every hash that is present and intact. Blocks on disk I/O.
    #[must_use]
    pub fn get_many(&self, shas: &[String]) -> HashMap<String, Vec<u8>> {
        shas.iter()
            .filter_map(|sha| Some((sha.clone(), self.cache.read(&self.key(sha)?)?)))
            .collect()
    }

    /// Store blobs read from Postgres, as far as they fit. Blocks on disk I/O.
    pub fn insert_many(&self, blobs: &HashMap<String, Vec<u8>>) {
        for (sha, data) in blobs {
            let Some(key) = self.key(sha) else { continue };
            if let Err(error) = self.cache.write(key, data, self.since) {
                tracing::warn!(error = %error, "blob cache: could not store an entry");
                return;
            }
        }
    }
}

fn is_sha256(name: &str) -> bool {
    name.len() == 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn disk_usage(bytes: u64) -> u64 {
    bytes.div_ceil(BLOCK_BYTES).saturating_mul(BLOCK_BYTES)
}

/// Record a use in the file's modification time, unless it is recent enough already.
fn keep_young(file: &std::fs::File) {
    let now = SystemTime::now();
    let recent = file
        .metadata()
        .and_then(|meta| meta.modified())
        .is_ok_and(|modified| modified + TOUCH_INTERVAL > now);
    if !recent && let Err(error) = file.set_modified(now) {
        tracing::debug!(error = %error, "blob cache: could not record a use");
    }
}

/// Decompress one entry, never past the largest file a workspace can hold.
fn decode(file: std::fs::File) -> std::io::Result<Vec<u8>> {
    let mut data = Vec::new();
    ZlibDecoder::new(file)
        .take(crate::limits::MAX_FILE_BYTES + 1)
        .read_to_end(&mut data)?;
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempRoot(PathBuf);

    impl TempRoot {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "coding-blob-cache-test-{}-{name}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&root);
            Self(root)
        }

        fn open(&self, limit: u64) -> Arc<BlobCache> {
            Arc::new(BlobCache::open(&self.0, limit).expect("open cache"))
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// One small blob occupies exactly one block.
    fn blob(text: &str) -> (String, HashMap<String, Vec<u8>>) {
        let sha = sha256_hex(text.as_bytes());
        (sha.clone(), HashMap::from([(sha, text.into())]))
    }

    fn has(session: &CacheSession, sha: &str) -> bool {
        !session.get_many(&[sha.to_owned()]).is_empty()
    }

    #[test]
    fn a_stored_blob_is_a_hit_and_an_unknown_one_a_miss() {
        let root = TempRoot::new("hit");
        let session = CacheSession::new(&root.open(1 << 20), "t");
        let (sha, blobs) = blob("alpha");
        assert!(!has(&session, &sha));
        session.insert_many(&blobs);
        let unknown = sha256_hex(b"unknown");
        assert_eq!(session.get_many(&[sha, unknown]), blobs);
    }

    #[test]
    fn a_corrupt_entry_is_a_miss_and_can_be_stored_again() {
        let root = TempRoot::new("corrupt");
        let cache = root.open(1 << 20);
        let session = CacheSession::new(&cache, "t");
        let (sha, blobs) = blob("alpha");
        let path = cache.path(&session.key(&sha).expect("key"));

        // Not decodable.
        session.insert_many(&blobs);
        std::fs::write(&path, b"garbage").expect("corrupt");
        assert!(!has(&session, &sha));
        assert!(!path.exists());
        assert_eq!(cache.used_bytes(), 0);

        // Decodable, but the content of another hash.
        session.insert_many(&blobs);
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(b"other").expect("encode");
        std::fs::write(&path, encoder.finish().expect("encode")).expect("corrupt");
        assert!(!has(&session, &sha));

        session.insert_many(&blobs);
        assert!(has(&session, &sha));
    }

    #[test]
    fn the_least_recently_used_entry_is_evicted_at_the_limit() {
        let root = TempRoot::new("evict");
        let cache = root.open(2 * BLOCK_BYTES);
        let (a, a_blob) = blob("a");
        let (b, b_blob) = blob("b");
        let (c, c_blob) = blob("c");
        CacheSession::new(&cache, "t").insert_many(&a_blob);
        CacheSession::new(&cache, "t").insert_many(&b_blob);
        assert!(has(&CacheSession::new(&cache, "t"), &a));

        let session = CacheSession::new(&cache, "t");
        session.insert_many(&c_blob);
        assert_eq!(cache.used_bytes(), 2 * BLOCK_BYTES);
        assert!(has(&session, &a));
        assert!(!has(&session, &b));
        assert!(has(&session, &c));
    }

    #[test]
    fn a_session_never_evicts_what_it_used_itself() {
        let root = TempRoot::new("thrash");
        let cache = root.open(2 * BLOCK_BYTES);
        let session = CacheSession::new(&cache, "t");
        for text in ["a", "b", "c", "d"] {
            session.insert_many(&blob(text).1);
        }
        // A tree over the limit keeps its first part, so the next pass still hits.
        assert_eq!(cache.len(), 2);
        assert!(has(&session, &sha256_hex(b"a")));
        assert!(has(&session, &sha256_hex(b"b")));
    }

    #[test]
    fn a_tenant_cannot_read_the_entry_of_another_tenant() {
        let root = TempRoot::new("tenant");
        let cache = root.open(1 << 20);
        let (sha, blobs) = blob("secret");
        CacheSession::new(&cache, "one").insert_many(&blobs);
        assert!(has(&CacheSession::new(&cache, "one"), &sha));
        assert!(!has(&CacheSession::new(&cache, "two"), &sha));
        assert!(!has(&CacheSession::new(&cache, "../one"), &sha));
    }

    #[test]
    fn a_name_that_is_not_a_sha256_is_never_a_path() {
        let root = TempRoot::new("names");
        let session = CacheSession::new(&root.open(1 << 20), "t");
        let bad = "../../etc/passwd".to_owned();
        session.insert_many(&HashMap::from([(bad.clone(), b"x".to_vec())]));
        assert!(session.get_many(&[bad]).is_empty());
        assert!(session.cache.is_empty());
    }

    #[test]
    fn an_entry_nobody_uses_expires_and_a_use_survives_a_restart() {
        let root = TempRoot::new("expire");
        let cache = root.open(1 << 20);
        let session = CacheSession::new(&cache, "t");
        let (used, used_blob) = blob("used");
        let (deleted, deleted_blob) = blob("deleted");
        session.insert_many(&used_blob);
        session.insert_many(&deleted_blob);
        let day = Duration::from_hours(24);
        assert_eq!(cache.expire(day), 0);

        let paths = [&used, &deleted].map(|sha| cache.path(&session.key(sha).expect("key")));
        for path in &paths {
            let file = std::fs::File::open(path).expect("open entry");
            file.set_modified(SystemTime::now() - 2 * day).expect("age");
        }
        // A restarted worker knows the age from the file, and a use makes the entry young again.
        assert!(has(&CacheSession::new(&root.open(1 << 20), "t"), &used));
        let cache = root.open(1 << 20);
        assert_eq!(cache.expire(day), 1);
        assert_eq!(cache.used_bytes(), BLOCK_BYTES);
        assert!(paths[0].exists());
        assert!(!paths[1].exists());
    }

    #[test]
    fn reopening_keeps_entries_and_applies_a_smaller_limit() {
        let root = TempRoot::new("reopen");
        let session = CacheSession::new(&root.open(1 << 20), "t");
        for text in ["a", "b", "c"] {
            session.insert_many(&blob(text).1);
        }
        std::fs::write(root.0.join("tmp-9"), b"left behind").expect("write");
        let cache = root.open(2 * BLOCK_BYTES);
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.used_bytes(), 2 * BLOCK_BYTES);
        assert!(!root.0.join("tmp-9").exists());
    }
}
