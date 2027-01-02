//! The runner's half of the dependency cache: restore and save a workspace's built dependencies.
//!
//! The archive holds cargo's registry index and `.crate` files, and the target-directory units of
//! crates that come from a registry. With those in place cargo finds the dependencies *fresh*: no
//! index update, no download, no compiler and no sccache call for them.
//!
//! **A cache never decides a verdict.** What keeps that true:
//!
//! * Only registry crates are stored, by an allowlist read from `Cargo.lock`. Their sources are
//!   immutable. A workspace crate is judged by file times, which an unpacked source tree does not
//!   carry, so an old unit of one could look fresh and hide an error: none is ever stored.
//! * cargo still compares every unit's fingerprint (compiler, features, flags, profile). The
//!   archive also names the environment it was built in ([`identity`]), and any other one is
//!   ignored.
//! * An archive is unpacked beside the target directory and moved in only when it is complete,
//!   including the gzip checksum. Every failure before that is a run without a cache.
//! * A step that fails with a message a damaged cache could cause ([`looks_damaged`]) runs again
//!   without the restored files, and only that second run counts.
//!
//! The URLs come from the worker ([`crate::dependency_cache`]); this process holds no credential.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Bytes;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt as _;
use tokio::time::Instant as TokioInstant;

use crate::runner::child_env;
use crate::runner::exec::Cancellation;
use crate::runner::spec::DependencyCacheOffer;
use crate::source_archive::sha256_hex;

/// Raised when the archive's shape changes; an archive of another format is ignored.
const FORMAT: u32 = 1;
/// The first entry of every archive.
const MANIFEST: &str = "manifest.json";
/// The manifest is ours and small.
const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
/// The most uncompressed bytes stored or restored. The Pod's scratch volume is 8 GiB and must
/// still hold the workspace's own build.
const MAX_UNPACKED_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// The most archive entries stored or restored.
const MAX_ENTRIES: u64 = 400_000;
/// A changed dependency leaves its old unit in the archive. After this many saves on top of each
/// other the next job starts empty, which drops them.
const MAX_GENERATIONS: u32 = 12;
/// The shortest a restore may take: connect, headers, a small archive, unpack and install.
const RESTORE_FLOOR: Duration = Duration::from_secs(90);
/// The longest a restore may take regardless of archive size.
const RESTORE_CEILING: Duration = Duration::from_mins(15);
/// The shortest a save may take: pack a small archive and upload it.
const SAVE_FLOOR: Duration = Duration::from_secs(180);
/// The longest a save may take after the checks are done, regardless of archive size.
const SAVE_CEILING: Duration = Duration::from_mins(15);
/// The part of the job's deadline a save never touches, so the result line is always written.
const SAVE_RESERVE: Duration = Duration::from_secs(45);
/// The conservative save transfer rate. Measured save throughput on a large archive was about
/// 7.7 MB/s, so 4 MiB/s leaves room for a slower link and for the fixed work around the upload
/// (pack).
const SAVE_TRANSFER_RATE_BYTES_PER_SEC: u64 = 4 * 1024 * 1024;
/// The conservative restore transfer rate. The download, unpack and install share one allowance,
/// and a measured warm restore of a 616 MiB archive still hit the time limit at 4 MiB/s, so the
/// restore direction is assumed at least 1 MiB/s.
const RESTORE_TRANSFER_RATE_BYTES_PER_SEC: u64 = 1024 * 1024;
/// One read of the archive while it is uploaded.
const UPLOAD_CHUNK: usize = 256 * 1024;
/// The registry directories worth keeping. `registry/src` is left out: cargo unpacks it again.
const REGISTRY_DIRS: [&str; 2] = ["registry/index", "registry/cache"];

/// What an archive says about itself.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Manifest {
    pub format: u32,
    /// See [`identity`].
    pub identity: String,
    /// How many saves were made on top of one another.
    pub generation: u32,
}

impl Manifest {
    /// A manifest of the current format.
    #[must_use]
    pub fn new(identity: &str, generation: u32) -> Self {
        Self {
            format: FORMAT,
            identity: identity.to_owned(),
            generation,
        }
    }
}

/// The two directories an archive is made from and restored to.
#[derive(Debug, Clone)]
pub struct Layout {
    pub target_dir: PathBuf,
    pub cargo_home: PathBuf,
}

/// The size limits of one archive.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub archive_bytes: u64,
    pub unpacked_bytes: u64,
    pub entries: u64,
}

impl Limits {
    /// The built-in limits with the worker's own archive limit.
    #[must_use]
    pub fn new(archive_bytes: u64) -> Self {
        Self {
            archive_bytes,
            unpacked_bytes: MAX_UNPACKED_BYTES,
            entries: MAX_ENTRIES,
        }
    }
}

/// Every built unit of a target directory, with the size of its finished fingerprint. A unit
/// that was built, or finished building, since an earlier call has another entry.
pub type Units = BTreeMap<PathBuf, u64>;

/// The package names whose units may be stored: every version of the name in `Cargo.lock` comes
/// from a registry. A name that is also a path or git package is left out, because the target
/// directory names only the package.
#[must_use]
pub fn registry_packages(lock: &str) -> BTreeSet<String> {
    let Ok(lock) = lock.parse::<toml::Table>() else {
        return BTreeSet::new();
    };
    let mut registry = BTreeSet::new();
    let mut other = BTreeSet::new();
    let packages = lock.get("package").and_then(toml::Value::as_array);
    for package in packages.into_iter().flatten() {
        let Some(name) = package.get("name").and_then(toml::Value::as_str) else {
            continue;
        };
        let source = package.get("source").and_then(toml::Value::as_str);
        if source
            .is_some_and(|source| source.starts_with("registry+") || source.starts_with("sparse+"))
        {
            registry.insert(name.to_owned());
        } else {
            other.insert(name.to_owned());
        }
    }
    registry.difference(&other).cloned().collect()
}

/// The package directories to store: `<profile>/build/<package>` and, for a cross build,
/// `<triple>/<profile>/build/<package>`, relative to the target directory.
///
/// This is cargo's per-package build layout. An older cargo names its directories
/// `<package>-<hash>`; none of those is in `keep`, so there is simply nothing to store.
fn package_dirs(target_dir: &Path, keep: &BTreeSet<String>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for first in subdirs(target_dir) {
        let mut profiles = vec![PathBuf::from(&first)];
        profiles.extend(
            subdirs(&target_dir.join(&first))
                .into_iter()
                .map(|second| Path::new(&first).join(second)),
        );
        for profile in profiles {
            let build = profile.join("build");
            for package in subdirs(&target_dir.join(&build)) {
                if keep.contains(&package) {
                    out.push(build.join(package));
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// The names of the real directories in `dir`; an unreadable directory has none.
fn subdirs(dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect()
}

/// The built units of the storable packages.
#[must_use]
pub fn units(target_dir: &Path, keep: &BTreeSet<String>) -> Units {
    let mut out = Units::new();
    for package in package_dirs(target_dir, keep) {
        for hash in subdirs(&target_dir.join(&package)) {
            let unit = package.join(hash);
            // cargo writes `invoked.timestamp` when a unit starts and fills the other files when
            // it is done, so their size tells a finished unit from one that was interrupted.
            let done = std::fs::read_dir(target_dir.join(&unit).join("fingerprint"))
                .into_iter()
                .flatten()
                .filter_map(Result::ok)
                .filter(|entry| entry.file_name() != "invoked.timestamp")
                .filter_map(|entry| entry.metadata().ok())
                .map(|meta| meta.len())
                .sum();
            out.insert(unit, done);
        }
    }
    out
}

/// One path to store.
struct Item {
    from: PathBuf,
    name: PathBuf,
    directory: bool,
}

/// List `root` depth-first below the archive name `name`, adding up the file sizes.
fn collect(root: &Path, name: &Path, items: &mut Vec<Item>, bytes: &mut u64) -> io::Result<()> {
    let meta = std::fs::symlink_metadata(root)?;
    let directory = meta.is_dir();
    items.push(Item {
        from: root.to_owned(),
        name: name.to_owned(),
        directory,
    });
    if !directory {
        *bytes = bytes.saturating_add(meta.len());
        return Ok(());
    }
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        collect(&entry.path(), &name.join(entry.file_name()), items, bytes)?;
    }
    Ok(())
}

/// Write the archive and return its size.
///
/// **This consumes the target directory**: a file is deleted once it is in the archive, so the
/// archive never needs scratch space on top of the build. Call it only when the build is over.
///
/// # Errors
///
/// `io::Error` when a limit is exceeded, `stop` is set, or a file cannot be read or written.
/// The incomplete archive is removed.
pub fn pack(
    layout: &Layout,
    keep: &BTreeSet<String>,
    manifest: &Manifest,
    archive: &Path,
    limits: Limits,
    stop: &Arc<AtomicBool>,
) -> io::Result<u64> {
    let packed = pack_into(layout, keep, manifest, archive, limits, stop);
    if packed.is_err() {
        let _ = std::fs::remove_file(archive);
    }
    packed
}

fn pack_into(
    layout: &Layout,
    keep: &BTreeSet<String>,
    manifest: &Manifest,
    archive: &Path,
    limits: Limits,
    stop: &Arc<AtomicBool>,
) -> io::Result<u64> {
    let mut items = Vec::new();
    let mut bytes = 0;
    for dir in REGISTRY_DIRS {
        let from = layout.cargo_home.join(dir);
        if from.is_dir() {
            collect(&from, &Path::new("cargo").join(dir), &mut items, &mut bytes)?;
        }
    }
    for package in package_dirs(&layout.target_dir, keep) {
        let name = Path::new("target").join(&package);
        collect(
            &layout.target_dir.join(&package),
            &name,
            &mut items,
            &mut bytes,
        )?;
    }
    // Judged before anything is written: a workspace over the limit must not pay for an attempt.
    if bytes > limits.unpacked_bytes {
        return Err(over("dependencies", bytes, limits.unpacked_bytes));
    }
    let count = u64::try_from(items.len()).unwrap_or(u64::MAX);
    if count >= limits.entries {
        return Err(over("entries", count, limits.entries));
    }

    let bounded = Bounded {
        inner: File::create(archive)?,
        left: limits.archive_bytes,
        limit: limits.archive_bytes,
        stop: Arc::clone(stop),
    };
    let mut tar = tar::Builder::new(GzEncoder::new(bounded, Compression::fast()));
    tar.follow_symlinks(false);
    let text = serde_json::to_vec(manifest)?;
    let mut header = tar::Header::new_gnu();
    header.set_size(u64::try_from(text.len()).unwrap_or(u64::MAX));
    header.set_mode(0o644);
    header.set_cksum();
    tar.append_data(&mut header, MANIFEST, text.as_slice())?;
    for item in &items {
        if item.directory {
            tar.append_dir(&item.name, &item.from)?;
        } else {
            tar.append_path_with_name(&item.from, &item.name)?;
            std::fs::remove_file(&item.from)?;
        }
    }
    let mut bounded = tar.into_inner()?.finish()?;
    bounded.flush()?;
    Ok(limits.archive_bytes - bounded.left)
}

fn over(what: &str, got: u64, limit: u64) -> io::Error {
    io::Error::other(format!("{what} over the limit ({got} > {limit})"))
}

fn stopped() -> io::Error {
    io::Error::other("stopped")
}

/// A writer or reader that ends at a byte limit and when `stop` is set. A blocking thread cannot
/// be cancelled, so the flag is how the job's deadline reaches it.
struct Bounded<T> {
    inner: T,
    left: u64,
    limit: u64,
    stop: Arc<AtomicBool>,
}

impl<T> Bounded<T> {
    fn take(&mut self, count: usize) -> io::Result<()> {
        if self.stop.load(Ordering::Relaxed) {
            return Err(stopped());
        }
        let count = u64::try_from(count).unwrap_or(u64::MAX);
        self.left = self
            .left
            .checked_sub(count)
            .ok_or_else(|| over("archive", self.limit.saturating_add(1), self.limit))?;
        Ok(())
    }
}

impl<T: Write> Write for Bounded<T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let count = self.inner.write(buf)?;
        self.take(count)?;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl<T: Read> Read for Bounded<T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(buf)?;
        self.take(count)?;
        Ok(count)
    }
}

/// Unpack an archive into the empty directory `staging`.
///
/// # Errors
///
/// `io::Error` when the archive is damaged, was made in another environment or format, is too
/// large, names a path outside `target/` and `cargo/`, or `stop` is set. `staging` may then hold
/// a part of it and must be removed.
pub fn unpack(
    archive: &Path,
    staging: &Path,
    identity: &str,
    limits: Limits,
    stop: &Arc<AtomicBool>,
) -> io::Result<Manifest> {
    let bounded = Bounded {
        inner: GzDecoder::new(File::open(archive)?),
        // tar adds a header and padding to every entry.
        left: limits
            .unpacked_bytes
            .saturating_add(limits.entries.saturating_mul(1024)),
        limit: limits.unpacked_bytes,
        stop: Arc::clone(stop),
    };
    std::fs::create_dir_all(staging)?;
    let mut tar = tar::Archive::new(bounded);
    let mut manifest: Option<Manifest> = None;
    let mut entries = 0u64;
    for entry in tar.entries()? {
        let mut entry = entry?;
        entries += 1;
        if entries > limits.entries {
            return Err(over("entries", entries, limits.entries));
        }
        let path = entry.path()?.into_owned();
        if manifest.is_none() {
            if path != Path::new(MANIFEST) || entry.size() > MAX_MANIFEST_BYTES {
                return Err(io::Error::other(
                    "the archive does not start with a manifest",
                ));
            }
            let mut text = Vec::new();
            entry.read_to_end(&mut text)?;
            let read: Manifest = serde_json::from_slice(&text)?;
            if read.format != FORMAT || read.identity != identity {
                return Err(io::Error::other(
                    "the archive was made in another build environment",
                ));
            }
            manifest = Some(read);
            continue;
        }
        let root = path.components().next();
        let known = [
            Component::Normal("target".as_ref()),
            Component::Normal("cargo".as_ref()),
        ];
        let kind = entry.header().entry_type();
        // `unpack_in` refuses a path that leaves `staging`, also through a symlink.
        if !root.is_some_and(|root| known.contains(&root))
            || !(kind.is_file() || kind.is_dir() || kind.is_symlink())
            || !entry.unpack_in(staging)?
        {
            return Err(io::Error::other("the archive names an unexpected path"));
        }
    }
    // The tar end marker comes before the gzip trailer; reading on verifies its checksum.
    io::copy(&mut tar.into_inner(), &mut io::sink())?;
    manifest.ok_or_else(|| io::Error::other("the archive is empty"))
}

/// Move an unpacked archive into place and return the paths it put there. `staging` must be on
/// the same filesystem.
///
/// A registry directory that already exists is left alone: it is not ours to replace, nor to
/// remove later.
///
/// # Errors
///
/// `io::Error` when the target directory already exists or a move fails; nothing restored is
/// then left behind.
pub fn install(staging: &Path, layout: &Layout) -> io::Result<Vec<PathBuf>> {
    let mut moves = vec![(staging.join("target"), layout.target_dir.clone())];
    for dir in REGISTRY_DIRS {
        let to = layout.cargo_home.join(dir);
        if !to.exists() {
            moves.push((staging.join("cargo").join(dir), to));
        }
    }
    if layout.target_dir.exists() {
        return Err(io::Error::other("the target directory already exists"));
    }
    let mut placed = Vec::new();
    for (from, to) in moves {
        if !from.is_dir() {
            continue;
        }
        let parent = to.parent().map_or(Ok(()), std::fs::create_dir_all);
        if let Err(error) = parent.and_then(|()| std::fs::rename(&from, &to)) {
            remove(&placed);
            return Err(error);
        }
        placed.push(to);
    }
    Ok(placed)
}

/// Remove the directories a restore put in place.
fn remove(placed: &[PathBuf]) {
    for path in placed {
        let _ = std::fs::remove_dir_all(path);
    }
}

/// Whether a failed step's output looks like broken dependency files rather than broken code.
///
/// Deliberately generous: a wrong `true` costs one repeated step, a wrong `false` would report a
/// damaged cache as an error in the code. A killed compiler is excluded, because memory is not
/// something a second run repairs.
#[must_use]
pub fn looks_damaged(output: &str) -> bool {
    const MARKERS: [&str; 12] = [
        "error[E0460]",
        "error[E0461]",
        "error[E0462]",
        "error[E0463]",
        "error[E0464]",
        "error[E0514]",
        "error[E0786]",
        "extern location for",
        "internal compiler error",
        "failed to run custom build command",
        "could not execute process",
        "linking with `",
    ];
    const FILE_MARKERS: [&str; 3] = [
        "couldn't read `",
        "No such file or directory",
        "failed to unpack",
    ];
    if output.contains("signal 9") || output.contains("SIGKILL") {
        return false;
    }
    MARKERS
        .iter()
        .chain(&FILE_MARKERS)
        .any(|marker| output.contains(marker))
}

/// Everything outside the workspace that decides what a built dependency looks like: compiler,
/// cargo, the image's system packages, and the absolute paths that build scripts write down.
async fn identity(plan_dir: &Path, layout: &Layout) -> Option<String> {
    let mut hash = Sha256::new();
    for (program, flag) in [("rustc", "-vV"), ("cargo", "-vV")] {
        let mut command = child_env::tokio_command(program, child_env::Profile::RunnerInternal);
        command
            .arg(flag)
            .current_dir(plan_dir)
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true);
        let output = command.output();
        let output = tokio::time::timeout(Duration::from_secs(20), output)
            .await
            .ok()?
            .ok()?;
        if !output.status.success() {
            return None;
        }
        hash.update(&output.stdout);
    }
    for file in ["/etc/os-release", "/var/lib/dpkg/status"] {
        let text = std::fs::read(file).unwrap_or_default();
        hash.update(sha256_hex(&text).as_bytes());
    }
    for path in [&layout.target_dir, &layout.cargo_home] {
        hash.update(path.as_os_str().as_encoded_bytes());
        hash.update([0]);
    }
    Some(sha256_hex(&hash.finalize()))
}

/// What a restore put in place.
struct Restored {
    placed: Vec<PathBuf>,
    units: Units,
    generation: u32,
}

/// How long each restore phase took, in milliseconds. A phase that was not reached stays 0.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct PhaseTimings {
    /// The GET response body downloaded to the archive file.
    download_ms: u128,
    /// The unpack of the archive and install of the restored files.
    unpack_ms: u128,
}

/// The outcome of one restore and the phase timings it reached.
struct RestoreReport {
    outcome: Result<(Restored, u64), Halt>,
    timings: PhaseTimings,
}

/// The Pod log line of a successful restore: non-secret numbers only.
fn restored_line(
    units: usize,
    bytes: u64,
    generation: u32,
    millis: u128,
    timings: PhaseTimings,
) -> String {
    format!(
        "== dependency cache: restored units={units} bytes={bytes} generation={generation} \
         ms={millis} download_ms={} unpack_ms={}",
        timings.download_ms, timings.unpack_ms
    )
}

/// The Pod log line of a restore that put nothing in place: non-secret numbers only.
fn not_restored_line(reason: &str, millis: u128, timings: PhaseTimings) -> String {
    format!(
        "== dependency cache: not restored ({reason}) ms={millis} download_ms={} unpack_ms={}",
        timings.download_ms, timings.unpack_ms
    )
}

/// The time an archive of `bytes` needs at `rate`, with a floor for the fixed work around it,
/// capped at `ceiling`.
fn transfer_allowance(bytes: u64, rate: u64, floor: Duration, ceiling: Duration) -> Duration {
    let seconds = bytes / rate;
    floor
        .saturating_add(Duration::from_secs(seconds))
        .min(ceiling)
}

/// How long a restore of an archive of `archive_bytes` may take: the floor plus transfer time at
/// the conservative restore rate, no more than the ceiling.
fn restore_allowance(archive_bytes: u64) -> Duration {
    transfer_allowance(
        archive_bytes,
        RESTORE_TRANSFER_RATE_BYTES_PER_SEC,
        RESTORE_FLOOR,
        RESTORE_CEILING,
    )
}

/// How long a save of an archive of `archive_bytes` may take: the floor plus transfer time at
/// the conservative save rate, no more than the ceiling.
fn save_allowance(archive_bytes: u64) -> Duration {
    transfer_allowance(
        archive_bytes,
        SAVE_TRANSFER_RATE_BYTES_PER_SEC,
        SAVE_FLOOR,
        SAVE_CEILING,
    )
}

/// The archive size to size a restore allowance from: the declared Content-Length when the
/// server sent one, otherwise the largest archive the offer allows. A declaration over the offer
/// limit is clamped to it, since the download never reads more than that.
fn restore_size(content_length: Option<u64>, max_bytes: u64) -> u64 {
    content_length.map_or(max_bytes, |length| length.min(max_bytes))
}

/// The latest instant a restore may run to: no later than the job deadline and no later than the
/// size-aware allowance from `started`.
fn restore_limit(
    started: TokioInstant,
    deadline: TokioInstant,
    archive_bytes: u64,
) -> TokioInstant {
    deadline.min(started + restore_allowance(archive_bytes))
}

/// The latest instant a save may run to: it never touches the last [`SAVE_RESERVE`] of the job.
fn save_deadline(deadline: TokioInstant, now: TokioInstant) -> TokioInstant {
    deadline.checked_sub(SAVE_RESERVE).unwrap_or(now)
}

/// The dependency cache of one job.
pub(crate) struct DependencyCache {
    offer: DependencyCacheOffer,
    layout: Layout,
    lock: PathBuf,
    identity: String,
    restored: Option<Restored>,
}

/// SIGTERM arrived during the restore; the job is over.
#[derive(Debug)]
pub(crate) struct Interrupted;

/// Why bounded work gave no answer.
enum Halt {
    Failed(String),
    Cancelled,
}

impl DependencyCache {
    /// Restore the archive the offer names. Every failure is a job without a cache.
    pub(crate) async fn open(
        offer: &DependencyCacheOffer,
        plan_dir: &Path,
        layout: Layout,
        deadline: TokioInstant,
        cancel: &mut Cancellation,
    ) -> Result<Option<Self>, Interrupted> {
        let Some(identity) = identity(plan_dir, &layout).await else {
            println!("== dependency cache: off (the toolchain did not answer)");
            return Ok(None);
        };
        let mut cache = Self {
            offer: offer.clone(),
            layout,
            lock: plan_dir.join("Cargo.lock"),
            identity,
            restored: None,
        };
        let started = TokioInstant::now();
        let RestoreReport { outcome, timings } = cache.restore(started, deadline, cancel).await;
        let _ = std::fs::remove_file(cache.archive_path());
        let _ = std::fs::remove_dir_all(cache.staging_path());
        let millis = started.elapsed().as_millis();
        match outcome {
            Ok((restored, bytes)) => {
                println!(
                    "{}",
                    restored_line(
                        restored.units.len(),
                        bytes,
                        restored.generation,
                        millis,
                        timings,
                    )
                );
                cache.restored = Some(restored);
            }
            Err(Halt::Failed(reason)) => {
                println!("{}", not_restored_line(&reason, millis, timings));
            }
            Err(Halt::Cancelled) => return Err(Interrupted),
        }
        Ok(Some(cache))
    }

    /// Whether this job builds on restored files.
    pub(crate) fn is_restored(&self) -> bool {
        self.restored.is_some()
    }

    /// Drop the restored files. The next step then builds as if there had been no cache, and the
    /// save at the end replaces the archive.
    pub(crate) fn discard(&mut self) {
        if let Some(restored) = self.restored.take() {
            remove(&restored.placed);
            // With the restored units go the ones this job built on top of them.
            let _ = std::fs::remove_dir_all(&self.layout.target_dir);
        }
    }

    fn keep(&self) -> BTreeSet<String> {
        std::fs::read_to_string(&self.lock).map_or_default(|lock| registry_packages(&lock))
    }

    fn archive_path(&self) -> PathBuf {
        self.layout.target_dir.with_extension("dependencies.tar.gz")
    }

    fn staging_path(&self) -> PathBuf {
        self.layout.target_dir.with_extension("dependencies")
    }

    async fn restore(
        &self,
        started: TokioInstant,
        deadline: TokioInstant,
        cancel: &mut Cancellation,
    ) -> RestoreReport {
        let mut timings = PhaseTimings::default();
        let outcome: Result<(Restored, u64), Halt> = async {
            let archive = self.archive_path();
            // The request and its headers wait at most the floor. Once the response is in, the
            // download, unpack and install share one allowance sized from the declared archive
            // length (or the offer's `max_bytes` when the server declares none), always bounded
            // by the job deadline.
            let header_limit = deadline.min(started + RESTORE_FLOOR);
            let response = bounded(self.get(), header_limit, cancel).await??;
            let size = restore_size(response.content_length(), self.offer.max_bytes);
            let limit = restore_limit(started, deadline, size);
            let download_started = TokioInstant::now();
            let downloaded = bounded(self.download(response, &archive), limit, cancel).await;
            timings.download_ms = download_started.elapsed().as_millis();
            let bytes = downloaded??;
            let staging = self.staging_path();
            let _ = std::fs::remove_dir_all(&staging);
            let limits = Limits::new(self.offer.max_bytes);
            let (layout, identity) = (self.layout.clone(), self.identity.clone());
            let unpack_started = TokioInstant::now();
            let unpacked = blocking(limit, cancel, move |stop| {
                let manifest = unpack(&archive, &staging, &identity, limits, stop)?;
                if manifest.generation >= MAX_GENERATIONS {
                    return Err(io::Error::other("the archive is due for a fresh start"));
                }
                let placed = install(&staging, &layout)?;
                Ok((manifest, placed))
            })
            .await;
            timings.unpack_ms = unpack_started.elapsed().as_millis();
            let (manifest, placed) = unpacked?;
            let restored = Restored {
                placed,
                units: units(&self.layout.target_dir, &self.keep()),
                generation: manifest.generation,
            };
            Ok((restored, bytes))
        }
        .await;
        RestoreReport { outcome, timings }
    }

    /// Send the GET request and check its status. The response's declared length sizes the
    /// restore allowance.
    async fn get(&self) -> Result<reqwest::Response, Halt> {
        let response = client()?
            .get(&self.offer.get_url)
            .send()
            .await
            .map_err(|error| transport(&error))?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(Halt::Failed("no archive yet".to_owned()));
        }
        if !response.status().is_success() {
            return Err(Halt::Failed(format!("HTTP {}", response.status())));
        }
        Ok(response)
    }

    /// Fetch the archive to a file, never more than the limit.
    async fn download(&self, mut response: reqwest::Response, archive: &Path) -> Result<u64, Halt> {
        let mut file = tokio::fs::File::create(archive).await.map_err(failed)?;
        let mut bytes = 0u64;
        while let Some(chunk) = response.chunk().await.map_err(|error| transport(&error))? {
            bytes = bytes.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
            if bytes > self.offer.max_bytes {
                return Err(failed(over("archive", bytes, self.offer.max_bytes)));
            }
            file.write_all(&chunk).await.map_err(failed)?;
        }
        file.flush().await.map_err(failed)?;
        Ok(bytes)
    }

    /// Store the dependencies when this job built one that the restored archive did not have.
    ///
    /// Called when every check is decided. It **consumes the target directory** and never
    /// changes the result: it ends before the deadline, and a failure is one log line.
    pub(crate) async fn save(self, deadline: TokioInstant, cancel: &mut Cancellation) {
        let keep = self.keep();
        let built = units(&self.layout.target_dir, &keep);
        let grown = match &self.restored {
            None => built.len(),
            Some(restored) => built
                .iter()
                .filter(|(unit, done)| restored.units.get(*unit) != Some(*done))
                .count(),
        };
        if grown == 0 {
            println!("== dependency cache: unchanged");
            return;
        }
        let started = TokioInstant::now();
        let latest = save_deadline(deadline, started);
        if latest <= started {
            println!("== dependency cache: not saved (no time left)");
            return;
        }
        let generation = self.restored.as_ref().map_or(0, |old| old.generation + 1);
        let manifest = Manifest::new(&self.identity, generation);
        let outcome = self.store(keep, manifest, latest, cancel).await;
        let _ = std::fs::remove_file(self.archive_path());
        let millis = started.elapsed().as_millis();
        match outcome {
            Ok(bytes) => println!(
                "== dependency cache: saved units={} new={grown} bytes={bytes} \
                 generation={generation} ms={millis}",
                built.len()
            ),
            Err(Halt::Failed(reason)) => {
                println!("== dependency cache: not saved ({reason}) ms={millis}");
            }
            Err(Halt::Cancelled) => println!("== dependency cache: not saved (cancelled)"),
        }
    }

    async fn store(
        &self,
        keep: BTreeSet<String>,
        manifest: Manifest,
        latest: TokioInstant,
        cancel: &mut Cancellation,
    ) -> Result<u64, Halt> {
        let limits = Limits::new(self.offer.max_bytes);
        let (layout, archive) = (self.layout.clone(), self.archive_path());
        // Packing reads the local scratch volume only; it is bounded by the save ceiling and the
        // job deadline reserve, and the upload after it is sized from the compressed archive.
        let pack_limit = latest.min(TokioInstant::now() + SAVE_CEILING);
        let bytes = blocking(pack_limit, cancel, {
            let archive = archive.clone();
            move |stop| pack(&layout, &keep, &manifest, &archive, limits, stop)
        })
        .await?;
        let body = FileBody {
            file: File::open(&archive).map_err(failed)?,
            left: bytes,
        };
        let request = client()?
            .put(&self.offer.put_url)
            .header(reqwest::header::CONTENT_LENGTH, bytes)
            .body(reqwest::Body::wrap(body))
            .send();
        // The upload allowance is sized from the compressed archive, bounded by the job deadline.
        let upload_limit = latest.min(TokioInstant::now() + save_allowance(bytes));
        let response = bounded(request, upload_limit, cancel)
            .await?
            .map_err(|error| transport(&error))?;
        if !response.status().is_success() {
            return Err(Halt::Failed(format!("HTTP {}", response.status())));
        }
        Ok(bytes)
    }
}

fn client() -> Result<reqwest::Client, Halt> {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .build()
        .map_err(|error| transport(&error))
}

/// A transport error by its kind only: its text would carry the signed URL.
fn transport(error: &reqwest::Error) -> Halt {
    let kind = if error.is_connect() {
        "could not connect"
    } else if error.is_timeout() {
        "timed out"
    } else {
        "transfer failed"
    };
    Halt::Failed(kind.to_owned())
}

// reason: used as a `map_err` function, which passes the error by value.
#[allow(clippy::needless_pass_by_value)]
fn failed(error: io::Error) -> Halt {
    Halt::Failed(error.to_string())
}

/// Await `work` until the limit or SIGTERM.
async fn bounded<T>(
    work: impl Future<Output = T>,
    limit: TokioInstant,
    cancel: &mut Cancellation,
) -> Result<T, Halt> {
    tokio::select! {
        done = work => Ok(done),
        () = tokio::time::sleep_until(limit) => Err(Halt::Failed("time limit".to_owned())),
        () = cancel.cancelled() => Err(Halt::Cancelled),
    }
}

/// Run file work on a blocking thread. When the limit or SIGTERM comes first the thread is told
/// to stop **and waited for**, so it never touches the directories after this returns.
async fn blocking<T: Send + 'static>(
    limit: TokioInstant,
    cancel: &mut Cancellation,
    work: impl FnOnce(&Arc<AtomicBool>) -> io::Result<T> + Send + 'static,
) -> Result<T, Halt> {
    let stop = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop);
    let mut handle = tokio::task::spawn_blocking(move || work(&flag));
    match bounded(&mut handle, limit, cancel).await {
        Ok(Ok(done)) => done.map_err(failed),
        Ok(Err(error)) => Err(Halt::Failed(error.to_string())),
        Err(halt) => {
            stop.store(true, Ordering::Relaxed);
            let _ = handle.await;
            Err(halt)
        }
    }
}

/// An upload body read from a file piece by piece, so the archive is never held in memory.
struct FileBody {
    file: File,
    left: u64,
}

impl http_body::Body for FileBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, io::Error>>> {
        if self.left == 0 {
            return Poll::Ready(None);
        }
        let size = usize::try_from(self.left).map_or(UPLOAD_CHUNK, |left| left.min(UPLOAD_CHUNK));
        let mut chunk = vec![0; size];
        // A short read from the local scratch volume; there is no other work on this runtime.
        if let Err(error) = self.file.read_exact(&mut chunk) {
            self.left = 0;
            return Poll::Ready(Some(Err(error)));
        }
        self.left -= u64::try_from(size).unwrap_or(self.left);
        Poll::Ready(Some(Ok(http_body::Frame::data(Bytes::from(chunk)))))
    }

    fn is_end_stream(&self) -> bool {
        self.left == 0
    }

    fn size_hint(&self) -> http_body::SizeHint {
        http_body::SizeHint::with_exact(self.left)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_names_that_are_registry_crates_everywhere_are_kept() {
        let keep = registry_packages(
            r#"
            version = 4
            [[package]]
            name = "mine"
            version = "0.1.0"
            [[package]]
            name = "serde"
            version = "1.0.0"
            source = "registry+https://github.com/rust-lang/crates.io-index"
            [[package]]
            name = "forked"
            version = "1.0.0"
            source = "git+https://example.com/forked#abc"
            [[package]]
            name = "both"
            version = "1.0.0"
            source = "registry+https://github.com/rust-lang/crates.io-index"
            [[package]]
            name = "both"
            version = "2.0.0"
            "#,
        );
        assert_eq!(keep.into_iter().collect::<Vec<_>>(), ["serde"]);
        assert!(registry_packages("not a lock file [").is_empty());
    }

    #[test]
    fn damage_is_told_from_an_error_in_the_code() {
        for damaged in [
            "error[E0463]: can't find crate for `serde`",
            "error[E0786]: found invalid metadata files for crate `serde`",
            "error: extern location for serde does not exist: /tmp/src.target/x.rmeta",
            "error: failed to run custom build command for `ring v0.17.14`",
        ] {
            assert!(looks_damaged(damaged), "{damaged}");
        }
        for code in [
            "error[E0308]: mismatched types",
            "error: unneeded `return` statement",
            "test result: FAILED. 1 passed; 1 failed",
            "error: could not compile `x` (lib)\nCaused by:\n  sccache: Compile terminated by signal 9",
        ] {
            assert!(!looks_damaged(code), "{code}");
        }
    }

    /// A bucket with one object.
    type Store = Arc<std::sync::Mutex<Option<Bytes>>>;

    async fn bucket(store: Store) -> String {
        use axum::extract::{DefaultBodyLimit, State};
        use axum::http::StatusCode;
        let app = axum::Router::new()
            .route(
                "/object",
                axum::routing::get(|State(store): State<Store>| async move {
                    let object = store.lock().expect("lock").clone();
                    object.ok_or(StatusCode::NOT_FOUND)
                })
                .put(|State(store): State<Store>, body: Bytes| async move {
                    *store.lock().expect("lock") = Some(body);
                }),
            )
            .layer(DefaultBodyLimit::disable())
            .with_state(store);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move { axum::serve(listener, app).await });
        format!("http://{address}/object")
    }

    fn write(path: &Path, text: &str) {
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        std::fs::write(path, text).expect("write");
    }

    struct Job {
        root: PathBuf,
        offer: DependencyCacheOffer,
        cancel: Cancellation,
    }

    impl Job {
        fn new(name: &str, url: &str) -> Self {
            let root = std::env::temp_dir()
                .join(format!("dependency-cache-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            write(
                &root.join("src/Cargo.lock"),
                "[[package]]\nname = \"mine\"\nversion = \"0.1.0\"\n\
                 [[package]]\nname = \"dep\"\nversion = \"1.0.0\"\n\
                 source = \"registry+https://example.com\"\n",
            );
            Self {
                root,
                offer: DependencyCacheOffer {
                    get_url: url.to_owned(),
                    put_url: url.to_owned(),
                    max_bytes: 1024 * 1024,
                },
                cancel: Cancellation::new().expect("signal"),
            }
        }

        fn unit(&self, package: &str, hash: &str) -> PathBuf {
            let unit = format!("src.target/debug/build/{package}/{hash}");
            self.root.join(unit)
        }

        fn build(&self, package: &str, hash: &str) {
            write(&self.unit(package, hash).join("fingerprint/lib"), "done");
            write(&self.unit(package, hash).join("out/lib.rmeta"), hash);
        }

        async fn open(&mut self) -> DependencyCache {
            let layout = Layout {
                target_dir: self.root.join("src.target"),
                cargo_home: self.root.join("cargo"),
            };
            let deadline = TokioInstant::now() + Duration::from_secs(600);
            let source = self.root.join("src");
            let opened =
                DependencyCache::open(&self.offer, &source, layout, deadline, &mut self.cancel);
            opened
                .await
                .expect("not interrupted")
                .expect("the toolchain answers")
        }

        async fn save(&mut self, cache: DependencyCache) {
            let deadline = TokioInstant::now() + Duration::from_secs(600);
            cache.save(deadline, &mut self.cancel).await;
        }

        /// What the end of a Pod does to its scratch volume.
        fn forget(&self) {
            let _ = std::fs::remove_dir_all(self.root.join("src.target"));
            let _ = std::fs::remove_dir_all(self.root.join("cargo"));
        }
    }

    #[tokio::test]
    async fn dependencies_travel_from_job_to_job_and_workspace_units_do_not() {
        let store = Store::default();
        let url = bucket(Arc::clone(&store)).await;
        let mut job = Job::new("roundtrip", &url);

        let cache = job.open().await;
        assert!(!cache.is_restored(), "the bucket is empty");
        job.build("dep", "h1");
        job.build("mine", "h1");
        write(&job.root.join("cargo/registry/cache/x/dep.crate"), "crate");
        write(&job.root.join("cargo/registry/src/x/dep/lib.rs"), "source");
        job.save(cache).await;
        let first = store.lock().expect("lock").clone().expect("saved");

        job.forget();
        let cache = job.open().await;
        assert!(cache.is_restored());
        let rmeta = job.unit("dep", "h1").join("out/lib.rmeta");
        assert_eq!(std::fs::read_to_string(rmeta).expect("restored"), "h1");
        assert!(
            !job.unit("mine", "h1").exists(),
            "a workspace unit was stored"
        );
        assert!(job.root.join("cargo/registry/cache/x/dep.crate").exists());
        assert!(!job.root.join("cargo/registry/src").exists());
        // Only workspace crates were built: there is nothing to save.
        job.build("mine", "h2");
        job.save(cache).await;
        assert_eq!(store.lock().expect("lock").as_ref(), Some(&first));

        job.forget();
        let cache = job.open().await;
        job.build("dep", "h2");
        job.save(cache).await;
        assert_ne!(store.lock().expect("lock").as_ref(), Some(&first));
        let _ = std::fs::remove_dir_all(&job.root);
    }

    #[tokio::test]
    async fn a_damaged_or_oversized_archive_is_a_run_without_a_cache() {
        let store = Store::default();
        let url = bucket(Arc::clone(&store)).await;
        let mut job = Job::new("damaged", &url);
        let cache = job.open().await;
        job.build("dep", "h1");
        job.save(cache).await;
        let good = store.lock().expect("lock").clone().expect("saved");

        let mut flipped = good.to_vec();
        let middle = flipped.len() / 2;
        flipped[middle] ^= 0xff;
        // The last eight bytes are the gzip checksum and length.
        let mut trailer = good.to_vec();
        let last = trailer.len() - 6;
        trailer[last] ^= 0xff;
        for bad in [
            flipped,
            trailer,
            good[..good.len() - 9].to_vec(),
            b"nothing".to_vec(),
        ] {
            job.forget();
            *store.lock().expect("lock") = Some(Bytes::from(bad));
            assert!(!job.open().await.is_restored());
            assert!(!job.root.join("src.target").exists(), "a part was left");
        }

        job.forget();
        *store.lock().expect("lock") = Some(good);
        job.offer.max_bytes = 10;
        assert!(!job.open().await.is_restored());
        let _ = std::fs::remove_dir_all(&job.root);
    }

    #[tokio::test]
    async fn discarding_removes_restored_files_but_never_an_existing_registry() {
        let store = Store::default();
        let url = bucket(Arc::clone(&store)).await;
        let mut job = Job::new("discard", &url);
        let cache = job.open().await;
        job.build("dep", "h1");
        write(&job.root.join("cargo/registry/cache/x/dep.crate"), "crate");
        write(&job.root.join("cargo/registry/index/x/config.json"), "{}");
        job.save(cache).await;

        job.forget();
        let own = job.root.join("cargo/registry/cache/x/own.crate");
        write(&own, "own");
        let mut cache = job.open().await;
        assert!(cache.is_restored());
        cache.discard();
        assert!(!cache.is_restored());
        assert!(!job.root.join("src.target").exists());
        assert!(!job.root.join("cargo/registry/index").exists());
        assert!(own.exists());
        let _ = std::fs::remove_dir_all(&job.root);
    }

    const MIB: u64 = 1024 * 1024;

    #[test]
    fn large_archive_restore_allowance_fits_the_transfer() {
        // 616 MiB at 1 MiB/s is 616 s on top of the 90 s floor: 706 s, well past the 243 s
        // allowance that timed out the measured warm restore.
        let shared = restore_allowance(616 * MIB);
        assert_eq!(shared, Duration::from_secs(706));
        assert!(shared >= Duration::from_secs(700), "{shared:?}");
        let maximum = restore_allowance(1536 * MIB);
        assert_eq!(maximum, RESTORE_CEILING);
        assert!(maximum <= RESTORE_CEILING, "{maximum:?}");
    }

    #[test]
    fn restore_allowance_has_a_floor_and_ceiling() {
        assert_eq!(restore_allowance(0), RESTORE_FLOOR);
        assert_eq!(restore_allowance(MIB / 2), RESTORE_FLOOR);
        assert_eq!(restore_allowance(MIB), Duration::from_secs(91));
        assert_eq!(restore_allowance(1536 * MIB), RESTORE_CEILING);
        assert_eq!(restore_allowance(u64::MAX), RESTORE_CEILING);
    }

    #[test]
    fn restore_size_uses_content_length_and_max_bytes_fallback() {
        let max_bytes = 1536 * MIB;
        assert_eq!(restore_size(Some(616 * MIB), max_bytes), 616 * MIB);
        assert_eq!(restore_size(None, max_bytes), max_bytes);
        assert_eq!(restore_size(Some(max_bytes), max_bytes), max_bytes);
        assert_eq!(restore_size(Some(max_bytes + 1), max_bytes), max_bytes);
        // Without Content-Length the allowance is the one for the offer's max_bytes.
        assert_eq!(
            restore_allowance(restore_size(None, max_bytes)),
            restore_allowance(max_bytes)
        );
        // A declared zero length stays zero and gets the floor.
        assert_eq!(restore_size(Some(0), max_bytes), 0);
        assert_eq!(
            restore_allowance(restore_size(Some(0), max_bytes)),
            RESTORE_FLOOR
        );
    }

    #[test]
    fn restore_limit_never_passes_the_job_deadline() {
        let started = TokioInstant::now();
        let short = started + Duration::from_secs(61);
        assert_eq!(
            restore_limit(started, short, 1536 * MIB),
            short,
            "the job deadline bounds a large archive"
        );
        let long = started + Duration::from_secs(4000);
        assert_eq!(
            restore_limit(started, long, 616 * MIB),
            started + Duration::from_secs(706)
        );
        assert_eq!(
            restore_limit(started, long, u64::MAX),
            started + RESTORE_CEILING
        );
    }

    #[test]
    fn restore_log_lines_include_phase_timings() {
        let timings = PhaseTimings {
            download_ms: 301_500,
            unpack_ms: 47_250,
        };
        let restored = restored_line(637, 645_861_471, 0, 350_000, timings);
        assert_eq!(
            restored,
            "== dependency cache: restored units=637 bytes=645861471 generation=0 ms=350000 \
             download_ms=301500 unpack_ms=47250"
        );

        let timed_out = not_restored_line(
            "time limit",
            243_129,
            PhaseTimings {
                download_ms: 243_000,
                unpack_ms: 0,
            },
        );
        assert_eq!(
            timed_out,
            "== dependency cache: not restored (time limit) ms=243129 \
             download_ms=243000 unpack_ms=0"
        );

        let missing = not_restored_line("no archive yet", 168, PhaseTimings::default());
        assert_eq!(
            missing,
            "== dependency cache: not restored (no archive yet) ms=168 download_ms=0 unpack_ms=0"
        );
        assert!(restored.starts_with("== dependency cache: restored "));
        assert!(timed_out.starts_with("== dependency cache: not restored (time limit)"));
    }

    #[test]
    fn save_allowance_scales_for_large_archives_and_is_bounded() {
        assert_eq!(save_allowance(0), SAVE_FLOOR);
        assert_eq!(save_allowance(MIB), SAVE_FLOOR);
        let large = save_allowance(616 * MIB);
        assert_eq!(large, Duration::from_secs(334));
        let maximum = save_allowance(1536 * MIB);
        assert_eq!(maximum, Duration::from_secs(564));
        assert!(maximum >= Duration::from_secs(450), "{maximum:?}");
        assert!(maximum <= SAVE_CEILING, "{maximum:?}");
        assert_eq!(save_allowance(u64::MAX), SAVE_CEILING);
    }

    #[test]
    fn save_deadline_keeps_the_reserve() {
        let now = TokioInstant::now();
        let deadline = now + Duration::from_secs(600);
        assert_eq!(save_deadline(deadline, now), deadline - SAVE_RESERVE);
        // A deadline inside the reserve leaves no time to save.
        let tight = now + Duration::from_secs(10);
        assert!(
            save_deadline(tight, now) <= now,
            "less than the reserve leaves no time"
        );
    }

    async fn stalled_bucket() -> String {
        let app = axum::Router::new().route(
            "/object",
            axum::routing::get(|| async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                "late"
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move { axum::serve(listener, app).await });
        format!("http://{address}/object")
    }

    /// A server that sends response headers and then never sends the body.
    async fn stalled_body_bucket() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut request = Vec::new();
                    let mut chunk = [0u8; 1024];
                    loop {
                        let Ok(read) = stream.read(&mut chunk).await else {
                            return;
                        };
                        if read == 0 {
                            return;
                        }
                        request.extend_from_slice(&chunk[..read]);
                        if request
                            .windows(4)
                            .any(|window| window == b"\r\n\r\n".as_slice())
                        {
                            break;
                        }
                    }
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1024\r\n\r\n")
                        .await;
                    let _ = stream.flush().await;
                    tokio::time::sleep(Duration::from_secs(5)).await;
                });
            }
        });
        format!("http://{address}/object")
    }

    #[tokio::test]
    async fn restore_reports_phase_timings_for_a_downloaded_archive() {
        let store = Store::default();
        let url = bucket(Arc::clone(&store)).await;
        let mut job = Job::new("timings", &url);
        let cache = job.open().await;
        job.build("dep", "h1");
        job.save(cache).await;
        job.forget();
        let layout = Layout {
            target_dir: job.root.join("src.target"),
            cargo_home: job.root.join("cargo"),
        };
        let source = job.root.join("src");
        let identity = identity(&source, &layout).await.expect("identity");
        let cache = DependencyCache {
            offer: job.offer.clone(),
            layout,
            lock: job.root.join("src/Cargo.lock"),
            identity,
            restored: None,
        };
        let started = TokioInstant::now();
        let deadline = started + Duration::from_secs(600);
        let report = cache.restore(started, deadline, &mut job.cancel).await;
        let Ok((restored, bytes)) = report.outcome else {
            panic!("the saved archive should restore");
        };
        assert_eq!(restored.generation, 0);
        assert!(bytes > 0);
        let elapsed = started.elapsed().as_millis();
        assert!(
            report.timings.download_ms <= elapsed,
            "{:?}",
            report.timings
        );
        assert!(report.timings.unpack_ms <= elapsed, "{:?}", report.timings);
        assert!(
            report.timings.download_ms + report.timings.unpack_ms <= elapsed,
            "{:?} took longer than {elapsed} ms",
            report.timings
        );
        let _ = std::fs::remove_dir_all(&job.root);
    }

    #[tokio::test]
    async fn a_stalled_download_times_out_with_the_download_elapsed_and_no_unpack() {
        let url = stalled_body_bucket().await;
        let mut job = Job::new("stalled-body", &url);
        let cache = DependencyCache {
            offer: job.offer.clone(),
            layout: Layout {
                target_dir: job.root.join("src.target"),
                cargo_home: job.root.join("cargo"),
            },
            lock: job.root.join("src/Cargo.lock"),
            identity: "test".to_owned(),
            restored: None,
        };
        let started = TokioInstant::now();
        let deadline = started + Duration::from_millis(500);
        let report = cache.restore(started, deadline, &mut job.cancel).await;
        let Err(Halt::Failed(reason)) = report.outcome else {
            panic!("expected the time-limit reason");
        };
        assert_eq!(reason, "time limit");
        assert!(
            report.timings.download_ms >= 200,
            "the download phase elapsed was not measured: {:?}",
            report.timings
        );
        assert_eq!(report.timings.unpack_ms, 0, "unpack was not reached");
        assert!(report.timings.download_ms <= started.elapsed().as_millis());
        let _ = std::fs::remove_dir_all(&job.root);
    }

    #[tokio::test]
    async fn a_stalled_restore_ends_with_the_time_limit_reason_and_keeps_the_job_uncached() {
        let url = stalled_bucket().await;
        let mut job = Job::new("stalled", &url);
        let layout = Layout {
            target_dir: job.root.join("src.target"),
            cargo_home: job.root.join("cargo"),
        };
        let cache = DependencyCache {
            offer: job.offer.clone(),
            layout: layout.clone(),
            lock: job.root.join("src/Cargo.lock"),
            identity: "test".to_owned(),
            restored: None,
        };
        // A restore bounded by a short job deadline ends as a time limit, not a hang.
        let started = TokioInstant::now();
        let deadline = started + Duration::from_millis(200);
        let report = cache.restore(started, deadline, &mut job.cancel).await;
        let Err(Halt::Failed(reason)) = report.outcome else {
            panic!("expected the time-limit reason");
        };
        assert_eq!(reason, "time limit");
        assert_eq!(
            report.timings,
            PhaseTimings::default(),
            "the header wait came before any download"
        );
        // Through open, a stalled restore is a job without a cache, never an error.
        let source = job.root.join("src");
        let deadline = TokioInstant::now() + Duration::from_millis(200);
        let opened = DependencyCache::open(&job.offer, &source, layout, deadline, &mut job.cancel)
            .await
            .expect("not interrupted")
            .expect("the toolchain answers");
        assert!(!opened.is_restored());
        let _ = std::fs::remove_dir_all(&job.root);
    }
}
