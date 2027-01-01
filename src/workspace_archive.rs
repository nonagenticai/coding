//! Streaming download of a workspace tree as a deterministic gzip tar.
//!
//! `POST /api/workspaces/archive` answers with the archive bytes as a stream: a pinned revision's
//! blobs are read in bounded batches, packed by [`crate::source_archive::PackStream`] on a blocking
//! thread, and handed to the HTTP body through bounded channels. Memory is bounded by the batch
//! sizes and channel depths below, not by the size of the tree. For the same entries in path
//! order the output is byte-identical to [`crate::source_archive::pack`].

use std::collections::HashMap;
use std::future::Future;
use std::io::{self, Write};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::Bytes;
use tokio::sync::mpsc;

use crate::error::AppError;
use crate::limits;
use crate::source_archive::{ArchiveError, PackStream};
use crate::workspace_store::{self, FileMeta};
use crate::workspace_transfer::PinnedRevision;

/// Files per blob-load batch. Many small files still stream in bounded chunks.
pub const ARCHIVE_BATCH_FILES: usize = 256;
/// Declared bytes per blob-load batch. A single larger file is a batch of its own (the budget is
/// soft, matching the workspace per-file cap).
pub const ARCHIVE_BATCH_BYTES: u64 = 8 * 1024 * 1024;
/// Batches that may queue between the blob reader and the blocking tar/gzip writer.
pub const ARCHIVE_MESSAGE_DEPTH: usize = 2;
/// Compressed chunks that may queue between the blocking writer and the HTTP client.
pub const ARCHIVE_CHUNK_QUEUE: usize = 4;

/// One entry handed from the async blob reader to the blocking tar/gzip writer.
#[derive(Debug)]
pub struct ArchiveEntry {
    pub path: String,
    pub data: Vec<u8>,
    pub executable: bool,
    pub symlink: bool,
}

/// What the async reader sends to the blocking writer.
#[derive(Debug)]
pub enum ArchiveMessage {
    Entries(Vec<ArchiveEntry>),
    Finish,
}

/// A blob loader future, boxed so the reader is the same code in the route and in unit proofs.
pub type BlobFuture =
    Pin<Box<dyn Future<Output = Result<HashMap<String, Vec<u8>>, AppError>> + Send>>;
/// Loads the content of the given sha256 hashes; a missing hash is absent from the map.
pub type BlobLoader = Box<dyn FnMut(Vec<String>) -> BlobFuture + Send>;

fn too_large(message: String) -> AppError {
    AppError::coded(
        axum::http::StatusCode::PAYLOAD_TOO_LARGE,
        "workspace_too_large",
        message,
    )
}

/// Check a workspace tree's metadata against the shared archive caps before streaming starts.
///
/// # Errors
///
/// `413 workspace_too_large` when the tree has more entries than the shared entry cap, a file over
/// the per-file cap, or a total over the workspace byte cap.
pub fn check_limits(files: &[FileMeta]) -> Result<u64, AppError> {
    if !limits::entries_fit(files.len()) {
        return Err(too_large(format!(
            "the tree carries {} entries, over the {}-entry cap",
            files.len(),
            limits::MAX_ENTRIES
        )));
    }
    let mut total: u64 = 0;
    for file in files {
        let size = u64::try_from(file.size).unwrap_or(u64::MAX);
        if !limits::file_fits(size) {
            return Err(too_large(format!(
                "file {:?} is {size} bytes, over the {}-byte per-file cap",
                file.path,
                limits::MAX_FILE_BYTES
            )));
        }
        total = total.saturating_add(size);
        if !limits::workspace_fits(total) {
            return Err(too_large(format!(
                "the tree carries at least {total} bytes, over the {}-byte workspace cap",
                limits::MAX_WORKSPACE_BYTES
            )));
        }
    }
    Ok(total)
}

/// Split `files` (sorted by path) into contiguous batches bounded by file count and declared
/// bytes. A file whose own size exceeds the byte budget is still a batch of its own.
#[must_use]
pub fn batch_ranges(files: &[FileMeta], max_files: usize, max_bytes: u64) -> Vec<(usize, usize)> {
    let max_files = max_files.max(1);
    let mut ranges = Vec::new();
    let mut start = 0;
    while start < files.len() {
        let mut end = start;
        let mut bytes: u64 = 0;
        while end < files.len() && end - start < max_files {
            let size = u64::try_from(files[end].size.max(0)).unwrap_or(u64::MAX);
            if end > start && bytes.saturating_add(size) > max_bytes {
                break;
            }
            bytes = bytes.saturating_add(size);
            end += 1;
        }
        ranges.push((start, end));
        start = end;
    }
    ranges
}

/// Turn one batch's metadata and loaded blobs into entries for the packer, moving a blob used
/// once in the batch and cloning one shared by several files.
///
/// # Errors
///
/// `workspace_blob_missing` (409) when a referenced blob is absent from `blobs`.
pub fn stream_entries<S: std::hash::BuildHasher>(
    workspace_id: &str,
    batch: &[FileMeta],
    mut blobs: HashMap<String, Vec<u8>, S>,
) -> Result<Vec<ArchiveEntry>, AppError> {
    let mut uses: HashMap<&str, usize> = HashMap::new();
    for file in batch {
        *uses.entry(file.sha256.as_str()).or_insert(0) += 1;
    }
    let mut entries = Vec::with_capacity(batch.len());
    for file in batch {
        let shared = uses.get(file.sha256.as_str()).copied().unwrap_or(0) > 1;
        let data = if shared {
            blobs.get(&file.sha256).cloned()
        } else {
            blobs.remove(&file.sha256)
        }
        .ok_or_else(|| {
            workspace_store::blob_missing(workspace_id, Some(&file.sha256), &file.path)
        })?;
        entries.push(ArchiveEntry {
            path: file.path.clone(),
            data,
            executable: file.executable(),
            symlink: file.is_symlink(),
        });
    }
    Ok(entries)
}

/// Load every batch of `files` through `load` and send its entries to the blocking writer.
///
/// # Errors
///
/// `workspace_blob_missing` when a referenced blob is absent, an error from `load`, or
/// `AppError::Unavailable` when the archive writer has gone away.
pub async fn pump_batches(
    workspace_id: &str,
    files: &[FileMeta],
    tx: &mpsc::Sender<ArchiveMessage>,
    load: &mut BlobLoader,
) -> Result<(), AppError> {
    for (start, end) in batch_ranges(files, ARCHIVE_BATCH_FILES, ARCHIVE_BATCH_BYTES) {
        let batch = &files[start..end];
        let mut shas: Vec<String> = Vec::new();
        for file in batch {
            if !shas.iter().any(|sha| sha == &file.sha256) {
                shas.push(file.sha256.clone());
            }
        }
        let blobs = load(shas).await?;
        let entries = stream_entries(workspace_id, batch, blobs)?;
        tx.send(ArchiveMessage::Entries(entries))
            .await
            .map_err(|_| AppError::Unavailable("the archive writer stopped early".to_owned()))?;
    }
    Ok(())
}

/// Writes compressed bytes into the bounded body channel, enforcing the compressed archive cap.
struct ChannelWriter {
    tx: mpsc::Sender<Result<Bytes, io::Error>>,
    written: u64,
    cap: u64,
}

impl Write for ChannelWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let len = u64::try_from(buf.len()).unwrap_or(u64::MAX);
        if self.written.saturating_add(len) > self.cap {
            return Err(io::Error::other(format!(
                "workspace archive exceeds the {}-byte compressed cap",
                self.cap
            )));
        }
        self.written = self.written.saturating_add(len);
        self.tx
            .blocking_send(Ok(Bytes::copy_from_slice(buf)))
            .map_err(|_| {
                io::Error::new(io::ErrorKind::BrokenPipe, "the archive client disconnected")
            })?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Pack the messages the reader sends until `Finish` or the channel closes.
fn write_archive(
    messages: &mut mpsc::Receiver<ArchiveMessage>,
    body: &mpsc::Sender<Result<Bytes, io::Error>>,
    cap: u64,
) -> Result<(), ArchiveError> {
    let mut stream = PackStream::new(ChannelWriter {
        tx: body.clone(),
        written: 0,
        cap,
    });
    while let Some(message) = messages.blocking_recv() {
        match message {
            ArchiveMessage::Entries(entries) => {
                for entry in entries {
                    stream.append(&entry.path, &entry.data, entry.executable, entry.symlink)?;
                }
            }
            ArchiveMessage::Finish => {
                stream.finish()?;
                return Ok(());
            }
        }
    }
    Err(ArchiveError::Io(
        "the archive stream closed before it finished".to_owned(),
    ))
}

/// Spawn the blocking tar/gzip writer. The task ends when a `Finish` message arrives, the input
/// channel closes, or an error is sent to the body channel.
#[must_use]
pub fn spawn_writer(
    mut messages: mpsc::Receiver<ArchiveMessage>,
    body: mpsc::Sender<Result<Bytes, io::Error>>,
) -> tokio::task::JoinHandle<()> {
    tokio::task::spawn_blocking(move || {
        let cap = u64::try_from(limits::MAX_COMPRESSED_BYTES).unwrap_or(u64::MAX);
        if let Err(error) = write_archive(&mut messages, &body, cap) {
            let _ = body.blocking_send(Err(io::Error::other(error.to_string())));
        }
    })
}

/// The HTTP body over the archive chunk channel.
struct ChannelBody {
    rx: mpsc::Receiver<Result<Bytes, io::Error>>,
}

impl http_body::Body for ChannelBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, io::Error>>> {
        match std::task::ready!(self.rx.poll_recv(cx)) {
            Some(Ok(chunk)) => Poll::Ready(Some(Ok(http_body::Frame::data(chunk)))),
            Some(Err(error)) => Poll::Ready(Some(Err(error))),
            None => Poll::Ready(None),
        }
    }
}

/// Wrap the archive chunk receiver as an HTTP body.
pub fn archive_body(rx: mpsc::Receiver<Result<Bytes, io::Error>>) -> axum::body::Body {
    axum::body::Body::new(ChannelBody { rx })
}

/// Start streaming a pinned revision as a deterministic gzip tar and return the body receiver.
///
/// The blob reader (`PinnedRevision`), the blocking tar/gzip writer and the HTTP body are joined
/// by bounded channels ([`ARCHIVE_MESSAGE_DEPTH`] and [`ARCHIVE_CHUNK_QUEUE`]). A client that
/// stops reading blocks the writer and then the reader, so memory never grows with the tree. Any
/// failure after the response starts is sent as a body error, which aborts the HTTP stream; the
/// snapshot is committed and the workspace touched only on success.
#[must_use]
pub fn start(
    workspace_id: String,
    mut pinned: PinnedRevision,
) -> mpsc::Receiver<Result<Bytes, io::Error>> {
    let (body_tx, body_rx) = mpsc::channel::<Result<Bytes, io::Error>>(ARCHIVE_CHUNK_QUEUE);
    let (msg_tx, msg_rx) = mpsc::channel::<ArchiveMessage>(ARCHIVE_MESSAGE_DEPTH);
    drop(spawn_writer(msg_rx, body_tx.clone()));
    let files = std::mem::take(&mut pinned.files);
    let shared = Arc::new(tokio::sync::Mutex::new(pinned));
    tokio::spawn(async move {
        let loader_pinned = Arc::clone(&shared);
        let mut load: BlobLoader = Box::new(move |shas| {
            let pinned = Arc::clone(&loader_pinned);
            Box::pin(async move {
                let mut guard = pinned.lock().await;
                guard.load_blobs(&shas).await
            })
        });
        let outcome = match pump_batches(&workspace_id, &files, &msg_tx, &mut load).await {
            Ok(()) => {
                drop(load);
                match Arc::try_unwrap(shared) {
                    Ok(mutex) => match mutex.into_inner().finish().await {
                        Ok(()) => msg_tx.send(ArchiveMessage::Finish).await.map_err(|_| {
                            AppError::Unavailable("the archive writer stopped early".to_owned())
                        }),
                        Err(error) => Err(error),
                    },
                    Err(_) => Err(AppError::Unavailable(
                        "the archive snapshot is still shared".to_owned(),
                    )),
                }
            }
            Err(error) => Err(error),
        };
        if let Err(error) = outcome {
            let _ = body_tx.send(Err(io::Error::other(error.to_string()))).await;
        }
    });
    body_rx
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use crate::source_archive::PackFile;

    fn meta(path: &str, data: &[u8], executable: bool, symlink: bool) -> FileMeta {
        FileMeta {
            path: path.to_owned(),
            sha256: crate::workspace::sha256_hex(data),
            size: i64::try_from(data.len()).unwrap_or(i64::MAX),
            mode: if symlink {
                crate::workspace::SYMLINK_MODE
            } else if executable {
                493
            } else {
                420
            },
            binary: false,
        }
    }

    fn assert_too_large(error: AppError, needle: &str) {
        match error {
            AppError::Coded {
                status,
                code,
                message,
                ..
            } => {
                assert_eq!(status, axum::http::StatusCode::PAYLOAD_TOO_LARGE);
                assert_eq!(code, "workspace_too_large");
                assert!(message.contains(needle), "{message}");
            }
            other => panic!("expected a coded 413, got {other:?}"),
        }
    }

    #[test]
    fn batch_ranges_bound_a_large_tree() {
        let files: Vec<FileMeta> = (0..30_000)
            .map(|index| FileMeta {
                path: format!("f{index:05}"),
                sha256: "0".repeat(64),
                size: 100,
                mode: 420,
                binary: false,
            })
            .collect();
        let ranges = batch_ranges(&files, ARCHIVE_BATCH_FILES, ARCHIVE_BATCH_BYTES);
        assert!(ranges.len() > 100, "30k files span many batches");
        let mut next = 0;
        for (start, end) in ranges {
            assert_eq!(start, next, "ranges are contiguous");
            assert!(end > start && end - start <= ARCHIVE_BATCH_FILES);
            let bytes: u64 = files[start..end]
                .iter()
                .map(|file| u64::try_from(file.size).unwrap_or(0))
                .sum();
            assert!(bytes <= ARCHIVE_BATCH_BYTES);
            next = end;
        }
        assert_eq!(next, files.len());
        let mut oversized = files[..3].to_vec();
        oversized[0].size = i64::try_from(ARCHIVE_BATCH_BYTES).unwrap_or(i64::MAX) * 4;
        let oversized_ranges = batch_ranges(&oversized, ARCHIVE_BATCH_FILES, ARCHIVE_BATCH_BYTES);
        assert_eq!(
            oversized_ranges,
            vec![(0, 1), (1, 3)],
            "an oversized file is its own batch and the remaining small files share one \
             batch within the byte budget"
        );
        let mut next = 0;
        for (start, end) in oversized_ranges {
            assert_eq!(start, next, "ranges are contiguous");
            assert!(end > start && end - start <= ARCHIVE_BATCH_FILES);
            if start != 0 {
                let bytes: u64 = oversized[start..end]
                    .iter()
                    .map(|file| u64::try_from(file.size).unwrap_or(0))
                    .sum();
                assert!(bytes <= ARCHIVE_BATCH_BYTES);
            }
            next = end;
        }
        assert_eq!(next, oversized.len());
    }

    /// @verify=CC-WS-ARCHIVE-06
    #[test]
    fn archive_limits_refuse_trees_over_the_shared_caps() {
        let small = meta("a.txt", b"a", false, false);
        assert_eq!(check_limits(std::slice::from_ref(&small)).expect("fits"), 1);

        let many: Vec<FileMeta> = (0..=limits::MAX_ENTRIES)
            .map(|index| FileMeta {
                path: format!("f{index}"),
                sha256: "0".repeat(64),
                size: 0,
                mode: 420,
                binary: false,
            })
            .collect();
        assert_too_large(check_limits(&many).expect_err("entry cap"), "entry cap");

        let big = FileMeta {
            path: "big.bin".to_owned(),
            sha256: "0".repeat(64),
            size: i64::try_from(limits::MAX_FILE_BYTES).unwrap_or(i64::MAX) + 1,
            mode: 420,
            binary: true,
        };
        assert_too_large(check_limits(&[big]).expect_err("file cap"), "per-file cap");

        let chunk = FileMeta {
            path: "chunk.bin".to_owned(),
            sha256: "0".repeat(64),
            size: i64::try_from(limits::MAX_FILE_BYTES).unwrap_or(i64::MAX),
            mode: 420,
            binary: true,
        };
        let count = limits::MAX_WORKSPACE_BYTES / limits::MAX_FILE_BYTES + 1;
        let over: Vec<FileMeta> = (0..count)
            .map(|index| FileMeta {
                path: format!("chunk{index}.bin"),
                ..chunk.clone()
            })
            .collect();
        assert_too_large(
            check_limits(&over).expect_err("workspace cap"),
            "workspace cap",
        );
    }

    /// @verify=CC-WS-ARCHIVE-06
    #[test]
    fn compressed_cap_is_enforced_while_streaming() {
        use std::io::Write as _;
        let (tx, mut rx) = mpsc::channel::<Result<Bytes, io::Error>>(ARCHIVE_CHUNK_QUEUE);
        let mut writer = ChannelWriter {
            tx,
            written: 0,
            cap: 8,
        };
        assert_eq!(writer.write(b"12345678").expect("under cap"), 8);
        let error = writer.write(b"9").expect_err("cap must refuse");
        assert!(error.to_string().contains("compressed cap"), "{error}");
        let chunk = rx.try_recv().expect("queued chunk").expect("ok chunk");
        assert_eq!(&chunk[..], b"12345678".as_slice());
    }

    fn pseudo_random(seed: u64, len: usize) -> Vec<u8> {
        let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1);
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.push(u8::try_from(state & 0xff).unwrap_or(0));
        }
        out
    }

    /// @verify=CC-WS-ARCHIVE-05
    #[allow(clippy::too_many_lines)] // reason: one fixture builds the tree and drives both ends.
    #[tokio::test]
    async fn large_tree_streams_in_bounded_batches_not_whole_tree() {
        const FILES: usize = 2048;
        const FILE_BYTES: usize = 1024;
        let mut files = Vec::with_capacity(FILES);
        let mut data: HashMap<String, Vec<u8>> = HashMap::new();
        for index in 0..FILES {
            let bytes = pseudo_random(u64::try_from(index).unwrap_or(0) + 1, FILE_BYTES);
            let sha = crate::workspace::sha256_hex(&bytes);
            data.insert(sha.clone(), bytes);
            files.push(FileMeta {
                path: format!("dir{:03}/file{index:05}.bin", index / 100),
                sha256: sha,
                size: i64::try_from(FILE_BYTES).unwrap_or(i64::MAX),
                mode: 420,
                binary: true,
            });
        }
        files.sort_by(|a, b| a.path.cmp(&b.path));
        let total_batches = batch_ranges(&files, ARCHIVE_BATCH_FILES, ARCHIVE_BATCH_BYTES).len();
        assert!(total_batches >= 5, "fixture must span several batches");

        let data = Arc::new(data);
        let calls = Arc::new(AtomicUsize::new(0));
        let loaded_count = Arc::new(AtomicUsize::new(0));
        let loader_data = Arc::clone(&data);
        let loader_calls = Arc::clone(&calls);
        let files_counter = Arc::clone(&loaded_count);
        let mut loader: BlobLoader = Box::new(move |shas: Vec<String>| {
            let data = Arc::clone(&loader_data);
            let calls = Arc::clone(&loader_calls);
            let loaded_count = Arc::clone(&files_counter);
            Box::pin(async move {
                calls.fetch_add(1, Ordering::SeqCst);
                loaded_count.fetch_add(shas.len(), Ordering::SeqCst);
                let mut out = HashMap::new();
                for sha in shas {
                    if let Some(bytes) = data.get(&sha) {
                        out.insert(sha, bytes.clone());
                    }
                }
                Ok(out)
            })
        });

        let (body_tx, body_rx) = mpsc::channel::<Result<Bytes, io::Error>>(ARCHIVE_CHUNK_QUEUE);
        let (msg_tx, msg_rx) = mpsc::channel::<ArchiveMessage>(ARCHIVE_MESSAGE_DEPTH);
        let writer = spawn_writer(msg_rx, body_tx);
        let pump_files = files.clone();
        let pump = tokio::spawn(async move {
            let workspace_id = "ws-archive-unit".to_owned();
            pump_batches(&workspace_id, &pump_files, &msg_tx, &mut loader).await
        });

        // The client does not read the body: backpressure must stop the producer well before the
        // whole tree is loaded.
        let deadline = Instant::now() + Duration::from_secs(5);
        while calls.load(Ordering::SeqCst) < 2 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
        let calls_now = calls.load(Ordering::SeqCst);
        assert!(
            calls_now <= ARCHIVE_MESSAGE_DEPTH + 3,
            "loaded {calls_now} batches while the client was stalled; the channel depth must bound it"
        );
        assert!(
            calls_now < total_batches,
            "the producer loaded the whole tree ({calls_now}/{total_batches} batches)"
        );
        assert!(
            loaded_count.load(Ordering::SeqCst) < files.len(),
            "the producer loaded every file while the client was stalled"
        );

        // Dropping the client ends the writer and the pump instead of leaking tasks.
        drop(body_rx);
        let writer_done = tokio::time::timeout(Duration::from_secs(5), writer).await;
        assert!(
            writer_done.is_ok(),
            "the writer stopped after the client left"
        );
        let pump_done = tokio::time::timeout(Duration::from_secs(5), pump).await;
        assert!(pump_done.is_ok(), "the pump stopped after the client left");
    }

    /// @verify=CC-WS-ARCHIVE-01
    #[allow(clippy::too_many_lines)] // reason: one fixture builds the entries and drives the stream.
    #[tokio::test]
    async fn streamed_archive_is_byte_identical_to_pack() {
        let shared = b"same bytes\n".to_vec();
        let files = vec![
            meta("a.txt", b"alpha\n", false, false),
            meta("bin/tool", b"#!/bin/sh\n", true, false),
            meta("dup-one.txt", &shared, false, false),
            meta("dup-two.txt", &shared, false, false),
            meta("link.txt", b"a.txt", false, true),
        ];
        let mut data: HashMap<String, Vec<u8>> = HashMap::new();
        data.insert(
            crate::workspace::sha256_hex(b"alpha\n"),
            b"alpha\n".to_vec(),
        );
        data.insert(
            crate::workspace::sha256_hex(b"#!/bin/sh\n"),
            b"#!/bin/sh\n".to_vec(),
        );
        data.insert(crate::workspace::sha256_hex(&shared), shared.clone());
        data.insert(crate::workspace::sha256_hex(b"a.txt"), b"a.txt".to_vec());

        let mut loader: BlobLoader = Box::new(move |shas: Vec<String>| {
            let data = data.clone();
            Box::pin(async move {
                Ok(shas
                    .into_iter()
                    .filter_map(|sha| data.get(&sha).cloned().map(|bytes| (sha, bytes)))
                    .collect())
            })
        });

        let (body_tx, mut body_rx) = mpsc::channel::<Result<Bytes, io::Error>>(ARCHIVE_CHUNK_QUEUE);
        let (msg_tx, msg_rx) = mpsc::channel::<ArchiveMessage>(ARCHIVE_MESSAGE_DEPTH);
        let writer = spawn_writer(msg_rx, body_tx);
        let pump_files = files.clone();
        let pump = tokio::spawn(async move {
            let result = pump_batches("ws-archive-unit", &pump_files, &msg_tx, &mut loader).await;
            if result.is_ok() {
                let _ = msg_tx.send(ArchiveMessage::Finish).await;
            }
            result
        });

        let mut streamed = Vec::new();
        while let Some(chunk) = body_rx.recv().await {
            streamed.extend_from_slice(&chunk.expect("archive chunk"));
        }
        pump.await.expect("pump task").expect("pump succeeds");
        writer.await.expect("writer task");

        let expected_pack: Vec<PackFile> = files
            .iter()
            .map(|file| {
                let data = if file.is_symlink() {
                    b"a.txt".to_vec()
                } else if file.path == "bin/tool" {
                    b"#!/bin/sh\n".to_vec()
                } else if file.path == "a.txt" {
                    b"alpha\n".to_vec()
                } else {
                    shared.clone()
                };
                PackFile {
                    path: file.path.clone(),
                    data,
                    executable: file.executable(),
                    symlink: file.is_symlink(),
                }
            })
            .collect();
        let expected = crate::source_archive::pack(&expected_pack).expect("pack");
        assert_eq!(
            streamed, expected,
            "the streamed archive equals source_archive::pack byte for byte"
        );
    }
}
