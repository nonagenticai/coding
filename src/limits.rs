//! One table of size and entry limits shared by uploads, workspace import, archive pack/unpack
//! and delivery.
//!
//! Keeping the numbers in one module is the point: the archive validator, the workspace store,
//! the runner unpacker and the delivery worker must agree, or a tree accepted at one edge fails
//! at another. Every boundary is inclusive: a value equal to the cap is allowed and one unit
//! over it is refused (or skipped per entry by the workspace importer).

/// The largest compressed archive accepted on the wire. Sized for the largest estate tree
/// (`nonagenticai/conveyor`: 28,583 files, 534.9 MiB uncompressed, ~111 MiB gzip) with headroom.
pub const MAX_COMPRESSED_BYTES: usize = 256 * 1024 * 1024;
/// The largest total a decompressor may emit for one archive.
pub const MAX_UNCOMPRESSED_BYTES: u64 = 1024 * 1024 * 1024;
/// The most entries one archive or workspace may carry.
pub const MAX_ENTRIES: usize = 100_000;
/// The largest single file inside an archive or workspace (u64 form for header/metadata sizes).
pub const MAX_FILE_BYTES: u64 = 32 * 1024 * 1024;
/// The same per-file cap as a `usize` for in-memory slice checks.
pub const MAX_FILE_BYTES_USIZE: usize = 32 * 1024 * 1024;
/// The largest total a workspace may carry in bytes.
pub const MAX_WORKSPACE_BYTES: u64 = 1024 * 1024 * 1024;
/// The largest JSON body the workspace routes accept: one 32 MiB file encoded as base64
/// (≈42.7 MiB) plus a bounded batch envelope, so a max-size file can still be written through
/// `/apply`.
pub const MAX_WORKSPACE_REQUEST_BYTES: usize = 48 * 1024 * 1024;

/// Whether a single file of `size` bytes is within [`MAX_FILE_BYTES`].
#[must_use]
pub const fn file_fits(size: u64) -> bool {
    size <= MAX_FILE_BYTES
}

/// Whether `count` entries are within [`MAX_ENTRIES`].
#[must_use]
pub const fn entries_fit(count: usize) -> bool {
    count <= MAX_ENTRIES
}

/// Whether a tree of `bytes` bytes is within [`MAX_WORKSPACE_BYTES`].
#[must_use]
pub const fn workspace_fits(bytes: u64) -> bool {
    bytes <= MAX_WORKSPACE_BYTES
}

/// Whether a compressed body of `size` bytes is within [`MAX_COMPRESSED_BYTES`].
#[must_use]
pub const fn compressed_fits(size: usize) -> bool {
    size <= MAX_COMPRESSED_BYTES
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::assertions_on_constants)] // reason: this test pins the published constants.
    #[test]
    fn the_shared_limits_are_the_documented_values() {
        assert_eq!(MAX_COMPRESSED_BYTES, 256 * 1024 * 1024);
        assert_eq!(MAX_UNCOMPRESSED_BYTES, 1024 * 1024 * 1024);
        assert_eq!(MAX_ENTRIES, 100_000);
        assert_eq!(MAX_FILE_BYTES, 32 * 1024 * 1024);
        assert_eq!(MAX_FILE_BYTES_USIZE, 32 * 1024 * 1024);
        assert_eq!(MAX_WORKSPACE_BYTES, 1024 * 1024 * 1024);
        assert_eq!(
            u64::try_from(MAX_FILE_BYTES_USIZE).ok(),
            Some(MAX_FILE_BYTES)
        );
        // One max-size file base64-inflated (4/3) plus a batch envelope must fit the request cap.
        assert!(MAX_WORKSPACE_REQUEST_BYTES >= MAX_FILE_BYTES_USIZE / 3 * 4 + 1024 * 1024);
        // The workspace total covers one archive's worth of uncompressed bytes.
        assert!(MAX_WORKSPACE_BYTES >= MAX_UNCOMPRESSED_BYTES);
    }

    #[allow(clippy::assertions_on_constants)] // reason: the boundaries are compile-time constants.
    #[test]
    fn every_boundary_is_inclusive_and_one_over_is_refused() {
        assert!(file_fits(MAX_FILE_BYTES));
        assert!(!file_fits(MAX_FILE_BYTES + 1));
        assert!(entries_fit(MAX_ENTRIES));
        assert!(!entries_fit(MAX_ENTRIES + 1));
        assert!(workspace_fits(MAX_WORKSPACE_BYTES));
        assert!(!workspace_fits(MAX_WORKSPACE_BYTES + 1));
        assert!(compressed_fits(MAX_COMPRESSED_BYTES));
        assert!(!compressed_fits(MAX_COMPRESSED_BYTES + 1));
    }
}
