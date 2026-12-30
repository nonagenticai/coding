//! The changed files of a mutating job as one set: how the runner seals it and how the API turns
//! it into one atomic workspace edit.
//!
//! A set that does not fit the runner's result line is uploaded file by file
//! (`POST /api/jobs/files/upload`) while the result line carries only its count, size and
//! [`digest`]. `POST /api/workspaces/apply` with `job` checks the stored rows against that line
//! before it writes anything, so a missing, extra or altered file refuses the whole set.

use std::collections::BTreeSet;

use serde_json::Value;

use crate::workspace::{EditOp, WorkspaceError, decode_gzip_base64, sha256_hex};

/// The most changed files one apply takes from a job.
pub const MAX_FILES: usize = 2_000;
/// The most uncompressed bytes one apply takes from a job. The API holds the old and the new
/// content of every file in memory while it applies them.
pub const MAX_BYTES: u64 = 64 * 1024 * 1024;
/// The most deleted files a job may report; they travel in the bounded result line.
pub const MAX_DELETED: usize = 1_000;
/// The most path bytes those deleted files may take.
pub const MAX_DELETED_BYTES: usize = 32 * 1024;

/// One stored changed file: `data` is gzip, then base64.
#[derive(Debug, Clone)]
pub struct StoredFile {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    pub data: String,
}

/// The sha256 that identifies a set of files, whatever order they come in.
#[must_use]
pub fn digest<'a>(files: impl IntoIterator<Item = (&'a str, &'a str, u64)>) -> String {
    let mut lines: Vec<String> = files
        .into_iter()
        .map(|(path, sha256, size)| format!("{sha256} {size} {path}\n"))
        .collect();
    lines.sort_unstable();
    sha256_hex(lines.concat().as_bytes())
}

/// What a job's result line says about its change set.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Manifest {
    pub count: usize,
    pub total_bytes: u64,
    pub sha256: String,
    pub deleted: Vec<String>,
}

impl Manifest {
    /// Read the manifest of a succeeded job and check that the job ran on exactly this revision
    /// of this workspace.
    ///
    /// # Errors
    ///
    /// `WorkspaceError` when the result belongs to another workspace or revision, carries its
    /// files inline, has nothing to apply, or is over a cap.
    pub fn from_result(
        result: &Value,
        workspace_id: &str,
        revision: i64,
    ) -> Result<Self, WorkspaceError> {
        let snapshots = result
            .get("workspaces")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice);
        if snapshots.is_empty()
            || !snapshots.iter().all(|entry| {
                entry.get("id").and_then(Value::as_str) == Some(workspace_id)
                    && entry.get("revision").and_then(Value::as_i64) == Some(revision)
            })
        {
            return Err(WorkspaceError::EditConflict(format!(
                "the job did not run on workspace {workspace_id} at revision {revision} only"
            )));
        }
        if result
            .get("files")
            .and_then(Value::as_array)
            .is_some_and(|files| !files.is_empty())
        {
            return Err(WorkspaceError::Invalid(
                "the job result carries its files inline; send them as ops".to_owned(),
            ));
        }
        let mut manifest = Self::default();
        if let Some(artifact) = result.get("files_artifact") {
            let count = artifact.get("count").and_then(Value::as_u64);
            let total_bytes = artifact.get("total_bytes").and_then(Value::as_u64);
            let sha256 = artifact.get("sha256").and_then(Value::as_str);
            let (Some(count), Some(total_bytes), Some(sha256)) = (count, total_bytes, sha256)
            else {
                return Err(WorkspaceError::Invalid(
                    "the job's files_artifact has no sha256: run the job again with a current runner"
                        .to_owned(),
                ));
            };
            manifest.count = usize::try_from(count).unwrap_or(usize::MAX);
            manifest.total_bytes = total_bytes;
            sha256.clone_into(&mut manifest.sha256);
        }
        if let Some(deleted) = result.get("deleted_files").and_then(Value::as_array) {
            for path in deleted {
                let path = path.as_str().ok_or_else(|| {
                    WorkspaceError::Invalid("deleted_files must be a list of paths".to_owned())
                })?;
                manifest.deleted.push(path.to_owned());
            }
        }
        if manifest.count == 0 && manifest.deleted.is_empty() {
            return Err(WorkspaceError::Invalid(
                "the job changed no file that can be applied".to_owned(),
            ));
        }
        if manifest.count > MAX_FILES
            || manifest.total_bytes > MAX_BYTES
            || manifest.deleted.len() > MAX_DELETED
        {
            return Err(WorkspaceError::TooLarge(format!(
                "the job changed {} file(s) ({} bytes) and deleted {}; one apply takes at most \
                 {MAX_FILES} files, {MAX_BYTES} bytes and {MAX_DELETED} deletions",
                manifest.count,
                manifest.total_bytes,
                manifest.deleted.len()
            )));
        }
        Ok(manifest)
    }

    /// Verify the stored files against the manifest and return the edit batch: deletions first, so
    /// a file may take the place of a deleted directory and the other way round.
    ///
    /// # Errors
    ///
    /// `WorkspaceError::Invalid` when the set differs from the manifest, a path occurs twice, or
    /// a file's bytes do not have the declared size and sha256.
    pub fn verified_ops(self, files: Vec<StoredFile>) -> Result<Vec<EditOp>, WorkspaceError> {
        let total = files
            .iter()
            .fold(0u64, |sum, file| sum.saturating_add(file.size));
        let sealed = digest(
            files
                .iter()
                .map(|file| (file.path.as_str(), file.sha256.as_str(), file.size)),
        );
        if files.len() != self.count
            || total != self.total_bytes
            || (self.count > 0 && sealed != self.sha256)
        {
            return Err(WorkspaceError::Invalid(format!(
                "the stored files ({} files, {total} bytes) are not the set the job reported \
                 ({} files, {} bytes)",
                files.len(),
                self.count,
                self.total_bytes
            )));
        }
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for path in self
            .deleted
            .iter()
            .chain(files.iter().map(|file| &file.path))
        {
            if !seen.insert(path) {
                return Err(WorkspaceError::Invalid(format!(
                    "the job names {path:?} more than once"
                )));
            }
        }
        for file in &files {
            let bytes = decode_gzip_base64(&file.path, &file.data)?;
            if u64::try_from(bytes.len()).ok() != Some(file.size)
                || sha256_hex(&bytes) != file.sha256
            {
                return Err(WorkspaceError::Invalid(format!(
                    "stored file {:?} does not have its declared size and sha256",
                    file.path
                )));
            }
        }
        let mut ops: Vec<EditOp> = self
            .deleted
            .into_iter()
            .map(|path| EditOp::Delete { path })
            .collect();
        ops.extend(files.into_iter().map(|file| EditOp::Write {
            path: file.path,
            text: None,
            base64: Some(file.data),
            encoding: Some("gzip+base64".to_owned()),
            executable: None,
        }));
        Ok(ops)
    }
}

/// The first path of `ops` that would make one name both a file and a directory in a tree that has
/// the files `existing`. It happens when the job replaced a directory the change detection skips,
/// or a link, because such a removal is not in the set.
#[must_use]
pub fn collision<'a>(existing: &BTreeSet<String>, ops: &'a [EditOp]) -> Option<&'a str> {
    let deleted: BTreeSet<&str> = ops
        .iter()
        .filter_map(|op| match op {
            EditOp::Delete { path } => Some(path.as_str()),
            _ => None,
        })
        .collect();
    ops.iter().find_map(|op| {
        let EditOp::Write { path, .. } = op else {
            return None;
        };
        let below = format!("{path}/");
        let holds_files = existing
            .range(below.clone()..)
            .take_while(|other| other.starts_with(&below))
            .any(|other| !deleted.contains(other.as_str()));
        let under_a_file = path
            .match_indices('/')
            .any(|(end, _)| existing.contains(&path[..end]) && !deleted.contains(&path[..end]));
        (holds_files || under_a_file).then_some(path.as_str())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn stored(path: &str, text: &str) -> StoredFile {
        StoredFile {
            path: path.to_owned(),
            sha256: sha256_hex(text.as_bytes()),
            size: u64::try_from(text.len()).expect("size"),
            data: crate::runner::mutate::encode_gzip_base64(text.as_bytes()),
        }
    }

    fn result_for(files: &[StoredFile], deleted: &[&str]) -> Value {
        let sha256 = digest(
            files
                .iter()
                .map(|file| (file.path.as_str(), file.sha256.as_str(), file.size)),
        );
        json!({
            "workspaces": [{"id": "ws", "revision": 3}],
            "files_artifact": {
                "count": files.len(),
                "total_bytes": files.iter().map(|file| file.size).sum::<u64>(),
                "sha256": sha256
            },
            "deleted_files": deleted
        })
    }

    #[test]
    fn a_complete_set_becomes_deletions_then_writes() {
        let files = vec![stored("a", "one"), stored("b/c", "two")];
        let result = result_for(&files, &["b"]);
        let mut reversed = files.clone();
        reversed.reverse();
        let ops = Manifest::from_result(&result, "ws", 3)
            .and_then(|manifest| manifest.verified_ops(reversed))
            .expect("a complete set");
        assert!(matches!(&ops[0], EditOp::Delete { path } if path == "b"));
        assert_eq!(ops.len(), 3);
    }

    #[test]
    fn a_missing_altered_or_repeated_file_refuses_the_whole_set() {
        let files = vec![stored("a", "one"), stored("b", "two")];
        let manifest = Manifest::from_result(&result_for(&files, &[]), "ws", 3).expect("manifest");
        assert!(manifest.clone().verified_ops(files[..1].to_vec()).is_err());

        // Another file of the same size: only the digest tells them apart.
        let swapped = vec![files[0].clone(), stored("b", "TWO")];
        assert!(manifest.clone().verified_ops(swapped).is_err());

        // The row keeps its declared hash, but its bytes are different.
        let mut altered = files.clone();
        altered[1].data = stored("b", "TWO").data;
        assert!(manifest.verified_ops(altered).is_err());

        let twice = vec![stored("a", "one"), stored("a", "two")];
        let manifest = Manifest::from_result(&result_for(&twice, &[]), "ws", 3).expect("manifest");
        assert!(manifest.verified_ops(twice).is_err());
        let both = Manifest::from_result(&result_for(&files, &["a"]), "ws", 3).expect("manifest");
        assert!(both.verified_ops(files).is_err());
    }

    #[test]
    fn a_name_cannot_become_both_a_file_and_a_directory() {
        let existing: BTreeSet<String> =
            ["bin/tool", "docs/a.md", "link"].map(str::to_owned).into();
        let write = |path: &str| EditOp::Write {
            path: path.to_owned(),
            text: Some(String::new()),
            base64: None,
            encoding: None,
            executable: None,
        };
        let delete = |path: &str| EditOp::Delete {
            path: path.to_owned(),
        };
        assert_eq!(collision(&existing, &[write("bin")]), Some("bin"));
        assert_eq!(collision(&existing, &[write("link/x")]), Some("link/x"));
        assert_eq!(
            collision(&existing, &[delete("link"), write("link/x")]),
            None
        );
        assert_eq!(
            collision(&existing, &[delete("docs/a.md"), write("docs")]),
            None
        );
        assert_eq!(
            collision(&existing, &[write("docs/a.md"), write("bin2")]),
            None
        );
    }

    #[test]
    fn another_snapshot_an_unsealed_set_and_an_oversized_set_are_refused() {
        let files = vec![stored("a", "one")];
        let result = result_for(&files, &[]);
        assert!(Manifest::from_result(&result, "other", 3).is_err());
        assert!(Manifest::from_result(&result, "ws", 4).is_err());
        let mut two = result.clone();
        two["workspaces"] = json!([{"id": "ws", "revision": 3}, {"id": "other", "revision": 1}]);
        assert!(Manifest::from_result(&two, "ws", 3).is_err());

        let mut unsealed = result.clone();
        unsealed["files_artifact"] = json!({"count": 1, "total_bytes": 3});
        assert!(Manifest::from_result(&unsealed, "ws", 3).is_err());
        let mut inline = result.clone();
        inline["files"] = json!([{"path": "a"}]);
        assert!(Manifest::from_result(&inline, "ws", 3).is_err());

        let mut large = result.clone();
        large["files_artifact"]["count"] = json!(MAX_FILES + 1);
        assert!(matches!(
            Manifest::from_result(&large, "ws", 3),
            Err(WorkspaceError::TooLarge(_))
        ));
        large["files_artifact"]["count"] = json!(1);
        large["files_artifact"]["total_bytes"] = json!(MAX_BYTES + 1);
        assert!(matches!(
            Manifest::from_result(&large, "ws", 3),
            Err(WorkspaceError::TooLarge(_))
        ));
        let nothing = json!({"workspaces": [{"id": "ws", "revision": 3}]});
        assert!(Manifest::from_result(&nothing, "ws", 3).is_err());
    }
}
