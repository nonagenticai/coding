//! Deterministic three-way tree merge with bounded conflict reports.
//!
//! The merge is pure over in-memory [`Tree`] values: no database, no process and no network.
//! Text files are merged line-by-line with `similar::TextMerge`; conflicts are never resolved
//! automatically and are materialised with standard conflict markers so edit/read operations can
//! resolve them. Binary or modify/delete conflicts keep a materialised side and are reported as
//! conflicts too.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use similar::TextMerge;

use crate::workspace::{Tree, TreeFile, is_binary, sha256_hex};

/// Conflicting paths named in one response report.
pub const MAX_REPORTED_CONFLICT_PATHS: usize = 100;
/// Conflicting paths remembered in the in-progress operation state.
pub const MAX_STORED_CONFLICT_PATHS: usize = 5_000;
/// Conflict hunks reported per path.
pub const MAX_HUNKS_PER_PATH: usize = 20;
/// Lines reported per conflict hunk.
pub const MAX_HUNK_LINES: usize = 200;

/// One conflicting hunk rendered with markers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictHunk {
    /// 1-based line in the materialised file where the `<<<<<<<` marker starts.
    pub start_line: usize,
    /// Bounded marker block lines (without trailing newlines).
    pub lines: Vec<String>,
}

/// One conflicting path recorded for an in-progress merge or rebase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictEntry {
    /// Workspace-relative path.
    pub path: String,
    /// Binary or symlink conflict: markers are not written, resolution needs a content change.
    pub binary: bool,
    /// Hash of the materialised (marker) content; unchanged content is still unresolved.
    pub materialized_sha256: String,
    /// Bounded hunks. Empty only for a `binary` conflict and for paths beyond the reported bound,
    /// which set `truncated`.
    #[serde(default)]
    pub hunks: Vec<ConflictHunk>,
}

/// The result of merging two descendant trees against their common base.
#[derive(Debug, Clone)]
pub struct MergeOutcome {
    /// Merged tree with conflict markers materialised for every conflicting text path.
    pub tree: Tree,
    /// Conflicts in path order, bounded by [`MAX_STORED_CONFLICT_PATHS`].
    pub conflicts: Vec<ConflictEntry>,
    /// Whether the reported conflicts/hunks were bounded.
    pub truncated: bool,
}

/// More conflicting paths than the operation state can remember.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooManyConflicts {
    /// Total conflicting paths encountered before the bound was reached.
    pub count: usize,
}

fn files_equal(left: Option<&TreeFile>, right: Option<&TreeFile>) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(left), Some(right)) => {
            left.data == right.data
                && left.executable == right.executable
                && left.symlink == right.symlink
        }
        _ => false,
    }
}

/// Sanitise a conflict marker label: newlines and carriage returns become spaces.
fn sanitize_label(label: &str) -> String {
    label
        .chars()
        .map(|ch| if ch == '\n' || ch == '\r' { ' ' } else { ch })
        .take(120)
        .collect()
}

/// Render a modify/delete conflict block with markers.
fn marker_block(ours: Option<&str>, theirs: Option<&str>, theirs_label: &str) -> String {
    let mut out = String::new();
    out.push_str("<<<<<<< HEAD\n");
    if let Some(text) = ours {
        out.push_str(text);
        if !text.is_empty() && !text.ends_with('\n') {
            out.push('\n');
        }
    }
    out.push_str("=======\n");
    if let Some(text) = theirs {
        out.push_str(text);
        if !text.is_empty() && !text.ends_with('\n') {
            out.push('\n');
        }
    }
    out.push_str(">>>>>>> ");
    out.push_str(&sanitize_label(theirs_label));
    out.push('\n');
    out
}

/// Parse conflict marker blocks from a rendered file into bounded hunks.
fn parse_conflict_hunks(
    text: &str,
    max_hunks: usize,
    max_lines: usize,
) -> (Vec<ConflictHunk>, bool) {
    let mut hunks: Vec<ConflictHunk> = Vec::new();
    let mut truncated = false;
    let mut current: Option<(usize, Vec<String>)> = None;
    for (index, line) in text.lines().enumerate() {
        if line.starts_with(">>>>>>>") {
            if let Some((_, lines)) = current.as_mut() {
                if lines.len() < max_lines {
                    lines.push(line.to_owned());
                } else {
                    truncated = true;
                }
            }
            if let Some((start_line, lines)) = current.take() {
                hunks.push(ConflictHunk { start_line, lines });
            }
            continue;
        }
        if let Some((_, lines)) = current.as_mut() {
            if lines.len() < max_lines {
                lines.push(line.to_owned());
            } else {
                truncated = true;
            }
            continue;
        }
        if line.starts_with("<<<<<<<") {
            if hunks.len() >= max_hunks {
                truncated = true;
                break;
            }
            current = Some((index + 1, vec![line.to_owned()]));
        }
    }
    (hunks, truncated)
}

/// Whether bytes contain a conflict block: an opening, a separator and a closing marker line, in
/// that order. A single `=======` is ordinary text, such as a heading underline.
#[must_use]
pub fn has_conflict_markers(data: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(data) else {
        return false;
    };
    let mut lines = text.lines();
    lines.any(|line| line.starts_with("<<<<<<<"))
        && lines.any(|line| line == "=======")
        && lines.any(|line| line.starts_with(">>>>>>>"))
}

fn text_of(file: Option<&TreeFile>) -> Option<&str> {
    let file = file?;
    if file.symlink || is_binary(&file.data) {
        return None;
    }
    std::str::from_utf8(&file.data).ok()
}

#[allow(clippy::too_many_arguments)] // reason: one path's merge inputs and outputs.
#[allow(clippy::too_many_lines)] // reason: one path loop handling clean, text, modify/delete and binary cases.
fn merge_path(
    path: &str,
    base: Option<&TreeFile>,
    ours: Option<&TreeFile>,
    theirs: Option<&TreeFile>,
    theirs_label: &str,
    tree: &mut Tree,
    conflicts: &mut Vec<ConflictEntry>,
    truncated: &mut bool,
) -> Result<(), TooManyConflicts> {
    if files_equal(ours, theirs) {
        if let Some(file) = ours {
            tree.insert(path.to_owned(), file.clone());
        }
        return Ok(());
    }
    if files_equal(ours, base) {
        if let Some(file) = theirs {
            tree.insert(path.to_owned(), file.clone());
        }
        return Ok(());
    }
    if files_equal(theirs, base) {
        if let Some(file) = ours {
            tree.insert(path.to_owned(), file.clone());
        }
        return Ok(());
    }
    let index = conflicts.len();
    let report_hunks = index < MAX_REPORTED_CONFLICT_PATHS;

    let (materialized, binary, hunks, hunk_truncated) = match (ours, theirs) {
        (Some(ours_file), Some(theirs_file)) => {
            let executable = match base {
                Some(base) if base.executable == ours_file.executable => theirs_file.executable,
                Some(_) => ours_file.executable,
                // Both sides added the file.
                None => ours_file.executable || theirs_file.executable,
            };
            let base_text = text_of(base);
            let ours_text = text_of(Some(ours_file));
            let theirs_text = text_of(Some(theirs_file));
            match (ours_text, theirs_text) {
                (Some(ours_text), Some(theirs_text)) if base.is_none() || base_text.is_some() => {
                    let base_text = base_text.unwrap_or("");
                    let mut merge = TextMerge::from_lines(base_text, ours_text, theirs_text);
                    merge.labels("base", "HEAD", theirs_label);
                    let conflicted = merge.is_conflicted();
                    let rendered = merge.to_string();
                    if conflicted {
                        let (hunks, hunk_truncated) = if report_hunks {
                            parse_conflict_hunks(&rendered, MAX_HUNKS_PER_PATH, MAX_HUNK_LINES)
                        } else {
                            (Vec::new(), false)
                        };
                        (
                            TreeFile::regular(rendered.into_bytes(), executable),
                            false,
                            hunks,
                            hunk_truncated,
                        )
                    } else {
                        // Both sides changed the file in different places.
                        let merged = TreeFile::regular(rendered.into_bytes(), executable);
                        tree.insert(path.to_owned(), merged);
                        return Ok(());
                    }
                }
                _ => (
                    TreeFile::regular(ours_file.data.clone(), ours_file.executable),
                    true,
                    Vec::new(),
                    false,
                ),
            }
        }
        (ours_opt, theirs_opt) => {
            let ours_file = ours_opt;
            let theirs_file = theirs_opt;
            let present = ours_file.or(theirs_file);
            let present_executable = present.is_some_and(|file| file.executable);
            let present_symlink = present.is_some_and(|file| file.symlink);
            let present_binary = present.is_none_or(|file| file.symlink || is_binary(&file.data));
            if present_binary {
                let file =
                    present.map_or_else(|| TreeFile::regular(Vec::new(), false), Clone::clone);
                (file, true, Vec::new(), false)
            } else {
                let ours_text = text_of(ours_file);
                let theirs_text = text_of(theirs_file);
                let rendered = marker_block(ours_text, theirs_text, theirs_label);
                let (hunks, hunk_truncated) = if report_hunks {
                    parse_conflict_hunks(&rendered, MAX_HUNKS_PER_PATH, MAX_HUNK_LINES)
                } else {
                    (Vec::new(), false)
                };
                (
                    TreeFile::regular(
                        rendered.into_bytes(),
                        present_executable && !present_symlink,
                    ),
                    false,
                    hunks,
                    hunk_truncated,
                )
            }
        }
    };
    if index >= MAX_STORED_CONFLICT_PATHS {
        return Err(TooManyConflicts { count: index + 1 });
    }
    if hunk_truncated || !report_hunks {
        *truncated = true;
    }
    let entry = ConflictEntry {
        path: path.to_owned(),
        binary,
        materialized_sha256: sha256_hex(&materialized.data),
        hunks,
    };
    conflicts.push(entry);
    tree.insert(path.to_owned(), materialized);
    Ok(())
}

/// Three-way merge `ours` and `theirs` against their `base`, never auto-resolving conflicts.
///
/// # Errors
///
/// `TooManyConflicts` when the conflict count exceeds [`MAX_STORED_CONFLICT_PATHS`].
pub fn merge_trees(
    base: &Tree,
    ours: &Tree,
    theirs: &Tree,
    theirs_label: &str,
) -> Result<MergeOutcome, TooManyConflicts> {
    let mut paths: BTreeSet<&String> = BTreeSet::new();
    paths.extend(base.keys());
    paths.extend(ours.keys());
    paths.extend(theirs.keys());
    let mut tree = Tree::new();
    let mut conflicts: Vec<ConflictEntry> = Vec::new();
    let mut truncated = false;
    let label = sanitize_label(theirs_label);
    for path in paths {
        merge_path(
            path,
            base.get(path),
            ours.get(path),
            theirs.get(path),
            &label,
            &mut tree,
            &mut conflicts,
            &mut truncated,
        )?;
    }
    Ok(MergeOutcome {
        tree,
        conflicts,
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(text: &str) -> TreeFile {
        TreeFile::regular(text.as_bytes().to_vec(), false)
    }

    fn tree(entries: &[(&str, &str)]) -> Tree {
        entries
            .iter()
            .map(|(path, text)| ((*path).to_owned(), file(text)))
            .collect()
    }

    #[test]
    fn non_overlapping_changes_merge_cleanly() {
        let base = tree(&[("a.txt", "one\n")]);
        let ours = tree(&[("a.txt", "one\n"), ("ours.txt", "o\n")]);
        let theirs = tree(&[("a.txt", "one\n"), ("theirs.txt", "t\n")]);
        let outcome = merge_trees(&base, &ours, &theirs, "main").expect("merge");
        assert_eq!(outcome.conflicts.len(), 0);
        assert!(outcome.tree.contains_key("ours.txt"));
        assert!(outcome.tree.contains_key("theirs.txt"));
    }

    #[test]
    fn same_line_changes_conflict_with_markers() {
        let base = tree(&[("a.txt", "one\ntwo\nthree\n")]);
        let ours = tree(&[("a.txt", "one\nTWO OURS\nthree\n")]);
        let theirs = tree(&[("a.txt", "one\nTWO THEIRS\nthree\n")]);
        let outcome = merge_trees(&base, &ours, &theirs, "main").expect("merge");
        assert_eq!(outcome.conflicts.len(), 1);
        let entry = &outcome.conflicts[0];
        assert_eq!(entry.path, "a.txt");
        assert!(!entry.binary);
        assert_eq!(entry.hunks.len(), 1);
        let text = String::from_utf8(outcome.tree["a.txt"].data.clone()).expect("utf8");
        assert!(text.contains("<<<<<<< HEAD"));
        assert!(text.contains("TWO OURS"));
        assert!(text.contains("======="));
        assert!(text.contains("TWO THEIRS"));
        assert!(text.contains(">>>>>>> main"));
        assert!(has_conflict_markers(&outcome.tree["a.txt"].data));
    }

    #[test]
    fn changes_to_other_lines_of_one_file_are_no_conflict() {
        let base = tree(&[("a.txt", "1\n2\n3\n4\n5\n")]);
        let ours = tree(&[("a.txt", "one\n2\n3\n4\n5\n")]);
        let mut theirs = tree(&[("a.txt", "1\n2\n3\n4\nfive\n")]);
        theirs.get_mut("a.txt").expect("file").executable = true;
        let outcome = merge_trees(&base, &ours, &theirs, "main").expect("merge");
        assert_eq!(outcome.conflicts.len(), 0);
        assert!(!outcome.truncated);
        let merged = &outcome.tree["a.txt"];
        assert_eq!(merged.data, b"one\n2\n3\n4\nfive\n");
        assert!(merged.executable);
    }

    #[test]
    fn every_conflict_names_its_lines_or_is_binary() {
        let base = tree(&[("both", "0\n"), ("deleted", "0\n"), ("raw", "0\n")]);
        let mut ours = tree(&[("added", "1\n"), ("both", "1\n"), ("raw", "1\n")]);
        ours.get_mut("raw").expect("file").data = vec![0, 1];
        let theirs = tree(&[
            ("added", "2\n"),
            ("both", "2\n"),
            ("deleted", "2\n"),
            ("raw", "2\n"),
        ]);
        let outcome = merge_trees(&base, &ours, &theirs, "main").expect("merge");
        let found: Vec<(&str, bool)> = outcome
            .conflicts
            .iter()
            .map(|entry| (entry.path.as_str(), entry.binary))
            .collect();
        assert_eq!(
            found,
            [
                ("added", false),
                ("both", false),
                ("deleted", false),
                ("raw", true)
            ]
        );
        for entry in &outcome.conflicts {
            assert_eq!(entry.hunks.is_empty(), entry.binary, "{}", entry.path);
        }
    }

    #[test]
    fn only_a_whole_block_is_a_conflict() {
        let block = b"a\n<<<<<<< HEAD\nours\n=======\ntheirs\n>>>>>>> main\n";
        assert!(has_conflict_markers(block));
        for text in [
            "Title\n=======\n\nbody\n",
            "<<<<<<< an example\ntext\n",
            ">>>>>>> main\n=======\n<<<<<<< HEAD\n",
        ] {
            assert!(!has_conflict_markers(text.as_bytes()), "{text}");
        }
    }
}
