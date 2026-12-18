//! Bounded source-tree loading and mode dispatch for contract scans.
//!
//! The scanner is pure Rust: no network, no LLM, no shell, no subprocess. Files are walked in a
//! deterministic sorted order with file-count and per-file size caps; every cap hit is reported
//! so a partial scan can never read as complete.

use std::collections::BTreeMap;
use std::path::Path;

use crate::contracts::report::Report;
use crate::contracts::{ContractMode, ContractSpec, check, dead_surface, flow, graphql};

/// Maximum source files loaded for one contract job.
pub const MAX_CONTRACT_FILES: usize = 2_000;
/// Maximum bytes read from one source file.
pub const MAX_CONTRACT_FILE_BYTES: usize = 512 * 1024;
/// Raw walk cap before path/extension filtering.
pub const MAX_WALK_FILES: usize = 20_000;

const ALLOWED_EXTENSIONS: &[&str] = &[
    "py", "ts", "tsx", "js", "jsx", "mjs", "cjs", "svelte", "json", "graphql", "gql",
];

const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    ".svelte-kit",
    ".next",
    "dist",
    "build",
    ".worktrees",
    ".turbo",
    "vendor",
];

/// Source texts loaded for one contract scan.
#[derive(Debug, Clone, Default)]
pub struct LoadedTree {
    /// Repository-relative path to file text, in sorted order.
    pub texts: BTreeMap<String, String>,
    /// Files skipped by caps or decoding rules.
    pub skipped: usize,
    /// Whether the walk itself hit a cap.
    pub walk_capped: bool,
    /// Files skipped because they exceeded [`MAX_CONTRACT_FILE_BYTES`].
    pub skipped_large: usize,
    /// Files skipped because they were not valid UTF-8.
    pub skipped_non_utf8: usize,
    /// Whether the scan is complete (no cap hit, no skipped file).
    pub complete: bool,
}

impl LoadedTree {
    /// Build a tree from pre-loaded texts (used by unit tests and the runner).
    #[must_use]
    pub fn from_texts(texts: BTreeMap<String, String>) -> Self {
        Self {
            texts,
            skipped: 0,
            walk_capped: false,
            skipped_large: 0,
            skipped_non_utf8: 0,
            complete: true,
        }
    }

    /// Human reason when the tree is incomplete.
    #[must_use]
    pub fn incomplete_reason(&self) -> String {
        let mut parts = Vec::new();
        if self.walk_capped {
            parts.push(format!(
                "walk hit the {MAX_CONTRACT_FILES}-file / {MAX_WALK_FILES}-entry cap"
            ));
        }
        if self.skipped_large > 0 {
            parts.push(format!(
                "{} file(s) exceeded {MAX_CONTRACT_FILE_BYTES} bytes",
                self.skipped_large
            ));
        }
        if self.skipped_non_utf8 > 0 {
            parts.push(format!(
                "{} file(s) were not valid UTF-8",
                self.skipped_non_utf8
            ));
        }
        if parts.is_empty() {
            "scan scope was incomplete".to_owned()
        } else {
            {
                let reason = parts.join("; ");
                format!("scan incomplete: {reason}")
            }
        }
    }
}

/// Whether a path belongs to test/plumbing directories that never attribute consumption.
#[must_use]
pub fn is_test_path(file: &str) -> bool {
    let parts: Vec<&str> = file.split('/').collect();
    if parts.iter().any(|part| {
        matches!(
            *part,
            "tests" | "test" | "__tests__" | "alembic" | "migrations" | "scripts"
        )
    }) {
        return true;
    }
    let basename = parts.last().copied().unwrap_or(file);
    basename.starts_with("test_")
        || basename.ends_with("_test.py")
        || basename == "conftest.py"
        || basename.ends_with(".test.ts")
        || basename.ends_with(".spec.ts")
        || basename.ends_with(".test.js")
        || basename.ends_with(".spec.js")
        || basename.ends_with(".d.ts")
}

fn extension_of(path: &str) -> Option<&str> {
    path.rsplit_once('.').map(|(_, ext)| ext)
}

fn in_scope(rel: &str, paths: &[String]) -> bool {
    if paths.is_empty() {
        return true;
    }
    paths
        .iter()
        .any(|prefix| rel == prefix || rel.starts_with(&format!("{prefix}/")))
}

/// Load source texts under `root`, restricted to `paths` (empty = whole tree).
#[must_use]
pub fn load_tree(root: &Path, paths: &[String]) -> LoadedTree {
    let mut tree = LoadedTree {
        complete: true,
        ..LoadedTree::default()
    };
    let mut stack = vec![(root.to_path_buf(), String::new())];
    let mut walked = 0usize;
    let mut candidates: Vec<String> = Vec::new();
    while let Some((dir, rel_prefix)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut names: Vec<_> = entries.filter_map(Result::ok).collect();
        names.sort_by_key(std::fs::DirEntry::file_name);
        // Push directories in reverse so traversal order is sorted.
        let mut directories = Vec::new();
        for entry in names {
            if walked >= MAX_WALK_FILES {
                tree.walk_capped = true;
                tree.complete = false;
                break;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_symlink() {
                continue;
            }
            let rel = if rel_prefix.is_empty() {
                name.clone()
            } else {
                format!("{rel_prefix}/{name}")
            };
            if file_type.is_dir() {
                if !SKIP_DIRS.contains(&name.as_str()) {
                    directories.push((entry.path(), rel));
                }
                continue;
            }
            if !file_type.is_file() {
                continue;
            }
            walked += 1;
            let Some(ext) = extension_of(&rel) else {
                continue;
            };
            if !ALLOWED_EXTENSIONS.contains(&ext) || !in_scope(&rel, paths) {
                continue;
            }
            if candidates.len() >= MAX_CONTRACT_FILES {
                tree.walk_capped = true;
                tree.complete = false;
                break;
            }
            candidates.push(rel);
        }
        for directory in directories.into_iter().rev() {
            stack.push(directory);
        }
    }
    candidates.sort();
    for rel in candidates {
        let path = root.join(&rel);
        let Ok(metadata) = std::fs::metadata(&path) else {
            tree.skipped += 1;
            tree.complete = false;
            continue;
        };
        let len = usize::try_from(metadata.len()).unwrap_or(usize::MAX);
        if len > MAX_CONTRACT_FILE_BYTES {
            tree.skipped += 1;
            tree.skipped_large += 1;
            tree.complete = false;
            continue;
        }
        if let Ok(bytes) = std::fs::read(&path) {
            if let Ok(text) = String::from_utf8(bytes) {
                tree.texts.insert(rel, text);
            } else {
                tree.skipped += 1;
                tree.skipped_non_utf8 += 1;
                tree.complete = false;
            }
        } else {
            tree.skipped += 1;
            tree.complete = false;
        }
    }
    tree
}

/// Execute one contract spec over a materialised tree.
#[must_use]
pub fn run(root: &Path, spec: &ContractSpec) -> Report {
    let tree = load_tree(root, &spec.paths);
    run_loaded(&tree, spec.mode)
}

/// Execute one mode over an already loaded tree.
#[must_use]
pub fn run_loaded(tree: &LoadedTree, mode: ContractMode) -> Report {
    match mode {
        ContractMode::Check => check::run(tree),
        ContractMode::DeadSurface => dead_surface::run(tree),
        ContractMode::Flow => flow::run(tree),
        ContractMode::Graphql => graphql::run_mode(tree),
    }
}
