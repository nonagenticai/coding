//! Stamp the build with the commit it was built from.
//!
//! `coding` is installed on a developer machine as a copy of one build (`~/.local/bin/coding`),
//! and nothing ties that copy to `origin/main`. Measured 2026-11-19: a client built from before
//! #17 (which added the transient-5xx retry) failed a push open on a 500 that the current client
//! rides out — and `coding --version` printed `0.1.0` for both, so the staleness was invisible.
//!
//! `CODING_PKG_VERSION` alone cannot answer "which build is this?", so the commit goes into the
//! binary. `unknown` is a first-class answer: a build from a source archive has no `.git`, and
//! inventing a SHA there would be worse than admitting it.
//!
//! When there is no `.git` (the image build: `.dockerignore` drops it), an explicit stamp is
//! accepted from the environment instead: the Dockerfile turns its `GIT_SHA` build arg into
//! `CODING_GIT_SHA`, and `GITHUB_SHA` is honoured for any other checkout-less CI build. The
//! stamp keeps the git path's shape — the first 12 characters of the commit sha.

use std::process::Command;

/// Length of the short commit sha the git path produces (`git rev-parse --short=12`). An
/// explicit environment stamp is truncated to the same width so an image build and a local
/// checkout print the same shape.
const SHORT_SHA: usize = 12;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // A checkout moves between commits without touching this file.
    println!("cargo:rerun-if-changed=.git/HEAD");
    println!("cargo:rerun-if-changed=.git/refs/heads");
    // The image build has no `.git` and passes the commit in instead.
    println!("cargo:rerun-if-env-changed=CODING_GIT_SHA");
    println!("cargo:rerun-if-env-changed=GITHUB_SHA");

    let git_sha = Command::new("git")
        .args(["rev-parse", "--short=12", "HEAD"])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty());

    let stamp = match git_sha {
        Some(sha) => {
            let dirty = Command::new("git")
                .args(["status", "--porcelain", "--untracked-files=no"])
                .output()
                .ok()
                .filter(|output| output.status.success())
                .is_some_and(|output| !output.stdout.is_empty());
            format!("{sha}{}", if dirty { "-dirty" } else { "" })
        }
        // No checkout: take an explicit stamp from the environment, never invent one.
        None => explicit_stamp().unwrap_or_else(|| "unknown".to_owned()),
    };
    println!("cargo:rustc-env=CODING_BUILD_STAMP={stamp}");
}

/// `CODING_GIT_SHA` (the Dockerfile's `GIT_SHA` build arg) first, then `GITHUB_SHA`. Empty or
/// whitespace-only values are ignored, and the value is cut to [`SHORT_SHA`] characters.
fn explicit_stamp() -> Option<String> {
    ["CODING_GIT_SHA", "GITHUB_SHA"]
        .into_iter()
        .find_map(|name| std::env::var(name).ok())
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
        .map(|text| text.chars().take(SHORT_SHA).collect::<String>())
}
