//! U30 — the runner image split: a stable toolchain base image (`images/runner-base/Dockerfile`,
//! `runner-base-image.yml`) and a thin per-merge runner image (`images/runner/Dockerfile`) built
//! on the same digest-pinned base as the dev-env image.
//!
//! These are IMAGE-DEFINITION checks: they read the Dockerfiles, the workflows and the docs. The
//! real builds are proven by `runner-base-image.yml`, `runner-image.yml` and `dev-env-image.yml`
//! on GitHub-hosted CI, and the cold-pull measurement is a live Batch 3 proof.

use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn repo_file(relative: &str) -> String {
    let path = repo_root().join(relative);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

/// Value of the first `ARG <name>=<value>` line in a Dockerfile.
fn arg_default(dockerfile: &str, name: &str) -> Option<String> {
    let prefix = format!("ARG {name}=");
    dockerfile.lines().find_map(|line| {
        line.trim()
            .strip_prefix(&prefix)
            .map(|value| value.trim().to_owned())
    })
}

/// Non-comment, non-blank Dockerfile lines (the instructions, trimmed).
fn instructions(dockerfile: &str) -> Vec<&str> {
    dockerfile
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect()
}

/// Logical Dockerfile lines: comments dropped, backslash continuations joined into one line.
fn logical_lines(dockerfile: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for raw in dockerfile.lines() {
        let trimmed = raw.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_suffix('\\') {
            current.push_str(rest.trim_end());
            current.push(' ');
        } else {
            current.push_str(trimmed);
            out.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

fn base_pin(dockerfile: &str) -> String {
    arg_default(dockerfile, "RUNNER_BASE_IMAGE").expect("ARG RUNNER_BASE_IMAGE default")
}

fn assert_sha256(reference: &str) -> &str {
    let digest = reference
        .rsplit("sha256:")
        .next()
        .unwrap_or_else(|| panic!("no sha256: in {reference}"));
    assert_eq!(digest.len(), 64, "sha256:<64 hex>: {reference}");
    assert!(
        digest.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "{reference}"
    );
    digest
}

// @verify=CC-U30-01
#[test]
fn base_image_definition_has_toolchain_and_no_runner_binary() {
    let dockerfile = repo_file("images/runner-base/Dockerfile");
    let body = instructions(&dockerfile);

    // The runtime stage is postgres:19 pinned by digest (the tag is mutable).
    let from_postgres = body
        .iter()
        .find(|line| line.starts_with("FROM postgres:19"))
        .expect("base runtime stage is FROM postgres:19");
    assert!(
        from_postgres.starts_with("FROM postgres:19@sha256:"),
        "postgres:19 must be digest-pinned: {from_postgres}"
    );
    assert_sha256(from_postgres);

    // Every toolchain/tool the runner image carried lives in the base.
    for needle in [
        "rustup",
        "llvm-tools-preview",
        "sqlx-cli",
        "cargo-llvm-cov",
        "sccache",
        "cargo-nextest",
        "betterleaks",
        "cargo-audit",
        "cargo-deny",
        "grype",
        "trivy",
        "syft",
        "semgrep-rules",
        "pnpm",
        "eslint",
        "prettier",
        "typescript",
        "oven/bun",
        "golang:",
        "eclipse-temurin",
        "maven:",
        "gradle:",
        "google-java-format",
        "dotnet/sdk",
        "ghcr.io/astral-sh/uv",
        "uv python install 3.14",
        "uv python install 3.12",
        "uv python install 3.13",
        "ruff==",
        "pip-audit",
        "pytest",
        "gcovr",
        "semgrep==",
        "build-essential",
        "ca-certificates",
        "clang-format",
        "cmake",
        "git",
        "perl",
        "pkg-config",
        "redis-server",
        "chromium",
        "ffmpeg",
        "fonts-dejavu-core",
    ] {
        assert!(
            dockerfile.contains(needle),
            "images/runner-base/Dockerfile carries the toolchain: missing {needle}"
        );
    }

    // The fleet betterleaks config moved with the toolchain.
    assert!(
        dockerfile
            .contains("COPY images/runner-base/betterleaks-fleet.toml /opt/betterleaks/fleet.toml"),
        "the base copies the fleet config from images/runner-base/"
    );
    assert!(
        repo_root()
            .join("images/runner-base/betterleaks-fleet.toml")
            .is_file(),
        "images/runner-base/betterleaks-fleet.toml exists"
    );
    assert!(
        !repo_root()
            .join("images/runner/betterleaks-fleet.toml")
            .exists(),
        "the fleet config no longer lives under images/runner/"
    );

    // No coding-runner binary: not built, not copied; the smoke asserts it is absent.
    for line in &body {
        if line.contains("coding-runner") {
            assert!(
                line.contains("test ! -e /usr/local/bin/coding-runner"),
                "the base image must not carry the coding-runner binary: {line}"
            );
        }
    }
    assert!(
        dockerfile.contains("test ! -e /usr/local/bin/coding-runner"),
        "the base smoke proves coding-runner is absent"
    );
    assert!(
        !body.iter().any(|line| line.starts_with("ENTRYPOINT")),
        "the base declares no ENTRYPOINT; consumers set their own"
    );
    assert!(body.contains(&"WORKDIR /tmp"));
    assert!(body.contains(&"USER 65532:65532"));
}

/// Browser and film tests need more than the packages: Chromium must start without its own
/// sandbox, `CHROME_BIN` must name it, and the build must fail when a filter goes missing.
#[test]
fn base_image_proves_its_browser_and_ffmpeg() {
    let dockerfile = repo_file("images/runner-base/Dockerfile");
    let lines = logical_lines(&dockerfile);
    assert!(
        lines
            .iter()
            .any(|line| line.contains("apt-get install") && line.contains(" chromium ")),
        "chromium is an installed package"
    );
    assert!(
        lines.iter().any(|line| line.contains("--no-sandbox")
            && line.contains("--disable-dev-shm-usage")
            && line.contains("/etc/chromium.d/")),
        "the launcher starts under uid 65532 without capabilities"
    );
    assert!(lines.contains(&"ENV CHROME_BIN=/usr/bin/chromium".to_owned()));
    for filter in [
        "drawtext",
        "subtitles",
        "loudnorm",
        "xfade",
        "sidechaincompress",
    ] {
        assert!(
            lines
                .iter()
                .any(|line| line.contains("for filter in") && line.contains(filter)),
            "the image build checks ffmpeg's {filter} filter"
        );
    }

    let workflow = repo_file(".github/workflows/runner-base-image.yml");
    for needle in [
        "--read-only",
        "--cap-drop ALL",
        "no-new-privileges",
        "--dump-dom",
        "ffprobe -v error",
    ] {
        assert!(
            workflow.contains(needle),
            "the smoke runs like a job Pod: missing {needle}"
        );
    }
}

/// The runtime stage is the only stage whose packages ship in the runner image, and the build
/// comment names `jq/curl` too: asserting over the whole Dockerfile would pass even when the
/// runtime install and smoke are deleted. Pin the runtime apt-get line and both smoke commands.
// @verify=CC-U30-01
// @verify=MCP-3-UTILS
#[test]
fn base_image_runtime_installs_and_smokes_jq_and_curl() {
    let dockerfile = repo_file("images/runner-base/Dockerfile");
    let lines = logical_lines(&dockerfile);
    let runtime_from = lines
        .iter()
        .rposition(|line| line.starts_with("FROM postgres:19@sha256:"))
        .expect("base runtime stage is FROM postgres:19@sha256:");
    let runtime = &lines[runtime_from..];

    let install = runtime
        .iter()
        .find(|line| line.contains("apt-get install"))
        .expect("the runtime stage installs packages with apt-get");
    let packages: Vec<&str> = install.split_whitespace().collect();
    for package in ["curl", "jq"] {
        assert!(
            packages.contains(&package),
            "runtime-stage apt-get install lacks {package}: {install}"
        );
    }

    let smoke = runtime
        .iter()
        .find(|line| line.starts_with("RUN ") && line.contains("jq --version"))
        .expect("the runtime-stage build smoke runs jq --version");
    assert!(
        smoke.contains("curl --version"),
        "runtime-stage build smoke lacks curl --version: {smoke}"
    );

    let workflow = repo_file(".github/workflows/runner-base-image.yml");
    for command in ["jq --version", "curl --version"] {
        assert!(
            workflow.contains(command),
            "runner-base-image.yml smoke lacks {command}"
        );
    }
}

// @verify=CC-U30-01
#[test]
fn base_rust_toolchain_matches_rust_toolchain_toml() {
    let toolchain = repo_file("rust-toolchain.toml");
    let channel = toolchain
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("channel")
                .and_then(|rest| rest.trim().strip_prefix('='))
                .map(|value| value.trim().trim_matches('"').to_owned())
        })
        .expect("rust-toolchain.toml names a channel");
    assert!(!channel.is_empty(), "rust-toolchain.toml channel");

    let base = repo_file("images/runner-base/Dockerfile");
    assert_eq!(
        arg_default(&base, "RUST_TOOLCHAIN").as_deref(),
        Some(channel.as_str()),
        "images/runner-base/Dockerfile ARG RUST_TOOLCHAIN equals rust-toolchain.toml channel"
    );
    assert!(
        logical_lines(&base).iter().any(|line| {
            line.starts_with("ENV ") && line.contains("RUSTUP_TOOLCHAIN=${RUST_TOOLCHAIN}")
        }),
        "the base pins ENV RUSTUP_TOOLCHAIN=${{RUST_TOOLCHAIN}} so a target repo cannot make \
         rustup download mid-job"
    );
    assert_eq!(
        arg_default(&repo_file("Dockerfile"), "RUST_TOOLCHAIN").as_deref(),
        Some(channel.as_str()),
        "the control-plane Dockerfile RUST_TOOLCHAIN moves with rust-toolchain.toml"
    );
}

// @verify=CC-U30-02
#[test]
fn runner_dockerfile_is_thin_and_pins_the_base_digest() {
    let dockerfile = repo_file("images/runner/Dockerfile");
    let body = instructions(&dockerfile);

    let pin = base_pin(&dockerfile);
    assert!(
        pin.starts_with("ghcr.io/nonagenticai/coding-runner-base@sha256:"),
        "runner pins the base by digest: {pin}"
    );
    assert_sha256(&pin);

    // Both stages are the pinned base: the build stage compiles with the base's toolchain/glibc.
    let froms: Vec<&str> = body
        .iter()
        .filter(|line| line.starts_with("FROM "))
        .copied()
        .collect();
    assert_eq!(
        froms,
        vec![
            "FROM ${RUNNER_BASE_IMAGE} AS build",
            "FROM ${RUNNER_BASE_IMAGE}",
        ],
        "the thin runner has exactly two stages, both FROM the pinned base"
    );

    for needle in [
        "cargo build --release --locked --bin coding-runner",
        "--bin coding-cache-proxy",
        "COPY --from=build /out/coding-runner /usr/local/bin/coding-runner",
        "COPY --from=build /out/coding-cache-proxy /usr/local/bin/coding-cache-proxy",
        "RUN coding-runner --version",
        "coding-cache-proxy --version",
        "ENTRYPOINT [\"/usr/local/bin/coding-runner\"]",
    ] {
        assert!(
            dockerfile.contains(needle),
            "thin runner Dockerfile must contain {needle}"
        );
    }

    // Thin: no toolchain installation or language base stage lives in this image any more.
    for forbidden in [
        "rustup",
        "apt-get install",
        "FROM debian",
        "FROM postgres",
        "FROM node",
        "FROM golang",
        "FROM maven",
        "FROM gradle",
        "FROM eclipse-temurin",
        "FROM oven/bun",
        "FROM mcr.microsoft.com",
        "semgrep-rules",
    ] {
        assert!(
            !dockerfile.contains(forbidden),
            "the thin runner must not carry the toolchain: found {forbidden}"
        );
    }
    assert!(
        arg_default(&dockerfile, "RUST_TOOLCHAIN").is_none(),
        "the toolchain pin lives in images/runner-base/Dockerfile only"
    );
}

// @verify=CC-U30-04
#[test]
fn dev_env_dockerfile_pins_the_same_base_digest() {
    let dockerfile = repo_file("images/dev-env/Dockerfile");
    let pin = base_pin(&dockerfile);
    assert!(
        pin.starts_with("ghcr.io/nonagenticai/coding-runner-base@sha256:"),
        "dev-env pins the base by digest: {pin}"
    );
    assert_sha256(&pin);
    assert!(
        dockerfile.contains("FROM ${RUNNER_BASE_IMAGE}"),
        "dev-env builds FROM the pinned base"
    );
    assert!(
        !dockerfile.contains("ARG RUNNER_IMAGE"),
        "the stale ARG RUNNER_IMAGE pin is gone"
    );
    assert!(
        !dockerfile.contains("${RUNNER_IMAGE}"),
        "dev-env no longer builds from the runner image"
    );
    assert!(
        !dockerfile.contains("/usr/local/bin/coding-runner"),
        "the dev-env image carries no coding-runner binary"
    );

    // Its own layers (rootless Docker/buildkit, subordinate ids, PG19 + Redis smoke) are kept.
    for needle in [
        "docker.io",
        "docker-cli",
        "docker-buildx",
        "docker-compose",
        "rootlesskit",
        "slirp4netns",
        "fuse-overlayfs",
        "uidmap",
        "buildkitd-rootless",
        "dockerd-rootless.sh",
        "/etc/subuid",
        "/etc/subgid",
        "initdb --version",
        "psql --version",
        "redis-server --version",
        "USER 65532:65532",
        "ENTRYPOINT []",
    ] {
        assert!(
            dockerfile.contains(needle),
            "dev-env Dockerfile keeps its own layer/smoke: missing {needle}"
        );
    }
}

// @verify=CC-U30-04
#[test]
fn both_dockerfiles_pin_the_same_base_digest() {
    let runner = base_pin(&repo_file("images/runner/Dockerfile"));
    let dev_env = base_pin(&repo_file("images/dev-env/Dockerfile"));
    assert_eq!(
        runner, dev_env,
        "images/runner/Dockerfile and images/dev-env/Dockerfile must pin the same base digest"
    );
    let digest = assert_sha256(&runner);
    assert!(
        digest.bytes().any(|byte| byte != b'0'),
        "the base digest must be a real pinned digest, not a placeholder: {runner}"
    );
}

// @verify=CC-U30-01
// @verify=CC-U30-03
#[test]
fn runner_base_workflow_builds_pushes_and_checks_the_pin() {
    let workflow = repo_file(".github/workflows/runner-base-image.yml");
    for needle in [
        "images/runner-base/**",
        "rust-toolchain.toml",
        ".github/workflows/runner-base-image.yml",
        "branches: [main]",
        "pull_request:",
        "workflow_dispatch",
        "images/runner-base/Dockerfile",
        "ghcr.io/${{ github.repository }}-runner-base",
        "sha-${GITHUB_SHA::7}",
        "main-%06d",
        "latest",
        "RepoDigests",
        "GITHUB_STEP_SUMMARY",
        "pin check",
        "images/runner/Dockerfile",
        "images/dev-env/Dockerfile",
        "ARG RUNNER_BASE_IMAGE=",
        "test ! -e /usr/local/bin/coding-runner",
    ] {
        assert!(
            workflow.contains(needle),
            "runner-base-image.yml must contain {needle}"
        );
    }

    // A src-only merge must not rebuild the base: the thin runner workflow triggers on
    // images/runner/** and the base workflow does not list images/runner/**.
    let runner_workflow = repo_file(".github/workflows/runner-image.yml");
    assert!(runner_workflow.contains("\"images/runner/**\""));
    assert!(runner_workflow.contains("--file images/runner/Dockerfile"));
    assert!(
        !runner_workflow.contains("\"images/runner-base"),
        "runner-image.yml must not trigger on images/runner-base/**"
    );
    assert!(
        !workflow.contains("\"images/runner/**\""),
        "runner-base-image.yml must not trigger on images/runner/**"
    );
}

// @verify=CC-U30-07
#[test]
fn runbook_documents_image_automation_and_rollback() {
    let runbook = repo_file("docs/RUNBOOK.md");
    let flat = runbook.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        runbook.contains("flux-system:coding-runner"),
        "RUNBOOK names the runner ImagePolicy"
    );
    assert!(
        !runbook.contains("not** image-automated"),
        "the stale 'not image-automated' paragraph is gone"
    );
    assert!(
        flat.contains("gitops-production/scripts/rollback-image.sh --policy coding-runner"),
        "RUNBOOK documents the runner rollback command"
    );
    assert!(
        runbook.contains("coding-runner-base"),
        "RUNBOOK documents the runner base image and its digest pin"
    );
}

// @verify=CC-RB-PGVEC-01
// @verify=CC-RB-PGVEC-02
#[test]
fn runner_base_installs_pgvector_pinned_for_postgres_19() {
    let dockerfile = repo_file("images/runner-base/Dockerfile");
    let lines = logical_lines(&dockerfile);

    // The runtime stage stays PostgreSQL 19: pgvector is added for this major, nothing is lifted.
    let from_postgres = lines
        .iter()
        .position(|line| line.starts_with("FROM postgres:19@sha256:"))
        .expect("base runtime stage is FROM postgres:19 pinned by digest");
    assert!(
        lines[from_postgres..]
            .iter()
            .any(|line| line == "ARG PGVECTOR_VERSION"),
        "the runtime stage re-declares ARG PGVECTOR_VERSION so the global default is in scope"
    );

    // The pgvector package is pinned to PGDG's PostgreSQL 19 build and installed in the
    // runtime stage from the trixie-pgdg repository the postgres:19 base image already trusts.
    assert_eq!(
        arg_default(&dockerfile, "PGVECTOR_VERSION").as_deref(),
        Some("1.0.0-1.pgdg13+1"),
        "ARG PGVECTOR_VERSION pins the PGDG build for PostgreSQL 19"
    );
    assert!(
        lines.iter().any(|line| {
            line.starts_with("RUN apt-get update")
                && line.contains("postgresql-19-pgvector=${PGVECTOR_VERSION}")
        }),
        "the runtime stage installs the pinned postgresql-19-pgvector package"
    );

    // The build-time check must run in the image build and really create the extension: a
    // missing vector extension fails CREATE EXTENSION under ON_ERROR_STOP=1, and every expected
    // value is compared exactly (version, distance, dimensions).
    let check = lines
        .iter()
        .find(|line| line.starts_with("RUN set -eu") && line.contains("pgvector-check"))
        .expect("the image build runs a pgvector check");
    for needle in [
        "CREATE EXTENSION vector",
        "extversion FROM pg_extension WHERE extname = 'vector'",
        "\"1.0.0\"",
        "'[1,0,0]'::vector <-> '[0,1,0]'::vector",
        "\"1.4142135623730951\"",
        "vector_dims('[1,2,3]'::vector)",
        "\"3\"",
        "-v ON_ERROR_STOP=1",
        "gosu postgres /usr/lib/postgresql/19/bin/initdb",
        "gosu postgres /usr/lib/postgresql/19/bin/pg_ctl",
    ] {
        assert!(
            check.contains(needle),
            "the image build's pgvector check is missing {needle:?}"
        );
    }
}
