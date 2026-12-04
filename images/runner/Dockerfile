# Runner image: the toolchains plus `coding-runner`, which is the ENTRYPOINT.
#
# One Pod per job, under the `coding-kata` RuntimeClass. The Pod's root filesystem is read-only,
# so every writable path below is under /tmp (the 8 GiB scratch emptyDir the sandbox mounts):
#   /tmp/src     the job's checked-out source          (written by coding-runner)
#   /tmp/src.target  cargo's target directory          (set by coding-runner)
#   /tmp/cargo   CARGO_HOME                            (must be writable for the registry cache)
#   /tmp/uv-cache  uv's cache                          (set by coding-runner for Python steps)
#
# Two profiles share this image, chosen per job by `coding-runner`:
#   rust    cargo fmt / clippy / build / test (the Rust toolchain below)
#   python  uv lock / sync, ruff, ty, pytest  (uv + one CPython, installed read-only below)
#
# No docker, no container runtime, no cluster client: this image only runs cargo, rustfmt,
# clippy, uv, ruff, ty, pytest and git on behalf of one job. Its own dependencies are installed
# from Debian, rustup and python-build-standalone; the job's crates and wheels come from
# crates.io and pypi.org over the sandbox's HTTPS egress.
#
# RUST_TOOLCHAIN must equal rust-toolchain.toml and the control-plane Dockerfile.
ARG RUST_TOOLCHAIN=1.100.0

FROM debian:12-slim AS build
ARG RUST_TOOLCHAIN
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
# build-essential/ca-certificates/cmake/perl/pkg-config: linking the control plane's deps
# (aws-lc-sys). git: `[patch.crates-io]` in Cargo.toml pins sqlx-sqlite to a git rev, so the
# build fetches one repository.
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential ca-certificates cmake curl git perl pkg-config \
    && rm -rf /var/lib/apt/lists/*
ENV RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo PATH=/opt/cargo/bin:$PATH
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
    | sh -s -- -y --no-modify-path --profile minimal --default-toolchain "${RUST_TOOLCHAIN}" \
    && rustc --version

WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
# The build stamp (build.rs). There is no `.git` in this context, so it reports `unknown` --
# which is the honest answer, and keeps the manifest identical to the one cargo reads elsewhere.
COPY build.rs ./
COPY src ./src
COPY migrations ./migrations
# Only the runner binary is built: the image carries no control-plane code paths.
RUN --mount=type=cache,target=/opt/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked --bin coding-runner \
    && install -D -m 0755 target/release/coding-runner /out/coding-runner

# sccache: the client side of the compilation cache. A static musl binary, fetched and
# sha256-verified from the release's own asset exactly as `.github/workflows/rust-library.yml`
# does, so the job cache and the CI cache speak one dialect (same bucket, different key prefix).
FROM debian:12-slim AS sccache
ARG SCCACHE_VERSION=v0.19.0
# sha256 of sccache-v0.19.0-x86_64-unknown-linux-musl.tar.gz
ARG SCCACHE_SHA256=aa73c7270c997894038c0d8f0d297865f57569e1687883322bc431713d4bb9dd
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL --retry 5 --retry-delay 10 --retry-all-errors \
        -o /tmp/sccache.tar.gz \
        "https://github.com/mozilla/sccache/releases/download/${SCCACHE_VERSION}/sccache-${SCCACHE_VERSION}-x86_64-unknown-linux-musl.tar.gz" \
    && echo "${SCCACHE_SHA256}  /tmp/sccache.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/sccache.tar.gz -C /tmp \
    && install -D -m 0755 "/tmp/sccache-${SCCACHE_VERSION}-x86_64-unknown-linux-musl/sccache" /out/sccache

# cargo-nextest: the Rust test plan's runner. `cargo test` runs a workspace's test binaries one at
# a time; on `conveyor` (266 integration-test files) that is 894 s and two 1800 s timeouts against
# about 170 s under nextest, with the compilation cache warm in both cases.
#
# Pinned to 0.9.150 with the SAME url and sha256 the Rust CI workflow installs
# (.github/workflows/ci-public.yml), so the gate and CI cannot drift onto different runners.
FROM debian:12-slim AS nextest
ARG NEXTEST_VERSION=cargo-nextest-0.9.150
# sha256 of cargo-nextest-0.9.150-x86_64-unknown-linux-gnu.tar.gz
ARG NEXTEST_SHA256=b0959bc64232974224cf9fb22c915845398c0e8668fa7831eb5b43fb1eef781f
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL --retry 5 --retry-delay 10 --retry-all-errors \
        -o /tmp/nextest.tar.gz \
        "https://github.com/nextest-rs/nextest/releases/download/${NEXTEST_VERSION}/${NEXTEST_VERSION}-x86_64-unknown-linux-gnu.tar.gz" \
    && echo "${NEXTEST_SHA256}  /tmp/nextest.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/nextest.tar.gz -C /tmp cargo-nextest \
    && install -D -m 0755 /tmp/cargo-nextest /out/cargo-nextest

# ── security scanners ───────────────────────────────────────────────────────────────────────
# Both binaries are pinned to the SAME release and sha256 `ci-public.yml` installs, so the gate's
# answer and the job image's answer cannot drift onto different versions of the same tool.
FROM debian:12-slim AS betterleaks
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ARG BETTERLEAKS_VERSION=1.10.1
# sha256 of betterleaks_1.10.1_linux_x64.tar.gz
ARG BETTERLEAKS_SHA256=c174b42d7aa60caf58c0c3e555c0e4bed01fe6b0d99a412bce777b5af4ce913e
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL --retry 5 --retry-delay 10 --retry-all-errors \
        -o /tmp/betterleaks.tar.gz \
        "https://github.com/betterleaks/betterleaks/releases/download/v${BETTERLEAKS_VERSION}/betterleaks_${BETTERLEAKS_VERSION}_linux_x64.tar.gz" \
    && echo "${BETTERLEAKS_SHA256}  /tmp/betterleaks.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/betterleaks.tar.gz -C /tmp betterleaks \
    && install -D -m 0755 /tmp/betterleaks /out/betterleaks

FROM debian:12-slim AS cargo-audit
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ARG CARGO_AUDIT_VERSION=v0.22.2
# sha256 of cargo-audit-x86_64-unknown-linux-musl-v0.22.2.tgz
ARG CARGO_AUDIT_SHA256=7fb9497f8594b389e5fce5ef9b92db08432996895b2e0c5a0167a69ed445c428
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL --retry 5 --retry-delay 10 --retry-all-errors \
        -o /tmp/cargo-audit.tar.gz \
        "https://github.com/rustsec/rustsec/releases/download/cargo-audit%2F${CARGO_AUDIT_VERSION}/cargo-audit-x86_64-unknown-linux-musl-${CARGO_AUDIT_VERSION}.tgz" \
    && echo "${CARGO_AUDIT_SHA256}  /tmp/cargo-audit.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/cargo-audit.tar.gz -C /tmp \
    && install -D -m 0755 "/tmp/cargo-audit-x86_64-unknown-linux-musl-${CARGO_AUDIT_VERSION}/cargo-audit" /out/cargo-audit

# The runtime stage is `postgres:19` because the runner starts a throwaway Postgres 19 from it
# (src/runner/postgres.rs). It has to be THIS base: those binaries are built for the image's
# own Debian (trixie, ICU 76), and copying them onto a bookworm base fails on missing shared
# libraries (`libpq.so.5`, then `libicuuc.so.76`). The Rust binary from the build stage is
# built against an older glibc, which runs forward without complaint.
FROM postgres:19
ARG RUST_TOOLCHAIN
# build-essential/libssl: linking a target repo's native dependencies (aws-lc-sys, ring, …).
# git: cloning the job's source. ca-certificates: crates.io + git over TLS.
# redis-server: the throwaway Redis the runner starts for a test step (src/runner/redis.rs);
# the estate's harnesses fail closed without TEST_REDIS_URL/REDIS_URL, and a kata Pod has no docker.
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential ca-certificates cmake git perl pkg-config redis-server \
        python3 python3-venv \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 65532 app \
    && useradd --system --uid 65532 --gid 65532 --home-dir /tmp --create-home app


# RUSTUP_TOOLCHAIN is pinned so a target repo's rust-toolchain.toml cannot make rustup try to
# download a toolchain into the read-only RUSTUP_HOME mid-job.
ENV RUSTUP_HOME=/opt/rustup \
    CARGO_HOME=/tmp/cargo \
    CARGO_NET_GIT_FETCH_WITH_CLI=true \
    RUSTUP_TOOLCHAIN=${RUST_TOOLCHAIN} \
    PATH=/opt/cargo/bin:/usr/local/bin:/usr/lib/postgresql/19/bin:/usr/bin:/bin

COPY --from=build /opt/rustup /opt/rustup
# Runtime CARGO_HOME is /tmp/cargo, so the build stage's registry cache is dead weight here; the
# toolchain lives in /opt/rustup and only the shims in /opt/cargo/bin are needed beside it.
COPY --from=build /opt/cargo/bin /opt/cargo/bin
COPY --from=build /out/coding-runner /usr/local/bin/coding-runner
# The compilation cache's client. Its endpoint and credentials arrive per job, never from here.
COPY --from=sccache /out/sccache /usr/local/bin/sccache
COPY --from=nextest /out/cargo-nextest /usr/local/bin/cargo-nextest
COPY --from=betterleaks /out/betterleaks /usr/local/bin/betterleaks
COPY --from=cargo-audit /out/cargo-audit /usr/local/bin/cargo-audit

# The Python profile's toolchain: uv (the public archetype's version) and one CPython it manages.
# The interpreter is read-only here and `coding-runner` points uv at it
# (UV_PYTHON_INSTALL_DIR) with downloads off, so a job cannot fetch another interpreter into its
# 8 GiB scratch; a repository that pins a different Python version fails with uv's own message.
COPY --from=ghcr.io/astral-sh/uv:0.13.7 /uv /usr/local/bin/uv
ENV UV_PYTHON_INSTALL_DIR=/opt/uv/python
RUN uv python install 3.14

# The analyzers are baked, never resolved from the scanned tree: `uv run ruff` would build the
# untrusted project's environment, and a repository that does not pin ruff would fetch it at job
# time. `--isolated` at run time ignores the tree's own ruff config, so a repository cannot
# silence its own security rules.
#
# pip-audit runs on DEBIAN'S python, not uv's: auditing a requirements file makes pip-audit create
# a throwaway venv, and `python -m ensurepip` aborts inside the uv-managed CPython (measured
# 2026-12-04 on portal-bff: the venv never appears and the audit reports nothing). Debian's
# python3 + python3-venv provide a working ensurepip, and uv's interpreter stays for ruff only.
ENV UV_TOOL_DIR=/opt/uv/tools
RUN uv tool install --python 3.14 ruff==0.17.6 \
    && uv tool install --python /usr/bin/python3 pip-audit==2.10.1

# The fleet betterleaks rules for a repository with no `.betterleaks.toml` of its own. A copy of
# ci-workflows/.betterleaks.toml (the public repositories' fleet config); the result records this
# file's sha256, so drift is visible in the evidence.
COPY images/runner/betterleaks-fleet.toml /opt/betterleaks/fleet.toml

# The toolchain is pre-installed; rustup and uv must never try to download at run time.
# The Postgres check proves the throwaway cluster can actually start in this image: a runner that
# discovers the missing binary mid-job reports a setup error for a plan that never ran.
RUN /opt/cargo/bin/rustc --version \
    && /opt/cargo/bin/cargo --version \
    && /opt/cargo/bin/cargo fmt --version \
    && /opt/cargo/bin/cargo clippy --version \
    && uv --version \
    && uv python find 3.14 \
    && uv run --no-project python -V \
    && initdb --version \
    && pg_ctl --version \
    && redis-server --version \
    && sccache --version \
    && cargo-nextest --version \
    && betterleaks --version \
    && cargo-audit --version \
    && /opt/uv/tools/ruff/bin/ruff --version \
    && /opt/uv/tools/pip-audit/bin/pip-audit --version \
    && test -f /opt/betterleaks/fleet.toml \
    && test -f /usr/share/postgresql/19/postgres.bki

# No WORKDIR under a read-only root; the runner creates /tmp/src itself.
WORKDIR /tmp
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/coding-runner"]
