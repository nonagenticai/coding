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
# No docker, no container runtime, no cluster client: this image runs the fixed check plans and
# the bounded `command` allowlist (cargo, rustc, rustfmt, uv, ruff, python, pytest, node, bun,
# npm, pnpm, go, cmake, make, ctest, clang-format, sqlx) on behalf of one job. Its own
# dependencies are installed from Debian, rustup, python-build-standalone and pinned tool
# releases; the job's crates and wheels come from crates.io and pypi.org over the sandbox's
# HTTPS egress.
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
# The PyPI→crate map is embedded in the runner binary (`include_str!`), so it must exist at
# compile time; the build context carries it beside `src`.
COPY data ./data
COPY migrations ./migrations
# Only the runner binary is built: the image carries no control-plane code paths.
RUN --mount=type=cache,target=/opt/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked --bin coding-runner \
    && install -D -m 0755 target/release/coding-runner /out/coding-runner
# sqlx-cli: the migration runner the `command` allowlist names. Installed here so the runtime
# image carries one pinned binary; it talks only to the throwaway Postgres the job Pod starts.
ARG SQLX_CLI_VERSION=0.8.6
RUN --mount=type=cache,target=/opt/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo install sqlx-cli --version "${SQLX_CLI_VERSION}" \
        --no-default-features --features postgres,rustls --root /out/sqlx \
    && install -D -m 0755 /out/sqlx/bin/sqlx /out/sqlx-bin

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

# trivy: image OS-package CVEs (`image`), IaC misconfiguration (`config`) and the fallback
# dependency scan for ecosystems with no native auditor (`fs`). Pinned to the release asset's
# own sha256; the vulnerability DB is downloaded per job into /tmp, never baked, so a stale image
# cannot serve a stale DB silently.
FROM debian:12-slim AS trivy
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ARG TRIVY_VERSION=0.76.2
# sha256 of trivy_0.76.2_Linux-64bit.tar.gz
ARG TRIVY_SHA256=bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL --retry 5 --retry-delay 10 --retry-all-errors \
        -o /tmp/trivy.tar.gz \
        "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" \
    && echo "${TRIVY_SHA256}  /tmp/trivy.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/trivy.tar.gz -C /tmp trivy \
    && install -D -m 0755 /tmp/trivy /out/trivy

# syft: the SBOM cataloger (`sbom` kind), source-directory mode. Same release-asset pin style.
FROM debian:12-slim AS syft
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ARG SYFT_VERSION=1.57.0
# sha256 of syft_1.57.0_linux_amd64.tar.gz
ARG SYFT_SHA256=9c077a7d43029b3b13e98a8db720661e700c4d58db6352153a06395ae4a2a704
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL --retry 5 --retry-delay 10 --retry-all-errors \
        -o /tmp/syft.tar.gz \
        "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_amd64.tar.gz" \
    && echo "${SYFT_SHA256}  /tmp/syft.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/syft.tar.gz -C /tmp syft \
    && install -D -m 0755 /tmp/syft /out/syft

# semgrep-rules: the community ruleset, pinned by commit and archive sha256. The runner selects
# the language directory from the detected ecosystem; an old registry rule is never fetched.
FROM debian:12-slim AS semgrep-rules
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ARG SEMGREP_RULES_COMMIT=a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2
# sha256 of semgrep-rules-<commit>.tar.gz (GitHub archive at that commit)
ARG SEMGREP_RULES_SHA256=e5a7ec33035fc7707b87385cb99e1228c76b1604efe5439e92891f3005714cc3
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL --retry 5 --retry-delay 10 --retry-all-errors \
        -o /tmp/semgrep-rules.tar.gz \
        "https://github.com/semgrep/semgrep-rules/archive/${SEMGREP_RULES_COMMIT}.tar.gz" \
    && echo "${SEMGREP_RULES_SHA256}  /tmp/semgrep-rules.tar.gz" | sha256sum -c - \
    && mkdir -p /out/semgrep-rules \
    && tar -xzf /tmp/semgrep-rules.tar.gz --strip-components=1 -C /out/semgrep-rules


# bun: the JavaScript runtime/toolchain for bounded command jobs. Copied as a single binary so
# the runtime stage carries no install script or extra base layer.
FROM oven/bun:1 AS bun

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
# clang-format/golang-go/nodejs/npm/build-essential: the bounded `command` toolchains (go, node,
# npm, cmake, make, ctest, clang-format). pnpm is pinned through npm; bun and sqlx come from
# their own stages.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential ca-certificates clang-format cmake git golang-go nodejs npm \
        perl pkg-config redis-server \
    && rm -rf /var/lib/apt/lists/* \
    && npm install -g pnpm@9.15.0 \
    && npm cache clean --force \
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
COPY --from=build /out/sqlx-bin /usr/local/bin/sqlx
COPY --from=bun /usr/local/bin/bun /usr/local/bin/bun
# The compilation cache's client. Its endpoint and credentials arrive per job, never from here.
COPY --from=sccache /out/sccache /usr/local/bin/sccache
COPY --from=nextest /out/cargo-nextest /usr/local/bin/cargo-nextest
COPY --from=betterleaks /out/betterleaks /usr/local/bin/betterleaks
COPY --from=cargo-audit /out/cargo-audit /usr/local/bin/cargo-audit
COPY --from=trivy /out/trivy /usr/local/bin/trivy
COPY --from=syft /out/syft /usr/local/bin/syft
COPY --from=semgrep-rules /out/semgrep-rules /opt/semgrep-rules

# The Python profile's toolchain: uv (the public archetype's version) and the CPythons it manages.
# 3.14 is the runner's own (the analyzers and the audit venv run under it); 3.12 serves a target
# repository that pins `>=3.12,<3.13`. The interpreters are read-only here and `coding-runner`
# points uv at them (UV_PYTHON_INSTALL_DIR) with downloads off, so a job cannot fetch another
# interpreter into its 8 GiB scratch; a repository that pins a version the image does not carry
# fails with uv's own message. Measured 2026-12-12: a `>=3.12,<3.13` tree failed the dependency
# export with "No interpreter found for Python ==3.12.*" when only 3.14 was installed.
COPY --from=ghcr.io/astral-sh/uv:0.13.7 /uv /usr/local/bin/uv
ENV UV_PYTHON_INSTALL_DIR=/opt/uv/python
RUN uv python install 3.14 \
    && uv python install 3.12 \
    && ln -sf "$(uv python find 3.14)" /usr/local/bin/python3.14 \
    && ln -sf /usr/local/bin/python3.14 /usr/local/bin/python3 \
    && ln -sf /usr/local/bin/python3 /usr/local/bin/python

# The analyzers are baked, never resolved from the scanned tree: `uv run ruff` would build the
# untrusted project's environment, and a repository that does not pin ruff would fetch it at job
# time. `--isolated` at run time ignores the tree's own ruff config, so a repository cannot
# silence its own security rules.
#
# pip-audit audits with `--path`: the runner builds a throwaway env with `uv venv` + `uv pip
# install` and points pip-audit at its site-packages. That keeps pip-audit out of the venv
# business entirely — its `-r` mode creates one with ensurepip, which aborts inside the
# uv-managed CPython (measured 2026-12-04 on portal-bff).
ENV UV_TOOL_DIR=/opt/uv/tools
RUN uv tool install --python 3.14 ruff==0.17.6 \
    && uv tool install --python 3.14 pip-audit==2.10.1 \
    && uv tool install --python 3.14 pytest==8.3.0 \
    && ln -sf /opt/uv/tools/ruff/bin/ruff /usr/local/bin/ruff \
    && ln -sf /opt/uv/tools/pytest/bin/pytest /usr/local/bin/pytest
# semgrep 1.188.0 requires Python >=3.10; installed under its own uv-managed 3.13 so it cannot
# disturb the 3.14 environment ruff/pip-audit use. The ruleset is the pinned copy above.
RUN uv python install 3.13 \
    && uv tool install --python 3.13 semgrep==1.188.0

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
    && python --version \
    && python3 --version \
    && pytest --version \
    && ruff --version \
    && node --version \
    && npm --version \
    && pnpm --version \
    && bun --version \
    && go version \
    && cmake --version \
    && make --version \
    && ctest --version \
    && clang-format --version \
    && sqlx --version \
    && uv python find 3.14 \
    && uv python find 3.12 \
    && uv run --no-project python -V \
    && uv run --no-project --python 3.12 python -V \
    && initdb --version \
    && pg_ctl --version \
    && redis-server --version \
    && sccache --version \
    && cargo-nextest --version \
    && betterleaks --version \
    && cargo-audit --version \
    && /opt/uv/tools/ruff/bin/ruff --version \
    && /opt/uv/tools/pip-audit/bin/pip-audit --version \
    && /opt/uv/tools/semgrep/bin/semgrep --version \
    && trivy --version \
    && syft --version \
    && test -f /opt/betterleaks/fleet.toml \
    && test -d /opt/semgrep-rules/typescript \
    && test -d /opt/semgrep-rules/html \
    && test -f /usr/share/postgresql/19/postgres.bki

# No WORKDIR under a read-only root; the runner creates /tmp/src itself.
WORKDIR /tmp
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/coding-runner"]
