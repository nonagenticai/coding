# Runner toolchain base image: postgres:19 + every OS dependency, language toolchain and
# scanner the job Pod needs, WITHOUT the `coding-runner` binary.
#
# Two images build on this base, both pinning its digest in their own `ARG RUNNER_BASE_IMAGE`:
#   * `images/runner/Dockerfile`  — the thin per-merge runner image: this base + the
#     `coding-runner` binary layer + a `RUN coding-runner --version` smoke layer. The build
#     stage is `FROM ${RUNNER_BASE_IMAGE} AS build`, so the binary is compiled with exactly the
#     toolchain and glibc this base ships.
#   * `images/dev-env/Dockerfile` — the dev-env image: this base + rootless Docker/buildkit.
#
# Rebuilt only when `images/runner-base/**`, `rust-toolchain.toml` or the
# `runner-base-image.yml` workflow changes. A src-only main merge rebuilds only the thin runner
# image, so a kata node that already has this base pulls just the ~10.8 MB coding-runner layer.
#
# The Pod's root filesystem is read-only, so every writable path is under /tmp (the 8 GiB
# scratch emptyDir the sandbox mounts):
#   /tmp/src     the job's checked-out source          (written by coding-runner)
#   /tmp/src.target  cargo's target directory          (set by coding-runner)
#   /tmp/cargo   CARGO_HOME                            (must be writable for the registry cache)
#   /tmp/uv-cache  uv's cache                          (set by coding-runner for Python steps)
#
# Seven profiles share this image, chosen per job by `coding-runner`:
#   rust    cargo fmt / clippy / build / test (the Rust toolchain below)
#   python  uv lock / sync, ruff, ty, pytest  (uv + one CPython, installed read-only below)
#   js      bun, npm or pnpm (lockfile-selected) + Node.js, eslint, prettier, tsc
#   go      gofmt / go vet / go build / go test (the pinned Go toolchain)
#   c       cmake / ctest or make + clang-format (C/C++)
#   java    Maven or Gradle + google-java-format (the pinned JDK toolchain)
#   csharp  dotnet build / test / format (the pinned .NET SDK)
#
# Media tests (any profile) find ffmpeg, ffprobe and a headless Chromium on PATH, with the DejaVu
# fonts; `CHROME_BIN` names the browser.
#
# No docker, no container runtime, no cluster client: this image only runs cargo, rustfmt,
# clippy, uv, ruff, ty, pytest, node/npm/pnpm/bun/eslint/prettier/tsc, go/gofmt,
# cmake/ctest/make/clang-format, java/mvn/gradle/google-java-format, dotnet, betterleaks,
# cargo-audit, cargo-deny, trivy, syft, grype, chromium, ffmpeg/ffprobe and git on behalf of one
# job. Its own dependencies
# are installed from Debian, rustup, pinned official images and pinned release packages; the
# job's dependencies come from their public registries over the sandbox's HTTPS egress.
#
# RUST_TOOLCHAIN must equal rust-toolchain.toml, the control-plane Dockerfile and the
# `ARG RUST_TOOLCHAIN` default below (tests/runner_image_split.rs checks it).
ARG RUST_TOOLCHAIN=1.101.0
# Pinned language toolchains for the js, go, c, java and csharp profiles.
ARG NODE_VERSION=26.15.1
ARG PNPM_VERSION=9.15.3
ARG ESLINT_VERSION=9.39.5
ARG PRETTIER_VERSION=3.10.3
ARG TYPESCRIPT_VERSION=6.0.3
ARG BUN_VERSION=1.1.38
ARG GO_VERSION=1.23.4
ARG JAVA_VERSION=21.0.5_11
ARG MAVEN_VERSION=3.9.9
ARG GRADLE_VERSION=8.10.2
ARG DOTNET_VERSION=8.0.404
ARG GOOGLE_JAVA_FORMAT_VERSION=1.22.0
ARG GOOGLE_JAVA_FORMAT_SHA256=16b2a1ee938686c8b1d88abf19eb83dfd0d623cee9de6fc6d09980214f816d3f
ARG CARGO_LLVM_COV_VERSION=0.6.19
ARG GCOVR_VERSION=8.2
ARG PYTEST_COV_VERSION=7.0.0
# pgvector for the throwaway PostgreSQL 19 (src/runner/postgres.rs). PGDG's package built for
# PostgreSQL 19 from the trixie-pgdg repository the postgres:19 base image already trusts.
ARG PGVECTOR_VERSION=1.0.0-1.pgdg13+1

FROM debian:12-slim AS build
ARG RUST_TOOLCHAIN
ARG CARGO_LLVM_COV_VERSION
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
# build-essential/ca-certificates/cmake/perl/pkg-config: linking the control plane's deps
# (aws-lc-sys).
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential ca-certificates cmake curl perl pkg-config \
    && rm -rf /var/lib/apt/lists/*
ENV RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo PATH=/opt/cargo/bin:$PATH
# llvm-tools-preview: cargo-llvm-cov's coverage driver. rustfmt + clippy: the components
# rust-toolchain.toml names -- the thin runner's compile in /src would pull them through that
# file, so the base installs them explicitly and is complete on its own.
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
    | sh -s -- -y --no-modify-path --profile minimal --default-toolchain "${RUST_TOOLCHAIN}" \
    && rustup component add llvm-tools-preview rustfmt clippy --toolchain "${RUST_TOOLCHAIN}" \
    && rustc --version

# sqlx-cli: the migration runner the `command` allowlist names. Installed here so the runtime
# image carries one pinned binary; it talks only to the throwaway Postgres the job Pod starts.
ARG SQLX_CLI_VERSION=0.8.6
RUN --mount=type=cache,target=/opt/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo install sqlx-cli --version "${SQLX_CLI_VERSION}" \
        --no-default-features --features postgres,rustls --root /out/sqlx \
    && install -D -m 0755 /out/sqlx/bin/sqlx /out/sqlx-bin

# cargo-llvm-cov: the Rust coverage plan (`cargo llvm-cov nextest --lcov`). Pinned and installed
# beside the toolchain whose llvm-tools-preview component it drives.
RUN --mount=type=cache,target=/opt/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo install cargo-llvm-cov --version "${CARGO_LLVM_COV_VERSION}" --locked \
        --root /out/llvm-cov \
    && install -D -m 0755 /out/llvm-cov/bin/cargo-llvm-cov /out/cargo-llvm-cov-bin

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

# cargo-deny: Rust licence, ban, source and advisory checks (`Cargo.lock`/`deny.toml`). Pinned
# release asset + sha256; the advisory database is fetched per job into /tmp, never baked.
FROM debian:12-slim AS cargo-deny
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ARG CARGO_DENY_VERSION=0.22.3
# sha256 of cargo-deny-0.22.3-x86_64-unknown-linux-musl.tar.gz
ARG CARGO_DENY_SHA256=f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL --retry 5 --retry-delay 10 --retry-all-errors \
        -o /tmp/cargo-deny.tar.gz \
        "https://github.com/EmbarkStudios/cargo-deny/releases/download/${CARGO_DENY_VERSION}/cargo-deny-${CARGO_DENY_VERSION}-x86_64-unknown-linux-musl.tar.gz" \
    && echo "${CARGO_DENY_SHA256}  /tmp/cargo-deny.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/cargo-deny.tar.gz -C /tmp \
    && install -D -m 0755 "/tmp/cargo-deny-${CARGO_DENY_VERSION}-x86_64-unknown-linux-musl/cargo-deny" /out/cargo-deny

# grype: image/SBOM vulnerability scanning alongside syft. Pinned release asset + sha256; the
# vulnerability DB is fetched per job into /tmp, never baked.
FROM debian:12-slim AS grype
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ARG GRYPE_VERSION=0.122.1
# sha256 of grype_0.122.1_linux_amd64.tar.gz
ARG GRYPE_SHA256=f1ba7e2917ee1395618de20a98da0aa7c0fb1788927797651047c50502a37538
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL --retry 5 --retry-delay 10 --retry-all-errors \
        -o /tmp/grype.tar.gz \
        "https://github.com/anchore/grype/releases/download/v${GRYPE_VERSION}/grype_${GRYPE_VERSION}_linux_amd64.tar.gz" \
    && echo "${GRYPE_SHA256}  /tmp/grype.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/grype.tar.gz -C /tmp grype \
    && install -D -m 0755 /tmp/grype /out/grype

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


# node + npm from the official image; pnpm and the bundled JS/TS quality tools (eslint,
# prettier, typescript/tsc) installed at this build's pinned versions.
FROM node:${NODE_VERSION}-bookworm-slim AS node-tools
ARG PNPM_VERSION
ARG ESLINT_VERSION
ARG PRETTIER_VERSION
ARG TYPESCRIPT_VERSION
RUN npm install -g pnpm@${PNPM_VERSION} \
        eslint@${ESLINT_VERSION} \
        prettier@${PRETTIER_VERSION} \
        typescript@${TYPESCRIPT_VERSION} \
    && npm cache clean --force

# bun release, pinned by version tag.
FROM oven/bun:${BUN_VERSION} AS bun

# Go toolchain (go and gofmt), pinned by version tag.
FROM golang:${GO_VERSION}-bookworm AS go

# Java toolchain: pinned JDK, Maven, Gradle and google-java-format.
FROM eclipse-temurin:${JAVA_VERSION}-jdk-jammy AS jdk
FROM maven:${MAVEN_VERSION}-eclipse-temurin-21 AS maven
FROM gradle:${GRADLE_VERSION}-jdk21 AS gradle

# google-java-format, pinned by Maven Central release asset (all-deps jar) + sha256.
FROM debian:12-slim AS google-java-format
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ARG GOOGLE_JAVA_FORMAT_VERSION
ARG GOOGLE_JAVA_FORMAT_SHA256
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL --retry 5 --retry-delay 10 --retry-all-errors \
        -o /tmp/google-java-format.jar \
        "https://github.com/google/google-java-format/releases/download/v${GOOGLE_JAVA_FORMAT_VERSION}/google-java-format-${GOOGLE_JAVA_FORMAT_VERSION}-all-deps.jar" \
    && echo "${GOOGLE_JAVA_FORMAT_SHA256}  /tmp/google-java-format.jar" | sha256sum -c - \
    && install -D -m 0644 /tmp/google-java-format.jar /out/google-java-format.jar

# .NET SDK (dotnet build/test/format), pinned by version tag.
FROM mcr.microsoft.com/dotnet/sdk:${DOTNET_VERSION} AS dotnet

# The runtime stage is `postgres:19` because the runner starts a throwaway Postgres 19 from it
# (src/runner/postgres.rs). It has to be THIS base: those binaries are built for the image's
# own Debian (trixie, ICU 76), and copying them onto a bookworm base fails on missing shared
# libraries (`libpq.so.5`, then `libicuuc.so.76`). The Rust binary from the build stage is
# built against an older glibc, which runs forward without complaint.
# The tag `postgres:19` is mutable; the digest pin freezes the base (and its Debian/ICU).
FROM postgres:19@sha256:a3b48114862b375a73475637947e96ac529f8833eb805f85e9b3c7257e5f03e8
ARG RUST_TOOLCHAIN
ARG GCOVR_VERSION
ARG PYTEST_COV_VERSION
ARG PGVECTOR_VERSION
# build-essential/libssl: linking a target repo's native dependencies (aws-lc-sys, ring, …).
# git: cloning the job's source. ca-certificates: crates.io + git over TLS.
# jq/curl: JSON and HTTP helpers the estate's gate and record scripts call; small Debian packages.
# redis-server: the throwaway Redis the runner starts for a test step (src/runner/redis.rs);
# the estate's harnesses fail closed without TEST_REDIS_URL/REDIS_URL, and a kata Pod has no docker.
# chromium/ffmpeg (which carries ffprobe): browser and film tests. Debian's own builds, like
# redis-server above: the suite they come from is this base's, and consumers freeze the exact
# versions by pinning this image's digest. fonts-dejavu-core: drawtext and libass burn-in name
# "DejaVu Sans"; without a font ffmpeg fails the filter.
# postgresql-19-pgvector: the vector extension for the throwaway PostgreSQL 19, pinned to the
# PGDG build for PostgreSQL 19 so job migrations can `CREATE EXTENSION vector`.
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential ca-certificates chromium clang-format cmake curl ffmpeg fonts-dejavu-core \
        git jq perl pkg-config "postgresql-19-pgvector=${PGVECTOR_VERSION}" redis-server \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 65532 app \
    && useradd --system --uid 65532 --gid 65532 --home-dir /tmp --create-home app


# Chromium inside a job Pod. Its own sandbox needs a setuid helper or a user namespace, and the Pod
# has neither (uid 65532, no capabilities, no_new_privs); the Pod's kata VM is the isolation
# boundary. The Pod's /dev/shm is 64 MiB, so shared memory goes to the /tmp scratch instead. Debian's
# launcher sources every file here, so a test that just runs `chromium` gets a browser that starts.
# hadolint ignore=SC2016
RUN printf '%s\n' \
        'export CHROMIUM_FLAGS="$CHROMIUM_FLAGS --no-sandbox --disable-dev-shm-usage"' \
        > /etc/chromium.d/job-pod
ENV CHROME_BIN=/usr/bin/chromium

# RUSTUP_TOOLCHAIN is pinned so a target repo's rust-toolchain.toml cannot make rustup try to
# download a toolchain into the read-only RUSTUP_HOME mid-job.
ENV RUSTUP_HOME=/opt/rustup \
    CARGO_HOME=/tmp/cargo \
    CARGO_NET_GIT_FETCH_WITH_CLI=true \
    GOTOOLCHAIN=local \
    RUSTUP_TOOLCHAIN=${RUST_TOOLCHAIN} \
    JAVA_HOME=/opt/java/openjdk \
    DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1 \
    PATH=/opt/cargo/bin:/usr/local/bin:/usr/local/go/bin:/opt/java/openjdk/bin:/opt/maven/bin:/opt/gradle/bin:/usr/lib/postgresql/19/bin:/usr/bin:/bin

COPY --from=build /opt/rustup /opt/rustup
# Runtime CARGO_HOME is /tmp/cargo, so the build stage's registry cache is dead weight here; the
# toolchain lives in /opt/rustup and only the shims in /opt/cargo/bin are needed beside it.
COPY --from=build /opt/cargo/bin /opt/cargo/bin
COPY --from=build /out/sqlx-bin /usr/local/bin/sqlx
COPY --from=build /out/cargo-llvm-cov-bin /usr/local/bin/cargo-llvm-cov
# The compilation cache's client. Its endpoint and credentials arrive per job, never from here.
COPY --from=sccache /out/sccache /usr/local/bin/sccache
COPY --from=nextest /out/cargo-nextest /usr/local/bin/cargo-nextest
COPY --from=betterleaks /out/betterleaks /usr/local/bin/betterleaks
COPY --from=cargo-audit /out/cargo-audit /usr/local/bin/cargo-audit
COPY --from=cargo-deny /out/cargo-deny /usr/local/bin/cargo-deny
COPY --from=trivy /out/trivy /usr/local/bin/trivy
COPY --from=syft /out/syft /usr/local/bin/syft
COPY --from=grype /out/grype /usr/local/bin/grype
COPY --from=semgrep-rules /out/semgrep-rules /opt/semgrep-rules

# JavaScript/TypeScript toolchain for the js profile: node + npm + pinned pnpm + bun.
COPY --from=node-tools /usr/local/bin/node /usr/local/bin/node
COPY --from=node-tools /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -sf ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -sf ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx \
    && ln -sf ../lib/node_modules/pnpm/bin/pnpm.cjs /usr/local/bin/pnpm \
    && ln -sf ../lib/node_modules/eslint/bin/eslint.js /usr/local/bin/eslint \
    && ln -sf ../lib/node_modules/prettier/bin/prettier.cjs /usr/local/bin/prettier \
    && ln -sf ../lib/node_modules/typescript/bin/tsc /usr/local/bin/tsc
COPY --from=bun /usr/local/bin/bun /usr/local/bin/bun
# Go toolchain for the go profile (go + gofmt).
COPY --from=go /usr/local/go /usr/local/go
# Java toolchain for the java profile: JDK, Maven, Gradle and google-java-format.
COPY --from=jdk /opt/java/openjdk /opt/java/openjdk
COPY --from=maven /usr/share/maven /opt/maven
COPY --from=gradle /opt/gradle /opt/gradle
COPY --from=google-java-format /out/google-java-format.jar /opt/google-java-format/google-java-format.jar
RUN printf '%s\n' \
      '#!/bin/sh' \
      'exec /opt/java/openjdk/bin/java --add-exports jdk.compiler/com.sun.tools.javac.api=ALL-UNNAMED --add-exports jdk.compiler/com.sun.tools.javac.file=ALL-UNNAMED --add-exports jdk.compiler/com.sun.tools.javac.parser=ALL-UNNAMED --add-exports jdk.compiler/com.sun.tools.javac.tree=ALL-UNNAMED --add-exports jdk.compiler/com.sun.tools.javac.util=ALL-UNNAMED -jar /opt/google-java-format/google-java-format.jar "$@"' \
      > /usr/local/bin/google-java-format \
    && chmod 0755 /usr/local/bin/google-java-format
# .NET SDK for the csharp profile (dotnet build/test/format).
COPY --from=dotnet /usr/share/dotnet /usr/share/dotnet
RUN ln -sf /usr/share/dotnet/dotnet /usr/local/bin/dotnet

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
    && uv tool install --python 3.14 --with pytest-cov==${PYTEST_COV_VERSION} pytest==8.3.0 \
    && uv tool install --python 3.14 gcovr==${GCOVR_VERSION} \
    && ln -sf /opt/uv/tools/ruff/bin/ruff /usr/local/bin/ruff \
    && ln -sf /opt/uv/tools/pytest/bin/pytest /usr/local/bin/pytest \
    && ln -sf /opt/uv/tools/gcovr/bin/gcovr /usr/local/bin/gcovr
# semgrep 1.188.0 requires Python >=3.10; installed under its own uv-managed 3.13 so it cannot
# disturb the 3.14 environment ruff/pip-audit use. The ruleset is the pinned copy above.
RUN uv python install 3.13 \
    && uv tool install --python 3.13 semgrep==1.188.0

# The fleet betterleaks rules for a repository with no `.betterleaks.toml` of its own. A copy of
# ci-workflows/.betterleaks.toml (the public repositories' fleet config); the result records this
# file's sha256, so drift is visible in the evidence.
COPY images/runner-base/betterleaks-fleet.toml /opt/betterleaks/fleet.toml

# The toolchain is pre-installed; rustup and uv must never try to download at run time.
# The Postgres check proves the throwaway cluster can actually start in this image: a runner that
# discovers the missing binary mid-job reports a setup error for a plan that never ran.
RUN /opt/cargo/bin/rustc --version \
    && /opt/cargo/bin/cargo --version \
    && node --version \
    && npm --version \
    && pnpm --version \
    && eslint --version \
    && prettier --version \
    && tsc --version \
    && bun --version \
    && go version \
    && test -x /usr/local/go/bin/gofmt \
    && java -version \
    && mvn --version \
    && gradle --version \
    && google-java-format --version \
    && dotnet --version \
    && cmake --version \
    && ctest --version \
    && clang-format --version \
    && /opt/cargo/bin/cargo fmt --version \
    && /opt/cargo/bin/cargo clippy --version \
    && /opt/cargo/bin/cargo llvm-cov --version \
    && rustup component list --installed | grep -q '^llvm-tools' \
    && uv --version \
    && python --version \
    && python3 --version \
    && pytest --version \
    && /opt/uv/tools/pytest/bin/python -c 'import pytest_cov' \
    && gcovr --version \
    && ruff --version \
    && make --version \
    && sqlx --version \
    && uv python find 3.14 \
    && uv python find 3.12 \
    && uv run --no-project python -V \
    && uv run --no-project --python 3.12 python -V \
    && initdb --version \
    && pg_ctl --version \
    && redis-server --version \
    && jq --version \
    && curl --version \
    && chromium --version \
    && ffprobe -version \
    && ffmpeg -hide_banner -filters > /tmp/ffmpeg-filters \
    && for filter in acrossfade adelay afade aformat alimiter amix anullsrc apad aresample \
        asetpts asplit atempo atrim color colorchannelmixer concat crop drawbox drawtext eq fade \
        format fps gblur highpass loudnorm minterpolate overlay pad palettegen scale scdet \
        setpts setsar sidechaincompress silencedetect sine split subtitles testsrc tpad trim \
        unsharp volume xfade zoompan; do \
        grep -q " $filter " /tmp/ffmpeg-filters \
            || { echo "ffmpeg lacks the $filter filter" >&2; exit 1; }; \
    done \
    && ffmpeg -hide_banner -encoders > /tmp/ffmpeg-encoders \
    && for encoder in aac flac libmp3lame libx264 mov_text pcm_s16le png; do \
        grep -q " $encoder " /tmp/ffmpeg-encoders \
            || { echo "ffmpeg lacks the $encoder encoder" >&2; exit 1; }; \
    done \
    && rm /tmp/ffmpeg-filters /tmp/ffmpeg-encoders \
    && fc-list | grep -q 'DejaVu Sans' \
    && sccache --version \
    && cargo-nextest --version \
    && betterleaks --version \
    && cargo-audit --version \
    && cargo-deny --version \
    && /opt/uv/tools/ruff/bin/ruff --version \
    && /opt/uv/tools/pip-audit/bin/pip-audit --version \
    && /opt/uv/tools/semgrep/bin/semgrep --version \
    && trivy --version \
    && syft --version \
    && grype --version \
    && test -f /opt/betterleaks/fleet.toml \
    && test -d /opt/semgrep-rules/typescript \
    && test -d /opt/semgrep-rules/html \
    && test -f /usr/share/postgresql/19/postgres.bki \
    && test ! -e /usr/local/bin/coding-runner

# The throwaway Postgres must install the vector extension: a job migration can run
# `CREATE EXTENSION vector` (strata_rag migration 1 does), and stock postgres:19 has no pgvector.
# File presence is not enough: start a scratch cluster as postgres, create the extension and
# assert the installed extension version and real vector arithmetic. Any missing extension or
# different result fails the build below.
RUN set -eu \
    && pgtmp="$(mktemp -d /tmp/pgvector-check.XXXXXX)" \
    && chown postgres:postgres "$pgtmp" \
    && gosu postgres /usr/lib/postgresql/19/bin/initdb -D "$pgtmp" -A trust -U postgres --no-locale -E UTF8 >/dev/null \
    && gosu postgres /usr/lib/postgresql/19/bin/pg_ctl -D "$pgtmp" \
        -o "-c listen_addresses='' -c port=55439 -c unix_socket_directories=$pgtmp" -w start >/dev/null \
    && test "$(/usr/lib/postgresql/19/bin/psql -q -h "$pgtmp" -p 55439 -U postgres -v ON_ERROR_STOP=1 -At \
        -c 'CREATE EXTENSION vector' \
        -c "SELECT extversion FROM pg_extension WHERE extname = 'vector'")" = "1.0.0" \
    && test "$(/usr/lib/postgresql/19/bin/psql -q -h "$pgtmp" -p 55439 -U postgres -v ON_ERROR_STOP=1 -At \
        -c "SELECT '[1,0,0]'::vector <-> '[0,1,0]'::vector")" = "1.4142135623730951" \
    && test "$(/usr/lib/postgresql/19/bin/psql -q -h "$pgtmp" -p 55439 -U postgres -v ON_ERROR_STOP=1 -At \
        -c "SELECT vector_dims('[1,2,3]'::vector)")" = "3" \
    && gosu postgres /usr/lib/postgresql/19/bin/pg_ctl -D "$pgtmp" -m fast -w stop >/dev/null \
    && rm -rf "$pgtmp"

# No WORKDIR under a read-only root; the runner creates /tmp/src itself.
WORKDIR /tmp
USER 65532:65532
# No ENTRYPOINT: this base is a build input only. The thin runner image sets
# ENTRYPOINT ["/usr/local/bin/coding-runner"]; the dev-env image sets ENTRYPOINT [] + CMD.
