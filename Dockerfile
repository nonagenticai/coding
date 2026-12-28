# coding image (same shape as strata-rag's Dockerfile).
#
# The builder is debian:13-slim with a pinned toolchain installed by rustup; builder and
# runtime share one glibc.
# RUST_TOOLCHAIN must equal rust-toolchain.toml and images/runner-base/Dockerfile.
ARG RUST_TOOLCHAIN=1.100.0

FROM debian:13-slim AS build
ARG RUST_TOOLCHAIN
# The commit the image is built from. `.dockerignore` drops `.git/`, so `build.rs` cannot ask
# git and reads `CODING_GIT_SHA` instead; CI passes `GIT_SHA=$GITHUB_SHA` as a build arg. A local
# `docker build` without the arg stamps `unknown` — never an invented sha.
ARG GIT_SHA=unknown
ENV CODING_GIT_SHA=${GIT_SHA}
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
# cmake/perl: aws-lc-sys (rustls' default crypto provider, via sqlx tls-rustls).
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential ca-certificates cmake curl perl pkg-config \
    && rm -rf /var/lib/apt/lists/*
ENV RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo PATH=/usr/local/cargo/bin:$PATH
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
    | sh -s -- -y --no-modify-path --profile minimal --default-toolchain "${RUST_TOOLCHAIN}" \
    && rustc --version

WORKDIR /src
COPY . .
# sqlx::migrate! embeds migrations/ into the binary, so the runtime image needs no SQL files.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked \
    && install -D -m 0755 target/release/coding /out/service

FROM debian:13-slim AS runtime
# ca-certificates: outbound https (rustls-native-certs). curl: the HEALTHCHECK.
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 65532 app \
    && useradd --system --uid 65532 --gid 65532 --home-dir /var/lib/app --create-home app
COPY --from=build /out/service /usr/local/bin/coding
# No port is baked in: BIND_ADDR (host:port) and DATABASE_URL are required at runtime and are
# set by the gitops onboarding (which also adds EXPOSE-equivalent Service ports).
ENV RUST_LOG=info
WORKDIR /var/lib/app
USER 65532:65532
# Liveness of the HTTP server on whatever port BIND_ADDR names.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD ["sh", "-c", "curl -fsS -o /dev/null \"http://127.0.0.1:${BIND_ADDR##*:}/health\""]
ENTRYPOINT ["/usr/local/bin/coding"]
