# Thin runner image: the pinned toolchain base + `coding-runner`, the ENTRYPOINT of every runner Pod.
#
# The base (`ghcr.io/nonagenticai/coding-runner-base`, pinned by digest in ARG RUNNER_BASE_IMAGE)
# carries postgres:19, every OS dependency, language toolchain and scanner. It is rebuilt only on
# a toolchain change (`images/runner-base/**`, `rust-toolchain.toml`); an ordinary main merge
# rebuilds only this image, which adds the ~10.8 MB coding-runner layer and a near-empty
# `RUN coding-runner --version` smoke layer. A kata node that already has the base therefore
# pulls ~10.8 MB instead of the whole ~1.8 GB image.
#
# The build stage IS the base image: the binary is compiled with exactly the toolchain and glibc
# the runtime stage ships, so a compiler/libc skew is impossible by construction.
#
# The same base digest is pinned in images/dev-env/Dockerfile (tests/runner_image_split.rs
# asserts the two pins are equal). The runner-base-image workflow's main-only pin check fails
# when the base is rebuilt and these pins are not bumped.
#
# No docker, no container runtime, no cluster client: the base carries the toolchains, this image
# carries only the runner binary. Its writable paths are under /tmp (the 8 GiB scratch emptyDir):
#   /tmp/src        the job's checked-out source  (written by coding-runner)
#   /tmp/src.target cargo's target directory      (set by coding-runner)
#   /tmp/cargo      CARGO_HOME                    (must be writable for the registry cache)
#   /tmp/uv-cache   uv's cache                    (set by coding-runner for Python steps)
ARG RUNNER_BASE_IMAGE=ghcr.io/nonagenticai/coding-runner-base@sha256:3f0ad73cd4dd5c6b888883f4f584b04b82ca391012122b293523f9c7f68a2edf

FROM ${RUNNER_BASE_IMAGE} AS build
# The base ends on the non-root app user; compiling needs root for /src, /out and the cache mount.
USER root
ENV CARGO_HOME=/opt/cargo
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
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
# Only the runner and cache-proxy binaries are built: the image carries no control-plane code
# paths. `coding-cache-proxy` is the storage-only signing proxy native sidecar in a job Pod.
RUN --mount=type=cache,target=/opt/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked --bin coding-runner --bin coding-cache-proxy \
    && install -D -m 0755 target/release/coding-runner /out/coding-runner \
    && install -D -m 0755 target/release/coding-cache-proxy /out/coding-cache-proxy

# Runtime stage: the same pinned base, plus the binary layer and a near-empty smoke layer.
FROM ${RUNNER_BASE_IMAGE}
COPY --from=build /out/coding-runner /usr/local/bin/coding-runner
COPY --from=build /out/coding-cache-proxy /usr/local/bin/coding-cache-proxy
# The one property this image must have at build time: both binaries exec against this base's glibc.
RUN coding-runner --version && coding-cache-proxy --version
ENTRYPOINT ["/usr/local/bin/coding-runner"]
