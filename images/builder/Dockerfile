# Builder image: rootless BuildKit + `coding-builder`, the ENTRYPOINT of a `dev_env_build` Pod.
#
# The Pod is sandboxed (non-root, read-only root, bounded scratch, kata) and carries NO
# registry, GitHub or tenant credential. It receives only its per-job `CODING_JOB_SPEC`
# (per-job capability tokens for the build-context download and the OCI archive upload). The
# coding service validates the uploaded archive and pushes it to the deployment registry with
# the server-held credential.
#
# BuildKit is pinned by BOTH its version and the digest of the official rootless image; the
# rootless base supplies `rootlesskit`, `buildkitd`, `buildctl` and `buildkit-runc`. The
# entrypoint starts rootless BuildKit on demand and runs it inside a user namespace mapped to
# the Pod's non-root uid (the `/etc/subuid`/`/etc/subgid` entries added below).
ARG RUST_TOOLCHAIN=1.100.0
ARG BUILDKIT_VERSION=0.35.2
ARG BUILDKIT_SHA256=0d706fe3ed5604c894881c3c2b15a15f786f90520c3e40d3954b93c03db52585

FROM debian:12-slim AS build
ARG RUST_TOOLCHAIN
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential ca-certificates curl perl pkg-config \
    && rm -rf /var/lib/apt/lists/*
ENV RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo PATH=/opt/cargo/bin:$PATH
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
    | sh -s -- -y --no-modify-path --profile minimal --default-toolchain "${RUST_TOOLCHAIN}" \
    && rustc --version

WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY build.rs ./
COPY src ./src
COPY data ./data
COPY migrations ./migrations
# Only the builder binary is built; the image carries no control-plane code paths.
RUN --mount=type=cache,target=/opt/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked --bin coding-builder \
    && install -D -m 0755 target/release/coding-builder /out/coding-builder

# The official rootless BuildKit image, digest-pinned so a retagged tag cannot change the build
# toolchain under us.
FROM moby/buildkit:v${BUILDKIT_VERSION}-rootless@sha256:${BUILDKIT_SHA256} AS buildkit

FROM debian:12-slim AS runtime
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates fuse3 fuse-overlayfs passwd slirp4netns uidmap \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 65532 app \
    && useradd -u 65532 -g 65532 -M -d /tmp -s /bin/bash app \
    && sed -i '/^app:/d' /etc/subuid /etc/subgid \
    && printf 'app:100000:65536\n' >> /etc/subuid \
    && printf 'app:100000:65536\n' >> /etc/subgid \
    && getent passwd app && grep '^app:' /etc/subuid /etc/subgid
COPY --from=build /out/coding-builder /usr/local/bin/coding-builder
COPY --from=buildkit /usr/bin/rootlesskit /usr/local/bin/rootlesskit
COPY --from=buildkit /usr/bin/buildkitd /usr/local/bin/buildkitd
COPY --from=buildkit /usr/bin/buildctl /usr/local/bin/buildctl
COPY --from=buildkit /usr/bin/buildkit-runc /usr/local/bin/buildkit-runc
COPY --from=buildkit /usr/bin/buildkit-cni-bridge /usr/local/bin/buildkit-cni-bridge
COPY --from=buildkit /usr/bin/buildkit-cni-firewall /usr/local/bin/buildkit-cni-firewall
COPY --from=buildkit /usr/bin/buildkit-cni-host-local /usr/local/bin/buildkit-cni-host-local
COPY --from=buildkit /usr/bin/buildkit-cni-loopback /usr/local/bin/buildkit-cni-loopback
# The only property the image must have at build time: it execs.
RUN coding-builder --version

ENV HOME=/tmp XDG_RUNTIME_DIR=/tmp/run USER=app BUILDKIT_HOST=unix:///tmp/run/buildkit/buildkitd.sock
WORKDIR /tmp
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/coding-builder"]
