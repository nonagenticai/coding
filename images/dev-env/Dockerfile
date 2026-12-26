# Dev-env image: the runner toolchain base image plus rootless Docker/buildkit, `docker compose`
# and the PostgreSQL 19 / Redis binaries the dev-container built-in services start.
#
# Built from the digest-pinned runner BASE image (the same digest as images/runner/Dockerfile,
# so a dev container and a job never drift) and published by `.github/workflows/dev-env-image.yml`
# to `ghcr.io/nonagenticai/coding-dev-env-image`. Deployments pin the published digest in
# `CODING_DEV_ENV_IMAGE` (src/dev_env.rs::DEV_ENV_IMAGE_ENV); with it unset, detection falls
# back to the runner image, which carries no Docker/buildkit. The dev-env image carries no
# coding-runner binary: dev containers run the keep-alive script and exec.
#
# The dev container runs non-root (uid 65532), with a read-only root filesystem and HOME=/tmp
# (src/sandbox.rs::dev_container_pod_manifest). The keep-alive init creates ~/.profile,
# ~/.bashrc and ~/.gitconfig under /tmp, then starts `dockerd-rootless.sh` and
# `buildkitd-rootless` when they are on PATH.
#
# Bumping the base: update RUNNER_BASE_IMAGE to the digest the runner-base-image workflow printed
# for main, in BOTH this file and images/runner/Dockerfile (tests/runner_image_split.rs asserts
# the two pins are equal); the dev-env-image workflow rebuilds on images/dev-env/** changes.

ARG RUNNER_BASE_IMAGE=ghcr.io/nonagenticai/coding-runner-base@sha256:607dbc97600997d18f673643ae3857364397805af5a48b91273c89f63e2020a2
# BuildKit is not packaged in Debian trixie; fetched from the upstream release with its sha256.
ARG BUILDKIT_VERSION=v0.35.2
ARG BUILDKIT_SHA256=4c4f173e211d644cc02b04f6af5701d570888edcc28509e2b2835fa1cff49b67

# Setuid-root helper that detaches the runtime's masked /proc submounts before rootless
# Docker/BuildKit start; see images/dev-env/coding-proc-unmask.c. Compiled with the runner
# image's toolchain (build-essential) so the binary matches the runtime's glibc.
FROM ${RUNNER_BASE_IMAGE} AS proc-unmask
USER root
COPY images/dev-env/coding-proc-unmask.c /src/coding-proc-unmask.c
COPY images/dev-env/coding-rk-info.c /src/coding-rk-info.c
RUN mkdir -p /out \
    && cc -O2 -Wall -Wextra -Werror -o /out/coding-proc-unmask /src/coding-proc-unmask.c \
    && cc -O2 -Wall -Wextra -Werror -o /out/coding-rk-info /src/coding-rk-info.c

FROM ${RUNNER_BASE_IMAGE}

ARG BUILDKIT_VERSION
ARG BUILDKIT_SHA256

# The base image ends on the non-root app user; installing packages and baking the rootless
# subordinate-id configuration needs root at build time only.
USER root
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
# Debian installs dockerd/docker-proxy under /usr/sbin, which the runner image's PATH drops;
# prepend the sbin directories so dockerd-rootless.sh finds dockerd and docker-proxy at runtime.
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH}

# Rootless Docker engine + CLI + buildx + compose CLI plugin, and the rootlesskit network and
# filesystem helpers. PostgreSQL 19 (postgres:19 base) and redis-server (runner base image) are
# kept unchanged; no toolchain from the base image is replaced.
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates curl \
        docker.io docker-cli docker-buildx docker-compose \
        fuse-overlayfs rootlesskit slirp4netns uidmap \
    && rm -rf /var/lib/apt/lists/*

# BuildKit daemon + builder CLI pinned from the upstream release, sha256-verified.
# hadolint ignore=DL3008
RUN curl -fsSL --retry 5 --retry-delay 10 --retry-all-errors \
        -o /tmp/buildkit.tar.gz \
        "https://github.com/moby/buildkit/releases/download/${BUILDKIT_VERSION}/buildkit-${BUILDKIT_VERSION}.linux-amd64.tar.gz" \
    && echo "${BUILDKIT_SHA256}  /tmp/buildkit.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/buildkit.tar.gz -C /tmp \
    && install -D -m 0755 /tmp/bin/buildkitd /usr/local/bin/buildkitd \
    && install -D -m 0755 /tmp/bin/buildctl /usr/local/bin/buildctl \
    && rm -rf /tmp/buildkit.tar.gz /tmp/bin

COPY --from=proc-unmask /out/coding-proc-unmask /usr/local/libexec/coding-proc-unmask
COPY --from=proc-unmask /out/coding-rk-info /usr/local/libexec/coding-rk-info

RUN chown root:root /usr/local/libexec/coding-proc-unmask /usr/local/libexec/coding-rk-info \
    && chmod 4755 /usr/local/libexec/coding-proc-unmask \
    && chmod 0755 /usr/local/libexec/coding-rk-info

# Rootless entrypoints tuned to the kata guest (U32): it has no /dev/net/tun and no ip binary,
# so rootlesskit's slirp4netns driver cannot create a tap, and a port driver is rejected with
# --net=host. The Pod's own network namespace (already bounded by the coding-dev NetworkPolicy)
# is used instead. The upstream dockerd-rootless.sh always passes --port-driver=builtin, which
# rootlesskit rejects with --net=host, so the wrapper below drives rootlesskit directly. Docker
# runs with vfs (overlay2 cannot mount on the guest's /tmp), no iptables/bridge, and the host
# netns; buildkitd v0.35.2 has no --state flag and uses --oci-worker-no-process-sandbox like
# the builder image.
RUN printf '%s\n' \
       '#!/bin/sh' \
       'set -e' \
       ': "${XDG_RUNTIME_DIR:=/tmp/run}"' \
       ': "${DOCKERD_ROOTLESS_ROOTLESSKIT_STATE_DIR:=$XDG_RUNTIME_DIR/dockerd-rootless}"' \
       'dockerd="${DOCKERD:-dockerd}"' \
       'if [ -z "$_DOCKERD_ROOTLESS_CHILD" ]; then' \
       '  _DOCKERD_ROOTLESS_CHILD=1; export _DOCKERD_ROOTLESS_CHILD' \
       '  mkdir -p "$XDG_RUNTIME_DIR/docker/libnetwork"' \
       '  exec rootlesskit --state-dir="$DOCKERD_ROOTLESS_ROOTLESSKIT_STATE_DIR" --net=host --copy-up=/etc --copy-up=/run "$0" "$@"' \
       'else' \
       '  export ROOTLESSKIT_STATE_DIR="$XDG_RUNTIME_DIR/rk-info"' \
       '  if [ ! -S "$ROOTLESSKIT_STATE_DIR/api.sock" ]; then' \
       '    mkdir -p "$ROOTLESSKIT_STATE_DIR"' \
       '    /usr/local/libexec/coding-rk-info "$ROOTLESSKIT_STATE_DIR/api.sock" >/tmp/rk-info.log 2>&1 &' \
       '    for _ in $(seq 1 20); do [ -S "$ROOTLESSKIT_STATE_DIR/api.sock" ] && break; sleep 0.1; done' \
       '  fi' \
       '  rm -f /run/docker /run/containerd /run/xtables.lock' \
       '  exec "$dockerd" --storage-driver=vfs --iptables=false --ip6tables=false --bridge=none --ip-forward=false --ip-masq=false "$@"' \
       'fi' \
       > /usr/local/bin/dockerd-rootless.sh \
    && chmod 0755 /usr/local/bin/dockerd-rootless.sh \
    && printf '%s\n' \
       '#!/bin/sh' \
       'mkdir -p "${XDG_RUNTIME_DIR:-/tmp/run}/buildkit" /tmp/buildkit-rel/root' \
       'exec rootlesskit \' \
       '  --state-dir="${XDG_RUNTIME_DIR:-/tmp/run}/buildkit-rootless" \' \
       '  --net=host --copy-up=/etc --copy-up=/run \' \
       '  /usr/local/bin/buildkitd --addr unix:///tmp/run/buildkit/buildkitd.sock \' \
       '  --root /tmp/buildkit-rel/root --oci-worker-no-process-sandbox "$@"' \
       > /usr/local/bin/buildkitd-rootless \
    && chmod 0755 /usr/local/bin/buildkitd-rootless

# Subordinate ID range for rootlesskit: 65536 IDs, the range rootless Docker needs for image
# layers and containers. The dev-container Pod runs in the coding-dev kata namespace with
# SETUID/SETGID added, so the setuid newuidmap/newgidmap helpers can write the multi-ID map
# inside the VM. A self-referential `app:65532:1` entry made rootlesskit 2.0.2 pass
# `[0 65532 1 1 65532 1]` to newuidmap, which the kernel rejects with EINVAL.
RUN sed -i '/^app:/d' /etc/subuid /etc/subgid \
    && printf 'app:100000:65536\n' >> /etc/subuid \
    && printf 'app:100000:65536\n' >> /etc/subgid \
    && grep '^app:' /etc/subuid /etc/subgid

# Build-time proof the image carries every tool the dev-container contract names:
# docker + buildx + compose + rootless entrypoints, PostgreSQL 19 and Redis.
RUN docker --version \
    && dockerd --version \
    && docker buildx version \
    && docker compose version \
    && rootlesskit --version \
    && command -v dockerd-rootless.sh buildkitd-rootless buildkitd buildctl \
        newuidmap newgidmap slirp4netns fuse-overlayfs coding-proc-unmask coding-rk-info \
    && test -u /usr/local/libexec/coding-proc-unmask \
    && test -x /usr/local/libexec/coding-rk-info \
    && /usr/local/libexec/coding-rk-info --version \
    && initdb --version \
    && pg_ctl --version \
    && psql --version \
    && redis-server --version \
    && test -x /usr/lib/postgresql/19/bin/postgres

USER 65532:65532
ENTRYPOINT []
CMD ["/bin/bash"]
