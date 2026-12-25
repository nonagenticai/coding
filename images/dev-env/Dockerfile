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

ARG RUNNER_BASE_IMAGE=ghcr.io/nonagenticai/coding-runner-base@sha256:4a7d6b21f63c4b14391401e731372dd0d225df7adaa041236c87d57d9c06a1b5
# BuildKit is not packaged in Debian trixie; fetched from the upstream release with its sha256.
ARG BUILDKIT_VERSION=v0.35.2
ARG BUILDKIT_SHA256=4c4f173e211d644cc02b04f6af5701d570888edcc28509e2b2835fa1cff49b67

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

# Debian ships dockerd-rootless.sh under /usr/share/docker.io/contrib; expose it on PATH for
# the keep-alive init. buildkitd-rootless runs buildkitd inside its own rootlesskit namespace.
RUN ln -sf /usr/share/docker.io/contrib/dockerd-rootless.sh /usr/local/bin/dockerd-rootless.sh \
    && printf '%s\n' \
       '#!/bin/sh' \
       'exec rootlesskit \' \
       '  --state-dir="${XDG_RUNTIME_DIR:-/tmp/run}/buildkit-rootless" \' \
       '  --net="${DOCKERD_ROOTLESS_ROOTLESSKIT_NET:-slirp4netns}" --port-driver=builtin \' \
       '  --copy-up=/etc --copy-up=/run /usr/local/bin/buildkitd --rootless "$@"' \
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
        newuidmap newgidmap slirp4netns fuse-overlayfs \
    && initdb --version \
    && pg_ctl --version \
    && psql --version \
    && redis-server --version \
    && test -x /usr/lib/postgresql/19/bin/postgres

USER 65532:65532
ENTRYPOINT []
CMD ["/bin/bash"]
