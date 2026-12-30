FROM mcr.microsoft.com/devcontainers/rust:2-trixie

RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    apt-get update && \
    apt-get install -y --no-install-recommends \
    flex bison libelf-dev libssl-dev bc xz-utils \
    busybox-static nftables
