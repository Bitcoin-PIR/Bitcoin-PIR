# Reproducible linux/amd64 builder for the Direct ORAM Tier 3 runtime UKI.
#
# Pins the base OS and Rust toolchain images by digest, the Ubuntu kernel
# package, and the official static cloudflared binary by SHA-256. Any host
# mounting a clean checkout at /build/repo and a pre-fetched dependency cache
# at /build/cargo-home builds oram_server and the Tier 3 .efi offline with
# fixed paths and SOURCE_DATE_EPOCH=0.
#
# Build the image (record the resulting image digest with the release):
#   docker build --platform linux/amd64 -t bpir-uki-builder -f scripts/uki-builder/Dockerfile scripts/uki-builder
#
# Pre-fetch Cargo dependencies once into an empty directory outside the checkout:
#   docker run --rm --platform linux/amd64 \
#     -v /path/to/clean-repo:/build/repo:ro \
#     -v /path/to/cargo-home:/build/cargo-home \
#     bpir-uki-builder cargo fetch --locked
#
# Build oram_server and the Tier 3 UKI offline:
#   docker run --rm --platform linux/amd64 --network=none \
#     -v /path/to/clean-repo:/build/repo:ro \
#     -v /path/to/cargo-home:/build/cargo-home \
#     -v /path/to/out:/out \
#     bpir-uki-builder sh -eu -c '
#       cargo build --locked --offline --release -p oram-server --bin oram_server
#       strip --strip-debug /tmp/target/release/oram_server
#       cp /tmp/target/release/oram_server /out/oram_server
#       BINARY=/out/oram_server \
#       BPIR_ORAM_SERVER_BIN=/out/oram_server \
#       OUT=/out/bpir-tier3.efi \
#       UKI_ARCHIVE_DIR=/out/archive \
#       scripts/build_uki_tier3.sh
#     '

FROM rust:1.94.1-slim-bookworm@sha256:f845b308e3104231c98dba2dab952ebd54e35cd6ab8ef4a230ecb38e2315f20c AS rust-toolchain

RUN rustup component add rustfmt clippy

FROM ubuntu:24.04@sha256:2cdbdced2e493da98397988c0b9d4da21e8d4e4294a9bda51ee17d2df95e246a

ARG KERNEL_VERSION=7.0.0-44-generic
ARG CLOUDFLARED_VERSION=2026.10.4
ARG CLOUDFLARED_SHA256=ae5e8add7884b0531d66bbca4570d1de491ff6da51e4ebe7eb160cdf241d9e42

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        binutils \
        busybox-static \
        ca-certificates \
        cpio \
        curl \
        dracut \
        dracut-network \
        gcc \
        git \
        iproute2 \
        isc-dhcp-client \
        kmod \
        libc6-dev \
        "linux-image-${KERNEL_VERSION}" \
        "linux-modules-${KERNEL_VERSION}" \
        netcat-openbsd \
        runit \
        systemd-boot-efi \
        systemd-sysv \
        systemd-ukify \
        zstd \
    && : > /etc/machine-id \
    && rm -f /boot/initrd.img-* \
    && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL -o /usr/local/bin/cloudflared \
        "https://github.com/cloudflare/cloudflared/releases/download/${CLOUDFLARED_VERSION}/cloudflared-linux-amd64" \
    && echo "${CLOUDFLARED_SHA256}  /usr/local/bin/cloudflared" | sha256sum -c - \
    && chmod 0755 /usr/local/bin/cloudflared

COPY --from=rust-toolchain /usr/local/rustup /usr/local/rustup
COPY --from=rust-toolchain /usr/local/cargo/bin /usr/local/cargo/bin

ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/build/cargo-home \
    CARGO_TARGET_DIR=/tmp/target \
    KERNEL="/boot/vmlinuz-${KERNEL_VERSION}" \
    PATH="/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

RUN git config --system safe.directory /build/repo \
    && test -r "${KERNEL}" \
    && test -d "/usr/lib/modules/${KERNEL_VERSION}"

WORKDIR /build/repo
