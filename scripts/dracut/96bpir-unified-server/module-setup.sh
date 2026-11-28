#!/bin/bash
# dracut module-setup for bpir-unified-server
#
# Bakes the BitcoinPIR `oram_server` binary and its .so dependencies into the
# initramfs. The one binary serves Direct ORAM and, as `oram_server
# build-direct`, builds the ORAM images at boot. Phase 3.2's whole point: the
# binary bytes are directly inside the UKI (and therefore directly in
# MEASUREMENT), not just transitively pinned via a cmdline hash like Slice 2.
#
# Source binary:
#   /home/pir/BitcoinPIR/target/release/oram_server
# Destination in initramfs:
#   /usr/local/bin/oram_server
#
# dracut's `inst` helper walks the binary's ldd output, so its shared
# libraries and the dynamic linker are not enumerated here.
#
# Together with 97bpir-tier3-init's runit service tree, this gives us a Tier 3
# boot where the measured startup path regenerates disposable ORAM images from
# proof-bound direct inputs before exec'ing oram_server.

# shellcheck shell=bash

check() {
    return 0
}

depends() {
    # We only need busybox / base for sh, mount, etc — those come via
    # the 97bpir-tier3-init module's depends. Kept this list explicit
    # so the module is self-describing.
    echo "busybox base"
    return 0
}

install() {
    local bin=${BPIR_ORAM_SERVER_BIN:-${BINARY:-/home/pir/BitcoinPIR/target/release/oram_server}}
    local bhtm_from_leaf_proof=${BPIR_BHTM_FROM_LEAF_PROOF:-}

    if [ ! -x "$bin" ]; then
        derror "bpir-unified-server: $bin not executable on build host"
        derror "  run: cargo build --locked --release -p oram-server --bin oram_server"
        return 1
    fi
    if [ -n "$bhtm_from_leaf_proof" ] && [ ! -r "$bhtm_from_leaf_proof" ]; then
        derror "bpir-unified-server: BHTM from-leaf proof not readable: $bhtm_from_leaf_proof"
        return 1
    fi

    # `inst` is dracut's smart installer: copies the file AND walks
    # its ldd output, copying every required .so + the dynamic linker.
    # Result: /usr/local/bin/oram_server in the initramfs, with all
    # its libs at /usr/lib/x86_64-linux-gnu/* and the linker at
    # /lib64/ld-linux-x86-64.so.2.
    inst "$bin" /usr/local/bin/oram_server
    if [ -n "$bhtm_from_leaf_proof" ]; then
        inst_simple "$bhtm_from_leaf_proof" \
            /usr/share/bitcoinpir/proofs/height-940611.leaf-proof.json
    fi
}
