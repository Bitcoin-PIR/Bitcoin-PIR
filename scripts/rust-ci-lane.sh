#!/usr/bin/env bash
# Partition the Rust CI contract into independently cached lanes. Keep
# commands here explicit: the workflow YAML owns only runner setup, cache
# statistics, and artifacts.
set -euo pipefail

usage() {
  cat <<'USAGE'
usage: scripts/rust-ci-lane.sh --lane <core|runtime-default-security|runtime-features>
USAGE
}

if [[ $# -eq 1 && $1 == --help ]]; then
  usage
  exit 0
fi
[[ $# -eq 2 && $1 == --lane ]] || { usage >&2; exit 2; }
lane=$2

case "$lane" in
  core)
    cargo fmt --all -- --check
    cargo test --timings --locked -p pir-core -p pir-channel -p pir-runtime-core -p pir-sdk -p pir-sdk-client -p pir-sdk-wasm -p pir-identity -p pir-attest-verify -p pir-db-attest -p pir-credit -p pir-directory-nostr -p bitcoinpir-directory-relay -p bpir-admin -p pir-node-manager -p bpir-node
    cargo clippy --timings --locked --all-targets --no-deps -p pir-core -p pir-credit -p pir-directory-nostr -p bitcoinpir-directory-relay -p bpir-admin -p pir-sdk-client -p pir-sdk-wasm -p pir-db-attest -p pir-node-manager -p bpir-node -- -D warnings
    ;;
  runtime-default-security)
    cargo check --timings --locked -p runtime --bin unified_server; cargo test --locked -p runtime --lib hint_pool; cargo test --locked -p runtime --bin unified_server; cargo test --locked -p pir-server-common
    cargo clippy --locked -p runtime --bin unified_server --no-deps -- -D warnings
    cargo clippy --locked --all-targets -p pir-server-common --no-deps -- -D warnings
    cargo clippy --locked -p runtime --features test-only-unsafe-query-logging --bin unified_server --no-deps -- -D warnings
    ;;
  runtime-features)
    cargo test --timings --locked --manifest-path vendor/bitcoinpir-oram/Cargo.toml
    cargo check --locked -p oram-server --all-targets
    cargo clippy --locked -p oram-server --bin oram_server --no-deps -- -D warnings
    bash scripts/test_tier3_builder_runner_modes.sh
    ;;
  *) usage >&2; exit 2 ;;
esac
