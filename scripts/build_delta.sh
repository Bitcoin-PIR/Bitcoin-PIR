#!/bin/bash
# Build a delta UTXO intermediate dataset (for Direct ORAM and build_delta_onion.sh).
#
# Pipeline:
#   1. delta_gen_0 — diff dumptxoutset@A vs replayed blocks A+1..=B
#   2. delta_gen_1 — pack the diff into 40B chunks + 37B index
#
# Usage:
#   ./scripts/build_delta.sh <dumptxoutset_file> <bitcoin_datadir> <start_height> <end_height>
#
# The database is DB V4 (OnionPIR-only, 32-byte SHA-256 script keys).
# DB_SCHEMA may be unset or 4; any other value stops the script.

set -euo pipefail

if [[ $# -ne 4 ]]; then
    echo "Usage: $0 <dumptxoutset_file> <bitcoin_datadir> <start_height> <end_height>" >&2
    exit 1
fi

SNAPSHOT="$1"
BITCOIN_DIR="$2"
START_HEIGHT="$3"
END_HEIGHT="$4"

DATA_DIR="/Volumes/Bitcoin/data"
INTERMEDIATE_DIR="$DATA_DIR/intermediate"
DELTA_OUT_DIR="$DATA_DIR/deltas/${START_HEIGHT}_${END_HEIGHT}"
ORAM_DIRECT_INPUT_DIR="${ORAM_DIRECT_INPUT_DIR:-$DATA_DIR/oram-inputs/deltas/${START_HEIGHT}_${END_HEIGHT}}"
DIRECT_ORAM_INDEX_SLOTS_PER_BIN="${DIRECT_ORAM_INDEX_SLOTS_PER_BIN:-4}"
DIRECT_ORAM_INDEX_HASH_FNS="${DIRECT_ORAM_INDEX_HASH_FNS:-2}"
DIRECT_ORAM_INDEX_LOAD_FACTOR_PPB="${DIRECT_ORAM_INDEX_LOAD_FACTOR_PPB:-950000000}"
DIRECT_ORAM_INDEX_SEED="${DIRECT_ORAM_INDEX_SEED:-8030603977422561841}"

DELTA_INDEX_FILE="$INTERMEDIATE_DIR/delta_index_${START_HEIGHT}_${END_HEIGHT}.bin"
DELTA_CHUNKS_FILE="$INTERMEDIATE_DIR/delta_chunks_${START_HEIGHT}_${END_HEIGHT}.bin"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

if [[ "${DB_SCHEMA:-4}" != 4 ]]; then
    echo "ERROR: DB_SCHEMA=$DB_SCHEMA is not supported: this pipeline builds DB V4 only (unset DB_SCHEMA, or set it to 4)" >&2
    exit 1
fi

DELTA_ANCHOR="$INTERMEDIATE_DIR/delta_anchor_${START_HEIGHT}_${END_HEIGHT}.bin"
if [[ ! -f "$DELTA_ANCHOR" ]]; then
    echo "ERROR: delta anchor not found: $DELTA_ANCHOR" >&2
    echo "Write it with: delta_gen_0 <snapshot> <bitcoin_datadir> $START_HEIGHT $END_HEIGHT --to-block-hash <hash of block $END_HEIGHT>" >&2
    exit 1
fi

cd "$PROJECT_DIR"

mkdir -p "$INTERMEDIATE_DIR"
mkdir -p "$DELTA_OUT_DIR"

echo "========================================"
echo "Bitcoin PIR — Delta DB Intermediate Build"
echo "========================================"
echo "Snapshot:    $SNAPSHOT"
echo "Bitcoin dir: $BITCOIN_DIR"
echo "Range:       $START_HEIGHT -> $END_HEIGHT"
echo "DB schema:   V4"
echo "Output dir:  $DELTA_OUT_DIR"
echo ""

echo "[build] Compiling delta build binaries..."
cargo build --release -p build \
    --bin delta_gen_0 \
    --bin delta_gen_1
echo ""

echo "[1/2] delta_gen_0 — computing grouped delta..."
./target/release/delta_gen_0 "$SNAPSHOT" "$BITCOIN_DIR" "$START_HEIGHT" "$END_HEIGHT"
echo ""

echo "[2/2] delta_gen_1 — packing into chunks + index..."
./target/release/delta_gen_1 "$START_HEIGHT" "$END_HEIGHT"
if [[ "${KEEP_ORAM_DIRECT_INPUTS:-0}" == "1" ]]; then
    echo "[2/2] Preserving direct ORAM inputs..."
    mkdir -p "$ORAM_DIRECT_INPUT_DIR"
    cp -f "$DELTA_INDEX_FILE" "$ORAM_DIRECT_INPUT_DIR/utxo_chunks_index_nodust.bin"
    cp -f "$DELTA_CHUNKS_FILE" "$ORAM_DIRECT_INPUT_DIR/utxo_chunks_nodust.bin"
    cp -f "$DELTA_INDEX_FILE.schema" "$ORAM_DIRECT_INPUT_DIR/utxo_chunks_index_nodust.bin.schema"
    (
        cd "$ORAM_DIRECT_INPUT_DIR"
        sha256sum utxo_chunks_index_nodust.bin utxo_chunks_nodust.bin > direct-inputs.sha256
    )
    du -sh "$ORAM_DIRECT_INPUT_DIR"
fi

echo "========================================"
echo "Delta intermediate build complete."
echo "Run scripts/build_delta_onion.sh $START_HEIGHT $END_HEIGHT next."
echo "========================================"
