#!/bin/bash
# Build OnionPIR artifacts for an EXISTING delta UTXO database.
#
# Prerequisite: scripts/build_delta.sh has already been run for the same
# <start_height> <end_height>, producing the grouped delta at
# /Volumes/Bitcoin/data/intermediate/delta_grouped_<A>_<B>.bin and the
# DPF/HarmonyPIR delta dir at /Volumes/Bitcoin/data/deltas/<A>_<B>/.
#
# Pipeline:
#   1. delta_gen_1_onion           — pack delta into OnionPIR entries + 27B index
#   2. gen_2_onion   --data-dir …  — chunk cuckoo, DATA bin hashes
#   3. gen_3_onion   --data-dir …  — raw INDEX bins, INDEX bin hashes, INDEX meta
#   4. gen_4_build_merkle_onion
#        --data-dir …              — per-group Merkle trees (INDEX + DATA): raw
#                                    sibling rows, tree-tops, roots
#   5. onion_prepare               — NTT-form tables the server reads, derived
#                                    from the raw tables for the FHE parameters
#                                    of this build, into <delta dir>.onion-derived
#
# Usage:
#   ./scripts/build_delta_onion.sh <start_height> <end_height>
#
# Example:
#   ./scripts/build_delta_onion.sh 940611 944000
#
# Output files (in /Volumes/Bitcoin/data/deltas/940611_944000/):
#   onion_packed_entries.bin        — raw CHUNK table
#   onion_index.bin                 — 27B index records (input of gen_3_onion)
#   onion_chunk_cuckoo.bin
#   onion_data_bin_hashes.bin
#   onion_index_bins.bin            — raw INDEX table (K groups of bins)
#   onion_index_meta.bin
#   onion_index_bin_hashes.bin
#   merkle_onion_sib_rows_{index,data}.bin — raw Merkle sibling rows
#   (DB_SCHEMA=3 writes neither the bin hashes nor the sibling rows: the
#   Merkle paths are in onion_packed_entries.bin and onion_index_bins.bin)
#   merkle_onion_tree_tops.bin
#   merkle_onion_roots.bin
#   merkle_onion_root.bin
#
# Derived tables (in /Volumes/Bitcoin/data/deltas/940611_944000.onion-derived/):
#   onion_shared_ntt.bin, onion_index_all.bin, merkle_onion_sib_{index,data}.bin
#   DERIVED.toml                    — FHE parameters and the hash of every
#                                     raw file and derived table

set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "Usage: $0 <start_height> <end_height>" >&2
    echo "" >&2
    echo "Example: $0 940611 944000" >&2
    exit 1
fi

START_HEIGHT="$1"
END_HEIGHT="$2"

# Layout matches scripts/build_delta.sh.
DATA_DIR="/Volumes/Bitcoin/data"
INTERMEDIATE_DIR="$DATA_DIR/intermediate"
DELTA_OUT_DIR="$DATA_DIR/deltas/${START_HEIGHT}_${END_HEIGHT}"

DELTA_GROUPED_FILE="$INTERMEDIATE_DIR/delta_grouped_${START_HEIGHT}_${END_HEIGHT}.bin"

if [[ ! -f "$DELTA_GROUPED_FILE" ]]; then
    echo "ERROR: grouped delta file not found: $DELTA_GROUPED_FILE" >&2
    echo "Run scripts/build_delta.sh first." >&2
    exit 1
fi

if [[ ! -d "$DELTA_OUT_DIR" ]]; then
    echo "ERROR: delta output dir not found: $DELTA_OUT_DIR" >&2
    echo "Run scripts/build_delta.sh first (it creates the DPF/HarmonyPIR artifacts)." >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

# DB_SCHEMA=3 builds DB V3 (32-byte SHA-256 script keys). Every stage that
# depends on the key width takes --schema-v3 from this one switch, and each
# stage checks the schema marker of its input, so the pipeline cannot mix
# schemas.
DB_SCHEMA="${DB_SCHEMA:-2}"
case "$DB_SCHEMA" in
    2) SCHEMA_FLAG=() ;;
    3) SCHEMA_FLAG=(--schema-v3) ;;
    *) echo "ERROR: DB_SCHEMA must be 2 or 3, got: $DB_SCHEMA" >&2; exit 1 ;;
esac

cd "$PROJECT_DIR"

echo "========================================"
echo "Bitcoin PIR — OnionPIR Delta Build"
echo "========================================"
echo "Range:      $START_HEIGHT -> $END_HEIGHT"
echo "DB schema:  V$DB_SCHEMA"
echo "Input:      $DELTA_GROUPED_FILE"
echo "Output dir: $DELTA_OUT_DIR"
echo ""

# Build all binaries up front so timing reflects work, not compilation.
echo "[build] Compiling OnionPIR delta build binaries..."
cargo build --release -p build \
    --bin delta_gen_1_onion \
    --bin gen_2_onion \
    --bin gen_3_onion \
    --bin gen_4_build_merkle_onion \
    --bin onion_prepare
echo ""

# ── Step 1: pack delta into OnionPIR entries + 27B index ───────────────────
echo "[1/5] delta_gen_1_onion — packing delta into OnionPIR entries..."
./target/release/delta_gen_1_onion "$START_HEIGHT" "$END_HEIGHT" \
    --data-dir "$DELTA_OUT_DIR" ${SCHEMA_FLAG[@]+"${SCHEMA_FLAG[@]}"}
echo ""

# ── Step 2: chunk cuckoo + DATA bin hashes ─────────────────────────────────
echo "[2/5] gen_2_onion — building chunk cuckoo..."
./target/release/gen_2_onion --data-dir "$DELTA_OUT_DIR" ${SCHEMA_FLAG[@]+"${SCHEMA_FLAG[@]}"}
echo ""

# ── Step 3: raw INDEX bins + INDEX bin hashes ──────────────────────────────
echo "[3/5] gen_3_onion — building INDEX bins..."
./target/release/gen_3_onion --data-dir "$DELTA_OUT_DIR" ${SCHEMA_FLAG[@]+"${SCHEMA_FLAG[@]}"}
echo ""

# ── Step 4: per-group Merkle trees (INDEX + DATA) ──────────────────────────
echo "[4/5] gen_4_build_merkle_onion — building per-group Merkle trees..."
./target/release/gen_4_build_merkle_onion --data-dir "$DELTA_OUT_DIR" ${SCHEMA_FLAG[@]+"${SCHEMA_FLAG[@]}"}
echo ""

# ── Step 5: NTT-form tables for the server ─────────────────────────────────
# onion_prepare refuses a directory that is not empty, so tables derived from
# the previous build of this delta go first.
DERIVED_DIR="${DELTA_OUT_DIR%/}.onion-derived"
echo "[5/5] onion_prepare — deriving NTT-form tables into $DERIVED_DIR..."
rm -rf "$DERIVED_DIR"
./target/release/onion_prepare "$DELTA_OUT_DIR" "$DERIVED_DIR"
echo ""

echo "========================================"
echo "Delta OnionPIR build complete."
echo "========================================"
echo "OnionPIR files in $DELTA_OUT_DIR:"
ls -lh "$DELTA_OUT_DIR" | grep -E 'onion_|merkle_onion_' || true
echo "Derived tables in $DERIVED_DIR:"
ls -lh "$DERIVED_DIR"
