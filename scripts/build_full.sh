#!/bin/bash
# Build a full UTXO PIR database (OnionPIR + Merkle) from a
# Bitcoin Core dumptxoutset snapshot.
#
# Pipeline:
#   1. gen_0_extract_utxo_set      — read dumptxoutset, write 80B flat UTXOs
#   2. gen_1_build_utxo_chunks     — pack into 40B chunks + 37B index (for Direct ORAM)
#   3. gen_1_onion                 — pack UTXOs into OnionPIR entries
#   4. (move onion_packed_entries.bin + onion_index.bin into checkpoint dir)
#   5. gen_2_onion --data-dir      — chunk cuckoo
#   6. gen_3_onion --data-dir      — raw INDEX bins
#   7. gen_4_build_merkle_onion    — OnionPIR Merkle: the path of every bin written
#                                    into the raw tables, tree-tops, roots
#   8. onion_prepare               — NTT-form OnionPIR tables for the server, derived
#                                    from the raw tables into <checkpoint>.onion-derived
#
# Usage:
#   ./scripts/build_full.sh <dumptxoutset_file> <height>
#
# Example:
#   ./scripts/build_full.sh /Volumes/Bitcoin/snapshots/utxo_976083.dat 976083
#
# The database is DB V4: OnionPIR-only with 32-byte SHA-256 script keys, and
# OnionPIR bins that carry their Merkle path. DB_SCHEMA may be unset or 4; any
# other value stops the script.

set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "Usage: $0 <dumptxoutset_file> <height>" >&2
    echo "" >&2
    echo "Example:" >&2
    echo "  $0 /Volumes/Bitcoin/snapshots/utxo_976083.dat 976083" >&2
    exit 1
fi

SNAPSHOT="$1"
HEIGHT="$2"

if [[ ! -f "$SNAPSHOT" ]]; then
    echo "ERROR: snapshot file not found: $SNAPSHOT" >&2
    exit 1
fi

DATA_DIR="${DATA_DIR:-/Volumes/Bitcoin/data}"
INTERMEDIATE_DIR="$DATA_DIR/intermediate/full_${HEIGHT}"
CHECKPOINT_DIR="$DATA_DIR/checkpoints/${HEIGHT}"
ORAM_DIRECT_INPUT_DIR="${ORAM_DIRECT_INPUT_DIR:-$DATA_DIR/oram-inputs/checkpoints/${HEIGHT}}"
DIRECT_ORAM_INDEX_SLOTS_PER_BIN="${DIRECT_ORAM_INDEX_SLOTS_PER_BIN:-4}"
DIRECT_ORAM_INDEX_HASH_FNS="${DIRECT_ORAM_INDEX_HASH_FNS:-2}"
DIRECT_ORAM_INDEX_LOAD_FACTOR_PPB="${DIRECT_ORAM_INDEX_LOAD_FACTOR_PPB:-950000000}"
DIRECT_ORAM_INDEX_SEED="${DIRECT_ORAM_INDEX_SEED:-8030603977422561841}"

INDEX_INPUT="$INTERMEDIATE_DIR/utxo_chunks_index_nodust.bin"
CHUNKS_INPUT="$INTERMEDIATE_DIR/utxo_chunks_nodust.bin"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

if [[ "${DB_SCHEMA:-4}" != 4 ]]; then
    echo "ERROR: DB_SCHEMA=$DB_SCHEMA is not supported: this pipeline builds DB V4 only (unset DB_SCHEMA, or set it to 4)" >&2
    exit 1
fi

cd "$PROJECT_DIR"

mkdir -p "$INTERMEDIATE_DIR"
mkdir -p "$CHECKPOINT_DIR"

echo "========================================"
echo "Bitcoin PIR — Full Snapshot Build Pipeline"
echo "========================================"
echo "Snapshot:       $SNAPSHOT"
echo "Height:         $HEIGHT"
echo "DB schema:      V4"
echo "Intermediate:   $INTERMEDIATE_DIR"
echo "Checkpoint:     $CHECKPOINT_DIR"
echo ""

echo "[build] Compiling full-snapshot build binaries..."
cargo build --release -p build \
    --bin gen_0_extract_utxo_set \
    --bin gen_1_build_utxo_chunks \
    --bin gen_1_onion \
    --bin gen_2_onion \
    --bin gen_3_onion \
    --bin gen_4_build_merkle_onion \
    --bin onion_prepare
echo ""

echo "[1/8] gen_0_extract_utxo_set — reading dumptxoutset..."
./target/release/gen_0_extract_utxo_set "$SNAPSHOT" \
    --data-dir "$INTERMEDIATE_DIR" \
    --anchor-height "$HEIGHT"
cp -f "$INTERMEDIATE_DIR/chain_anchor.bin" "$CHECKPOINT_DIR/chain_anchor.bin"
echo ""

echo "[2/8] gen_1_build_utxo_chunks — packing into chunks + index..."
./target/release/gen_1_build_utxo_chunks --data-dir "$INTERMEDIATE_DIR"
if [[ "${KEEP_ORAM_DIRECT_INPUTS:-0}" == "1" ]]; then
    echo "[2/8] Preserving direct ORAM inputs..."
    mkdir -p "$ORAM_DIRECT_INPUT_DIR"
    cp -f "$INDEX_INPUT" "$ORAM_DIRECT_INPUT_DIR/utxo_chunks_index_nodust.bin"
    cp -f "$CHUNKS_INPUT" "$ORAM_DIRECT_INPUT_DIR/utxo_chunks_nodust.bin"
    cp -f "$INDEX_INPUT.schema" "$ORAM_DIRECT_INPUT_DIR/utxo_chunks_index_nodust.bin.schema"
    (
        cd "$ORAM_DIRECT_INPUT_DIR"
        sha256sum utxo_chunks_index_nodust.bin utxo_chunks_nodust.bin > direct-inputs.sha256
    )
    du -sh "$ORAM_DIRECT_INPUT_DIR"
fi
echo ""

echo "[3/8] gen_1_onion — packing into OnionPIR entries..."
./target/release/gen_1_onion --data-dir "$INTERMEDIATE_DIR"
echo ""

echo "[4/8] Staging OnionPIR inputs into checkpoint dir..."
mv -f "$INTERMEDIATE_DIR/onion_packed_entries.bin" "$CHECKPOINT_DIR/onion_packed_entries.bin"
mv -f "$INTERMEDIATE_DIR/onion_index.bin"          "$CHECKPOINT_DIR/onion_index.bin"
mv -f "$INTERMEDIATE_DIR/onion_index.bin.schema"   "$CHECKPOINT_DIR/onion_index.bin.schema"
echo ""

echo "[5/8] gen_2_onion — chunk cuckoo..."
./target/release/gen_2_onion --data-dir "$CHECKPOINT_DIR"
echo ""

echo "[6/8] gen_3_onion — INDEX bins..."
./target/release/gen_3_onion --data-dir "$CHECKPOINT_DIR"
echo ""

echo "[7/8] gen_4_build_merkle_onion — OnionPIR Merkle..."
./target/release/gen_4_build_merkle_onion --data-dir "$CHECKPOINT_DIR"
echo ""

rm -f "$CHECKPOINT_DIR/onion_index.bin" \
      "$CHECKPOINT_DIR/onion_index.bin.schema"

manifest_direct_args=()
if [[ "${KEEP_ORAM_DIRECT_INPUTS:-0}" == "1" ]]; then
    manifest_direct_args=(
        --direct-oram-index "$ORAM_DIRECT_INPUT_DIR/utxo_chunks_index_nodust.bin"
        --direct-oram-chunks "$ORAM_DIRECT_INPUT_DIR/utxo_chunks_nodust.bin"
        --direct-index-slots-per-bin "$DIRECT_ORAM_INDEX_SLOTS_PER_BIN"
        --direct-index-hash-fns "$DIRECT_ORAM_INDEX_HASH_FNS"
        --direct-index-load-factor-ppb "$DIRECT_ORAM_INDEX_LOAD_FACTOR_PPB"
        --direct-index-seed "$DIRECT_ORAM_INDEX_SEED"
    )
fi
"$SCRIPT_DIR/build_db_manifest.sh" "$CHECKPOINT_DIR" ${manifest_direct_args[@]+"${manifest_direct_args[@]}"}

DERIVED_DIR="${CHECKPOINT_DIR%/}.onion-derived"
echo "[8/8] onion_prepare — deriving NTT-form tables into $DERIVED_DIR..."
rm -rf "$DERIVED_DIR"
./target/release/onion_prepare "$CHECKPOINT_DIR" "$DERIVED_DIR"
echo ""

echo "========================================"
echo "Full snapshot build complete: $CHECKPOINT_DIR"
echo "========================================"
ls -lh "$CHECKPOINT_DIR"
echo ""
echo "Total checkpoint size:"
du -sh "$CHECKPOINT_DIR"
echo ""
echo "Derived OnionPIR tables:"
du -sh "$DERIVED_DIR"
echo ""
echo "Intermediate files (safe to delete after build):"
du -sh "$INTERMEDIATE_DIR"
echo "  ($INTERMEDIATE_DIR)"
