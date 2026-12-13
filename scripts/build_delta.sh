#!/bin/bash
# Build a delta UTXO database between two Bitcoin block heights.
#
# A delta database contains only the UTXOs that changed (newly created or
# spent) between heights A and B. The unified server can load it alongside
# the main UTXO database (the "main" snapshot at height A) so clients can
# query the latest state by combining a main lookup with a delta lookup.
#
# Pipeline:
#   1. delta_gen_0            — diff dumptxoutset@A vs replayed blocks A+1..=B
#   2. delta_gen_1            — pack the diff into 40B chunks + index
#   3. build_cuckoo_generic   — build INDEX cuckoo (on delta_index_<A>_<B>.bin)
#   4. build_cuckoo_generic   — build CHUNK cuckoo (on delta_chunks_<A>_<B>.bin)
#   5. gen_4_build_merkle_bucket  — build per-bucket bin Merkle for the delta dir
#
# Usage:
#   ./scripts/build_delta.sh <dumptxoutset_file> <bitcoin_datadir> <start_height> <end_height>
#
# Example:
#   ./scripts/build_delta.sh /Volumes/Bitcoin/snapshots/utxo_940611.dat \
#                            /Volumes/Bitcoin/bitcoin \
#                            940611 944000
#
# Output files (with start=940611, end=944000):
#   /Volumes/Bitcoin/data/intermediate/delta_grouped_940611_944000.bin
#   /Volumes/Bitcoin/data/intermediate/delta_chunks_940611_944000.bin
#   /Volumes/Bitcoin/data/intermediate/delta_index_940611_944000.bin
#   /Volumes/Bitcoin/data/deltas/940611_944000/batch_pir_cuckoo.bin
#   /Volumes/Bitcoin/data/deltas/940611_944000/chunk_pir_cuckoo.bin
#   /Volumes/Bitcoin/data/deltas/940611_944000/merkle_bucket_index_sib_L*.bin
#   /Volumes/Bitcoin/data/deltas/940611_944000/merkle_bucket_chunk_sib_L*.bin
#   /Volumes/Bitcoin/data/deltas/940611_944000/merkle_bucket_tree_tops.bin
#   /Volumes/Bitcoin/data/deltas/940611_944000/merkle_bucket_roots.bin
#   /Volumes/Bitcoin/data/deltas/940611_944000/merkle_bucket_root.bin
#
# The database is DB V3 (32-byte SHA-256 script keys). DB_SCHEMA may be unset
# or 3; any other value stops the script.
#
# The cuckoo tables derive their seeds from the delta anchor
# /Volumes/Bitcoin/data/intermediate/delta_anchor_<A>_<B>.bin (written by
# `delta_gen_0 ... --to-block-hash <hash of block B>`), which must exist.
#
# Optional ORAM direct-input preservation:
#   KEEP_ORAM_DIRECT_INPUTS=1 copies delta_index/chunks into
#   /Volumes/Bitcoin/data/oram-inputs/deltas/<A>_<B>/ using the canonical
#   direct ORAM names `utxo_chunks_index_nodust.bin` and
#   `utxo_chunks_nodust.bin`. Keep them outside the runtime delta dir so
#   MANIFEST.toml and server startup do not hash these ORAM-build inputs.

set -euo pipefail

if [[ $# -ne 4 ]]; then
    echo "Usage: $0 <dumptxoutset_file> <bitcoin_datadir> <start_height> <end_height>" >&2
    echo "" >&2
    echo "Example:" >&2
    echo "  $0 /Volumes/Bitcoin/snapshots/utxo_940611.dat /Volumes/Bitcoin/bitcoin 940611 944000" >&2
    exit 1
fi

SNAPSHOT="$1"
BITCOIN_DIR="$2"
START_HEIGHT="$3"
END_HEIGHT="$4"

# Default data directory layout (matches delta_gen_0/delta_gen_1 hardcoded paths)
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

INDEX_CUCKOO_OUT="$DELTA_OUT_DIR/batch_pir_cuckoo.bin"
CHUNK_CUCKOO_OUT="$DELTA_OUT_DIR/chunk_pir_cuckoo.bin"

# Get the project root
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

# The stages build DB V3 and nothing else, and each checks the schema marker
# of its input. A caller that asks for another schema is stopped here.
if [[ "${DB_SCHEMA:-3}" != 3 ]]; then
    echo "ERROR: DB_SCHEMA=$DB_SCHEMA is not supported: this pipeline builds DB V3 only (unset DB_SCHEMA, or set it to 3)" >&2
    exit 1
fi

# The cuckoo builders derive their seeds from the delta anchor and do not run
# without it. Nothing in this script writes it, so a missing anchor stops the
# build here and not after the delta has been computed.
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
echo "Bitcoin PIR — Delta DB Build Pipeline"
echo "========================================"
echo "Snapshot:    $SNAPSHOT"
echo "Bitcoin dir: $BITCOIN_DIR"
echo "Range:       $START_HEIGHT -> $END_HEIGHT"
echo "DB schema:   V3"
echo "Output dir:  $DELTA_OUT_DIR"
echo ""

# Build all binaries we need up front so the timing of each stage isn't
# dominated by compilation.
echo "[build] Compiling delta build binaries..."
cargo build --release -p build \
    --bin delta_gen_0 \
    --bin delta_gen_1 \
    --bin build_cuckoo_generic \
    --bin gen_4_build_merkle_bucket
echo ""

# ── Step 1: compute the grouped delta ───────────────────────────────────────
echo "[1/5] delta_gen_0 — computing grouped delta..."
./target/release/delta_gen_0 "$SNAPSHOT" "$BITCOIN_DIR" "$START_HEIGHT" "$END_HEIGHT"
echo ""

# ── Step 2: pack into chunks + index ────────────────────────────────────────
echo "[2/5] delta_gen_1 — packing into chunks + index..."
./target/release/delta_gen_1 "$START_HEIGHT" "$END_HEIGHT"
if [[ "${KEEP_ORAM_DIRECT_INPUTS:-0}" == "1" ]]; then
    echo "[2/5] Preserving direct ORAM inputs..."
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
echo ""

# ── Step 3: build INDEX cuckoo for the delta ────────────────────────────────
echo "[3/5] build_cuckoo_generic index — building delta INDEX cuckoo..."
./target/release/build_cuckoo_generic index "$DELTA_INDEX_FILE" "$INDEX_CUCKOO_OUT" --anchor "$DELTA_ANCHOR"
echo ""

# ── Step 4: build CHUNK cuckoo for the delta ────────────────────────────────
echo "[4/5] build_cuckoo_generic chunk — building delta CHUNK cuckoo..."
./target/release/build_cuckoo_generic chunk "$DELTA_CHUNKS_FILE" "$DELTA_INDEX_FILE" "$CHUNK_CUCKOO_OUT" --anchor "$DELTA_ANCHOR"
echo ""

# ── Step 5: build per-bucket bin Merkle for the delta dir ───────────────────
echo "[5/5] gen_4_build_merkle_bucket — building per-bucket bin Merkle..."
./target/release/gen_4_build_merkle_bucket --data-dir "$DELTA_OUT_DIR"
echo ""

# An empty array is expanded as ${a[@]+"${a[@]}"}: under `set -u`, bash 3.2
# (macOS) rejects a plain "${a[@]}" of an empty array as unbound.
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
"$SCRIPT_DIR/build_db_manifest.sh" "$DELTA_OUT_DIR" ${manifest_direct_args[@]+"${manifest_direct_args[@]}"}

echo "========================================"
echo "Delta build complete."
echo "========================================"
echo "Files in $DELTA_OUT_DIR:"
ls -lh "$DELTA_OUT_DIR"
