#!/bin/bash
# Build a full UTXO PIR database (all three backends + Merkle) from a
# Bitcoin Core dumptxoutset snapshot.
#
# Pipeline (single orchestrator, mirrors scripts/build_delta.sh + build_delta_onion.sh):
#   1. gen_0_extract_utxo_set      — read dumptxoutset, write 68B flat UTXOs
#   2. gen_1_build_utxo_chunks     — pack into 80B chunks + 25B index (no dust)
#   3. build_cuckoo_generic index  — build INDEX cuckoo (DPF/HarmonyPIR)
#   4. build_cuckoo_generic chunk  — build CHUNK cuckoo (DPF/HarmonyPIR)
#   5. gen_4_build_merkle_bucket   — per-bucket bin Merkle for INDEX + CHUNK
#   6. gen_1_onion                 — pack UTXOs into OnionPIR entries
#   7. (move onion_packed_entries.bin + onion_index.bin into checkpoint dir)
#   8. gen_2_onion --data-dir      — chunk cuckoo + DATA bin hashes
#   9. gen_3_onion --data-dir      — raw INDEX bins + INDEX bin hashes
#  10. gen_4_build_merkle_onion    — per-group Merkle for OnionPIR (INDEX + DATA)
#  11. onion_prepare               — NTT-form OnionPIR tables for the server, derived
#                                    from the raw tables into <checkpoint>.onion-derived
#
# Usage:
#   ./scripts/build_full.sh <dumptxoutset_file> <height>
#
# Example:
#   ./scripts/build_full.sh /Volumes/Bitcoin/snapshots/utxo_948454.dat 948454
#
# Layout (under DATA_DIR, default /Volumes/Bitcoin/data):
#   /Volumes/Bitcoin/data/intermediate/full_<H>/   — raw UTXO + chunks + index (large; safe to delete after build)
#   /Volumes/Bitcoin/data/checkpoints/<H>/         — final artifacts the server consumes
#   /Volumes/Bitcoin/data/checkpoints/<H>.onion-derived/ — NTT-form OnionPIR tables (~25 GB)
#
# Optional ORAM direct-input preservation:
#   KEEP_ORAM_DIRECT_INPUTS=1 copies the direct INDEX+CHUNK source tables into
#   /Volumes/Bitcoin/data/oram-inputs/checkpoints/<H>/ by default. Keep these
#   outside the checkpoint dir so MANIFEST.toml and server startup do not hash
#   or verify multi-GB intermediate files that are only needed for ORAM image
#   construction.

set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "Usage: $0 <dumptxoutset_file> <height>" >&2
    echo "" >&2
    echo "Example:" >&2
    echo "  $0 /Volumes/Bitcoin/snapshots/utxo_948454.dat 948454" >&2
    exit 1
fi

SNAPSHOT="$1"
HEIGHT="$2"

if [[ ! -f "$SNAPSHOT" ]]; then
    echo "ERROR: snapshot file not found: $SNAPSHOT" >&2
    exit 1
fi

# DATA_DIR=<dir> builds somewhere else, e.g. a trial build that must not land
# beside the production checkpoints.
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

INDEX_CUCKOO_OUT="$CHECKPOINT_DIR/batch_pir_cuckoo.bin"
CHUNK_CUCKOO_OUT="$CHECKPOINT_DIR/chunk_pir_cuckoo.bin"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

# DB_SCHEMA=3 builds DB V3 (32-byte SHA-256 script keys). Every stage that
# depends on the key width takes --schema-v3 from this one switch, and each
# stage checks the schema marker of its input, so the pipeline cannot mix
# schemas.
DB_SCHEMA="${DB_SCHEMA:-2}"
# An empty array is expanded as ${a[@]+"${a[@]}"}: under `set -u`, bash 3.2
# (macOS) rejects a plain "${a[@]}" of an empty array as unbound.
case "$DB_SCHEMA" in
    2) SCHEMA_FLAG=() ;;
    3) SCHEMA_FLAG=(--schema-v3) ;;
    *) echo "ERROR: DB_SCHEMA must be 2 or 3, got: $DB_SCHEMA" >&2; exit 1 ;;
esac

cd "$PROJECT_DIR"

mkdir -p "$INTERMEDIATE_DIR"
mkdir -p "$CHECKPOINT_DIR"

echo "========================================"
echo "Bitcoin PIR — Full Snapshot Build Pipeline"
echo "========================================"
echo "Snapshot:       $SNAPSHOT"
echo "Height:         $HEIGHT"
echo "DB schema:      V$DB_SCHEMA"
echo "Intermediate:   $INTERMEDIATE_DIR"
echo "Checkpoint:     $CHECKPOINT_DIR"
echo ""

# Build all binaries we need up front so per-stage timing isn't dominated by compilation.
echo "[build] Compiling full-snapshot build binaries..."
cargo build --release -p build \
    --bin gen_0_extract_utxo_set \
    --bin gen_1_build_utxo_chunks \
    --bin build_cuckoo_generic \
    --bin gen_4_build_merkle_bucket \
    --bin gen_1_onion \
    --bin gen_2_onion \
    --bin gen_3_onion \
    --bin gen_4_build_merkle_onion \
    --bin onion_prepare
echo ""

# ── Step 1: extract flat UTXO set ───────────────────────────────────────────
echo "[1/11] gen_0_extract_utxo_set — reading dumptxoutset..."
./target/release/gen_0_extract_utxo_set "$SNAPSHOT" \
    --data-dir "$INTERMEDIATE_DIR" \
    --anchor-height "$HEIGHT" ${SCHEMA_FLAG[@]+"${SCHEMA_FLAG[@]}"}
# Stage chain_anchor.bin into the checkpoint dir so gen_2_onion / gen_3_onion
# (--data-dir $CHECKPOINT_DIR) auto-detect it. build_cuckoo_generic below
# reads it from $INTERMEDIATE_DIR explicitly.
cp -f "$INTERMEDIATE_DIR/chain_anchor.bin" "$CHECKPOINT_DIR/chain_anchor.bin"
echo ""

# ── Step 2: pack into 80B chunks + 25B index ────────────────────────────────
echo "[2/11] gen_1_build_utxo_chunks — packing into chunks + index..."
./target/release/gen_1_build_utxo_chunks --data-dir "$INTERMEDIATE_DIR" ${SCHEMA_FLAG[@]+"${SCHEMA_FLAG[@]}"}
if [[ "${KEEP_ORAM_DIRECT_INPUTS:-0}" == "1" ]]; then
    echo "[2/11] Preserving direct ORAM inputs..."
    mkdir -p "$ORAM_DIRECT_INPUT_DIR"
    cp -f "$INDEX_INPUT" "$ORAM_DIRECT_INPUT_DIR/utxo_chunks_index_nodust.bin"
    cp -f "$CHUNKS_INPUT" "$ORAM_DIRECT_INPUT_DIR/utxo_chunks_nodust.bin"
    rm -f "$ORAM_DIRECT_INPUT_DIR/utxo_chunks_index_nodust.bin.schema"
    if [[ -f "$INDEX_INPUT.schema" ]]; then
        cp -f "$INDEX_INPUT.schema" "$ORAM_DIRECT_INPUT_DIR/utxo_chunks_index_nodust.bin.schema"
    fi
    (
        cd "$ORAM_DIRECT_INPUT_DIR"
        sha256sum utxo_chunks_index_nodust.bin utxo_chunks_nodust.bin > direct-inputs.sha256
    )
    du -sh "$ORAM_DIRECT_INPUT_DIR"
fi
echo ""

# ── Step 3: INDEX cuckoo (DPF/HarmonyPIR) ───────────────────────────────────
echo "[3/11] build_cuckoo_generic index — building INDEX cuckoo..."
./target/release/build_cuckoo_generic index "$INDEX_INPUT" "$INDEX_CUCKOO_OUT" \
    --anchor "$INTERMEDIATE_DIR/chain_anchor.bin" ${SCHEMA_FLAG[@]+"${SCHEMA_FLAG[@]}"}
echo ""

# ── Step 4: CHUNK cuckoo (DPF/HarmonyPIR) ───────────────────────────────────
echo "[4/11] build_cuckoo_generic chunk — building CHUNK cuckoo..."
./target/release/build_cuckoo_generic chunk "$CHUNKS_INPUT" "$INDEX_INPUT" "$CHUNK_CUCKOO_OUT" \
    --anchor "$INTERMEDIATE_DIR/chain_anchor.bin" ${SCHEMA_FLAG[@]+"${SCHEMA_FLAG[@]}"}
echo ""

# ── Step 5: per-bucket bin Merkle for DPF/Harmony ──────────────────────────
echo "[5/11] gen_4_build_merkle_bucket — per-bucket bin Merkle..."
./target/release/gen_4_build_merkle_bucket --data-dir "$CHECKPOINT_DIR"
echo ""

# ── Step 6: pack UTXOs into OnionPIR entries ───────────────────────────────
echo "[6/11] gen_1_onion — packing into OnionPIR entries..."
./target/release/gen_1_onion --data-dir "$INTERMEDIATE_DIR" ${SCHEMA_FLAG[@]+"${SCHEMA_FLAG[@]}"}
echo ""

# ── Step 7: stage onion_packed_entries.bin + onion_index.bin into checkpoint dir ──
echo "[7/11] Staging OnionPIR inputs into checkpoint dir..."
mv -f "$INTERMEDIATE_DIR/onion_packed_entries.bin" "$CHECKPOINT_DIR/onion_packed_entries.bin"
mv -f "$INTERMEDIATE_DIR/onion_index.bin"          "$CHECKPOINT_DIR/onion_index.bin"
# The DB V3 schema marker travels with the records it describes.
rm -f "$CHECKPOINT_DIR/onion_index.bin.schema"
if [[ -f "$INTERMEDIATE_DIR/onion_index.bin.schema" ]]; then
    mv -f "$INTERMEDIATE_DIR/onion_index.bin.schema" "$CHECKPOINT_DIR/onion_index.bin.schema"
fi
echo ""

# ── Step 8: chunk cuckoo + DATA bin hashes ─────────────────────────────────
echo "[8/11] gen_2_onion — chunk cuckoo..."
./target/release/gen_2_onion --data-dir "$CHECKPOINT_DIR" ${SCHEMA_FLAG[@]+"${SCHEMA_FLAG[@]}"}
echo ""

# ── Step 9: raw INDEX bins + INDEX bin hashes ──────────────────────────────
echo "[9/11] gen_3_onion — INDEX bins..."
./target/release/gen_3_onion --data-dir "$CHECKPOINT_DIR" ${SCHEMA_FLAG[@]+"${SCHEMA_FLAG[@]}"}
echo ""

# ── Step 10: per-group Merkle for OnionPIR (INDEX + DATA) ──────────────────
echo "[10/11] gen_4_build_merkle_onion — per-group Merkle..."
./target/release/gen_4_build_merkle_onion --data-dir "$CHECKPOINT_DIR" ${SCHEMA_FLAG[@]+"${SCHEMA_FLAG[@]}"}
echo ""

# The 27B index records are an input of gen_3_onion only. The raw tables
# (onion_packed_entries.bin, onion_index_bins.bin, merkle_onion_sib_rows_*)
# stay: they are part of the database, as in an attested server-db/, and
# what onion_prepare derives the server's tables from. A DB V3 build has no
# sibling rows: step 10 wrote the Merkle paths into the first two files, so
# they are hashed and derived only from here on.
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
        ${SCHEMA_FLAG[@]+"${SCHEMA_FLAG[@]}"}
    )
fi
"$SCRIPT_DIR/build_db_manifest.sh" "$CHECKPOINT_DIR" ${manifest_direct_args[@]+"${manifest_direct_args[@]}"}

# ── Step 11: NTT-form OnionPIR tables for the server ───────────────────────
# onion_prepare refuses a directory that is not empty, so tables derived from
# the previous build of this checkpoint go first.
DERIVED_DIR="${CHECKPOINT_DIR%/}.onion-derived"
echo "[11/11] onion_prepare — deriving NTT-form tables into $DERIVED_DIR..."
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
