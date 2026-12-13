#!/usr/bin/env bash
# Build a deterministic MANIFEST.toml in <db_dir> listing the SHA-256 of
# every file (recursively, excluding MANIFEST.toml itself).
#
# Consumed at server startup by pir-runtime-core::manifest::DbManifest
# ::load_and_verify. The SHA-256 of MANIFEST.toml itself is the
# "manifest root" the server folds into SEV-SNP REPORT_DATA when
# answering /attest.

set -euo pipefail

if [ "${1:-}" = "" ] || [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
    cat >&2 <<EOF
Usage: $0 <db_dir> [direct ORAM binding options]

Walks <db_dir> recursively, hashes every regular file (excluding
MANIFEST.toml itself), and writes MANIFEST.toml at the dir root.
Output is deterministic: paths use forward slashes and are sorted
under LC_ALL=C.

To commit Direct ORAM sources before BuildEvidence is created, provide all:
  --direct-oram-index PATH       (DB V3 records: 32B script key, 37B each;
                                  PATH.schema must hold 3)
  --direct-oram-chunks PATH
  --direct-index-slots-per-bin N
  --direct-index-hash-fns N
  --direct-index-load-factor-ppb N
  --direct-index-seed N

DB_SCHEMA may be unset or 3; any other value stops the script.

Exit codes:
  0  manifest written
  1  io error or no files found
  64 usage error
EOF
    exit 64
fi

# The databases are DB V3 and nothing else. A caller that asks for another
# schema is stopped here.
if [ "${DB_SCHEMA:-3}" != 3 ]; then
    echo "error: DB_SCHEMA=$DB_SCHEMA is not supported: the databases are DB V3 only (unset DB_SCHEMA, or set it to 3)" >&2
    exit 64
fi

dir="$1"
shift
[ -d "$dir" ] || { echo "error: $dir is not a directory" >&2; exit 1; }

direct_index=""
direct_chunks=""
direct_slots=""
direct_hash_fns=""
direct_load_ppb=""
direct_seed=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        --direct-oram-index) direct_index="${2:-}"; shift 2 ;;
        --direct-oram-chunks) direct_chunks="${2:-}"; shift 2 ;;
        --direct-index-slots-per-bin) direct_slots="${2:-}"; shift 2 ;;
        --direct-index-hash-fns) direct_hash_fns="${2:-}"; shift 2 ;;
        --direct-index-load-factor-ppb) direct_load_ppb="${2:-}"; shift 2 ;;
        --direct-index-seed) direct_seed="${2:-}"; shift 2 ;;
        *) echo "error: unknown argument: $1" >&2; exit 64 ;;
    esac
done

# The [direct_oram] section of a DB V3 database: version 2, 32-byte SHA-256
# script keys, 37-byte INDEX records.
direct_version=2
script_hash_len=32
index_record_size=37

direct_requested=0
for value in "$direct_index" "$direct_chunks" "$direct_slots" "$direct_hash_fns" "$direct_load_ppb" "$direct_seed"; do
    [ -n "$value" ] && direct_requested=1
done
if [ "$direct_requested" -eq 1 ]; then
    [ -f "$direct_index" ] || { echo "error: direct INDEX source missing: $direct_index" >&2; exit 1; }
    [ -f "$direct_chunks" ] || { echo "error: direct CHUNK source missing: $direct_chunks" >&2; exit 1; }
    # The INDEX records carry no key width; the builders mark DB V3 records
    # with a `.schema` file holding 3.
    [ "$(cat "$direct_index.schema" 2>/dev/null)" = "3" ] \
        || { echo "error: direct INDEX source is not marked DB V3 ($direct_index.schema must hold 3)" >&2; exit 1; }
    for pair in "slots:$direct_slots" "hash_fns:$direct_hash_fns" "load_factor_ppb:$direct_load_ppb" "seed:$direct_seed"; do
        label=${pair%%:*}
        value=${pair#*:}
        case "$value" in ''|*[!0-9]*) echo "error: direct INDEX $label must be an unsigned integer" >&2; exit 64 ;; esac
    done
    [ "$direct_slots" -gt 0 ] || { echo "error: direct INDEX slots must be > 0" >&2; exit 64; }
    [ "$direct_hash_fns" -gt 0 ] || { echo "error: direct INDEX hash_fns must be > 0" >&2; exit 64; }
    [ "$direct_load_ppb" -gt 0 ] && [ "$direct_load_ppb" -lt 1000000000 ] \
        || { echo "error: direct INDEX load_factor_ppb must be in 1..999999999" >&2; exit 64; }
fi

# sha256sum on Linux, shasum -a 256 on macOS without coreutils.
if command -v sha256sum >/dev/null 2>&1; then
    hash_one() { sha256sum "$1" | awk '{print $1}'; }
elif command -v shasum >/dev/null 2>&1; then
    hash_one() { shasum -a 256 "$1" | awk '{print $1}'; }
else
    echo "error: neither sha256sum nor shasum found on PATH" >&2
    exit 1
fi

if [ "$direct_requested" -eq 1 ]; then
    direct_index_sha=$(hash_one "$direct_index")
    direct_chunks_sha=$(hash_one "$direct_chunks")
    direct_index_bytes=$(wc -c < "$direct_index" | tr -d ' ')
    direct_chunks_bytes=$(wc -c < "$direct_chunks" | tr -d ' ')
    [ $((direct_index_bytes % index_record_size)) -eq 0 ] \
        || { echo "error: direct INDEX bytes are not a multiple of $index_record_size" >&2; exit 1; }
    [ $((direct_chunks_bytes % 40)) -eq 0 ] \
        || { echo "error: direct CHUNK bytes are not a multiple of 40" >&2; exit 1; }
    direct_index_records=$((direct_index_bytes / index_record_size))
    direct_chunks_records=$((direct_chunks_bytes / 40))
fi

cd "$dir"

# Collect every regular file relative to the dir, excluding MANIFEST.toml.
files_list=$(mktemp)
trap 'rm -f "$files_list"' EXIT
find . -type f ! -name MANIFEST.toml | sed 's|^\./||' | LC_ALL=C sort > "$files_list"

n=$(wc -l < "$files_list" | tr -d ' ')
if [ "$n" = "0" ]; then
    echo "error: no files to manifest in $dir" >&2
    exit 1
fi

# Write atomically: build to a temp file in the same dir, then rename.
out_tmp=$(mktemp ./MANIFEST.toml.XXXXXX)
generated_at=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
{
    printf '# Auto-generated by scripts/build_db_manifest.sh — do not hand-edit.\n'
    printf '# Generated at: %s\n' "$generated_at"
    printf '# Files:        %s\n' "$n"
    printf '\n'
    printf '[manifest]\n'
    printf 'version = 1\n'
    printf 'generated_at = "%s"\n' "$generated_at"
    printf '\n'
    if [ "$direct_requested" -eq 1 ]; then
        printf '[direct_oram]\n'
        printf 'version = %s\n' "$direct_version"
        printf 'script_hash_len = %s\n' "$script_hash_len"
        printf 'index_sha256 = "%s"\n' "$direct_index_sha"
        printf 'index_bytes = %s\n' "$direct_index_bytes"
        printf 'index_records = %s\n' "$direct_index_records"
        printf 'chunk_sha256 = "%s"\n' "$direct_chunks_sha"
        printf 'chunk_bytes = %s\n' "$direct_chunks_bytes"
        printf 'chunk_records = %s\n' "$direct_chunks_records"
        printf 'index_slots_per_bin = %s\n' "$direct_slots"
        printf 'index_hash_fns = %s\n' "$direct_hash_fns"
        printf 'index_load_factor_ppb = %s\n' "$direct_load_ppb"
        printf 'index_seed = %s\n' "$direct_seed"
        printf '\n'
    fi
    printf '[files]\n'
    while IFS= read -r f; do
        # Cuckoo table files are several GB — skip hashing them.
        # The server (pir-runtime-core::manifest::verify_dir_contents)
        # checks their existence but skips content-hash verification;
        # the table bytes are covered by SEV-SNP MEASUREMENT instead.
        case "$f" in
            *_cuckoo.bin)
                printf '"%s" = "%s"\n' "$f" "0000000000000000000000000000000000000000000000000000000000000000"
                ;;
            *)
                h=$(hash_one "$f")
                printf '"%s" = "%s"\n' "$f" "$h"
                ;;
        esac
    done < "$files_list"
} > "$out_tmp"

mv -f "$out_tmp" MANIFEST.toml
chmod 0644 MANIFEST.toml

bytes=$(wc -c < MANIFEST.toml | tr -d ' ')
echo "wrote $(pwd)/MANIFEST.toml — covers $n files, $bytes bytes"
