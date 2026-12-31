#!/usr/bin/env bash
# The mode handling of the measured builder runner
# (scripts/dracut/97bpir-builder-tier3-init/bpir-builder-run.sh), outside a
# UKI: a copy of the runner with its fixed paths relocated, a stub pipeline
# that records the environment it is given, and a stub builder binary that
# reports a BuildEvidence version.
#
# The one mode must hand the pipeline DB_SCHEMA=3, and a run publishes
# `latest` only when the verified evidence is of that schema's version: a
# builder that does not know DB_SCHEMA does not build DB V3, whatever it is
# asked. Any other mode stops before the pipeline, naming the mode it wants.
set -euo pipefail

REPO=$(cd "$(dirname "$0")/.." && pwd)
RUNNER="$REPO/scripts/dracut/97bpir-builder-tier3-init/bpir-builder-run.sh"
failures=0

# run_case <MODE> <evidence version the stub builder reports>
#          <expected exit code> <expected DB_SCHEMA given to the pipeline, or ->
#          [<text the runner's output must contain>]
run_case() {
    local mode=$1 reported=$2 want_rc=$3 want_schema=$4 want_text=${5:-}
    local root rc=0 out got_schema=- latest=no said=yes status=
    root=$(mktemp -d "${TMPDIR:-/tmp}/tier3-runner.XXXXXX")
    root=$(cd "$root" && pwd -P)
    mkdir -p "$root/etc" "$root/data/attested-builder" "$root/bin" "$root/lib"
    sed -e "s|/etc/bpir-builder/baked.env|$root/etc/baked.env|" \
        -e "s|/home/pir/data|$root/data|g" \
        -e "s|^BIN=/usr/local/bin/pir-attested-builder|BIN=$root/bin/pir-attested-builder|" \
        -e "s|^PIPELINE_DIR=/usr/local/lib/attested-builder/scripts|PIPELINE_DIR=$root/lib|" \
        -e "s|\[\[ -c /dev/sev-guest \]\]|[[ -c /dev/null ]]|" \
        -e "s|^PATH=/usr/local/bin:/usr/bin:/usr/sbin:/sbin:/bin|PATH=$PATH|" \
        "$RUNNER" > "$root/run.sh"
    grep -q "$root/etc/baked.env" "$root/run.sh" && grep -q "PIPELINE_DIR=$root/lib" "$root/run.sh" ||
        { echo "FAIL: the runner's fixed paths moved; update this test" >&2; exit 1; }

    local commit=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    printf 'BAKED_BUILDER_REPO=x\nBAKED_BUILDER_GIT_COMMIT=%s\nBAKED_BUILDER_REQUIRED_GIT_COMMIT=%s\nBAKED_BUILDER_BIN_SHA256=00\n' \
        "$commit" "$commit" > "$root/etc/baked.env"
    : > "$root/data/snap.dat"
    {
        printf 'MODE=%s\nSNAPSHOT=%s\n' "$mode" "$root/data/snap.dat"
        printf 'EXPECTED_MUHASH=%064d\nNETWORK_MAGIC=fabfb5da\nANCHOR_HEIGHT=111\n' 0
        printf 'CORE_VERSION=test\nOUT_BASE=%s\nRUN_ID=sim\nMIN_FREE_KB=0\n' "$root/data/runs"
    } > "$root/data/attested-builder/config.env"
    cat > "$root/lib/build-snapshot-database.sh" <<'PIPELINE'
#!/usr/bin/env bash
mkdir -p "$OUT_DIR/server-db"
printf '%s %s\n' "${DB_SCHEMA:-unset}" "${BUILD_EVIDENCE_VERSION:-unset}" > "$OUT_DIR/pipeline.env"
PIPELINE
    cp "$root/lib/build-snapshot-database.sh" "$root/lib/build-delta-database.sh"
    {
        printf '#!/usr/bin/env bash\n'
        printf "printf 'evidence_version=%s\\\\nevidence_mode=full_build\\\\n'\n" "$reported"
        printf "printf 'predecessor_evidence_sha256=none\\\\npredecessor_report_sha256=none\\\\n'\n"
    } > "$root/bin/pir-attested-builder"
    chmod +x "$root/lib/"*.sh "$root/bin/pir-attested-builder"

    bash "$root/run.sh" > "$root/out.log" 2>&1 || rc=$?
    out=$(find "$root/data/runs" -maxdepth 1 -type d -name 'mainnet_*' 2>/dev/null | head -1 || true)
    if [[ -n "$out" && -f "$out/pipeline.env" ]]; then
        read -r got_schema got_evidence < "$out/pipeline.env"
        [[ "$got_evidence" == "$got_schema" ]] || got_schema="$got_schema/evidence-$got_evidence"
    fi
    [[ -L "$root/data/runs/latest" ]] && latest=yes
    status=$(grep -h -E '^direct_oram_eligible=(yes|no)$' "$root"/data/runs/*.status 2>/dev/null | tail -1 || true)
    [[ -z "$want_text" ]] || grep -q -F -- "$want_text" "$root/out.log" || said=no

    local want_latest=no want_status=
    if [[ "$want_rc" == 0 ]]; then
        want_latest=yes
        want_status=direct_oram_eligible=yes
    elif [[ "$want_schema" != - ]]; then
        want_status=direct_oram_eligible=no
    fi
    if [[ "$rc" == "$want_rc" && "$got_schema" == "$want_schema" && "$latest" == "$want_latest" &&
          "$status" == "$want_status" && "$said" == yes ]]; then
        printf 'ok    %-32s builder reports v%s: exit %s, pipeline schema %s, latest %s\n' \
            "$mode" "$reported" "$rc" "$got_schema" "$latest"
    else
        printf 'FAIL  %-32s builder reports v%s: exit %s (want %s), pipeline schema %s (want %s), latest %s (want %s), %s\n' \
            "$mode" "$reported" "$rc" "$want_rc" "$got_schema" "$want_schema" "$latest" "$want_latest" "${status:-no eligibility line}"
        [[ "$said" == yes ]] || printf '      the output lacks: %s\n' "$want_text"
        sed 's/^/      /' "$root/out.log" | tail -5
        failures=$((failures + 1))
    fi
    rm -rf "$root"
}

run_case native-full-build-v4-snapshot 4 0 4
# The evidence is not of the schema the mode builds: nothing is published.
run_case native-full-build-v4-snapshot 3 1 4 'did not emit predecessor-free full-build-v4 evidence'
run_case native-full-build-v4-snapshot 2 1 4 'did not emit predecessor-free full-build-v4 evidence'
# Modes the runner does not have stop before the pipeline, whatever the
# builder would report.
only_mode='MODE must be native-full-build-v4-snapshot, got: '
run_case native-full-build-v2-snapshot 2 1 - "${only_mode}native-full-build-v2-snapshot"
run_case native-full-build-v2-delta 2 1 - "${only_mode}native-full-build-v2-delta"
run_case reattest-existing-v2 2 1 - "${only_mode}reattest-existing-v2"
run_case native-full-build-v3-snapshot 3 1 - "${only_mode}native-full-build-v3-snapshot"
run_case native-full-build-v3-delta 3 1 - "${only_mode}native-full-build-v3-delta"
run_case '' 4 1 - "${only_mode}(unset)"

[[ "$failures" == 0 ]] || { echo "$failures case(s) failed" >&2; exit 1; }
echo "tier3 builder runner modes: all cases passed"
