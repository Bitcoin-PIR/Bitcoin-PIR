#!/bin/sh
# runit service: cloudflared tunnel (Phase 3.1).
#
# Lives at /etc/sv/cloudflared/run inside the initramfs. runsvdir
# (started by /sbin/bpir-tier3-init) execs this; if cloudflared exits,
# runit restarts it after a 1s delay.
#
# The token is read from /home/pir/data/cloudflared/tunnel.env on
# the rootfs partition, NOT from the initramfs cpio. The bind mount
# of /sysroot/home/pir/data → /home/pir/data is set up by
# /sbin/bpir-tier3-init before runsvdir takes over, so by the time
# this script runs the path is reachable (or the mount failed and
# we FATAL out — runit will keep restart-looping until the operator
# fixes it). tunnel.env defines TUNNEL_TOKEN=<base64-jwt>.
#
# Why runtime-loaded: keeping the token out of the cpio means the
# UKI bytes (and therefore MEASUREMENT) are operator-agnostic — see
# docs/history/PHASE3_SLICE3_REPRO_PLAN.md sub-task 3 (option b). Trade-off
# vs the old in-cpio path: if the rootfs mount fails we lose the
# tunnel entirely (vs the old "tunnel up to dead origin → 502
# observable" failure mode), but unified_server can't run without
# the rootfs anyway, so the box is broken either way and the
# observability difference is moot.

# shellcheck shell=sh

# Keep this service's output on the data disk. The guest has no console an
# operator can read, and a boot whose tunnel never connects leaves no other
# trace: on 2026-12-13 one boot served on 8091 for 18 minutes behind a tunnel
# that never came up, and nothing said why. The file sits beside the server's
# runtime log, holds no secret (cloudflared does not print the token), and is
# rolled over once past 1 MiB. Without the data disk the output stays on the
# console, as before.
CLOUDFLARED_LOG_DIR=/home/pir/data/oram-boot-logs
CLOUDFLARED_LOG="$CLOUDFLARED_LOG_DIR/cloudflared.runtime.log"
if mkdir -p "$CLOUDFLARED_LOG_DIR" 2>/dev/null && : >>"$CLOUDFLARED_LOG" 2>/dev/null; then
    chmod 700 "$CLOUDFLARED_LOG_DIR" 2>/dev/null || true
    chmod 600 "$CLOUDFLARED_LOG" 2>/dev/null || true
    log_kib=$(du -k "$CLOUDFLARED_LOG" 2>/dev/null | awk '{ print $1 }')
    if [ "${log_kib:-0}" -gt 1024 ]; then
        mv -f "$CLOUDFLARED_LOG" "$CLOUDFLARED_LOG.1" 2>/dev/null || true
        : >>"$CLOUDFLARED_LOG" 2>/dev/null || true
        chmod 600 "$CLOUDFLARED_LOG" 2>/dev/null || true
    fi
    exec >>"$CLOUDFLARED_LOG" 2>&1
    echo "[cloudflared-run] start boot_id=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null) at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    # What the tunnel has to work with: addresses, default route, resolver.
    ip -4 addr show 2>&1 | awk '/inet /{ print "[cloudflared-run] addr " $2 " " $NF }'
    ip -4 route show default 2>&1 | awk '{ print "[cloudflared-run] route " $0 }'
    awk '/^nameserver/{ print "[cloudflared-run] " $0 }' /etc/resolv.conf 2>/dev/null
fi

# Parse TUNNEL_TOKEN as plain data from the unmeasured data disk without
# evaluating the file as shell or importing any other environment variables.
read_tunnel_token() {
    awk '
        {
            sub(/\r$/, "")
            if ($0 ~ /^[ \t]*(#|$)/) next
            line = $0
            sub(/^[ \t]*(export[ \t]+)?/, "", line)
            if (line !~ /^TUNNEL_TOKEN[ \t]*=/) next
            sub(/^TUNNEL_TOKEN[ \t]*=[ \t]*/, "", line)
            sub(/[ \t]+$/, "", line)
            if (length(line) >= 2) {
                first = substr(line, 1, 1)
                last = substr(line, length(line), 1)
                if ((first == "\"" && last == "\"") || (first == "\047" && last == "\047")) {
                    line = substr(line, 2, length(line) - 2)
                }
            }
            if (line !~ /^[A-Za-z0-9._+\/=-]+$/) {
                bad = 1
                exit 1
            }
            val = line
            seen++
        }
        END {
            if (bad || seen == 0 || val == "") exit 1
            print val
        }
    ' "$1"
}

TUNNEL_ENV=/home/pir/data/cloudflared/tunnel.env
if [ ! -f "$TUNNEL_ENV" ] || [ ! -r "$TUNNEL_ENV" ]; then
    echo "[cloudflared-run] FATAL: $TUNNEL_ENV not readable" >&2
    echo "[cloudflared-run]   provision via Slice 2 SSH:" >&2
    echo "[cloudflared-run]   mkdir -p /home/pir/data/cloudflared && \\" >&2
    echo "[cloudflared-run]     cp /etc/cloudflared/tunnel.env /home/pir/data/cloudflared/" >&2
    sleep 5
    exit 1
fi
unset TUNNEL_TOKEN
if ! TUNNEL_TOKEN=$(read_tunnel_token "$TUNNEL_ENV") || [ -z "$TUNNEL_TOKEN" ]; then
    echo "[cloudflared-run] FATAL: TUNNEL_TOKEN missing or invalid in $TUNNEL_ENV" >&2
    sleep 5
    exit 1
fi
export TUNNEL_TOKEN

# Wait for unified_server to listen on 8091 before starting cloudflared.
# Without this gate, the tunnel comes up to a dead origin and we serve
# 502s for the first ~10s of every boot. The initramfs busybox nc does not
# implement OpenBSD nc's -z, so use an EOF-only TCP connection: exit 0 if the
# port is open, non-zero otherwise.
i=0
while ! nc -w 1 127.0.0.1 8091 </dev/null >/dev/null 2>&1; do
    if [ "$i" -ge 60 ]; then
        echo "[cloudflared-run] WARN: unified_server still not listening on 8091 after 60s — starting cloudflared anyway" >&2
        break
    fi
    sleep 1
    i=$((i + 1))
done
echo "[cloudflared-run] starting cloudflared after ${i}s at $(date -u +%Y-%m-%dT%H:%M:%SZ)"

# Match the systemd-canonical invocation form (deploy/systemd/cloudflared.service):
# rely on TUNNEL_TOKEN env var, NOT a `--token` CLI flag. cloudflared 2026.3.0's
# parser bails to `tunnel run --help` if `--token <value>` is placed between
# `tunnel` and `run` — the visible failure mode in the Phase 3.1 first attempt.
exec /usr/local/bin/cloudflared --no-autoupdate tunnel run 2>&1
