#!/usr/bin/env bash
# Test-only observer for immutable release rustc. Never executes rustc itself.
set -euo pipefail
slot=$(mktemp -d "$FACT_CAPTURE/current/q.XXXXXX")
printf '%s\0' "$@" > "$slot/argv"
# Retain a digest only. No caller environment contents leave the fixture.
env -0 | sort -z | sha256sum | cut -d' ' -f1 >"$slot/env.sha"
stat -Lc '%d:%i' "$1" >"$slot/release-inode"
readlink /proc/self/ns/mnt >"$slot/namespace"
mode=$(cat "$FACT_CAPTURE/mode")
if [[ "$mode" == ordinary ]]; then unset SCCACHE_CARGO_INSPECTION_ROOT; fi
# Keep the real peer stdin descriptor attached; no synthesized input or retry.
status=0
"$FACT_SUBJECT" "$@" >"$slot/out" 2>"$slot/err" || status=$?
printf '%s\n' "$status" > "$slot/status"
cat "$slot/out"
cat "$slot/err" >&2
exit "$status"
