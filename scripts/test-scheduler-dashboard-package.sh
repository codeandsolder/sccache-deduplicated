#!/usr/bin/env bash
# Real compiled executable and optimized WASM; no fake binary or sidecar.
set -euo pipefail
(( $# == 1 )) || { echo "usage: $0 <staged published dashboard executable and fixture resources>" >&2; exit 2; }
bundle="$(realpath "$1")"
binary="$bundle/sccache"
assets="$bundle/pkg"
cd "$(dirname "$0")/.."
root="$(mktemp -d "$(dirname "$assets")/package-test.XXXXXXXX")"
trap 'rm -rf "$root"' EXIT
reject() {
    if "$@"; then echo "unexpected acceptance: $*" >&2; exit 1; fi
}
generation="$("$binary" --peer verify-dashboard --source "$PWD")"
[[ "$generation" =~ ^sccache-dashboard-generation-v1:[0-9a-f]{64}$ ]]
# The release build already exercised the successful packaging operation.
# Qualify its exact transferred bytes, rather than rebuilding an archive
# with a different optimized test executable on the execution runner.
[[ "$("$binary" --peer verify-dashboard --manifest)" == "$("$binary" --peer verify-dashboard --assets "$assets" --manifest)" ]]
rg -Fxq "dashboard_generation=$generation" "$bundle/build.txt"
rg -Fxq "source_sha=$(git rev-parse HEAD)" "$bundle/build.txt"
[[ "$("$binary" --version)" == *"($(git rev-parse HEAD))" ]]

cp -a "$assets" "$root/corrupt"
printf '\ncorruption' >> "$root/corrupt/sccache-dashboard.css"
reject "$binary" --peer verify-dashboard --assets "$root/corrupt"


# Replace exactly one byte of the embedded identity and recompute the full
# checksum manifest: an internally consistent but mismatched WASM generation.
cp -a "$assets" "$root/stale"
wasm="$root/stale/sccache-dashboard_bg.wasm"
mapfile -t offsets < <(LC_ALL=C rg --text --byte-offset --only-matching -F "$generation" "$wasm" | cut -d: -f1)
(( ${#offsets[@]} > 0 ))
# The first byte is always 's'; alter it without changing module structure.
for offset in "${offsets[@]}"; do
    printf x | dd of="$wasm" bs=1 seek="$offset" conv=notrunc status=none
done
(cd "$root/stale" && find . -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > "$root/stale.sha256sums")
mv "$root/stale.sha256sums" "$root/stale/SHA256SUMS"
reject "$binary" --peer verify-dashboard --assets "$root/stale"


# A valid current WASM with old stamped JavaScript is also rejected even
# after checksums are recalculated.
cp -a "$assets" "$root/mixed"
printf '\n/* old generation */\n' >> "$root/mixed/sccache-dashboard.js"
(cd "$root/mixed" && find . -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > "$root/mixed.sha256sums")
mv "$root/mixed.sha256sums" "$root/mixed/SHA256SUMS"
reject "$binary" --peer verify-dashboard --assets "$root/mixed"

# Real executable behavior must reject a missing or corrupted embedded
# generation, even when the ELF remains runnable.
mkdir "$root/missing" "$root/stale-binary" "$root/repacked"
objcopy --remove-section .sccache.dashboard "$binary" "$root/missing/sccache"
chmod 0755 "$root/missing/sccache"
reject "$root/missing/sccache" --peer verify-dashboard
(cd "$root/stale"; find . -type f -print0 | LC_ALL=C sort -z |
    tar --null --no-recursion -cf "$root/stale.tar" -T -)
objcopy --update-section ".sccache.dashboard=$root/stale.tar" "$binary" "$root/stale-binary/sccache"
chmod 0755 "$root/stale-binary/sccache"
reject "$root/stale-binary/sccache" --peer verify-dashboard
reject scripts/package-scheduler-dashboard.sh "$root/missing/sccache" "$root/corrupt" "$root/bad"
test ! -e "$root/bad"
reject scripts/package-scheduler-dashboard.sh "$root/missing/sccache" "$root/stale" "$root/bad"
test ! -e "$root/bad"
scripts/package-scheduler-dashboard.sh "$root/missing/sccache" "$assets" "$root/repacked/sccache"
[[ "$("$root/repacked/sccache" --peer verify-dashboard --manifest)" == "$("$binary" --peer verify-dashboard --manifest)" ]]

# Even a mutually matching pair from another source revision is rejected.
mkdir "$root/source"
git archive HEAD | tar -xf - -C "$root/source"
test "$("$binary" --peer verify-dashboard --source "$root/source")" = "$generation"
printf '\n/* changed source */\n' >> "$root/source/crates/scheduler-dashboard/src/styles.module.css"
reject "$binary" --peer verify-dashboard --source "$root/source"

# Interrupted/failed preparation preserves the existing directory; a valid
# exchange installs the entire new generation and leaves the old one staged.
mkdir "$root/active" "$root/stage"
printf old > "$root/active/payload"
printf new > "$root/stage/payload"
(cd "$root/active" && sha256sum ./payload > SHA256SUMS)
(cd "$root/stage" && sha256sum ./payload > SHA256SUMS)
printf broken >> "$root/stage/payload"
reject scripts/publish-dashboard-assets.sh "$root/stage" "$root/active"
test "$(cat "$root/active/payload")" = old
printf new > "$root/stage/payload"
scripts/publish-dashboard-assets.sh "$root/stage" "$root/active"
test "$(cat "$root/active/payload")" = new
test "$(cat "$root/stage/payload")" = old
echo "Dashboard package generation, corruption and atomic exchange tests passed."
