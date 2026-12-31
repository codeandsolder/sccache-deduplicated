#!/usr/bin/env bash
# Exercise transport failures and real SHA-256 verification without network.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
mkdir "$scratch/bin" "$scratch/cache"
printf 'immutable synthetic archive' > "$scratch/fixture"
digest=$(sha256sum "$scratch/fixture" | cut -d' ' -f1)
url=https://downloads.openwrt.org/synthetic-fixture
cat > "$scratch/bin/curl" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
[[ $# == 16 && "${*:1:14}" == '--fail --location --http1.1 --connect-timeout 15 --max-time 120 --speed-limit 32768 --speed-time 45 --continue-at - --output' ]]
[[ "${16}" == "$TEST_URL" ]]
output=${15}
[[ -f "$output" ]]
printf '%s\n' "$output" >> "$TEST_SCRATCH/attempts"
count=$(wc -l < "$TEST_SCRATCH/attempts")
case "$TEST_MODE:$count" in
    retry:1|range_refused:1)
        [[ ! -s "$output" ]]
        head -c 10 "$TEST_SCRATCH/fixture" > "$output"
        exit 92 ;;
    retry:2)
        cmp "$output" <(head -c 10 "$TEST_SCRATCH/fixture")
        tail -c +11 "$TEST_SCRATCH/fixture" >> "$output" ;;
    range_refused:2)
        cmp "$output" <(head -c 10 "$TEST_SCRATCH/fixture")
        exit 33 ;;
    range_refused:3|ok:*)
        [[ ! -s "$output" ]]
        cp -- "$TEST_SCRATCH/fixture" "$output" ;;
    fail:*)
        head -c 10 "$TEST_SCRATCH/fixture" > "$output"
        exit 92 ;;
    truncated:*) head -c 4 "$TEST_SCRATCH/fixture" > "$output" ;;
    wrong:*) tr 'i' 'x' < "$TEST_SCRATCH/fixture" > "$output" ;;
    *) exit 99 ;;
esac
STUB
cat > "$scratch/bin/sleep" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
[[ $# == 1 && "$1" =~ ^[12]$ ]]
printf '%s\n' "$1" >> "$TEST_SCRATCH/delays"
STUB
chmod +x "$scratch/bin/curl" "$scratch/bin/sleep"
export PATH="$scratch/bin:$PATH" TEST_SCRATCH="$scratch" TEST_URL="$url"
fetch() {
    # A standalone child, as in production, keeps errexit active even for
    # expected-failure assertions in this driver.
    bash -c 'source scripts/ci-prepare-openwrt-wrapper.sh; fetch_verified_archive "$@"' _ "$url" "$digest" "$@"
}
clean() {
    [[ -z "$(find "$scratch" -name '*.part.*' -print -quit)" ]]
}
reset() {
    : > "$scratch/attempts"
    : > "$scratch/delays"
}
assert_failure() {
    local expected=$1 name=$2 count=$3 status=0
    fetch "$scratch/$name" "$scratch/cache" || status=$?
    [[ "$status" == "$expected" && "$(wc -l < "$scratch/attempts")" == "$count" ]]
    [[ ! -e "$scratch/$name" && ! -e "$scratch/cache/$name" ]]
    clean
}

# A transport failure resumes the exact owned partial, not its first 55 MiB again.
reset
export TEST_MODE=retry
fetch "$scratch/retry" "$scratch/cache"
[[ $(wc -l < "$scratch/attempts") == 2 && $(sort -u "$scratch/attempts" | wc -l) == 1 ]]
[[ $(cat "$scratch/delays") == 1 ]]
cmp "$scratch/fixture" "$scratch/retry"
cmp "$scratch/fixture" "$scratch/cache/retry"
clean

# A server refusing a byte range forces the last attempt to start fresh.
reset
export TEST_MODE=range_refused
fetch "$scratch/range_refused" "$scratch/cache"
[[ $(wc -l < "$scratch/attempts") == 3 && $(sort -u "$scratch/attempts" | wc -l) == 2 ]]
cmp "$scratch/fixture" "$scratch/range_refused"
cmp "$scratch/fixture" "$scratch/cache/range_refused"
clean

# Warm cache is reverified after copying and no network call is needed.
rm "$scratch/retry"
reset
export TEST_MODE=never
fetch "$scratch/retry" "$scratch/cache"
[[ ! -s "$scratch/attempts" ]]
cmp "$scratch/fixture" "$scratch/retry"
clean

# Restored cache is untrusted: corrupt bytes are never reused, but the
# exact official transfer may replace the job-owned cache entry.
printf 'corrupt cache' > "$scratch/cache/corrupt"
reset
export TEST_MODE=ok
fetch "$scratch/corrupt" "$scratch/cache"
[[ $(wc -l < "$scratch/attempts") == 1 ]]
cmp "$scratch/fixture" "$scratch/corrupt"
cmp "$scratch/fixture" "$scratch/cache/corrupt"
clean

# The original cacheless caller still receives only the verified archive.
reset
export TEST_MODE=ok
fetch "$scratch/no_cache"
[[ $(wc -l < "$scratch/attempts") == 1 ]]
cmp "$scratch/fixture" "$scratch/no_cache"
clean

# A transport failure exhausts the fixed attempt count and propagates its
# status. A nominally successful short or wrong transfer fails integrity
# immediately; no output, cache entry, or partial file survives.
reset
export TEST_MODE=fail
assert_failure 92 fail 3
[[ $(sort -u "$scratch/attempts" | wc -l) == 1 && $(cat "$scratch/delays") == $'1\n2' ]]
reset
export TEST_MODE=truncated
assert_failure 1 truncated 1
reset
export TEST_MODE=wrong
assert_failure 1 wrong 1

# A restored link is not a trusted archive and must not be followed.
ln -s "$scratch/fixture" "$scratch/cache/link"
reset
export TEST_MODE=never
status=0
fetch "$scratch/link" "$scratch/cache" || status=$?
[[ "$status" != 0 && ! -s "$scratch/attempts" && ! -e "$scratch/link" && -L "$scratch/cache/link" ]]
clean
printf 'Verified fixture retries, bounded attempts, verified-cache reuse and fail-closed archive integrity.\n'
