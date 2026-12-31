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
[[ $# == 16 && "${*:1:14}" == '--fail --location --http1.1 --connect-timeout 15 --max-time 300 --speed-limit 32768 --speed-time 45 --continue-at - --output' ]]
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
[[ $# == 1 && "$1" =~ ^[1-5]$ ]]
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
assert_failure 92 fail 6
[[ $(sort -u "$scratch/attempts" | wc -l) == 1 && $(cat "$scratch/delays") == $'1\n2\n3\n4\n5' ]]
reset
export TEST_MODE=truncated
assert_failure 1 truncated 1
reset
export TEST_MODE=wrong
assert_failure 1 wrong 1

# Final smoke requires the early job's immutable archive. No fallback
# network request or cache mutation is allowed for missing/corrupt bytes.
rm "$scratch/retry"
reset
export TEST_MODE=never
fetch "$scratch/retry" "$scratch/cache" true
cmp "$scratch/fixture" "$scratch/retry"
[[ ! -s "$scratch/attempts" ]]
status=0
fetch "$scratch/required_missing" "$scratch/cache" true || status=$?
[[ "$status" == 1 && ! -s "$scratch/attempts" && ! -e "$scratch/required_missing" ]]
printf 'corrupt staged bytes' > "$scratch/cache/required_corrupt"
status=0
fetch "$scratch/required_corrupt" "$scratch/cache" true || status=$?
[[ "$status" == 1 && ! -s "$scratch/attempts" && ! -e "$scratch/required_corrupt" ]]
[[ $(cat "$scratch/cache/required_corrupt") == 'corrupt staged bytes' ]]
clean

# A restored link is not a trusted archive and must not be followed.
ln -s "$scratch/fixture" "$scratch/cache/link"
reset
export TEST_MODE=never
status=0
fetch "$scratch/link" "$scratch/cache" || status=$?
[[ "$status" != 0 && ! -s "$scratch/attempts" && ! -e "$scratch/link" && -L "$scratch/cache/link" ]]
clean
printf 'Verified fixture retries, bounded attempts, verified-cache reuse and fail-closed archive integrity.\n'

# The prior artifact selector is read-only and refuses every mismatch before
# the workflow downloads anything. The real pinned archive digest is checked
# separately by the required-stage transfer assertions above.
# shellcheck source=scripts/ci-prepare-openwrt-wrapper.sh
source scripts/ci-prepare-openwrt-wrapper.sh
repo=owner/repo
head=0123456789abcdef0123456789abcdef01234567
run_json=$(jq -cn --arg repo "$repo" --arg head "$head"     '{id:23,workflow_id:17,repository:{id:5,full_name:$repo},head_repository:{id:5,full_name:$repo},head_sha:$head,event:"pull_request",status:"completed",conclusion:"success"}')
artifacts_json=$(jq -cn --arg head "$head"     '{artifacts:[{id:41,name:"verified-openwrt-wrapper-archive",expired:false,size_in_bytes:100,digest:("sha256:"+("a"*64)),workflow_run:{id:23,head_sha:$head,repository_id:5,head_repository_id:5}}]}')
selected=$(select_prior_fixture_artifact "$repo" 17 23 "$run_json" "$artifacts_json")
[[ $(jq -er .id <<<"$selected") == 41 ]]
for mismatch in '.id=24' '.workflow_id=18' '.head_repository.full_name="foreign/repo"'     '.head_repository.id=6' '.event="push"' '.status="in_progress"' '.conclusion="failure"' '.head_sha="invalid"'; do
    if select_prior_fixture_artifact "$repo" 17 23 "$(jq "$mismatch" <<<"$run_json")" "$artifacts_json" >/dev/null; then exit 1; fi
done
for mismatch in '.artifacts += .artifacts' '.artifacts[0].expired=true' '.artifacts[0].digest="invalid"'     '.artifacts[0].name="different-archive"' '.artifacts[0].workflow_run.id=24'     '.artifacts[0].workflow_run.head_repository_id=6' '.artifacts[0].workflow_run.repository_id=6'     '.artifacts[0].workflow_run.head_sha="invalid"' '.artifacts[0].size_in_bytes=0' '.artifacts[0].id="bad"'; do
    if select_prior_fixture_artifact "$repo" 17 23 "$run_json" "$(jq "$mismatch" <<<"$artifacts_json")" >/dev/null; then exit 1; fi
done
printf 'Verified exact same-repository fixture run and immutable artifact selection.\n'
