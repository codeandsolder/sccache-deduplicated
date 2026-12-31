#!/usr/bin/env bash
# Provision an immutable OpenWrt AArch64 musl toolchain for the Wave7 launcher
# contract. All downloaded files live in caller-provided job-owned directories.
set -euo pipefail

# Keep archive verification independent of transport and of the optional cache.
# The separate partial file never becomes the extraction input on error.
fetch_verified_archive() (
    set -euo pipefail
    url=$1 checksum=$2 target=$3 cache_dir=${4:-} required_cache=${5:-false}
    [[ "$url" == https://* && "$checksum" =~ ^[0-9a-f]{64}$ ]]
    [[ "$target" == /* && ! -e "$target" && ! -L "$target" ]]
    [[ "$required_cache" == true || "$required_cache" == false ]]
    partial=$(mktemp "$target.part.XXXXXXXX")
    cache_partial=
    trap 'rm -f -- "$partial"; if [[ -n "$cache_partial" ]]; then rm -f -- "$cache_partial"; fi' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    verify() {
        printf '%s  %s\n' "$checksum" "$1" | sha256sum --strict -c --status
    }
    cached=
    if [[ -n "$cache_dir" ]]; then
        [[ "$cache_dir" == /* && ! -L "$cache_dir" ]]
        if [[ "$required_cache" == true ]]; then
            [[ -d "$cache_dir" ]]
        else
            mkdir -p "$cache_dir"
        fi
        cached="$cache_dir/${target##*/}"
        if [[ -e "$cached" || -L "$cached" ]]; then
            [[ -f "$cached" && ! -L "$cached" ]]
            cp -- "$cached" "$partial"
            if verify "$partial"; then
                mv -T -- "$partial" "$target"
                if [[ "$required_cache" == true ]]; then
                    printf 'Verified required staged OpenWrt fixture: %s\n' "${target##*/}"
                else
                    printf 'Verified cached OpenWrt fixture: %s\n' "${target##*/}"
                fi
                exit 0
            fi
            : > "$partial"
            echo 'Cached OpenWrt archive failed pinned SHA-256' >&2
        fi
    fi
    # Release smoke consumes the separately staged archive. Missing or
    # inconsistent bytes must fail closed, not restart a remote transfer.
    if [[ "$required_cache" == true ]]; then
        echo 'Required staged OpenWrt fixture missing or fails pinned SHA-256' >&2
        exit 1
    fi

    # Six finite resumable 5-minute transactions (plus 15 seconds of
    # backoff) allow the 69,325,083-byte fixture to finish at the measured
    # hosted worst-case average of about 44 KiB/s. Run this in the dedicated
    # early staging job, never in the release-final smoke.
    for attempt in 1 2 3 4 5 6; do
        # The hosted HTTP/2 stream repeatedly stalled at a partial transfer
        # (curl 92). Use HTTP/1.1 and bound both each transfer and low speed.
        # The official endpoint supports byte ranges; keep only this attempt
        # group's partial file, resuming from the bytes already downloaded.
        # The full pinned digest still gates extraction and cache insertion.
        if curl --fail --location --http1.1 --connect-timeout 15 --max-time 300 \
                --speed-limit 32768 --speed-time 45 --continue-at - --output "$partial" "$url"; then
            # A completed transport is not proof of artifact identity.
            if ! verify "$partial"; then
                echo 'Downloaded OpenWrt archive failed pinned SHA-256' >&2
                exit 1
            fi
            mv -T -- "$partial" "$target"
            if [[ -n "$cached" ]]; then
                cache_partial=$(mktemp "$cached.part.XXXXXXXX")
                cp -- "$target" "$cache_partial"
                verify "$cache_partial"
                mv -T -- "$cache_partial" "$cached"
            fi
            printf 'Verified downloaded OpenWrt fixture: %s\n' "${target##*/}"
            exit 0
        else
            status=$?
            # curl 33: server did not honor the range; curl 22: HTTP error
            # (including 416). In either case the next attempt starts clean.
            if [[ "$status" == 33 || "$status" == 22 ]]; then
                rm -f -- "$partial"
                partial=$(mktemp "$target.part.XXXXXXXX")
            fi
            printf 'OpenWrt fixture transfer attempt %d/6 failed (curl %d)\n' "$attempt" "$status" >&2
            [[ "$attempt" != 6 ]] || exit "$status"
            sleep "$attempt"
        fi
    done
)

# Select exactly one immutable artifact from an explicitly authorized,
# successful standalone fixture workflow in this repository. This only
# admits the download: the pinned official digest still gates all bytes.
select_prior_fixture_artifact() {
    local repo=$1 workflow=$2 run_id=$3 run_json=$4 artifacts_json=$5 head repo_id
    [[ "$workflow" =~ ^[0-9]+$ && "$run_id" =~ ^[0-9]+$ ]] || return 1
    jq -e --arg repo "$repo" --argjson workflow "$workflow" --argjson run "$run_id" '
        .id == $run and .workflow_id == $workflow and
        .repository.full_name == $repo and .head_repository.full_name == $repo and
        .head_repository.id == .repository.id and
        (.head_sha | test("^[0-9a-f]{40}$")) and
        (.event == "pull_request" or .event == "workflow_dispatch") and
        .status == "completed" and .conclusion == "success"
    ' <<<"$run_json" >/dev/null || return 1
    head=$(jq -er .head_sha <<<"$run_json") || return 1
    repo_id=$(jq -er .repository.id <<<"$run_json") || return 1
    jq -cer --argjson run "$run_id" --arg head "$head" --argjson repo "$repo_id" '
        [.artifacts[] | select(.name == "verified-openwrt-wrapper-archive" and
          .expired == false and .size_in_bytes > 0 and (.digest | test("^sha256:[0-9a-f]{64}$")) and
          .workflow_run.id == $run and .workflow_run.head_sha == $head and
          .workflow_run.repository_id == $repo and .workflow_run.head_repository_id == $repo)]
        | select(length == 1) | .[0] | select(.id | type == "number" and . > 0)
    ' <<<"$artifacts_json"
}

# Tests source the transfer and provenance helpers with synthetic inputs.
[[ ${BASH_SOURCE[0]} == "$0" ]] || return 0
stage_only=false
required_cache=false
case "${1:-}" in
    --stage-archive) stage_only=true; shift; [[ $# == 2 ]] || exit 64 ;;
    --stage-from-cache) stage_only=true; required_cache=true; shift; [[ $# == 2 ]] || exit 64 ;;
    --from-staged) required_cache=true; shift; [[ $# == 2 ]] || exit 64 ;;
    *) [[ $# == 1 || $# == 2 ]] || exit 64 ;;
esac
root="${1:?absolute fixture directory required}"
[[ "$root" == /* && ! -e "$root" && ! -L "$root" ]]
mkdir -p "$root"
base=https://downloads.openwrt.org/releases/25.12.0/targets/qualcommax/ipq807x
archive=openwrt-toolchain-25.12.0-qualcommax-ipq807x_gcc-14.3.0_musl.Linux-x86_64.tar.zst
checksum=2992b13e58339b793f94d636df2b0b3b9c4eab264823e6ee49e96169152dc932
fetch_verified_archive "$base/$archive" "$checksum" "$root/$archive" "${2:-}" "$required_cache"
[[ "$stage_only" == false ]] || exit 0
tar --zstd -xf "$root/$archive" -C "$root"
rm "$root/$archive"
mapfile -t compilers < <(find "$root" -path '*/bin/aarch64-openwrt-linux-musl-gcc')
[[ ${#compilers[@]} == 1 && -x "${compilers[0]}" ]]
toolchain=$(dirname "$(dirname "${compilers[0]}")")
# Reproduce the generated external-toolchain wrapper used in the Wave7
# reproduction (#1309), substituting only the installation coordinate.
# Keep both branches, their flag order and STAGING_DIR expansion intact.
# The historical toolchain was locally built GCC 14.4.0; this fixture pins
# upstream GCC 14.3.0 with the same target ABI rather than depending on Asus.
[[ "$toolchain" != *[\\\&\|]* && "$toolchain" != *'"'* ]]
sed "s|@TOOLCHAIN@|$toolchain|g" "$(dirname "$0")/../tests/fixtures/wave7-external-gcc.sh" > "$root/wave7-gcc"
chmod 0755 "$root/wave7-gcc"
mkdir -p "$root/staging/usr/include" "$root/staging/usr/lib"
"${compilers[0]}" -dumpmachine | rg -Fx aarch64-openwrt-linux-musl
