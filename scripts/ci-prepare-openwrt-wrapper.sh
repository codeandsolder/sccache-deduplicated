#!/usr/bin/env bash
# Provision an immutable OpenWrt AArch64 musl toolchain for the Wave7 launcher
# contract. All downloaded files live in caller-provided job-owned directories.
set -euo pipefail

# Keep archive verification independent of transport and of the optional cache.
# The separate partial file never becomes the extraction input on error.
fetch_verified_archive() (
    set -euo pipefail
    url=$1 checksum=$2 target=$3 cache_dir=${4:-}
    [[ "$url" == https://* && "$checksum" =~ ^[0-9a-f]{64}$ ]]
    [[ "$target" == /* && ! -e "$target" && ! -L "$target" ]]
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
        mkdir -p "$cache_dir"
        cached="$cache_dir/${target##*/}"
        if [[ -e "$cached" || -L "$cached" ]]; then
            [[ -f "$cached" && ! -L "$cached" ]]
            cp -- "$cached" "$partial"
            if verify "$partial"; then
                mv -T -- "$partial" "$target"
                printf 'Verified cached OpenWrt fixture: %s\n' "${target##*/}"
                exit 0
            fi
            : > "$partial"
            echo 'Cached OpenWrt archive failed pinned SHA-256; fetching official bytes' >&2
        fi
    fi

    for attempt in 1 2 3; do
        # The hosted HTTP/2 stream repeatedly stalled at a partial transfer
        # (curl 92). Use HTTP/1.1 and bound both each transfer and low speed.
        # The official endpoint supports byte ranges; keep only this attempt
        # group's partial file, resuming from the bytes already downloaded.
        # The full pinned digest still gates extraction and cache insertion.
        if curl --fail --location --http1.1 --connect-timeout 15 --max-time 120 \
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
            printf 'OpenWrt fixture transfer attempt %d/3 failed (curl %d)\n' "$attempt" "$status" >&2
            [[ "$attempt" != 3 ]] || exit "$status"
            sleep "$attempt"
        fi
    done
)

# Tests source only the transfer helper, using their own synthetic digest.
[[ ${BASH_SOURCE[0]} == "$0" ]] || return 0
[[ $# == 1 || $# == 2 ]] || exit 64
root="${1:?absolute fixture directory required}"
[[ "$root" == /* && ! -e "$root" && ! -L "$root" ]]
mkdir -p "$root"
base=https://downloads.openwrt.org/releases/25.12.0/targets/qualcommax/ipq807x
archive=openwrt-toolchain-25.12.0-qualcommax-ipq807x_gcc-14.3.0_musl.Linux-x86_64.tar.zst
checksum=2992b13e58339b793f94d636df2b0b3b9c4eab264823e6ee49e96169152dc932
fetch_verified_archive "$base/$archive" "$checksum" "$root/$archive" "${2:-}"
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
