#!/usr/bin/env bash
# Provision an immutable OpenWrt AArch64 musl toolchain for the Wave7 launcher
# contract. All downloaded files live in the caller's job-owned directory.
set -euo pipefail
root="${1:?absolute fixture directory required}"
[[ "$root" == /* && ! -e "$root" ]]
mkdir -p "$root"
base=https://downloads.openwrt.org/releases/25.12.0/targets/qualcommax/ipq807x
archive=openwrt-toolchain-25.12.0-qualcommax-ipq807x_gcc-14.3.0_musl.Linux-x86_64.tar.zst
checksum=2992b13e58339b793f94d636df2b0b3b9c4eab264823e6ee49e96169152dc932
curl --fail --location --retry 3 --output "$root/$archive" "$base/$archive"
(cd "$root" && printf '%s  %s\n' "$checksum" "$archive" | sha256sum --strict -c -)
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
