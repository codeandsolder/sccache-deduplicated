#!/usr/bin/env bash
# Attach the independently built browser generation to the final native ELF.
set -euo pipefail
if (( $# != 3 )); then
    echo "usage: $0 <native binary> <dashboard pkg directory> <output executable>" >&2
    exit 2
fi
binary="$(realpath "$1")"
assets="$(realpath "$2")"
output="$(realpath -m "$3")"
[[ -x "$binary" && -d "$assets" && ! -e "$output" ]]
cd "$(dirname "$0")/.."
source_sha="$(git rev-parse HEAD)"
source_epoch="$(git show -s --format=%ct "$source_sha")"
stage="$(mktemp -d "$(dirname "$output")/.dashboard-package.XXXXXXXX")"
trap 'rm -rf "$stage"' EXIT
mkdir "$stage/source" "$stage/native"
install -m 0755 "$binary" "$stage/native/sccache"
binary="$stage/native/sccache"
version="$("$binary" --version)"
[[ "$version" == *"($source_sha)" ]] || { echo "dashboard scheduler revision mismatch" >&2; exit 1; }
git archive "$source_sha" | tar -xf - -C "$stage/source"
generation="$("$binary" --peer verify-dashboard --assets "$assets" --source "$stage/source")"
[[ "$generation" =~ ^sccache-dashboard-generation-v1:[0-9a-f]{64}$ ]]
(
    cd "$assets"
    find . -type f -print0 | LC_ALL=C sort -z |
        tar --null --no-recursion --format=posix --pax-option=delete=atime,delete=ctime \
            --mtime="@$source_epoch" --owner=0 --group=0 --numeric-owner -cf "$stage/assets.tar" -T -
)
# Non-loadable ELF data does not require another Rust or LTO link, and
# workers never read it. The scheduler opens its own installed process image.
objcopy --add-section ".sccache.dashboard=$stage/assets.tar" \
    --set-section-flags .sccache.dashboard=readonly,contents "$binary" "$stage/sccache"
chmod 0755 "$stage/sccache"
[[ "$("$stage/sccache" --version)" == "$version" ]]
[[ "$("$stage/sccache" --peer verify-dashboard --source "$stage/source")" == "$generation" ]]
[[ "$("$stage/sccache" --peer verify-dashboard --manifest)" == "$("$binary" --peer verify-dashboard --assets "$assets" --manifest)" ]]
mv -T "$stage/sccache" "$output"
printf '%s\n' "$generation"
