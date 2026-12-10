#!/usr/bin/env bash
# Validate source compatibility declarations against the exact preceding
# main/PR-base revision. Independent migration records are immutable.
set -euo pipefail
[[ $# == 1 && "$1" =~ ^[a-f0-9]{40}$ ]]
base=$1
cd -- "$(git rev-parse --show-toplevel)"
metadata=contrib/codeandsolder
policy="$metadata/host-native-metadata"
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
mkdir "$scratch/old"
git show "$base:$metadata/release-protocol.env" > "$scratch/old/release-protocol.env"
if git cat-file -e "$base:$metadata/migrations" 2>/dev/null; then
    git archive "$base" "$metadata/migrations" | tar -xf - -C "$scratch/old"
    mv "$scratch/old/$metadata/migrations" "$scratch/old/migrations"
fi
if rg -q '^migration_baseline=' "$scratch/old/release-protocol.env"; then
    "$policy" source-contract "$scratch/old" > "$scratch/previous"
else
    cp "$scratch/old/release-protocol.env" "$scratch/previous"
fi
"$policy" source-contract "$metadata" > "$scratch/candidate"
"$policy" source-transition "$scratch/previous" "$scratch/candidate"
shopt -s nullglob
for previous in "$scratch/old/migrations/"*.md; do
    name=${previous##*/}
    if ! cmp -s -- "$previous" "$metadata/migrations/$name"; then
        echo "::error::Existing migration declaration $name was modified or removed." >&2
        exit 1
    fi
done
printf 'Source compatibility declarations verified against %s\n' "$base"
