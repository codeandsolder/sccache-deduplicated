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
for directory in migrations schema-reviews; do
    if git cat-file -e "$base:$metadata/$directory" 2>/dev/null; then
        git archive "$base" "$metadata/$directory" | tar -xf - -C "$scratch/old"
        mv "$scratch/old/$metadata/$directory" "$scratch/old/$directory"
    fi
done
if rg -q '^migration_baseline=' "$scratch/old/release-protocol.env"; then
    "$policy" source-contract "$scratch/old" > "$scratch/previous"
else
    cp "$scratch/old/release-protocol.env" "$scratch/previous"
fi
"$policy" source-contract "$metadata" > "$scratch/candidate"
"$policy" source-transition "$scratch/previous" "$scratch/candidate"
shopt -s nullglob
for directory in migrations schema-reviews; do
    for previous in "$scratch/old/$directory/"*.md; do
        name=${previous##*/}
        if [[ -L "$metadata/$directory/$name" ]] ||
           ! cmp -s -- "$previous" "$metadata/$directory/$name"; then
            echo "::error::Existing $directory declaration $name was modified or removed." >&2
            exit 1
        fi
    done
done
printf 'Source compatibility declarations verified against %s\n' "$base"
