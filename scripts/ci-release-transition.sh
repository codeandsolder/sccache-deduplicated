#!/usr/bin/env bash
# Validate source compatibility declarations against the exact preceding
# main/PR-base revision. Independent migration records are immutable.
set -euo pipefail
command -v rg >/dev/null || { echo "ci-release-transition: ripgrep (rg) is required" >&2; exit 1; }
[[ $# == 1 || $# == 2 ]] || { echo 'usage: ci-release-transition.sh BASE_SHA [REPOSITORY]' >&2; exit 2; }
[[ "$1" =~ ^[a-f0-9]{40}$ ]]
base=$1
repository=$(git -C "${2:-.}" rev-parse --show-toplevel)
metadata=contrib/codeandsolder
policy="$repository/$metadata/host-native-metadata"
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
mkdir "$scratch/old"
git -C "$repository" show "$base:$metadata/release-protocol.env" > "$scratch/old/release-protocol.env"
for directory in migrations schema-reviews; do
    if git -C "$repository" cat-file -e "$base:$metadata/$directory" 2>/dev/null; then
        git -C "$repository" archive "$base" "$metadata/$directory" | tar -xf - -C "$scratch/old"
        mv "$scratch/old/$metadata/$directory" "$scratch/old/$directory"
    fi
done
if rg -q '^migration_baseline=' "$scratch/old/release-protocol.env"; then
    "$policy" source-contract "$scratch/old" > "$scratch/previous"
else
    cp "$scratch/old/release-protocol.env" "$scratch/previous"
fi
"$policy" source-contract "$repository/$metadata" > "$scratch/candidate"
"$policy" source-transition "$scratch/previous" "$scratch/candidate"
# All declared global action/result key schemas feed the actual Rust key
# implementation. A changed declaration must retire the old result namespace.
identity_declarations() {
    { rg '^result_identity_[a-z_]+=' "$1" || [[ $? == 1 ]]; } | LC_ALL=C sort
}
old_protocol="$scratch/old/release-protocol.env"
new_protocol="$repository/$metadata/release-protocol.env"
if [[ $(identity_declarations "$old_protocol") != "$(identity_declarations "$new_protocol")" ]] &&
   [[ $(rg '^result_epoch=' "$old_protocol" || true) == "$(rg '^result_epoch=' "$new_protocol" || true)" ]]; then
    echo '::error::Global result identity declaration changed without advancing result_epoch.' >&2
    exit 1
fi
shopt -s nullglob
for directory in migrations schema-reviews; do
    for previous in "$scratch/old/$directory/"*.md; do
        name=${previous##*/}
        if [[ -L "$repository/$metadata/$directory/$name" ]] ||
           ! cmp -s -- "$previous" "$repository/$metadata/$directory/$name"; then
            echo "::error::Existing $directory declaration $name was modified or removed." >&2
            exit 1
        fi
    done
done
printf 'Source compatibility declarations verified against %s\n' "$base"
