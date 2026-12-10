#!/usr/bin/env bash
# Require explicit classification of a changed serialization contract. This
# is a source review gate, not a proof of semantic wire compatibility.
set -euo pipefail
[[ $# == 1 && "$1" =~ ^[a-f0-9]{40}$ ]]
base=$1
cd -- "$(git rev-parse --show-toplevel)"
metadata=contrib/codeandsolder
# Keep the comparison in the mounted workspace, not the runtime-private /tmp.
scratch=$(mktemp -d "$PWD/tools/release-schema/.comparison.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
mkdir "$scratch/previous"
git archive "$base" src crates | tar -xf - -C "$scratch/previous"
cargo run --quiet --locked -p release-schema -- "$scratch/previous" "$PWD" > "$scratch/changes"
if [[ ! -s "$scratch/changes" ]]; then
    echo 'Serialization contract inventory unchanged.'
    exit 0
fi
digest=$(sha256sum "$scratch/changes" | cut -d ' ' -f1)
cat "$scratch/changes"
echo "Schema-change: $digest"
# The source-transition gate independently enforces typed migration
# declarations when wire/cache identities change. A migration record can
# acknowledge the exact schema diff without a second review document.
shopt -s nullglob
for declaration in "$metadata/migrations/"*.md; do
    if [[ -f "$declaration" && ! -L "$declaration" ]] &&
       ! git cat-file -e "$base:$declaration" 2>/dev/null &&
       rg -Fxq "Schema-change: $digest" "$declaration"; then
        echo "Schema change classified by $declaration"
        exit 0
    fi
done
# For a source-only refactor, unchanged wire shape or local-only schema
# change, retain a precise, independently auditable explanation.
review="$metadata/schema-reviews/$digest.md"
if [[ -f "$review" && ! -L "$review" && -s "$review" ]] &&
   rg -Fxq "Schema-change: $digest" "$review" &&
   rg -q '^Reason: .+' "$review"; then
    echo "Schema change classified by $review"
    exit 0
fi
echo "::error::Unclassified serialization contract change. Add the Schema-change line above to a new migration declaration, or create $review with that line and a Reason: explaining why no compatibility migration is required." >&2
exit 1
