#!/usr/bin/env bash
# Validate the actual native dependency graph without building a release.
set -euo pipefail
packages="$(env -u RUSTC -u RUSTDOC cargo tree --color never --locked --no-default-features \
  --features dist-client,dist-server,direct-metrics,scheduler-dashboard \
  --edges normal --prefix none --format '{p}')"
# These alternate application stacks were deliberately removed.
printf '%s\n' "$packages" | awk '
  $1 ~ /^(rouille|tiny_http|ureq|ureq-proto|native-tls|hyper-tls|tokio-native-tls|ring|aws-lc-rs|aws-lc-sys|rsa|openssl|openssl-sys|rustls|tokio-rustls|hyper-rustls|reqwest|miniz_oxide|libmount|version-compare)$/ {
    print "Unexpected release dependency: " $0 > "/dev/stderr"; invalid=1
  }
  END { exit invalid }'
zlib="$(printf '%s\n' "$packages" | awk '$1 == "zlib-rs" { sub(/ \(\*\)$/, ""); print }' | sort -u)"
[[ "$zlib" == *"github.com/codeandsolder/zlib-rs-fast"* && "$zlib" != *$'\n'* ]]
btls="$(printf '%s\n' "$packages" | awk '$1 == "btls-sys" { sub(/ \(\*\)$/, ""); print }' | sort -u)"
[[ "$btls" == *"github.com/codeandsolder/btls-fast"* && "$btls" != *$'\n'* ]]
wreq="$(printf '%s\n' "$packages" | awk '$1 == "wreq" { sub(/ \(\*\)$/, ""); print }' | sort -u)"
[[ "$wreq" == *"github.com/codeandsolder/wreq-exp"* && "$wreq" != *$'\n'* ]]
# Check optional providers too, not only the active release graph.
env -u RUSTC -u RUSTDOC cargo metadata --locked \
  --all-features --filter-platform x86_64-unknown-linux-gnu --format-version 1 \
  | jq -e -f contrib/codeandsolder/verify-native-dependency-identities.jq
features="$(env -u RUSTC -u RUSTDOC cargo tree --color never --locked --target x86_64-unknown-linux-gnu \
  --no-default-features --features dist-client,dist-server,direct-metrics,scheduler-dashboard \
  --edges features -i btls-sys)"
rg -q 'btls-sys feature "static-cxx-runtime"' <<<"$features"
