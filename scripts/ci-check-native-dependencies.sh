#!/usr/bin/env bash
# Validate the actual native dependency graph without building a release.
set -euo pipefail

# Cargo writes canonical [[package]] records. Extract the same package identity
# fields that cargo metadata reports, without resolving or fetching dependencies.
# Use the full graph verifier for both representations so policies cannot drift.
check_lockfile() {
  jq -Rs -f scripts/cargo-lock-packages.jq "$1" | jq -e -f contrib/codeandsolder/verify-native-dependency-identities.jq
}
if [[ ${1:-} == --lockfile-only ]]; then
  check_lockfile "${2:-Cargo.lock}"
  exit
fi
check_lockfile Cargo.lock
# The dated nightly is the only supported compiler. Resolve the real package
# metadata (including inheritance), without fetching or compiling dependencies.
compiler_line="$(rustc --version | awk '{ split($2, v, "."); print v[1] "." v[2] }')"
cargo metadata --locked --no-deps --format-version 1 | jq -e --arg compiler "$compiler_line" '
  .workspace_members as $members |
  [.packages[] | select(.id as $id | $members | index($id))] |
  length == ($members | length) and
  all(.[]; .edition == "2024" and .rust_version == $compiler and .publish == [] and
    .repository == "https://github.com/codeandsolder/sccache-deduplicated")
'
packages="$(env -u RUSTC -u RUSTDOC cargo tree --color never --locked --no-default-features \
  --features dist-client,dist-server,direct-metrics,scheduler-dashboard,trace-export \
  --edges normal,build --prefix none --format '{p}')"
# These alternate application stacks were deliberately removed.
# Native scheduler HTTP must not require the browser rendering stack.
if rg -q '^(leptos|leptos_axum|leptos_meta|leptos_router|stylance) v' <<<"$packages"; then
  printf '%s\n' 'Unexpected native browser framework dependency' >&2
  exit 1
fi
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
  --no-default-features --features dist-client,dist-server,direct-metrics,scheduler-dashboard,trace-export \
  --edges features -i btls-sys)"
rg -q 'btls-sys feature "static-cxx-runtime"' <<<"$features"
if rg -q 'btls-sys feature "source-build"' <<<"$features"; then
  printf '%s\n' 'Unexpected BTLS source-build capability in native package consumer' >&2
  exit 1
fi
if rg -q '^(bindgen|clang-sys|cmake) v' <<<"$packages"; then
  printf '%s\n' 'Unexpected native binding/build tools in release dependency graph' >&2
  exit 1
fi

# Lean builds must not pull the unrelated transport, archive and export stacks.
profile_packages() {
  cargo tree --color never --locked -p sccache --no-default-features \
    --target x86_64-unknown-linux-gnu --edges normal,build --prefix none --format '{p}' "$@"
}
minimal="$(profile_packages)"
if rg -q '^(url|zstd|tar|http|mime|uuid|tokio-serde|futures-executor) v' <<<"$minimal"; then
  printf '%s\n' 'Unexpected minimal-build dependency' >&2
  exit 1
fi
client="$(profile_packages --features dist-client)"
if rg -q '^(opentelemetry-proto|prost|futures-executor|tokio-serde|xattr) v' <<<"$client"; then
  printf '%s\n' 'Unexpected client dependency' >&2
  exit 1
fi
traced="$(profile_packages --features trace-export)"
rg -q '^opentelemetry-proto v' <<<"$traced"
