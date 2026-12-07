#!/usr/bin/env bash
# The routine gate runs ordinary library/binary unit tests and executable API docs.
# Release archives optimized tests on the production build runner and runs
# that exact inventory on the namespace-capable execution runner.
set -euo pipefail
: "${RUSTC_WRAPPER:?mandatory managed sccache required}"
: "${CARGO_TARGET_DIR:?job-owned Cargo target directory required}"
[[ "$CARGO_TARGET_DIR" == /* ]]
args=(--locked --workspace --target x86_64-unknown-linux-gnu
      --no-default-features
      --features "sccache/dist-tests,sccache/gpu-cas,sccache/direct-metrics,sccache/scheduler-dashboard,sccache-dashboard/ssr"
      )
tier="${1:?expected routine or release}"
case "$tier" in
  routine)
    # Real external toolchain, large payload, and storage stress tests belong
    # to the release suite even when implemented as library tests.
    filter='not test(/native_rust_archive_projection_preserves_real_link_outputs|worker_owned_publication_and_verified_client_hit_over_http|async_control_rejects_oversized_response_without_content_length_claim|executable_discovery_is_distinct_from_file_capture|staging_many_blobs_does_not_hold_file_descriptors|mature_compiler_probe_contracts|_benchmark$|(^|::)benchmark_/)'
    ignored=default
    ;;
  archive)
    : "${2:?absolute archive path required}"
    [[ "$2" == /* ]]
    CARGO_BUILD_WARNINGS=deny cargo nextest archive "${args[@]}" --lib --bins --tests \
      --cargo-profile release-shared --profile ci-isolated --archive-file "$2"
    exit
    ;;
  release)
    : "${2:?release test archive required}"
    filter='not test(/_benchmark$|(^|::)benchmark_/) & not test(=dashboard_fixture_process)'
    extract="$CARGO_TARGET_DIR/nextest-release"
    mkdir -p "$extract"
    env -u CARGO_BUILD_WARNINGS cargo nextest run --archive-file "$2" --extract-to "$extract" \
      --workspace-remap "$PWD" --profile ci-isolated --run-ignored all \
      --no-fail-fast --no-tests=fail -E "$filter"
    exit
    ;;
  smoke)
    : "${2:?portable peer executable required}"
    target="$CARGO_TARGET_DIR/nextest-release/target"
    metadata="$target/nextest/binaries-metadata.json"
    subject=$(jq -er '[."rust-build-meta"."non-test-binaries"[][] | select(.name=="sccache" and .kind=="bin-exe")|.path] | if length==1 then .[0] else error("expected one test subject") end' "$metadata")
    subject=$(realpath -e "$target/$subject")
    [[ "$subject" == "$target/"* && -f "$subject" ]]
    # Reuse the already-extracted test harness to exercise each actual
    # final-LTO executable; only the application under test changes.
    for binary in "$2" "$CARGO_TARGET_DIR/scheduler-dashboard/sccache"; do
      install -m 0755 "$binary" "$subject"
      cmp "$binary" "$subject"
      env -u CARGO_BUILD_WARNINGS cargo nextest run --binaries-metadata "$metadata" \
        --cargo-metadata "$target/nextest/cargo-metadata.json" \
        --workspace-remap "$PWD" --target-dir-remap "$target" \
        --profile ci-isolated --run-ignored all --no-fail-fast --no-tests=fail \
        -E 'binary(=native_dist) & (test(=unified_peer_cli_has_matching_identity_and_commands) | test(=native_worker_https_executes_real_assembler_and_reuses_result))'
    done
    exit
    ;;
  *) exit 2 ;;
esac
mkdir -p "$CARGO_TARGET_DIR"
metadata=$(mktemp "$CARGO_TARGET_DIR/.nextest-binaries.XXXXXXXX")
trap 'rm -f -- "$metadata"' EXIT
# Deny warnings only when compiling our own test graph, never in the
# independent Cargo fixtures that intentionally exercise warnings.
CARGO_BUILD_WARNINGS=deny cargo nextest list "${args[@]}" --lib --bins --list-type binaries-only --message-format json > "$metadata"
env -u CARGO_BUILD_WARNINGS cargo nextest run --binaries-metadata "$metadata" --profile ci-isolated \
  --run-ignored "$ignored" --no-fail-fast --no-tests=fail -E "$filter"
# Rustdoc does not participate in Nextest's inventory. Reuse the same target,
# features and build profile in this job rather than compiling another lane.
CARGO_BUILD_WARNINGS=deny cargo test "${args[@]}" --doc
