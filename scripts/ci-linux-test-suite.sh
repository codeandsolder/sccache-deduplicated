#!/usr/bin/env bash
# The routine gate runs ordinary library/binary unit tests only.
# Release runs the full integration inventory, including ignored tests.
set -euo pipefail
: "${RUSTC_WRAPPER:?mandatory managed sccache required}"
args=(--locked --workspace --target x86_64-unknown-linux-gnu
      --no-default-features
      --features "sccache/dist-tests,sccache/gpu-cas,sccache/direct-metrics,sccache/scheduler-dashboard,sccache-dashboard/ssr"
      --lib --bins)
tier="${1:?expected routine or release}"
case "$tier" in
  routine)
    # Real external toolchain, large payload, and storage stress tests belong
    # to the release suite even when implemented as library tests.
    filter='not test(/native_rust_archive_projection_preserves_real_link_outputs|worker_owned_publication_and_verified_client_hit_over_http|async_control_rejects_oversized_response_without_content_length_claim|executable_discovery_is_distinct_from_file_capture|staging_many_blobs_does_not_hold_file_descriptors|compiler_probe_reuse_across_executor_connections|concurrent_probe_reuse_and_negative_lookup_invalidation|reselected_working_directory_invalidates_probe|_benchmark$|(^|::)benchmark_/)'
    ignored=default
    ;;
  release)
    args+=(--tests)
    filter='not test(/_benchmark$|(^|::)benchmark_/) & not test(=dashboard_fixture_process)'
    ignored=all
    ;;
  *) exit 2 ;;
esac
: "${CARGO_TARGET_DIR:?job-owned Cargo target directory required}"
[[ "$CARGO_TARGET_DIR" == /* ]]
mkdir -p "$CARGO_TARGET_DIR"
metadata=$(mktemp "$CARGO_TARGET_DIR/.nextest-binaries.XXXXXXXX")
trap 'rm -f -- "$metadata"' EXIT
# Deny warnings only when compiling our own test graph, never in the
# independent Cargo fixtures that intentionally exercise warnings.
CARGO_BUILD_WARNINGS=deny cargo nextest list "${args[@]}" --list-type binaries-only --message-format json > "$metadata"
env -u CARGO_BUILD_WARNINGS cargo nextest run --binaries-metadata "$metadata" --profile ci-isolated \
  --run-ignored "$ignored" --no-fail-fast --no-tests=fail -E "$filter"
