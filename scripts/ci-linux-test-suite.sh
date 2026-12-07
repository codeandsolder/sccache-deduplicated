#!/usr/bin/env bash
# The routine gate runs ordinary library/binary unit tests only.
# Release runs the full integration inventory, including ignored tests.
set -euo pipefail
: "${RUSTC_WRAPPER:?mandatory managed sccache required}"
args=(--locked --workspace --target x86_64-unknown-linux-gnu
      --no-default-features
      --features "sccache/dist-tests,sccache/gpu-cas,sccache/direct-metrics,sccache/scheduler-dashboard,sccache-dashboard/ssr"
      --lib --bins)
case "${1:?expected routine or release}" in
  routine)
    # Real external toolchain, large payload, and storage stress tests belong
    # to the release suite even when implemented as library tests.
    filter='not test(/native_rust_archive_projection_preserves_real_link_outputs|worker_owned_publication_and_verified_client_hit_over_http|async_control_rejects_oversized_response_without_content_length_claim|executable_discovery_is_distinct_from_file_capture|staging_many_blobs_does_not_hold_file_descriptors|compiler_probe_reuse_across_executor_connections|concurrent_probe_reuse_and_negative_lookup_invalidation|reselected_working_directory_invalidates_probe|_benchmark$|(^|::)benchmark_/)'
    cargo nextest run "${args[@]}" --profile ci-isolated --run-ignored default --no-fail-fast --no-tests=fail -E "$filter"
    ;;
  release)
    cargo nextest run "${args[@]}" --tests --profile ci-isolated --run-ignored all --no-fail-fast --no-tests=fail \
      -E 'not test(/_benchmark$|(^|::)benchmark_/) & not test(=dashboard_fixture_process)'
    ;;
  *) exit 2 ;;
esac
