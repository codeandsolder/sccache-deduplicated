#!/usr/bin/env bash
# The routine gate runs unit tests, real-process contracts and executable API docs.
# Release archives optimized tests on the production build runner and runs
# that exact inventory on the namespace-capable execution runner.
set -euo pipefail
: "${RUSTC_WRAPPER:?mandatory managed sccache required}"
: "${CARGO_TARGET_DIR:?job-owned Cargo target directory required}"
[[ "$CARGO_TARGET_DIR" == /* ]]
args=(--locked --workspace --target x86_64-unknown-linux-gnu
      --no-default-features
      --features "sccache/dist-tests,sccache/gpu-cas,sccache/direct-metrics,sccache/scheduler-dashboard,sccache-dashboard/server"
      )
# Deny warnings only when compiling our own test graph, never in the
# independent Cargo fixtures that intentionally exercise warnings.
compile_inventory() {
  mkdir -p "$CARGO_TARGET_DIR"
  metadata=$(mktemp "$CARGO_TARGET_DIR/.nextest-binaries.XXXXXXXX")
  trap 'rm -f -- "$metadata"' EXIT
  CARGO_BUILD_WARNINGS=deny cargo nextest list "$@" --list-type binaries-only --message-format json > "$metadata"
}
run_inventory() {
  env -u CARGO_BUILD_WARNINGS cargo nextest run --binaries-metadata "$metadata" --profile ci-isolated \
    --no-fail-fast --no-tests=fail "$@"
}
tier="${1:?expected routine, focused, archive, release-core, release-final or smoke}"
# Local/routine builds opt into native compilation; the release archive uses the shared package.
case "$tier" in
  routine) args+=(--features sccache/btls-source-build) ;;
esac
case "$tier" in
  routine)
    # Expensive external-toolchain, large-payload and storage stress tests
    # remain release-only even when implemented as library tests.
    filter='not test(/native_rust_archive_projection_preserves_real_link_outputs|worker_owned_publication_and_verified_client_hit_over_http|async_control_rejects_oversized_response_without_content_length_claim|executable_discovery_is_distinct_from_file_capture|staging_many_blobs_does_not_hold_file_descriptors|mature_compiler_probe_contracts|_benchmark$|(^|::)benchmark_/)'
    # These contracts passed release qualification using prerequisites already
    # installed on the routine runner. Keep other ignored tests release-only.
    smoke_cases=(
      compiler::c::direct_native_target_preserves_caller_macros
      compiler::c::reachable_stage_tests::clang_cl_packages_selected_llvm_driver_and_builtin_headers
      compiler::c::reachable_stage_tests::gcc_execution_inventory_follows_actual_compilation_stages
      compiler::c_toolchain::tests::custom_shared_library_selection_survives_search_reconstruction
      compiler::c_toolchain::tests::loader_search_respects_independent_consumer_path_observations
      compiler::discovery::tests::linker_trace_preserves_executed_alias
      compiler::discovery::tests::physical_observations_preserve_read_write_aliases_and_exclude_transients
      compiler::discovery::tests::trace_observes_metadata_only_files_and_actual_caller_environment
      compiler::dynamic_dependencies::tests::loader_uses_embedded_interpreter_and_relative_needed_path
      compiler::native::link_inputs::driver::tests::clang_driver_plans_worker_generated_objects
      compiler::native::tests::native_relative_link_namespace_is_relocatable
      compiler::native_query::tests::queries_without_memo_preserve_status_and_enforce_admitted_output_limit
      execution::tests::live_linker_preserves_codegen_and_post_link_processing
      execution::tests::live_linker_probes_share_live_compiler_namespace
      execution::tests::declared_missing_input_returns_original_result_without_retry
      execution::tests::declared_early_artifact_precedes_final_capture
      execution::tests::composed_caller_hardlinks_retain_worker_inode_and_write_propagation
      execution::tests::concurrent_namespace_operations_preserve_observation_order
      execution::tests::process_aliases_resolve_through_caller_symlinks_without_importing_procfs
      execution::tests::descriptor_aliases_preserve_unnamed_and_unlinked_inodes
      compiler::native::tests::native_rust_incremental_reuses_work_products
      compiler::native::tests::native_incremental_declared_assembly_payload_changes
      execution::tests::distinct_roots_execute_their_own_source_bytes_via_cached_file_overlays
      compiler::native::tests::native_substituted_assembler_declares_inputs_and_invalidates
      compiler::native::tests::native_c_header_probe_compiles_once_and_tracks_header_changes
      compiler::native::tests::native_runtime_loader_bootstrap_executes_once
      execution::tests::incremental_split_link_capture_replays_opaque_results
      execution::tests::incremental_split_link_capture_preserves_explicit_auxiliary_outputs
      execution::tests::split_link_capture_preserves_colliding_immutable_input
      execution::tests::file_replacement_preserves_read_before_write_and_optional_presence
      compiler::native::link_inputs::closure::tests::bfd_records_skipped_incompatible_candidates
      compiler::native::link_inputs::closure::tests::bfd_skips_wrong_format_script_without_opening_its_children
      compiler::native::link_inputs::closure::tests::thin_archive_references_are_part_of_the_closure
      compiler::native::link_inputs::compile::tests::universal_driver_discovers_both_architecture_headers
      compiler::native::link_inputs::compile::tests::dependency_scan_captures_successful_header_existence_probes
      compiler::native::link_inputs::compile::tests::compound_projection_captures_all_source_dependencies_in_one_scan
      compiler::probe_memo::tests::mature_compiler_probe_contracts
      compiler::rust::test::native_rust_compiler_files_include_actual_versioned_libraries
      compiler::rust::test::target_facts_reuse_across_crates_and_workspaces
      compiler::rust::test::root_metadata_reuses_content_across_roots_and_stdin
      compiler::rust::outputs::tests::exact_output_contract_retains_names_and_tracks_source_changes
      compiler::rust::workspace::tests::verifies_metadata_projection_and_rejects_missing_absolute_input
      discovery::cancellation_stops_detached_descendants_after_pipes_close
      discovery::cancelled_discovery_does_not_launch_a_process
      discovery::capture_only_preserves_eof_output_and_status_without_observations
      discovery::discovery_deadline_and_combined_capture_budget
      discovery::discovery_drains_both_pipes_and_preserves_exit_status
      discovery::guarded_launcher_preserves_terminal_invocation_and_blocks_effects
      discovery::guarded_launcher_follows_scripts_and_private_helper_pipelines
      native_driver_wrapper_contracts
      rust_build::nextest::tests::exact_provider_elf_pairs_reject_tampering
      planned_clippy_executes_with_external_policy
      planned_docs_render_the_selected_same_name_target
      native_planned_literal_macro_includes_track_content
      discovery::normalization_only_preserves_writable_and_excluded_metadata
      discovery::successful_exec_observations_retain_aliases_and_actual_images
      dist::http::server::native::tests::native_action_transfers_inputs_executes_and_retains_worker_result
      dist::native::intermediate::tests::generated_result_staging_preserves_lazy_references_and_restrictive_modes
      build_plan::early::tests::leased_artifact_rename_releases_consumer_before_compile_returns
      store::trees::mount::tests::retiring_idle_view_releases_cas_lease_with_foreign_mount_namespace
      intermediate_fs::tests::leased_registry_projection_is_atomic_lazy_and_private
      intermediate_fs::tests::mounted_reference_can_execute_with_publication_descriptor_still_open
      intermediate_fs::tests::mounted_spool_eviction_preserves_live_mmap_after_file_close
      sandbox::tests::discovery_executes_without_procfs_and_denies_nested_namespaces
      sandbox::tests::discovery_bound_input_metadata_matches_snapshot
      sandbox::tests::executes_isolated_process_with_readonly_inputs_and_private_outputs
      sandbox::tests::executes_explicit_process_name_without_changing_executable
      sandbox::tests::observes_worker_namespace_lookup_outcomes_and_directory_entries
      sandbox::tests::runtime_group_exit_preserves_completed_path_observations
    )
    printf -v smoke_filter 'test(=%s) | ' "${smoke_cases[@]}"
    smoke_filter=${smoke_filter% | }
    ignored=default
    ;;
  focused)
    binary="${2:?test target required}"
    filter="${3:?Nextest filter expression required}"
    if [[ "$binary" == lib ]]; then
      selection=(--lib)
    else
      [[ "$binary" =~ ^[A-Za-z0-9_][A-Za-z0-9_-]*$ && -f "tests/$binary.rs" ]] || {
        echo "Unknown test target: $binary" >&2; exit 2;
      }
      [[ "$binary" != dashboard_browser ]] || {
        echo 'Dashboard browser qualification requires the verified production bundle; use the release workflow.' >&2; exit 2;
      }
      selection=(--test "$binary")
    fi
    # Compile only the selected test target and its actual application
    # subject. A manual selection never changes the ordinary PR/release gates.
    compile_inventory --locked -p sccache --target x86_64-unknown-linux-gnu \
      --no-default-features --features dist-tests,btls-source-build --cargo-profile ci "${selection[@]}"
    run_inventory --run-ignored all --success-output immediate -E "$filter"
    exit
    ;;
  archive)
    : "${2:?absolute archive path required}"
    [[ "$2" == /* ]]
    CARGO_BUILD_WARNINGS=deny cargo nextest archive "${args[@]}" --lib --bins --tests \
      --cargo-profile release-shared --profile ci-isolated --archive-file "$2"
    exit
    ;;
  release-core|release-final)
    : "${2:?release test archive required}"
    filter='not test(/_benchmark$|(^|::)benchmark_/) & not test(=dashboard_fixture_process) & not test(=native_final_binary_smoke) & not test(=compiler::native::tests::native_recorded_compiler_invocation) & not test(=native_driver_wrapper_contracts) & not test(=native_wave7_cross_compiler_contract)'
    if [[ $tier == release-core ]]; then
      filter+=' & not binary(=dashboard_browser)'
    else
      filter='binary(=dashboard_browser) & test(=dashboard_package_and_browser)'
    fi
    extract="$CARGO_TARGET_DIR/nextest-release"
    mkdir -p "$extract"
    env -u CARGO_BUILD_WARNINGS cargo nextest run --archive-file "$2" --extract-to "$extract" \
      --workspace-remap "$PWD" --profile ci-isolated --run-ignored all \
      --no-fail-fast --no-tests=fail -E "$filter"
    exit
    ;;
  smoke)
    : "${2:?packaged peer executable required}"
    target="$CARGO_TARGET_DIR/nextest-release/target"
    metadata="$target/nextest/binaries-metadata.json"
    subject=$(jq -er '[."rust-build-meta"."non-test-binaries"[][] | select(.name=="sccache" and .kind=="bin-exe")|.path] | if length==1 then .[0] else error("expected one test subject") end' "$metadata")
    subject=$(realpath -e "$target/$subject")
    [[ "$subject" == "$target/"* && -f "$subject" ]]
    # Reuse the archived harness to exercise the exact published ELF.
    install -m 0755 "$2" "$subject"
    cmp "$2" "$subject"
    # Individually required selections make a missing named test fatal even
    # when an archived executable inventory contains other smoke tests.
    # All selections exercise the same already-installed final executable.
    smoke_filters=(
      '(binary(=native_dist) & test(=native_final_binary_smoke)) | (binary(=dist) & test(=test_dist_basic))'
      'binary(=native_dist) & test(=native_driver_wrapper_contracts)'
      'binary(=native_dist) & test(=native_wave7_cross_compiler_contract)'
    )
    status=0
    for smoke in "${smoke_filters[@]}"; do
      env -u CARGO_BUILD_WARNINGS cargo nextest run --binaries-metadata "$metadata" \
        --cargo-metadata "$target/nextest/cargo-metadata.json" \
        --workspace-remap "$PWD" --target-dir-remap "$target" \
        --profile ci-isolated --run-ignored all --no-fail-fast --no-tests=fail \
        -E "$smoke" || status=$?
    done
    exit "$status"
    ;;
  *) exit 2 ;;
esac
compile_inventory "${args[@]}" --lib --bins --test native_dist
# Both Nextest selections use the same test inventory, without recompilation.
# Retain a failure from any selection while collecting the others' results.
status=0
run_inventory --run-ignored "$ignored" -E "$filter" || status=$?
run_inventory --run-ignored only -E "$smoke_filter" || status=$?
# Rustdoc does not participate in Nextest's inventory. Reuse the same target,
# features and build profile in this job rather than compiling another lane.
CARGO_BUILD_WARNINGS=deny cargo test "${args[@]}" --doc || status=$?
((status == 0)) || exit "$status"
