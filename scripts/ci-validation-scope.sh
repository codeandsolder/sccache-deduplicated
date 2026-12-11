#!/usr/bin/env bash
# Select optional PR validation from the complete NUL-delimited git diff.
# Linux routine CI is independent. Release validation does not use this selector.
set -euo pipefail

dependency=false
host=false
runtime=false
windows=false

while IFS= read -r -d '' path; do
    case "$path" in
        Cargo.toml|Cargo.lock|*/Cargo.toml|*/Cargo.lock|.cargo/*|scripts/ci-check-native-dependencies.sh|scripts/test-native-dependency-identities|scripts/cargo-lock-packages.jq|scripts/dashboard-tool-versions|scripts/test-dashboard-tool-versions|contrib/codeandsolder/verify-native-dependency-identities.jq)
            dependency=true ;;
    esac
    case "$path" in
        contrib/*|scripts/*|.github/workflows/*|.github/actions/*|rust-toolchain.toml|.sccache-runtime-packages)
            host=true ;;
    esac
    case "$path" in
        contrib/codeandsolder/runtime/*|.sccache-runtime-packages)
            runtime=true ;;
    esac
    case "$path" in
        # These entrypoints define selection/execution and release qualification.
        .github/workflows/ci.yml|.github/workflows/linux-tests.yml|.github/workflows/publish-ci-client.yml|.github/workflows/release-platform-validation.yml|scripts/ci-validation-base.sh|scripts/ci-validation-scope.sh|scripts/test-ci-validation-scope.sh|scripts/ci-host-validation.sh)
            dependency=true; host=true; runtime=true; windows=true ;;
    esac
    case "$path" in
        # Modules excluded by cfg(target_os = "linux") or dist-client /
        # dist-server in the no-default-features Windows library test.
        # Shared parent modules remain included, including compiler/c.rs,
        # compiler/canonical_native.rs and dist/mod.rs.
        src/compiler/native.rs|src/compiler/native/*|src/compiler/artifact_relocation.rs|src/compiler/artifact_relocation/*|src/compiler/canonical_native/execution.rs|src/compiler/c_toolchain.rs|src/compiler/discovery.rs|src/compiler/driver_plan.rs|src/compiler/dynamic_dependencies.rs|src/compiler/probe.rs|src/compiler/probe_memo.rs|src/compiler/preparation.rs|src/compiler/packaging.rs|src/compiler/rust_link.rs|src/compiler/rust_link/*|src/dist/native.rs|src/dist/native/*|src/dist/http.rs|src/dist/http/*|src/dist/pkg.rs|src/dist/pkg/*|src/dist/cluster.rs|src/dist/cluster_routes.rs|src/dist/cluster_routes/*|src/dist/client_auth.rs|src/dist/execution_queue.rs|src/dist/placement_inputs.rs|src/action_cli.rs|src/build_plan.rs|src/build_plan/*|src/cargo_launcher.rs|src/cargo_launcher/*|src/runtime_requirements.rs|src/rust_build.rs|src/rust_build/*|src/script_supervisor.rs|src/server/shared.rs|src/server/shared/*|src/http_client.rs|src/telemetry.rs|src/telemetry/*|src/peer/*|crates/rust-build/src/*|crates/cluster-identity/src/*|crates/scheduler-dashboard/src/*)
            ;;
        # The Windows job compiles the entire library, not just its selected
        # test functions. Include shared code, build inputs, and dependencies.
        src/*|crates/*|Cargo.toml|Cargo.lock|*/Cargo.toml|*/Cargo.lock|build.rs|build_support/*|rust-toolchain.toml|.cargo/*|.config/*|.github/actions/*|scripts/repository-rust-toolchain|scripts/ci-windows-regression.sh|contrib/codeandsolder/release-protocol.env|contrib/codeandsolder/config/*|tests/fixtures/*|source-revision|.gitattributes)
            windows=true ;;
    esac
done

printf 'dependency=%s\nhost=%s\nruntime=%s\nwindows=%s\n' "$dependency" "$host" "$runtime" "$windows"
