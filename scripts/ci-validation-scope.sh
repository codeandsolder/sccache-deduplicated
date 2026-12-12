#!/usr/bin/env bash
# Select optional PR validation from the complete NUL-delimited git diff.
# Linux routine CI is independent. Release validation does not use this selector.
set -euo pipefail

dependency=false
host=false
runtime=false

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
            dependency=true; host=true; runtime=true ;;
    esac
done

printf 'dependency=%s\nhost=%s\nruntime=%s\n' "$dependency" "$host" "$runtime"
