#!/usr/bin/env bash
# Shared host validation commands. Run from the exact source checkout.
set -euo pipefail

case "${1:?expected dependencies, prepare, managed or runtime}" in
    dependencies)
        scripts/ci-check-native-dependencies.sh --lockfile-only
        scripts/test-native-dependency-identities
        scripts/test-btls-native-package
        scripts/test-dashboard-tool-versions
        ;;
    prepare)
        sudo apt-get update -qq -o APT::Update::Error-Mode=any
        sudo apt-get install -y --no-install-recommends lsof ripgrep socat bubblewrap binutils zstd iproute2 iptables jq util-linux
        ;;
    managed)
        bash -n contrib/codeandsolder/sccache-release-update contrib/codeandsolder/cargo-wrapper contrib/codeandsolder/rustup-wrapper contrib/codeandsolder/test-wrappers
        shellcheck -x contrib/codeandsolder/sccache-release-update contrib/codeandsolder/cargo-wrapper contrib/codeandsolder/rustup-wrapper contrib/codeandsolder/test-wrappers contrib/codeandsolder/build-host-native contrib/codeandsolder/host-native-metadata contrib/codeandsolder/test-host-native-metadata contrib/codeandsolder/test-release-update-plan contrib/codeandsolder/test-release-update-transaction
        contrib/codeandsolder/test-release-update-plan
        shellcheck -x scripts/ci-release-transition.sh scripts/ci-release-schema.sh contrib/codeandsolder/test-release-migration-policy
        contrib/codeandsolder/test-release-migration-policy
        scripts/test-repository-rust-toolchain
        shellcheck -x contrib/codeandsolder/verify-release-native-abi.sh contrib/codeandsolder/test-release-native-abi
        contrib/codeandsolder/test-release-native-abi
        sudo contrib/codeandsolder/test-release-update-transaction
        shellcheck -x contrib/codeandsolder/sccache-client contrib/codeandsolder/sccache-cmake-launcher contrib/codeandsolder/test-sccache-router contrib/codeandsolder/sccache-resume contrib/codeandsolder/test-sccache-resume
        contrib/codeandsolder/test-wrappers
        contrib/codeandsolder/test-sccache-router
        contrib/codeandsolder/test-sccache-resume
        sudo contrib/codeandsolder/test-host-native-metadata
        shellcheck -x contrib/codeandsolder/fleet/* contrib/codeandsolder/test-native-cache-reuse
        contrib/codeandsolder/fleet/test-native-only-config
        contrib/codeandsolder/fleet/test-update
        contrib/codeandsolder/fleet/test-ssh-origin-command
        contrib/codeandsolder/test-native-cache-reuse --self-test
        sudo contrib/codeandsolder/fleet/test-activate-node
        sudo contrib/codeandsolder/fleet/test-node-storage-ownership
        sudo contrib/codeandsolder/fleet/test-lan6-firewall
        shellcheck -x contrib/codeandsolder/runtime/{build-image,add-probe-profiles,resolve-generation-lock,verify-image,verify-cross-profile,run,install-profile-broker,sccache-runtime-profile,sccache-runtime-profile-service,test-run,test-interrupted-session,test-runtime,test-profile,test-profile-service,test-destination,test-native-primary,test-native-fix,test-native-execution}
        shellcheck -x scripts/ci-{prepare-linux-tests,check-native-dependencies,linux-test-suite}.sh scripts/repository-rust-toolchain scripts/test-repository-rust-toolchain scripts/test-native-dependency-identities scripts/btls-native-package scripts/test-btls-native-package scripts/dashboard-tool-versions scripts/test-dashboard-tool-versions scripts/install-scheduler-dashboard-tools.sh scripts/build-scheduler-dashboard.sh scripts/package-scheduler-dashboard.sh scripts/test-ci-linux-test-suite.sh
        shellcheck -x scripts/ci-native-performance.sh scripts/test-native-performance.sh
        scripts/test-native-performance.sh
        contrib/codeandsolder/runtime/test-run
        # Hosted images may restrict unprivileged user namespaces. Keep the
        # bind-mount fixture private rather than changing a host-wide sysctl.
        if unshare --user --map-root-user --mount --propagation private true; then
            contrib/codeandsolder/runtime/test-interrupted-session
        else
            sudo contrib/codeandsolder/runtime/test-interrupted-session
        fi
        contrib/codeandsolder/runtime/test-profile
        contrib/codeandsolder/runtime/test-profile-service
        ;;
    runtime)
        runtime=contrib/codeandsolder/runtime
        # Label the disposable base as a runtime only for the profile
        # provisioner regression; the release image additionally carries Rust.
        docker build --pull=false --provenance=false --sbom=false \
            --label org.codeandsolder.sccache-runtime.version=2 \
            -t local/sccache-runtime-ci -f "$runtime/Dockerfile.base" "$runtime"
        base=$(docker image inspect --format '{{.Id}}' local/sccache-runtime-ci)
        "$runtime/verify-image" "$base"
        # A profile can request a package already installed in the base.
        # Holding base packages must not remove them from the inventory.
        scratch=$(mktemp -d)
        trap 'rm -rf -- "$scratch"' EXIT
        printf '%s\n' make tree > "$scratch/request"
        ordinary=$("$runtime/sccache-runtime-profile" build "$base" "$scratch/request")
        "$runtime/verify-image" "$ordinary"
        docker run --rm --pull never --network none --read-only "$ordinary" test -x /usr/bin/tree
        # Exercise the real digest-pinned foreign archive conversion, not
        # a mock package with a compiler-independent payload.
        cross=$("$runtime/sccache-runtime-profile" build "$base" "$runtime/toolchains/aarch64-linux-gnu.packages")
        "$runtime/verify-cross-profile" "$cross" aarch64-linux-gnu
        docker image rm "$ordinary" "$cross" >/dev/null
        ;;
    *) printf 'Unknown host validation mode: %s\n' "$1" >&2; exit 2 ;;
esac
