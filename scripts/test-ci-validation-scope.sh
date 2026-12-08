#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."

assert_scope() {
    local expected=$1 actual
    shift
    actual=$(printf '%s\0' "$@" | scripts/ci-validation-scope.sh)
    if [[ "$actual" != "$expected" ]]; then
        printf 'Wrong validation scope for %s\nExpected:\n%s\nActual:\n%s\n' "$*" "$expected" "$actual" >&2
        exit 1
    fi
}

none=$'dependency=false\nhost=false\nruntime=false\nwindows=false'
windows=$'dependency=false\nhost=false\nruntime=false\nwindows=true'
host=$'dependency=false\nhost=true\nruntime=false\nwindows=false'
runtime=$'dependency=false\nhost=true\nruntime=true\nwindows=false'
lock=$'dependency=true\nhost=false\nruntime=false\nwindows=true'
all=$'dependency=true\nhost=true\nruntime=true\nwindows=true'

assert_scope "$none" docs/Releasing.md README.md src/compiler/native/link_inputs/relocation.rs src/dist/native/client.rs
assert_scope "$none" src/compiler/artifact_relocation/elf.rs src/compiler/canonical_native/execution.rs
assert_scope "$windows" src/jobserver.rs
assert_scope "$windows" src/compiler/rust_response.rs src/compiler/msvc.rs
assert_scope "$windows" src/compiler/c.rs src/dist/mod.rs crates/build-runtime/src/spec.rs
assert_scope "$lock" Cargo.lock
assert_scope "$lock" crates/build-runtime/Cargo.toml
assert_scope $'dependency=true\nhost=true\nruntime=false\nwindows=false' scripts/cargo-lock-packages.jq scripts/dashboard-tool-versions
assert_scope "$host" contrib/codeandsolder/fleet/update scripts/ci-linux-test-suite.sh
assert_scope "$runtime" contrib/codeandsolder/runtime/Dockerfile.base
assert_scope "$all" .github/workflows/ci.yml
assert_scope "$all" .github/workflows/publish-ci-client.yml
assert_scope "$all" scripts/ci-validation-scope.sh
assert_scope "$all" .github/workflows/release-platform-validation.yml
assert_scope "$all" scripts/ci-host-validation.sh
assert_scope "$none" crates/scheduler-dashboard/src/lib.rs src/peer/native_dispatch.rs
assert_scope "$windows" crates/build-runtime/src/archive.rs
assert_scope $'dependency=false\nhost=true\nruntime=false\nwindows=true' scripts/ci-windows-regression.sh
assert_scope "$all" Cargo.lock contrib/codeandsolder/runtime/verify-image
assert_scope "$none" $'docs/file with spaces\nand newline.md'
assert_scope "$windows" $'src/compiler/new file\nwith newline.rs'
# Use the actual Git diff contract for a rename and a deletion. A rename
# out of a selected path must still exercise the old path's validation.
selector="$PWD/scripts/ci-validation-scope.sh"
fixture=$(mktemp -d)
trap 'rm -rf -- "$fixture"' EXIT
git -C "$fixture" init -q
mkdir -p "$fixture/src/compiler" "$fixture/docs" "$fixture/contrib/codeandsolder/runtime"
printf 'fixture\n' > "$fixture/src/compiler/msvc.rs"
printf 'fixture\n' > "$fixture/contrib/codeandsolder/runtime/Dockerfile.base"
git -C "$fixture" add .
git -C "$fixture" -c user.name=fixture -c user.email=fixture@example.invalid commit -qm base
git -C "$fixture" mv src/compiler/msvc.rs docs/moved.md
git -C "$fixture" rm -q contrib/codeandsolder/runtime/Dockerfile.base
git -C "$fixture" -c user.name=fixture -c user.email=fixture@example.invalid commit -qm changed
actual=$(git -C "$fixture" diff --name-only --no-renames -z HEAD^ HEAD -- | "$selector")
[[ "$actual" == $'dependency=false\nhost=true\nruntime=true\nwindows=true' ]]
printf 'CI validation scope contracts passed\n'
