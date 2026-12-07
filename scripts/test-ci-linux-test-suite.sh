#!/usr/bin/env bash
# Verify a shared build graph, tier inventory, and warning policy isolation.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
mkdir "$scratch/bin" "$scratch/target"
cat > "$scratch/bin/cargo" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" == test ]]; then
  [[ "${CARGO_BUILD_WARNINGS:-}" == deny ]]
  printf '%s\n' "$@" > "$TEST_SCRATCH/doctests"
  exit
fi
[[ "$1" == nextest ]]
shift
case "$1" in
  list)
    [[ "${CARGO_BUILD_WARNINGS:-}" == deny ]]
    printf '%s\n' "$@" > "$TEST_SCRATCH/compile"
    printf '{"metadata":"fixture"}\n'
    ;;
  archive)
    [[ "${CARGO_BUILD_WARNINGS:-}" == deny ]]
    printf '%s\n' "$@" > "$TEST_SCRATCH/compile"
    ;;
  run)
    [[ ! -v CARGO_BUILD_WARNINGS ]]
    case "$2" in
      --binaries-metadata)
        if [[ "$3" == "$TEST_SCRATCH/target/nextest-release/target/nextest/binaries-metadata.json" ]]; then
          cat "$TEST_SCRATCH/target/nextest-release/target/debug/sccache" >> "$TEST_SCRATCH/smoke-subjects"
          [[ "${*: -1}" == 'binary(=native_dist) & test(=native_final_binary_smoke)' ]]
        else
          [[ "$(cat "$3")" == '{"metadata":"fixture"}' ]]
        fi
        ;;
      --archive-file) [[ "$3" == "$TEST_SCRATCH/release.tar.zst" ]] ;;
      *) exit 1 ;;
    esac
    printf '%s\n' "$@" > "$TEST_SCRATCH/run"
    ;;
  *) exit 1 ;;
esac
STUB
chmod +x "$scratch/bin/cargo"
export PATH="$scratch/bin:$PATH"
export CARGO_TARGET_DIR="$scratch/target" TEST_SCRATCH="$scratch"
export CARGO_BUILD_WARNINGS=deny
bash scripts/ci-linux-test-suite.sh routine
rg -qx -- '--lib' "$scratch/compile"
rg -qx -- '--bins' "$scratch/compile"
if rg -qx -- '--tests' "$scratch/compile"; then exit 1; fi
rg -qx -- 'default' "$scratch/run"
rg -qx -- '--doc' "$scratch/doctests"
# Rustdoc must use the exact same workspace, target, features and profile.
diff -u <(sed '1d; /^--lib$/,$d' "$scratch/compile") <(sed '1d; /^--doc$/d' "$scratch/doctests")
rm "$scratch/doctests"
[[ -z "$(find "$scratch/target" -mindepth 1 -print -quit)" ]]
bash scripts/ci-linux-test-suite.sh archive "$scratch/release.tar.zst"
rg -qx -- '--tests' "$scratch/compile"
rg -qx -- 'release-shared' "$scratch/compile"
rm "$scratch/compile"
bash scripts/ci-linux-test-suite.sh release "$scratch/release.tar.zst"
[[ ! -e "$scratch/compile" && ! -e "$scratch/doctests" ]]
rg -qx -- 'all' "$scratch/run"
rg -Fq 'not test(=native_final_binary_smoke)' "$scratch/run"
mkdir -p "$scratch/target/nextest-release/target/nextest" \
  "$scratch/target/nextest-release/target/debug" "$scratch/target/scheduler-dashboard"
printf '{"rust-build-meta":{"non-test-binaries":{"fixture":[{"name":"sccache","kind":"bin-exe","path":"debug/sccache"}]}}}\n' \
  > "$scratch/target/nextest-release/target/nextest/binaries-metadata.json"
printf 'archived\n' > "$scratch/target/nextest-release/target/debug/sccache"
printf 'peer\n' > "$scratch/peer"
printf 'dashboard\n' > "$scratch/target/scheduler-dashboard/sccache"
bash scripts/ci-linux-test-suite.sh smoke "$scratch/peer"
printf 'peer\ndashboard\n' > "$scratch/expected-subjects"
cmp "$scratch/expected-subjects" "$scratch/smoke-subjects"
[[ ! -e "$scratch/compile" ]]
printf 'Routine unit tests and doctests share a build graph; archived release tests do not rebuild.\n'
printf 'Both final executables receive the focused smoke, without rebuilding or rerunning the full contract.\n'
