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
      --binaries-metadata) [[ "$(cat "$3")" == '{"metadata":"fixture"}' ]] ;;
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
printf 'Routine unit tests and doctests share a build graph; archived release tests do not rebuild.\n'
