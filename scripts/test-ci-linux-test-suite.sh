#!/usr/bin/env bash
# Verify one build, unchanged tier inventory, and warning policy isolation.
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
mkdir "$scratch/bin" "$scratch/target"
cat > "$scratch/bin/cargo" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
[[ "$1" == nextest ]]
shift
case "$1" in
  list)
    [[ "${CARGO_BUILD_WARNINGS:-}" == deny ]]
    printf '%s\n' "$@" > "$TEST_SCRATCH/compile"
    printf '{"metadata":"fixture"}\n'
    ;;
  run)
    [[ ! -v CARGO_BUILD_WARNINGS ]]
    [[ "$2" == --binaries-metadata ]]
    [[ "$(cat "$3")" == '{"metadata":"fixture"}' ]]
    printf '%s\n' "$@" > "$TEST_SCRATCH/run"
    ;;
  *) exit 1 ;;
esac
STUB
chmod +x "$scratch/bin/cargo"
export PATH="$scratch/bin:$PATH"
export CARGO_TARGET_DIR="$scratch/target" TEST_SCRATCH="$scratch"
export RUSTC_WRAPPER=fixture CARGO_BUILD_WARNINGS=deny
for tier in routine release; do
  bash "$root/scripts/ci-linux-test-suite.sh" "$tier"
  rg -qx -- '--lib' "$scratch/compile"
  rg -qx -- '--bins' "$scratch/compile"
  rg -qx -- '--profile' "$scratch/run"
  rg -qx -- 'ci-isolated' "$scratch/run"
  if [[ "$tier" == release ]]; then
    rg -qx -- '--tests' "$scratch/compile"
    rg -qx -- 'all' "$scratch/run"
  else
    if rg -qx -- '--tests' "$scratch/compile"; then exit 1; fi
    rg -qx -- 'default' "$scratch/run"
  fi
  [[ -z "$(find "$scratch/target" -mindepth 1 -print -quit)" ]]
done
printf 'Both Linux test tiers isolate build warnings and reuse one test graph.\n'
