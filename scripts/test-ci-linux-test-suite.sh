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
  exit "${DOC_STATUS:-0}"
fi
[[ "$1" == nextest ]]
shift
case "$1" in
  list)
    [[ "${CARGO_BUILD_WARNINGS:-}" == deny ]]
    printf '%s\n' "$@" >> "$TEST_SCRATCH/compile"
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
          printf '%s\n' "${*: -1}" >> "$TEST_SCRATCH/smoke-filters"
          [[ " $* " == *' --no-tests=fail '* ]]
          if [[ "${*: -1}" == 'binary(=native_dist) & test(=native_wave7_cross_compiler_contract)' ]]; then
            exit "${WAVE7_STATUS:-0}"
          fi
        else
          [[ "$(cat "$3")" == '{"metadata":"fixture"}' ]]
        fi
        ;;
      --archive-file) [[ "$3" == "$TEST_SCRATCH/release.tar.zst" ]] ;;
      *) exit 1 ;;
    esac
    if [[ " $* " == *' --run-ignored only '* ]]; then
      printf '%s\n' "$@" > "$TEST_SCRATCH/pr-smoke"
      exit "${SMOKE_STATUS:-0}"
    fi
    printf '%s\n' "$@" > "$TEST_SCRATCH/run"
    if [[ " $* " == *' --run-ignored default '* ]]; then exit "${UNIT_STATUS:-0}"; fi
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
rg -qx -- 'sccache/btls-source-build' "$scratch/compile"
rg -qx -- '--bins' "$scratch/compile"
rg -qx -- '--test' "$scratch/compile"
rg -qx -- 'native_dist' "$scratch/compile"
if rg -qx -- '--tests' "$scratch/compile"; then exit 1; fi
rg -qx -- 'default' "$scratch/run"
rg -qx -- '--doc' "$scratch/doctests"
# Rustdoc must use the exact same workspace, target, features and profile.
diff -u <(sed '1d; /^--lib$/,$d' "$scratch/compile") <(sed '1d; /^--doc$/d' "$scratch/doctests")
rg -qx -- 'only' "$scratch/pr-smoke"
rg -Fq 'test(=native_driver_wrapper_contracts)' "$scratch/pr-smoke"
rg -Fq 'test(=rust_build::nextest::tests::exact_provider_elf_pairs_reject_tampering)' "$scratch/pr-smoke"
rg -Fq 'test(=discovery::guarded_launcher_preserves_terminal_invocation_and_blocks_effects)' "$scratch/pr-smoke"
rg -Fq 'test(=discovery::discovery_deadline_and_combined_capture_budget)' "$scratch/pr-smoke"
rg -Fq 'test(=compiler::probe_memo::tests::mature_compiler_probe_contracts)' "$scratch/pr-smoke"
rg -Fq 'test(=sandbox::tests::executes_isolated_process_with_readonly_inputs_and_private_outputs)' "$scratch/pr-smoke"
rg -Fq 'test(=intermediate_fs::tests::mounted_spool_eviction_preserves_live_mmap_after_file_close)' "$scratch/pr-smoke"
rg -Fq 'test(=dist::http::server::native::tests::native_action_transfers_inputs_executes_and_retains_worker_result)' "$scratch/pr-smoke"
# Both Nextest selections consume exactly the one compiled inventory.
[[ $(rg -c -- '^--list-type$' "$scratch/compile") == 1 ]]
for failed in unit smoke doc; do
  rm "$scratch/compile" "$scratch/run" "$scratch/pr-smoke" "$scratch/doctests"
  case "$failed" in
    unit) export UNIT_STATUS=17; expected=17 ;;
    smoke) export SMOKE_STATUS=19; expected=19 ;;
    doc) export DOC_STATUS=23; expected=23 ;;
  esac
  result=0
  bash scripts/ci-linux-test-suite.sh routine || result=$?
  [[ "$result" == "$expected" ]]
  [[ -s "$scratch/run" && -s "$scratch/pr-smoke" && -s "$scratch/doctests" ]]
  [[ $(rg -c -- '^--list-type$' "$scratch/compile") == 1 ]]
  unset UNIT_STATUS SMOKE_STATUS DOC_STATUS
done
rm "$scratch/doctests"
[[ -z "$(find "$scratch/target" -mindepth 1 -print -quit)" ]]
# A manual focus compiles only the requested target and runs its filter
# against that inventory, with build-only warning policy removed.
rm "$scratch/compile" "$scratch/run" "$scratch/pr-smoke"
bash scripts/ci-linux-test-suite.sh focused system 'test(=test_sccache_command)'
rg -qx -- '--test' "$scratch/compile"
rg -qx -- 'system' "$scratch/compile"
rg -qx -- 'dist-tests,btls-source-build' "$scratch/compile"
rg -qx -- 'ci' "$scratch/compile"
if rg -qx -- '--workspace|--lib|--bins|--tests' "$scratch/compile"; then exit 1; fi
rg -Fqx -- 'test(=test_sccache_command)' "$scratch/run"
[[ ! -e "$scratch/pr-smoke" && ! -e "$scratch/doctests" ]]
[[ $(rg -c -- '^--list-type$' "$scratch/compile") == 1 ]]
[[ -z "$(find "$scratch/target" -mindepth 1 -print -quit)" ]]
rm "$scratch/compile" "$scratch/run"
bash scripts/ci-linux-test-suite.sh focused lib 'test(=compiler::native::tests::native_runtime_incremental_external_input_mutation)'
rg -qx -- '--lib' "$scratch/compile"
if rg -qx -- '--workspace|--test|--bins|--tests' "$scratch/compile"; then exit 1; fi
rg -Fqx -- 'test(=compiler::native::tests::native_runtime_incremental_external_input_mutation)' "$scratch/run"
[[ $(rg -c -- '^--list-type$' "$scratch/compile") == 1 ]]
[[ -z "$(find "$scratch/target" -mindepth 1 -print -quit)" ]]
rm "$scratch/compile" "$scratch/run"
for invalid in '../system' dashboard_browser; do
  if bash scripts/ci-linux-test-suite.sh focused "$invalid" 'all()'; then exit 1; fi
  [[ ! -e "$scratch/compile" && ! -e "$scratch/run" ]]
done
bash scripts/ci-linux-test-suite.sh archive "$scratch/release.tar.zst"
if rg -q -- btls-source-build "$scratch/compile"; then exit 1; fi
rg -qx -- '--tests' "$scratch/compile"
rg -qx -- 'release-shared' "$scratch/compile"
rm "$scratch/compile"
bash scripts/ci-linux-test-suite.sh release-core "$scratch/release.tar.zst"
[[ ! -e "$scratch/compile" && ! -e "$scratch/doctests" ]]
rg -qx -- 'all' "$scratch/run"
rg -Fq 'not test(=native_final_binary_smoke)' "$scratch/run"
rg -Fq 'not test(=compiler::native::tests::native_recorded_compiler_invocation)' "$scratch/run"
rg -Fq 'not test(=native_driver_wrapper_contracts)' "$scratch/run"
rg -Fq 'not test(=native_wave7_cross_compiler_contract)' "$scratch/run"
rg -Fq 'not binary(=dashboard_browser)' "$scratch/run"
bash scripts/ci-linux-test-suite.sh release-final "$scratch/release.tar.zst"
rg -Fxq 'binary(=dashboard_browser) & test(=dashboard_package_and_browser)' "$scratch/run"
mkdir -p "$scratch/target/nextest-release/target/nextest" \
  "$scratch/target/nextest-release/target/debug" "$scratch/target/scheduler-dashboard"
printf '{"rust-build-meta":{"non-test-binaries":{"fixture":[{"name":"sccache","kind":"bin-exe","path":"debug/sccache"}]}}}\n' \
  > "$scratch/target/nextest-release/target/nextest/binaries-metadata.json"
printf 'archived\n' > "$scratch/target/nextest-release/target/debug/sccache"
printf 'peer\n' > "$scratch/peer"
printf 'dashboard\n' > "$scratch/target/scheduler-dashboard/sccache"
bash scripts/ci-linux-test-suite.sh smoke "$scratch/peer"
printf 'peer\npeer\npeer\n' > "$scratch/expected-subjects"
cmp "$scratch/expected-subjects" "$scratch/smoke-subjects"
cat > "$scratch/expected-filters" <<'FILTERS'
(binary(=native_dist) & test(=native_final_binary_smoke)) | (binary(=dist) & test(=test_dist_basic))
binary(=native_dist) & test(=native_driver_wrapper_contracts)
binary(=native_dist) & test(=native_wave7_cross_compiler_contract)
FILTERS
cmp "$scratch/expected-filters" "$scratch/smoke-filters"
# A missing cross-compiler test (nextest --no-tests=fail) blocks the package.
result=0
WAVE7_STATUS=23 bash scripts/ci-linux-test-suite.sh smoke "$scratch/peer" || result=$?
[[ "$result" == 23 ]]
[[ ! -e "$scratch/compile" ]]
printf 'Routine unit tests and doctests share a build graph; archived release tests do not rebuild.\n'
printf 'The one final executable receives the focused smoke, without rebuilding or rerunning the full contract.\n'
