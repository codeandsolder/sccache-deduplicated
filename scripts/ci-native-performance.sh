#!/usr/bin/env bash
# Build once per revision, then measure the exact native test executables.
set -euo pipefail
export LC_ALL=C

build() {
  local source=$1 binary=$2 log=$3 json
  : "${RUSTC_WRAPPER:?mandatory managed sccache required}"
  : "${CARGO_TARGET_DIR:?job-owned Cargo target directory required}"
  [[ "$source" == /* && "$binary" == /* && "$log" == /* && "$CARGO_TARGET_DIR" == /* ]]
  json=$(mktemp "$CARGO_TARGET_DIR/.benchmark-artifacts.XXXXXXXX")
  # The JSON stream also contains dependency artifacts: select the exact
  # native runtime library test executable, never guess its filename.
  if ! (cd "$source" && cargo test --locked -p sccache-build --lib \
      --target x86_64-unknown-linux-gnu --profile release-shared \
      --no-run --message-format=json-render-diagnostics) > "$json" 2> "$log"; then
    cat "$log" >&2
    jq -r 'select(.reason == "compiler-message") | .message.rendered // empty' "$json" >&2 || true
    rm -f -- "$json"
    return 1
  fi
  local executable
  executable=$(jq -ser '[.[] | select(.reason == "compiler-artifact" and .profile.test and .target.kind == ["lib"] and .target.name == "sccache_build") | .executable | select(type == "string")] | if length == 1 then .[0] else error("expected one native test executable") end' "$json") || { rm -f -- "$json"; return 1; }
  rm -f -- "$json"
  install -m 0755 "$executable" "$binary"
}

verify_inventory() {
  local binary=$1 case_name inventory
  shift
  inventory=$("$binary" --list --ignored)
  for case_name in "$@"; do
    if ! rg -Fxq -- "$case_name: test" <<< "$inventory"; then
      printf 'Missing ignored performance case %s in %s\n' "$case_name" "$binary" >&2
      return 1
    fi
  done
}

measure() {
  local binary=$1 side=$2 case_name=$3 sample=$4 report=$5
  local name=${case_name//::/_} log timing elapsed user system
  log="$report/$name.$side.$sample.log"
  timing="$report/$name.$side.$sample.time"
  # This is process-level elapsed/CPU time (includes fixture setup); the
  # Rust workload prints its own narrower measurements and correctness checks.
  local TIMEFORMAT=$'%3R\t%3U\t%3S'
  if ! { time timeout "$case_timeout" "$binary" --exact --ignored --nocapture --test-threads=1 "$case_name" > "$log" 2>&1; } 2> "$timing"; then
    cat "$log" >&2
    return 1
  fi
  if ! rg -q '^test result: ok\. 1 passed; 0 failed;' "$log"; then
    cat "$log" >&2
    printf 'Expected exactly one successful native performance case: %s\n' "$case_name" >&2
    return 1
  fi
  IFS=$'\t' read -r elapsed user system < "$timing"
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$case_name" "$side" "$sample" "$elapsed" "$user" "$system" >> "$report/samples.tsv"
}

median() {
  local case_name=$1 side=$2 column=$3 samples=$4 report=$5
  awk -F '\t' -v c="$case_name" -v s="$side" -v col="$column" '$1 == c && $2 == s {if (col == 4) print $4; else printf "%.3f\n", $5+$6}' "$report/samples.tsv" |
    sort -n | awk -v n="$samples" 'NR == (n+1)/2 {print}'
}

compare() {
  local baseline=$1 candidate=$2 inventory=$3 report=$4 samples=$5 case_timeout=${6:-180}
  [[ "$case_timeout" =~ ^[1-9][0-9]{0,5}$ ]]
  [[ "$baseline" == /* && "$candidate" == /* && "$inventory" == /* && "$report" == /* ]]
  [[ "$samples" == 1 || "$samples" == 3 || "$samples" == 5 ]]
  local -a cases=()
  mapfile -t cases < "$inventory"
  [[ ${#cases[@]} -gt 0 ]]
  local case_name sample before after before_cpu after_cpu
  for case_name in "${cases[@]}"; do
    [[ "$case_name" =~ ^[a-zA-Z0-9_]+(::[a-zA-Z0-9_]+)*$ ]]
  done
  [[ $(printf '%s\n' "${cases[@]}" | sort -u | wc -l) -eq ${#cases[@]} ]]
  verify_inventory "$baseline" "${cases[@]}"
  verify_inventory "$candidate" "${cases[@]}"
  mkdir -p "$report"
  printf 'case\trevision\tsample\twall_s\tuser_s\tsystem_s\n' > "$report/samples.tsv"
  for case_name in "${cases[@]}"; do
    for ((sample=1; sample<=samples; sample++)); do
      # Alternate first runner to avoid consistently favouring a warmed host.
      if (( sample % 2 == 1 )); then
        measure "$baseline" baseline "$case_name" "$sample" "$report"
        measure "$candidate" candidate "$case_name" "$sample" "$report"
      else
        measure "$candidate" candidate "$case_name" "$sample" "$report"
        measure "$baseline" baseline "$case_name" "$sample" "$report"
      fi
    done
  done
  {
    printf '## Native performance contracts\n\n'
    printf 'Median of %s sample(s); process wall and CPU seconds include setup. Individual workload metrics and correctness checks are in the logs. Timing differences are observations, not pass/fail thresholds.\n\n' "$samples"
    printf '| Workload | Baseline wall (s) | Candidate wall (s) | Baseline CPU (s) | Candidate CPU (s) |\n|---|---:|---:|---:|---:|\n'
    for case_name in "${cases[@]}"; do
      before=$(median "$case_name" baseline 4 "$samples" "$report")
      after=$(median "$case_name" candidate 4 "$samples" "$report")
      before_cpu=$(median "$case_name" baseline 5 "$samples" "$report")
      after_cpu=$(median "$case_name" candidate 5 "$samples" "$report")
      printf "| \`%s\` | %s | %s | %s | %s |\n" "$case_name" "$before" "$after" "$before_cpu" "$after_cpu"
    done
  } > "$report/summary.md"
  cat "$report/summary.md"
}

case "${1:-}" in
  build) [[ $# == 4 ]]; build "$2" "$3" "$4" ;;
  compare) [[ $# == 6 || $# == 7 ]]; compare "${@:2}" ;;
  *) printf 'Usage: %s build SOURCE BINARY LOG | compare BASELINE CANDIDATE INVENTORY REPORT SAMPLES [CASE_TIMEOUT_SECONDS]\n' "$0" >&2; exit 2 ;;
esac
