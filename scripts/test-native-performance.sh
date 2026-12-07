#!/usr/bin/env bash
# Exercise the comparison driver with stand-alone libtest-protocol fixtures.
set -euo pipefail
script=$(realpath "$(dirname "$0")/ci-native-performance.sh")
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
printf '%s\n' alpha::first beta::second > "$root/cases"
cat > "$root/fixture" <<'FIXTURE'
#!/usr/bin/env bash
set -euo pipefail
case "$1" in
  --list)
    printf 'alpha::first: test\n'
    [[ $(basename "$0") == missing ]] || printf 'beta::second: test\n'
    ;;
  --exact)
    case_name=${!#}
    printf 'native workload %s, executable %s\n' "$case_name" "$(basename "$0")"
    if [[ $(basename "$0") == empty ]]; then
      printf 'test result: ok. 0 passed; 0 failed;\n'
    elif [[ $(basename "$0") == failing ]]; then
      printf 'test result: FAILED. 0 passed; 1 failed;\n'
      exit 101
    else
      printf 'test result: ok. 1 passed; 0 failed;\n'
    fi
    ;;
  *) exit 2 ;;
esac
FIXTURE
chmod +x "$root/fixture"
for name in baseline candidate missing empty failing; do
  cp "$root/fixture" "$root/$name"
done
"$script" compare "$root/baseline" "$root/candidate" "$root/cases" "$root/report" 3
# Both independently executed subjects are represented, with three samples
# per case and revision. A zero-test success must never qualify a workload.
awk -F '\t' 'NR>1 { count[$1,$2]++; if ($4 !~ /^[0-9]+\.[0-9]+$/) exit 1 } END { if (NR!=13 || length(count)!=4) exit 1; for (key in count) if (count[key]!=3) exit 1 }' "$root/report/samples.tsv"
rg -q 'native workload alpha::first, executable baseline' "$root/report/alpha_first.baseline.1.log"
rg -q 'native workload beta::second, executable candidate' "$root/report/beta_second.candidate.3.log"
rg -q 'alpha::first' "$root/report/summary.md"
for name in missing empty failing; do
  if "$script" compare "$root/baseline" "$root/$name" "$root/cases" "$root/rejected-$name" 1; then
    printf 'Invalid benchmark subject was accepted: %s\n' "$name" >&2
    exit 1
  fi
done
