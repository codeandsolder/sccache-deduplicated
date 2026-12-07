set -eu
mkdir -p build
report=$(mktemp)
trap 'rm -f "$report"' 0
# Check the result of each compiler request rather than the number of
# internal actions produced by a particular compiler pipeline.
run_cached() {
    expected=$1
    shift
    status=0
    "$@" 2>"$report" || status=$?
    cat "$report" >&2
    if [ "$status" != 0 ]; then return "$status"; fi
    awk -v expected="$expected" '
        {
            for (i = 1; i <= NF; i++) {
                if ($i != "native_action") continue
                total++
                if ($(i+2) == "hit") hits++
                if ($(i+2) == "worker") workers++
                if ($(i+3) == "refresh") refreshes++
                if ($(i+5) != "success") failed++
            }
        }
        END {
            if (!total || failed || hits + workers != total ||
                (expected == "hit" && hits != total) ||
                (expected == "worker" && !workers) ||
                (expected == "refresh" && (workers != total || refreshes != total))) {
                printf "expected %s: %d actions, %d hits, %d worker, %d refresh, %d failed\n",
                    expected, total, hits, workers, refreshes, failed > "/dev/stderr"
                exit 1
            }
        }
    ' "$report"
}
# Catalog attestation changes only compiler input discovery. Replay the
# same ordinary Rust library and a path-observing proc-macro consumer
# from the preceding namespace run; repeating the whole C/link matrix
# would test the same behavior without exercising additional catalog entries.
if [ "$4" = catalog ]; then
    unset SCCACHE_RECACHE
    rm -f build/libprobe.rlib build/probe.d build/consumer
    run_cached hit "$1" "$3" --crate-name probe --crate-type rlib --edition=2024 --emit=link,dep-info --out-dir build probe.rs
    cmp rust-reference.rlib build/libprobe.rlib >&2
    test -s build/probe.d
    run_cached hit "$1" "$3" --crate-name consumer --crate-type bin --edition=2024 --emit=link,dep-info --extern intermediate=build/libintermediate.rlib -Ldependency=build consumer.rs --out-dir build
    test "$(build/consumer)" = "$PWD"
    exit 0
fi
started=$(date +%s)
"$2" -c probe.c -o build/probe.o -MMD -MF build/probe-c.d
"$3" --crate-name probe --crate-type rlib --edition=2024 --emit=link --out-dir build --remap-path-prefix="$PWD=/sccache/cwd" probe.rs
cp build/probe.o gcc-reference.o
cp build/libprobe.rlib rust-reference.rlib
# Direct mode establishes cold, warm, forced refresh and refreshed replay.
# Relocation starts warm: repeating the same pre-refresh hit twice cannot
# distinguish an additional cache state or namespace behavior.
case "$4" in
    cold) expectations="worker hit refresh hit" ;;
    relocated) expectations="hit refresh hit" ;;
    *) exit 2 ;;
esac
for expectation in $expectations; do
    if [ "$expectation" = refresh ]; then
        export SCCACHE_RECACHE=1
    else
        unset SCCACHE_RECACHE
    fi
    rm -f build/probe.o build/libprobe.rlib build/probe.d build/probe-c.d
    run_cached "$expectation" "$1" "$2" -c probe.c -o build/probe.o -MMD -MF build/probe-c.d
    run_cached "$expectation" "$1" "$3" --crate-name probe --crate-type rlib --edition=2024 --emit=link,dep-info --out-dir build probe.rs
    cmp gcc-reference.o build/probe.o >&2
    cmp rust-reference.rlib build/libprobe.rlib >&2
    test -s build/probe-c.d
    test -s build/probe.d
done
printf "compiler phase probe/refresh: %ss\n" "$(($(date +%s) - started))"
started=$(date +%s)

# The two calls have exactly the same Rust codegen inputs and arguments.
# Change the native archive, response-file contents, and literal linker
# argument. None is a codegen input; the same generated tree must be reused.
for value in 17 42; do
    printf 'unsigned native_value(void) { return %s; }\n' "$value" > native.c
    "$2" -c native.c -o native.o
    /usr/bin/ar rcs libnative.a native.o
    printf '%s\n' "-Wl,--defsym,native_marker=$value" > native.rsp
    rm -f build/linked-stage build/linked-stage.d build/linked-stage.dwp build/liblinked-stage.rmeta
    expectation=any
    case "$4" in
        cold) expectation=worker ;;
    esac
    run_cached "$expectation" "$1" "$3" --crate-name linked --crate-type bin --edition=2024 --emit=link,metadata,dep-info --out-dir build -Cextra-filename=-stage -Cdebuginfo=2 -Csplit-debuginfo=packed -Lnative=. -lstatic=native -Clink-arg=@native.rsp "-Clink-arg=-Wl,--defsym,live_marker=$value" linked.rs
    test "$(build/linked-stage)" = "$value"
    test "$(readelf -Ws build/linked-stage | awk '$7 == "ABS" && $8 == "live_marker" { print $2 }')" = "$(printf '%016x' "$value")"
    test -f build/liblinked-stage.rmeta
    test -s build/linked-stage.d
    test -s build/linked-stage.dwp
    test ! -e build/linked-stage.rlink
done
printf "compiler phase archive/link: %ss\n" "$(($(date +%s) - started))"
started=$(date +%s)
# A test harness is an ordinary executable despite its explicit lib
# crate type. Its actual output must also be independently cacheable.
for i in 1 2; do
    rm -f build/testcase-stage build/testcase-stage.d
    expectation=any
    if [ "$4" = cold ]; then expectation=worker; fi
    if [ "$i" = 2 ]; then expectation=hit; fi
    run_cached "$expectation" "$1" "$3" --crate-name testcase --crate-type lib --test --edition=2024 --emit=link,dep-info --out-dir build -Cextra-filename=-stage testcase.rs
    build/testcase-stage --quiet
    test ! -e build/testcase-stage.rlink
done
printf "compiler phase test harness: %ss\n" "$(($(date +%s) - started))"
started=$(date +%s)
# All managed linked crates have the same split-codegen metadata identity.
# Build the full dependency chain twice to verify both execution and reuse.
for i in 1 2; do
    rm -f build/libidentity-stage.so build/libintermediate.rlib build/consumer
    expectation=any
    if [ "$4" = cold ]; then expectation=worker; fi
    if [ "$i" = 2 ]; then expectation=hit; fi
    run_cached "$expectation" "$1" "$3" --crate-name identity --crate-type proc-macro --edition=2024 --emit=link,dep-info --out-dir build -Cextra-filename=-stage identity.rs
    run_cached "$expectation" "$1" "$3" --crate-name intermediate --crate-type rlib --edition=2024 --emit=link,dep-info --extern identity=build/libidentity-stage.so intermediate.rs --out-dir build
    if [ "$i" = 1 ]; then
        sha256sum build/libidentity-stage.so build/libintermediate.rlib > dependency-reference.sha256
    else
        sha256sum --check dependency-reference.sha256 >&2
    fi
    run_cached "$expectation" "$1" "$3" --crate-name consumer --crate-type bin --edition=2024 --emit=link,dep-info --extern intermediate=build/libintermediate.rlib -Ldependency=build consumer.rs --out-dir build
    test "$(build/consumer)" = "$PWD"
    test ! -e build/identity-stage.rlink
done
printf "compiler phase proc-macro graph: %ss\n" "$(($(date +%s) - started))"
