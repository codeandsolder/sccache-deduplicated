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
    case " $* " in
        *" --crate-name consumer "*) SCCACHE_LOG="${SCCACHE_LOG},native_source_entries=trace" "$@" 2>"$report" || status=$? ;;
        *) "$@" 2>"$report" || status=$? ;;
    esac
    cat "$report" >&2
    if [ "$status" != 0 ]; then return "$status"; fi
    worker_actions=$(awk -v expected="$expected" '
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
            print workers + 0
        }
    ' "$report")
}

# A successful hit into an empty output directory is already a replay.
# For a request that executes new work, restore its outputs from the cache
# before compiling any dependent crate. Verify every delivered artifact,
# including the depfile, rather than counting a fixed number of actions.
run_replayed() (
    artifact=$1
    depfile=$2
    shift 2
    rm -f "$artifact" "$depfile"
    run_cached "$@"
    reference=$(sha256sum "$artifact" "$depfile")
    if [ "$worker_actions" -gt 0 ]; then
        shift
        rm "$artifact" "$depfile"
        run_cached hit "$@"
        test "$(sha256sum "$artifact" "$depfile")" = "$reference"
        printf 'compiler replay %s: restored new result\n' "$artifact"
    else
        printf 'compiler replay %s: already restored\n' "$artifact"
    fi
)
# Catalog attestation changes only compiler input discovery. Replay the
# same ordinary Rust library and a path-observing proc-macro consumer
# from the preceding namespace run; repeating the whole C/link matrix
# would test the same behavior without exercising additional catalog entries.
if [ "$4" = catalog ]; then
    unset SCCACHE_RECACHE
    # The preceding run_replayed call removed both primary and depfile.
    # This proc-macro graph observes the output/search directory listing.
    # Leave exactly the same members so only installation attestation varies.
    rm -f build/libprobe.rlib build/probe.d build/consumer build/consumer.d
    run_cached hit "$1" "$3" --crate-name probe --crate-type rlib --edition=2024 --emit=link,dep-info --out-dir build probe.rs
    cmp rust-reference.rlib build/libprobe.rlib >&2
    test -s build/probe.d
    run_cached hit "$1" "$3" --crate-name consumer --crate-type bin --edition=2024 --emit=link,dep-info --extern intermediate=build/libintermediate.rlib -Ldependency=build consumer.rs --out-dir build
    test "$(build/consumer)" = "$PWD"
    test -s build/consumer.d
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

# Direct mode changes the native archive, response-file contents and literal
# linker argument while preserving Rust codegen inputs. Namespace mode uses
# a third, previously unseen value: the link must actually observe the
# private caller's files, not just replay either direct-mode result.
case "$4" in
    cold) link_values="17 42" ;;
    relocated) link_values="73" ;;
esac
for value in $link_values; do
    printf 'unsigned native_value(void) { return %s; }\n' "$value" > native.c
    "$2" -c native.c -o native.o
    /usr/bin/ar rcs libnative.a native.o
    printf '%s\n' "-Wl,--defsym,native_marker=$value" > native.rsp
    rm -f build/linked-stage build/linked-stage.d build/linked-stage.dwp build/liblinked-stage.rmeta
    run_cached worker "$1" "$3" --crate-name linked --crate-type bin --edition=2024 --emit=link,metadata,dep-info --out-dir build -Cextra-filename=-stage -Cdebuginfo=2 -Csplit-debuginfo=packed -Lnative=. -lstatic=native -Clink-arg=@native.rsp "-Clink-arg=-Wl,--defsym,live_marker=$value" linked.rs
    actual=$(build/linked-stage)
    if [ "$actual" != "$value" ]; then echo "archive output: expected $value, got $actual" >&2; exit 1; fi
    actual=$(readelf -Ws build/linked-stage | awk '$7 == "ABS" && $8 == "live_marker" { print $2 }')
    expected=$(printf '%016x' "$value")
    if [ "$actual" != "$expected" ]; then echo "live_marker: expected $expected, got $actual" >&2; exit 1; fi
    test -f build/liblinked-stage.rmeta || { echo "missing emitted Rust metadata" >&2; exit 1; }
    test -s build/linked-stage.d || { echo "missing or empty Rust depfile" >&2; exit 1; }
    test -s build/linked-stage.dwp || { echo "missing or empty split debug companion" >&2; exit 1; }
    test ! -e build/linked-stage.rlink || { echo "unexpected private intermediate" >&2; exit 1; }
done
printf "compiler phase archive/link: %ss\n" "$(($(date +%s) - started))"
started=$(date +%s)
# A test harness is an ordinary executable despite its explicit lib crate
# type. A hit in the relocated caller already proves its independent reuse.
expectation=any
if [ "$4" = cold ]; then expectation=worker; fi
run_replayed build/testcase-stage build/testcase-stage.d "$expectation" "$1" "$3" --crate-name testcase --crate-type lib --test --edition=2024 --emit=link,dep-info --out-dir build -Cextra-filename=-stage testcase.rs
build/testcase-stage --quiet
test ! -e build/testcase-stage.rlink
printf "compiler phase test harness: %ss\n" "$(($(date +%s) - started))"
started=$(date +%s)
# Feed restored proc-macro and library artifacts into the downstream compiler.
# A path-observing macro may require a new action after relocation, so choose
# replay based on the actual successful action reports, not a fixed pipeline.
run_replayed build/libidentity-stage.so build/identity-stage.d "$expectation" "$1" "$3" --crate-name identity --crate-type proc-macro --edition=2024 --emit=link,dep-info --out-dir build -Cextra-filename=-stage identity.rs
run_replayed build/libintermediate.rlib build/intermediate.d "$expectation" "$1" "$3" --crate-name intermediate --crate-type rlib --edition=2024 --emit=link,dep-info --extern identity=build/libidentity-stage.so intermediate.rs --out-dir build
run_replayed build/consumer build/consumer.d "$expectation" "$1" "$3" --crate-name consumer --crate-type bin --edition=2024 --emit=link,dep-info --extern intermediate=build/libintermediate.rlib -Ldependency=build consumer.rs --out-dir build
test "$(build/consumer)" = "$PWD"
test ! -e build/identity-stage.rlink
printf "compiler phase proc-macro graph: %ss\n" "$(($(date +%s) - started))"
