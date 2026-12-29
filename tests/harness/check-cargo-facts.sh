#!/usr/bin/env bash
# Called only by the disposable CI test after it has started its own max=1
# shared node under PRIVATE_MARKER. Never holds production capacity.
set -euo pipefail
test -f /run/sccache-shared/managed-rust-test
test "$(id -u)" != 0
test -S "$SCCACHE_SERVER_UDS"
case "$SCCACHE_SERVER_UDS" in /run/native-inspection-*/client.sock) ;; *) exit 70 ;; esac
# LocalService also supports caller-owned compilation fixtures. This benchmark
# must exercise the actual shared public daemon's credential-isolated route.
printf '%s\n' 'client_side_mode = false' > "$PWD/shared-client.toml"
export SCCACHE_CONF="$PWD/shared-client.toml"
export LC_ALL=C.UTF-8 SCCACHE_LOG=error
export FACT_SUBJECT=$1
export FACT_CAPTURE="$PWD/evidence"
export CARGO_HOME="$PWD/home"
export RUSTC_WRAPPER="$PWD/observer"
mkdir -p "$FACT_CAPTURE/current" .cargo src target "$CARGO_HOME"
printf "%s\n" '[package]' 'name = "facts-witness"' 'version = "0.1.0"' 'edition = "2024"' > Cargo.toml
printf '%s\n' '[target.x86_64-unknown-linux-gnu]' 'rustflags = ["-C", "target-cpu=x86-64-v2"]' > .cargo/config.toml
printf 'fn main() {}\n' > src/main.rs
printf 'version = 4\n\n[[package]]\nname = "facts-witness"\nversion = "0.1.0"\n' > Cargo.lock
printf 'must stay put\n' > target/sentinel
sha256sum target/sentinel Cargo.lock > "$FACT_CAPTURE/initial"
# Match direct mode to the actual wrapper-selected stable installation lease:
# do not call host Rustup or reconstruct compiler output from manifest fields.
export CARGO_LOG='cargo::util::rustc=trace'
run_pass() {
  local name=$1 mode=$2
  shift 2
  local node_log=${SCCACHE_SERVER_UDS%/*}/node.log
  local start
  start=$(wc -c <"$node_log")
  mkdir "$FACT_CAPTURE/$name"
  date -u +%FT%T.%NZ > "$FACT_CAPTURE/$name/start"
  printf '%s\n' "$mode" > "$FACT_CAPTURE/mode"
  timeout 45 "$FACT_SUBJECT" --native-rust -- "$@" --locked --toolchain nightly-2026-12-24 \
    > "$FACT_CAPTURE/$name/package.out" 2> "$FACT_CAPTURE/$name/package.err" || {
    local rc=$?
    printf 'Pinned Cargo %s failed: rc=%s\n' "$name" "$rc" >&2
    tail -n 12 "$FACT_CAPTURE/$name/package.err" >&2
    return "$rc"
  }
  local q key
  for q in "$FACT_CAPTURE/current"/q.*; do
    if ! test -d "$q"; then [[ "$name" == *-tree ]] && break || exit 71; fi
    key=$(sha256sum "$q/argv" | cut -d' ' -f1)
    if [[ -d "$FACT_CAPTURE/$name/$key" ]]; then
      for f in argv out err status; do cmp "$q/$f" "$FACT_CAPTURE/$name/$key/$f"; done
    else
      cp -R "$q" "$FACT_CAPTURE/$name/$key"
    fi
    # Delete only the individual evidence directory consumed by this loop.
    rm -r -- "$q"
  done
  date -u +%FT%T.%NZ > "$FACT_CAPTURE/$name/end"
  tail -c "+$((start+1))" "$node_log" | grep -F 'pinned Cargo compiler fact ' >"$FACT_CAPTURE/$name/memo" || :
  sha256sum --check "$FACT_CAPTURE/initial"
  test "$(find target -mindepth 1 | wc -l)" = 1
}
# Acquire the official compiler + Cargo before measuring. All measured passes
# are offline with identical component selection and use the canonical broker.
printf '%s\n' '[toolchain]' 'channel = "nightly-2026-12-24"' 'components = ["cargo"]' > rust-toolchain.toml
printf 'ordinary\n' > "$FACT_CAPTURE/mode"
timeout 360 "$FACT_SUBJECT" +nightly-2026-12-24 rustc -vV > "$FACT_CAPTURE/admitted-vV"
grep -Fx 'commit-hash: 9431e4e320dee2ca9b1ddc393113a8d41d673ad5' "$FACT_CAPTURE/admitted-vV"
run_pass base-meta ordinary metadata --offline
run_pass base-tree ordinary tree --offline
# Keep one ordinary explicit preprocessing query blocked on its genuine stdin
# while both cold and warm managed inspection complete; close the FD on EXIT.
mkfifo hold
exec 8<>hold
# A named output is an ordinary compiler query, not native source-probe
# stdin collection. The real preprocessor holds the ordinary physical token.
"$FACT_SUBJECT" /usr/bin/gcc -E -x c - -o "$FACT_CAPTURE/held.i" <hold 8>&- >"$FACT_CAPTURE/hold.out" 2>"$FACT_CAPTURE/hold.err" &
holder=$!
cleanup() { exec 8>&-; wait "$holder" || :; }
trap cleanup EXIT
ready() {
  local observation
  kill -0 "$holder" || return 1
  printf '%s\n' "$holder" >&3
  IFS= read -r -t 5 observation <&4 && [[ "$observation" == yes ]]
}
for (( i=0; i<150; i++ )); do if ready; then break; fi; kill -0 "$holder"; sleep .1; done
ready
for which in cold warm; do
  run_pass "$which-meta" facts metadata --offline
  ready
  run_pass "$which-tree" facts tree --offline
  ready
  for mode in meta tree; do
    d1="$FACT_CAPTURE/base-$mode"
    d2="$FACT_CAPTURE/$which-$mode"
    cmp "$d1/package.out" "$d2/package.out"
    diff <(cd "$d1"; find . -mindepth 1 -maxdepth 1 -type d | sort) \
         <(cd "$d2"; find . -mindepth 1 -maxdepth 1 -type d | sort)
    for q in "$d1"/*/; do
      test -d "$q" || break
      target="$d2/$(basename "$q")"
      for f in argv out err status; do cmp "$q/$f" "$target/$f"; done
    done
  done
done
# Explicitly prove complete vV and real print signatures rather than comparing
# empty outputs. No filename/path expectations are fabricated.
version_out=$(grep -alF 'LLVM version:' "$FACT_CAPTURE"/cold-meta/*/out)
cmp "$FACT_CAPTURE/admitted-vV" "$version_out"
grep -aFl -- '--print=file-names' "$FACT_CAPTURE"/cold-meta/*/argv
grep -aFl 'target_arch="' "$FACT_CAPTURE"/cold-meta/*/out
for lane in base-meta cold-meta warm-meta base-tree cold-tree warm-tree; do
  printf '%s start=%s stop=%s\n' "$lane" "$(cat "$FACT_CAPTURE/$lane/start")" "$(cat "$FACT_CAPTURE/$lane/end")"
  for dir in "$FACT_CAPTURE/$lane"/*/; do
    test -d "$dir" || break
    printf 'probe %s argv=%s env=%s inode=%s ns=%s\n' "$lane" "$(basename "$dir")" "$(cat "$dir/env.sha")" "$(cat "$dir/release-inode")" "$(cat "$dir/namespace")"
  done
  cat "$FACT_CAPTURE/$lane/memo"
done
for q in "$FACT_CAPTURE"/cold-meta/*/; do
  printf 'cold query'
  while IFS= read -r -d '' item; do printf ' %q' "$item"; done < "$q/argv"
  printf '\nout, err and status SHA256:\n'
  (cd "$q" && sha256sum out err status)
done
grep -F 'pinned Cargo compiler fact version: executed' "$FACT_CAPTURE/cold-meta/memo"
grep -F 'pinned Cargo compiler fact print: executed' "$FACT_CAPTURE/cold-meta/memo"
grep -F 'pinned Cargo compiler fact version: hit' "$FACT_CAPTURE/warm-meta/memo"
grep -F 'pinned Cargo compiler fact print: hit' "$FACT_CAPTURE/warm-meta/memo"
if grep -F ': executed' "$FACT_CAPTURE/warm-meta/memo"; then echo 'warm metadata physically executed rustc' >&2; exit 72; fi
ready
exec 8>&-
wait "$holder"
test -s "$FACT_CAPTURE/held.i"
trap - EXIT
echo "Pinned Cargo Dec24: exact metadata, tree, vV, print streams and noninterference passed cold and warm with the sole ordinary executor held."
