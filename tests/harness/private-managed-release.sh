#!/bin/sh
# Invoked by the existing root fixture in a new, private mount namespace.
set -eu
resolve=
case "$3" in
  managed_rust::pinned_cargo_inspection_saturation_benchmark)
    resolve=$(readlink -e /etc/resolv.conf)
    # Ubuntu can put this symlink's target under /run. Preserve only the
    # already configured resolver file, not any host daemon or CAS socket.
    case "$resolve" in /run/*) exec 7< "$resolve" ;; esac
    ;;
esac
mount -t tmpfs -o mode=0755 tmpfs /run
case "$resolve" in
  /run/*)
    if [ ! -r /etc/resolv.conf ]; then
      printf '%s\n' 'Hosted fixture: private /run hid the original resolver before acquisition.' >&2
    fi
    mkdir -p "$(dirname "$resolve")"
    cat <&7 > "$resolve"
    exec 7<&-
    chmod 0644 "$resolve"
    ;;
esac
if [ -n "$resolve" ]; then
  test -r /etc/resolv.conf
  getent ahostsv4 static.rust-lang.org >/dev/null
  printf '%s\n' 'Hosted fixture: official Rust source resolves inside private /run.' >&2
fi
mkdir /run/sccache-shared
umask 0027
mkdir /run/sccache-shared/toolchains
touch /run/sccache-shared/managed-rust-test
umask 022
mkdir -m 0755 /run/sccache-managed-ci-bin
install -o root -g root -m 0755 "$1" /run/sccache-managed-ci-bin/sccache
export NEXTEST_BIN_EXE_sccache=/run/sccache-managed-ci-bin/sccache
exec "$2" --exact "$3" --ignored --nocapture
