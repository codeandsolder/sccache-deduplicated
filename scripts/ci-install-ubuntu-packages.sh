#!/usr/bin/env bash
# Disposable Ubuntu CI runners may have unrelated third-party APT feeds.
# Only consult the distribution archives and explicitly requested fixtures.
set -euo pipefail
sources=$(mktemp -d)
trap 'rm -rf -- "$sources"' EXIT
chmod 0755 "$sources"
ln -s /etc/apt/sources.list.d/ubuntu.sources "$sources/ubuntu.sources"
if [[ ${1:-} == --llvm-fixture ]]; then
  ln -s /etc/apt/sources.list.d/sccache-llvm-fixture.list "$sources/sccache-llvm-fixture.list"
  shift
fi
apt=(sudo apt-get -o Dir::Etc::sourcelist=/dev/null -o "Dir::Etc::sourceparts=$sources")
"${apt[@]}" update -qq -o APT::Update::Error-Mode=any
"${apt[@]}" install -y --no-install-recommends "$@"
