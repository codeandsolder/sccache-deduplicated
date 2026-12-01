#!/usr/bin/env bash
# Prepare only disposable CI runners for the native namespace tests.
set -euo pipefail
sudo apt-get update -qq
sudo apt-get install -y --no-install-recommends gcc g++ clang lld strace bubblewrap ripgrep fuse3 b3sum xz-utils binutils-mingw-w64-x86-64
# Canonical Rust integration tests execute the bundled compiler through
# bwrap, just like the managed Linux hosts.
command -v bwrap
[[ "$(bwrap --help)" == *--overlay-src* ]]
# This disposable test VM must permit nested mount namespaces: the
# networkless caller creates its own overlay for Rust's local link.
# Ubuntu 26.04's bwrap-userns-restrict profile denies nested namespace
# creation independently of the global unprivileged-userns sysctl.
# Do not change this policy on managed production hosts.
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
profile=/etc/apparmor.d/bwrap-userns-restrict
if [ -f "$profile" ]; then
  sudo apparmor_parser -R "$profile"
fi
mounts=(--tmpfs / --proc /proc --dev /dev --perms 1777 --dir /tmp)
for system in /usr /etc /bin /lib /lib64; do
  if [ -e "$system" ]; then mounts+=(--ro-bind "$system" "$system"); fi
done
bwrap --unshare-net "${mounts[@]}" -- /usr/bin/bwrap "${mounts[@]}" -- /usr/bin/true

# Every Nextest process uses the exact same fixture image. Do not repeatedly
# invoke docker build (and apt) from individual tests.
dockerfile=tests/harness/Dockerfile.sccache-dist
digest="$(b3sum "$dockerfile" | cut -d ' ' -f1)"
docker build --pull=false -q -t "sccache_dist_test_image:$digest" - < "$dockerfile"
