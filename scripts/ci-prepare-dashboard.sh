#!/usr/bin/env bash
# The browser regression needs real WASM assets, not a second native build.
set -euo pipefail
target_dir="$(cargo metadata --locked --no-deps --format-version 1 | jq -r .target_directory)"
scripts/install-scheduler-dashboard-tools.sh "$target_dir/dashboard-tools"
env -u RUSTFLAGS -u CARGO_ENCODED_RUSTFLAGS scripts/build-scheduler-dashboard.sh ci "$target_dir/dashboard-tools/wasm-bindgen" "$target_dir/dashboard-tools/stylance"
