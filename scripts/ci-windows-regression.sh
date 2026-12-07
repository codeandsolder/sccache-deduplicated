#!/usr/bin/env bash
set -euo pipefail
toolchain="${1:?expected pinned Rust toolchain}"
cargo "+$toolchain" test --locked --no-default-features --lib -- compiler::rust_response::tests compiler::msvc::test::windows_final_path --test-threads 1
