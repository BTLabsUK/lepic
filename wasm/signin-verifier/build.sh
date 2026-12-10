#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Builds the verifier for the browser into www/pkg/. Needs clang, an llvm-ar, the
# wasm32-unknown-unknown target and wasm-bindgen-cli at the version Cargo.toml pins.
set -euo pipefail
cd "$(dirname "$0")"
ar="${AR_wasm32_unknown_unknown:-$(command -v llvm-ar || ls /usr/bin/llvm-ar-* 2>/dev/null | sort -V | tail -n1)}"
CC_wasm32_unknown_unknown="${CC_wasm32_unknown_unknown:-clang}" AR_wasm32_unknown_unknown="$ar" \
  cargo build --locked --release --target wasm32-unknown-unknown
wasm-bindgen --target web --no-typescript --out-dir www/pkg \
  target/wasm32-unknown-unknown/release/lepic_signin_verifier.wasm
ls -l www/pkg
