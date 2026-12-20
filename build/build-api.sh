#!/usr/bin/env bash
# Builds the sync API as a static aarch64 binary named bootstrap, which Lambda's provided.al2023 runtime runs.
# Static linking against musl keeps the binary independent of the glibc the build host has. Runs from the
# repository root with the aarch64-unknown-linux-musl target installed; the output lands in out/api.
set -euo pipefail

target=aarch64-unknown-linux-musl
cargo build --release --locked --package chord-account-api --bin bootstrap --target "$target"
mkdir -p out/api
cp "target/$target/release/bootstrap" out/api/bootstrap
