#!/usr/bin/env bash
# Builds the proof of sending through FCM as build-api.sh builds the sync API. The output lands in out/push-proof.
set -euo pipefail

target=aarch64-unknown-linux-musl
cargo build --release --locked --package chord-account-api --bin push-proof --target "$target"
mkdir -p out/push-proof
cp "target/$target/release/push-proof" out/push-proof/bootstrap
