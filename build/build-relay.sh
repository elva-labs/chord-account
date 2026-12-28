#!/usr/bin/env bash
set -euo pipefail
RELAY_COMMIT=$(git rev-parse HEAD)
export RELAY_COMMIT
cargo build --locked --release -p relay --bin relay --target x86_64-unknown-linux-musl
mkdir -p out/relay
cp target/x86_64-unknown-linux-musl/release/relay ops/host/relay.service out/relay/
cd out/relay
if [[ ${RELAY_STAGE:-} == dev ]]; then
    printf '\n[Service]\nLoadCredential=stats:/etc/chord/stats\nEnvironment=STATS_SECRET_FILE=%%d/stats\n' >> relay.service
fi
sha256sum relay relay.service >SHA256SUMS
ssh-keygen -q -t ed25519 -N '' -f ../signing-key
ssh-keygen -Y sign -f ../signing-key -n chord-relay SHA256SUMS
rm ../signing-key
tar -cf ../relay.tar relay relay.service SHA256SUMS SHA256SUMS.sig
