#!/usr/bin/env bash
# Publishes the issuer with Native AOT inside Amazon Linux 2023, the image Lambda's provided.al2023 runtime is
# built from, so the binary links only against the glibc Lambda has. The container builds from its own copy of
# the source and copies only the binary back, so nothing the host later writes to (obj/, bin/) is owned by the
# container's user. Runs on an arm64 host from the repository root; the output lands in out/issuer.
set -euo pipefail

mkdir -p out/issuer

docker run --rm \
  --volume "$PWD:/src" \
  --env DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1 \
  --env DOTNET_CLI_TELEMETRY_OPTOUT=1 \
  --env DOTNET_NOLOGO=1 \
  public.ecr.aws/amazonlinux/amazonlinux:2023 \
  bash -euo pipefail -c '
    dnf install -y -q clang zlib-devel tar gzip findutils libicu >/dev/null
    curl -sSL https://dot.net/v1/dotnet-install.sh -o /tmp/dotnet-install.sh
    bash /tmp/dotnet-install.sh --jsonfile /src/global.json --install-dir /usr/share/dotnet >/dev/null
    export PATH=/usr/share/dotnet:$PATH DOTNET_ROOT=/usr/share/dotnet
    mkdir /work
    tar -C /src --exclude=./out --exclude=./.git --exclude=./target --exclude=./infra/node_modules -cf - . | tar -C /work -xf -
    cd /work
    dotnet publish issuer/Chord.Account.Issuer.csproj --runtime linux-arm64 --configuration Release --output out/issuer
    rm -f out/issuer/*.dbg out/issuer/*.xml
    cp -a out/issuer/. /src/out/issuer/
  '
