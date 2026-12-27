#!/usr/bin/env bash
# Publishes the issuer with Native AOT inside Amazon Linux 2023, the image Lambda's provided.al2023 runtime is
# built from, so the binary links only against the glibc Lambda has. The container builds from its own copy of
# the source and copies only the binary back, so nothing the host later writes to (obj/, bin/) is owned by the
# container's user. Runs on an arm64 host from the repository root with podman, or docker where podman is not
# installed; the output lands in out/issuer.
#
# The image is pinned by the digest of its multi-architecture index, and the SDK install script by a commit of
# dotnet/install-scripts and the SHA-256 of the file at that commit. To move either, look up the current digest
# of the 2023 tag and the current commit, and replace the values together with the hash of the new script.
set -euo pipefail

image=public.ecr.aws/amazonlinux/amazonlinux@sha256:9e9af0f7601231ecd771b27e649d6a6e857f3b527d269950c648cc5eaf4cfa1f
install_script_commit=ee83f9c42135205be4e0503bd472b6f99c9b7d51
install_script_sha256=082f7685e156738a1b2e2ed8381a621870d4ce8e8c59278034556f05c186eb2e

engine=$(command -v podman || command -v docker)

mkdir -p out/issuer

"$engine" run --rm \
  --volume "$PWD:/src" \
  --env DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1 \
  --env DOTNET_CLI_TELEMETRY_OPTOUT=1 \
  --env DOTNET_NOLOGO=1 \
  --env INSTALL_SCRIPT_COMMIT="$install_script_commit" \
  --env INSTALL_SCRIPT_SHA256="$install_script_sha256" \
  "$image" \
  bash -euo pipefail -c '
    dnf install -y -q clang zlib-devel tar gzip findutils libicu >/dev/null
    curl -sSfL --retry 5 --retry-all-errors "https://raw.githubusercontent.com/dotnet/install-scripts/$INSTALL_SCRIPT_COMMIT/src/dotnet-install.sh" -o /tmp/dotnet-install.sh
    echo "$INSTALL_SCRIPT_SHA256  /tmp/dotnet-install.sh" | sha256sum --check --quiet
    bash /tmp/dotnet-install.sh --jsonfile /src/global.json --install-dir /usr/share/dotnet >/dev/null
    export PATH=/usr/share/dotnet:$PATH DOTNET_ROOT=/usr/share/dotnet
    mkdir /work
    tar -C /src --exclude=./out --exclude=./.git --exclude=./target --exclude=./infra/node_modules -cf - . | tar -C /work -xf -
    cd /work
    dotnet publish issuer/Chord.Account.Issuer.csproj --runtime linux-arm64 --configuration Release --output out/issuer
    rm -f out/issuer/*.dbg out/issuer/*.xml
    cp -a out/issuer/. /src/out/issuer/
  '
