#!/usr/bin/env bash
# Install the Monero CLI (monerod, monero-wallet-rpc, monero-wallet-cli) into
# PREFIX (default ~/.local/monero), checking the release against the SHA-256
# that binaryFate signed. Used by CI for the regtest tests; the same pins are
# in ContainerFile.monero-dev.
#
# Usage: tools/install-monero.sh [PREFIX]    then add PREFIX to PATH.
set -euo pipefail

MONERO_VERSION=v0.18.5.5
MONERO_SHA256=143522112e46ff2a878e96986302da732fa51a34411e4a3a75e75c3775f82978
# binaryFate's release-signing key (monero-project/monero utils/gpg_keys/binaryfate.asc).
MONERO_SIGNER=81AC591FE9C4B65C5806AFC3F0AF4D462A0BDF92

prefix="${1:-$HOME/.local/monero}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"

export GNUPGHOME="$tmp/gnupg"
mkdir -m 700 "$GNUPGHOME"
curl -fsSLo binaryfate.asc \
  https://raw.githubusercontent.com/monero-project/monero/master/utils/gpg_keys/binaryfate.asc
gpg --batch --quiet --import binaryfate.asc
gpg --batch --with-colons --fingerprint | grep -q "^fpr:::::::::${MONERO_SIGNER}:$"
curl -fsSLo hashes.txt https://www.getmonero.org/downloads/hashes.txt
gpg --batch --status-fd 1 --verify hashes.txt 2>/dev/null | grep -q "VALIDSIG ${MONERO_SIGNER} "

tarball="monero-linux-x64-${MONERO_VERSION}.tar.bz2"
curl -fsSLo "$tarball" "https://downloads.getmonero.org/cli/${tarball}"
echo "${MONERO_SHA256}  ${tarball}" | sha256sum -c --quiet -
if ! grep -q "^${MONERO_SHA256}  ${tarball}$" hashes.txt; then
  echo "note: ${MONERO_VERSION} is no longer the release in hashes.txt; the pinned SHA-256 was still checked" >&2
fi

mkdir -p "$prefix"
tar -xjf "$tarball" -C "$prefix" --strip-components=1
"$prefix/monerod" --version
