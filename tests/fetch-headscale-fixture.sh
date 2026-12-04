#!/usr/bin/env bash
set -euo pipefail
# CI-only fixture. Keep the upstream release and published SHA-256 together.
version=0.29.8
sha256=4f55dc066924bdc234a4b300c7330df4fbd89d42ba180176b6335d4a3c19759b
target=${1:?usage: fetch-headscale-fixture.sh DESTINATION}
tmp=$(mktemp "${target}.download.XXXXXX")
trap 'rm -f -- "$tmp"' EXIT
curl -fsSL --retry 2 --max-time 90 \
  "https://github.com/juanfont/headscale/releases/download/v${version}/headscale_${version}_linux_amd64" -o "$tmp"
printf '%s  %s\n' "$sha256" "$tmp" | sha256sum --check
chmod 0755 "$tmp"
mv -fT -- "$tmp" "$target"
