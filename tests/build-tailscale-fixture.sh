#!/usr/bin/env bash
set -euo pipefail
# Lab-only binaries. Keep the Linux source tag aligned with the Windows MSI
# fixture; the product's own Go toolchain is unchanged.
version=v1.104.7
destination=${1:?usage: build-tailscale-fixture.sh ABSOLUTE_DESTINATION}
[[ "$destination" = /* ]] || { echo 'An absolute destination is required.' >&2; exit 2; }
GOTOOLCHAIN=go1.27.4 GOBIN="$destination" go install \
  "tailscale.com/cmd/tailscale@$version" "tailscale.com/cmd/tailscaled@$version"
for name in tailscale tailscaled; do
  GOTOOLCHAIN=go1.27.4 go version -m "$destination/$name" |
    awk -v version="$version" '$1 == "mod" && $2 == "tailscale.com" && $3 == version { ok=1 } END { exit !ok }'
done
