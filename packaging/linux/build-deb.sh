#!/usr/bin/env bash
# Assembles a package; never installs, enables services, or downloads binaries.
set -euo pipefail
[[ $# = 7 ]] || { echo "Usage: bash $0 VERSION CONFIG OPERATOR DESKTOP TAILSCALE TAILSCALED OUTPUT.deb" >&2; exit 2; }
version=$1 config=$2 operator=$3 desktop=$4 tailscale=$5 tailscaled=$6 output=$7
[[ $version =~ ^[0-9][0-9A-Za-z.+~:-]*$ && $operator =~ ^[a-zA-Z_][a-zA-Z0-9_.-]*$ && $operator != root ]] ||
  { echo 'Invalid version or desktop operator.' >&2; exit 2; }
[[ $output == *.deb && ! -e $output && ! -L $output ]] || { echo 'Output must be a new .deb file.' >&2; exit 2; }
for f in "$desktop" "$tailscale" "$tailscaled"; do
  header=$(LC_ALL=C readelf -h -- "$f")
  [[ $header == *"Advanced Micro Devices X86-64"* && $header == *"ELF64"* ]] ||
    { echo 'All three inputs must be Linux AMD64 binaries.' >&2; exit 2; }
done
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
root=$stage/root
install -d -m 0755 "$root"/{DEBIAN,etc/sindrelink,usr/lib/sindrelink,usr/lib/systemd/system,usr/share/applications}
python3 - "$config" "$root/etc/sindrelink/mesh-client.json" <<'PY'
import json, sys
from urllib.parse import urlsplit

with open(sys.argv[1], encoding="utf-8") as f:
    config = json.load(f)
if not isinstance(config, dict) or set(config) != {"Server", "Control"}:
    sys.exit("Only Server and Control are allowed in the client profile.")
for address in config.values():
    if not isinstance(address, str) or any(c.isspace() for c in address):
        sys.exit("Both client addresses must be HTTPS origins.")
    u = urlsplit(address)
    if (u.scheme != "https" or not u.hostname or u.username is not None
        or u.password is not None or u.path not in ("", "/")
        or "?" in address or "#" in address):
        sys.exit("Both client addresses must be HTTPS origins.")
    try:
        if u.port is not None and u.port == 0:
            sys.exit("Invalid port.")
    except ValueError:
        sys.exit("Invalid port.")
with open(sys.argv[2], "w", encoding="utf-8") as f:
    json.dump(config, f, indent=2)
    f.write("\n")
PY
chmod 0644 "$root/etc/sindrelink/mesh-client.json"
printf 'SINDRELINK_MESH_OPERATOR=%s\n' "$operator" >"$root/etc/sindrelink/mesh.env"
chmod 0644 "$root/etc/sindrelink/mesh.env"
printf '/etc/sindrelink/mesh-client.json\n/etc/sindrelink/mesh.env\n' >"$root/DEBIAN/conffiles"
install -m 0755 "$desktop" "$root/usr/lib/sindrelink/SindreLinkDesktop"
install -m 0755 "$tailscale" "$root/usr/lib/sindrelink/tailscale"
install -m 0755 "$tailscaled" "$root/usr/lib/sindrelink/tailscaled"
install -m 0755 "$here/mesh-service-check" "$root/usr/lib/sindrelink/mesh-service-check"
install -m 0755 "$here/prerm" "$here/postrm" "$root/DEBIAN/"
install -m 0644 "$here/sindrelink-mesh.service" "$root/usr/lib/systemd/system/"
install -m 0644 "$here/sindrelink.desktop" "$root/usr/share/applications/"
ln -s /etc/sindrelink/mesh-client.json "$root/usr/lib/sindrelink/mesh-client.json"
cat >"$root/DEBIAN/control" <<META
Package: sindrelink-mesh
Version: $version
Section: net
Priority: optional
Architecture: amd64
Maintainer: SindreLink project
Depends: systemd, procps, iproute2, iptables
Description: SindreLink desktop with an isolated private networking service
META
dpkg-deb --root-owner-group --build "$root" "$stage/result.deb"
cp -n -- "$stage/result.deb" "$output"
