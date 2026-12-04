#!/usr/bin/env bash
set -euo pipefail
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
bin=${1:-/bin/true}
printf '{"Server":"https://manager.example.invalid","Control":"https://control.example.invalid"}\n' >"$d/profile.json"
bash "$here/build-deb.sh" 0.0.1 "$d/profile.json" meshuser "$bin" "$bin" "$bin" "$d/mesh.deb"
test "$(dpkg-deb -f "$d/mesh.deb" Architecture)" = amd64
dpkg-deb --raw-extract "$d/mesh.deb" "$d/files"
root=$d/files
test -x "$root/usr/lib/sindrelink/SindreLinkDesktop"
test -x "$root/usr/lib/sindrelink/mesh-service-check"
test "$(readlink "$root/usr/lib/sindrelink/mesh-client.json")" = /etc/sindrelink/mesh-client.json
grep -Fx 'SINDRELINK_MESH_OPERATOR=meshuser' "$root/etc/sindrelink/mesh.env"
grep -F -- '--socket=/run/sindrelink/mesh.sock' "$root/usr/lib/systemd/system/sindrelink-mesh.service"
test ! -e "$root/DEBIAN/postinst"
test -x "$root/DEBIAN/prerm"
test -x "$root/DEBIAN/postrm"
printf '{"Server":"http://manager.example.invalid","Control":"https://control.example.invalid"}\n' >"$d/bad"
if bash "$here/build-deb.sh" 0.0.1 "$d/bad" meshuser "$bin" "$bin" "$bin" "$d/bad.deb"; then
  echo 'HTTP profile unexpectedly accepted' >&2
  exit 1
fi
if bash "$here/build-deb.sh" 0.0.1 "$d/profile.json" root "$bin" "$bin" "$bin" "$d/bad.deb"; then
  echo 'Root operator unexpectedly accepted' >&2
  exit 1
fi
