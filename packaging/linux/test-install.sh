#!/usr/bin/env bash
# Run only inside a disposable AMD64 Ubuntu VM with systemd and /dev/net/tun.
set -euo pipefail
[[ ${SINDRELINK_DISPOSABLE_VM:-} == yes && $# == 1 ]]
pkg=$(realpath -- "$1")
unit=sindrelink-mesh.service
socket=/run/sindrelink/mesh.sock
require_inactive(){
  if systemctl is-active --quiet "$unit"; then
    echo 'Mesh service unexpectedly active.' >&2
    exit 1
  fi
}
require_disabled(){
  if systemctl is-enabled --quiet "$unit"; then
    echo 'Mesh service unexpectedly enabled.' >&2
    exit 1
  fi
}

[[ -d /run/systemd/system && -c /dev/net/tun ]]
if pgrep -x tailscaled >/dev/null || [[ -e "$socket" ]] ||
  dpkg-query -W sindrelink-mesh >/dev/null 2>&1; then
  echo 'Test requires a clean disposable VM.' >&2
  exit 1
fi
d=$(mktemp -d)
dummy=
installed=
dropin=/run/systemd/system/sindrelink-mesh.service.d/99-sindrelink-ci-ca.conf
ci_ca=
cleanup(){
  if [[ -n $dummy ]]; then kill "$dummy" 2>/dev/null || true; wait "$dummy" || true; fi
  if [[ -n $installed ]]; then
    sudo journalctl --unit="$unit" --no-pager -n 40 || true
    sudo dpkg --remove sindrelink-mesh || true
  fi
  if [[ -n $ci_ca ]]; then
    sudo rm -f -- "$dropin"
    sudo systemctl daemon-reload
  fi
  rm -rf -- "$d"
}
trap cleanup EXIT
sudo apt-get install -y "$pkg"
installed=yes
sudo systemctl daemon-reload
require_inactive
require_disabled
[[ ! -e $socket ]]
test -x /usr/lib/sindrelink/SindreLinkDesktop

# Verify protection without touching any real Tailscale service.
cp -- /bin/sleep "$d/tailscaled"
"$d/tailscaled" 60 & dummy=$!
for ((i=0;i<20;i++)); do
  if ps -p "$dummy" -o comm= | grep -Fxq tailscaled; then break; fi
  sleep 0.1
done
ps -p "$dummy" -o comm= | grep -Fxq tailscaled
sudo systemctl start "$unit"
require_inactive
kill -0 "$dummy"
kill "$dummy"
wait "$dummy" || true
dummy=

if [[ -n ${SINDRELINK_TEST_HEADSCALE_ORIGIN:-} ]]; then
  test -f "$SINDRELINK_TEST_HEADSCALE_CA"
  test ! -e "$dropin"
  chmod 0755 "$d"
  ci_ca=$d/lab-ca.pem
  install -m 0644 "$SINDRELINK_TEST_HEADSCALE_CA" "$ci_ca"
  sudo install -d -m 0755 "$(dirname "$dropin")"
  printf '[Service]\nEnvironment=SSL_CERT_FILE=%s\n' "$ci_ca" | sudo tee "$dropin" >/dev/null
  sudo systemctl daemon-reload
fi

sudo systemctl enable --now "$unit"
systemctl is-enabled --quiet "$unit"
systemctl is-active --quiet "$unit"
[[ -S $socket ]]
ip link show slmesh0 >/dev/null

# Query from the ordinary desktop account, without sudo. Status may exit
# nonzero while signed out, but must return valid JSON from this exact daemon.
probe(){
  /usr/lib/sindrelink/tailscale --socket="$socket" status --json >"$d/status" || true
  python3 - "$d/status" <<'PY'
import json,sys
with open(sys.argv[1]) as f:
    status=json.load(f)
assert status["BackendState"] == "NeedsLogin", status["BackendState"]
assert not status.get("TailscaleIPs"), "test node unexpectedly joined a network"
PY
}
probe
joined_ip=
if [[ -n $ci_ca ]]; then
  SSL_CERT_FILE="$ci_ca" SINDRELINK_TEST_INSTALLED_JOIN=yes go test -count=1 -v ./cmd/server -run '^TestInstalledLinuxMeshJoin$'
  joined_ip=$(/usr/lib/sindrelink/tailscale --socket="$socket" ip -4)
  [[ $joined_ip == 100.64.0.* ]]
fi
main=$(systemctl show "$unit" --property=MainPID --value)
sudo systemctl restart "$unit"
systemctl is-active --quiet "$unit"
[[ $(systemctl show "$unit" --property=MainPID --value) != "$main" ]]
if [[ -z $joined_ip ]]; then
  probe
else
  rejoined_ip=
  for ((i=0;i<35;i++)); do
    rejoined_ip=$(/usr/lib/sindrelink/tailscale --socket="$socket" ip -4 2>/dev/null || true)
    if [[ $rejoined_ip == "$joined_ip" ]]; then break; fi
    sleep 1
  done
  [[ $rejoined_ip == "$joined_ip" ]]
  echo 'Installed service resumed with the same virtual IP, without another code.'
fi

# Verify package removal stops and disables the dedicated unit.
sudo dpkg --remove sindrelink-mesh
installed=
require_inactive
require_disabled
[[ ! -e $socket ]]
test ! -e /usr/lib/sindrelink/tailscaled
