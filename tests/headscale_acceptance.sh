#!/usr/bin/env bash
set -euo pipefail
bin=${HEADSCALE_BINARY:?set HEADSCALE_BINARY to the verified headscale executable}
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
d=$(mktemp -d "${TMPDIR:-/tmp}/sindrelink-hs.XXXXXX")
chmod 700 "$d"
umask 077
pid=
trap 'if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" || true; fi; rm -rf -- "$d"' EXIT
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -keyout "$d/key.pem" -out "$d/cert.pem" -subj /CN=localhost -addext subjectAltName=IP:127.0.0.1 >"$d/openssl.log" 2>&1
read -r port grpc stun < <(python - <<'PY'
import socket
s=[socket.socket(), socket.socket(), socket.socket(type=socket.SOCK_DGRAM)]
for a in s: a.bind(('127.0.0.1',0))
print(*(a.getsockname()[1] for a in s))
PY
)
cat >"$d/config.yaml" <<YAML
server_url: https://127.0.0.1:$port
listen_addr: 127.0.0.1:$port
metrics_listen_addr: ""
grpc_listen_addr: 127.0.0.1:$grpc
unix_socket: $d/headscale.sock
disable_check_updates: true
tls_cert_path: $d/cert.pem
tls_key_path: $d/key.pem
noise:
  private_key_path: $d/noise
prefixes:
  v4: 100.64.0.0/24
database:
  type: sqlite
  sqlite:
    path: $d/db.sqlite
derp:
  server:
    enabled: true
    region_id: 999
    region_name: SindreLink test relay
    region_code: sltest
    stun_listen_addr: 127.0.0.1:$stun
    private_key_path: $d/derp
    automatically_add_embedded_derp_region: true
  urls: []
  auto_update_enabled: false
dns:
  magic_dns: false
  override_local_dns: false
policy:
  mode: file
  path: $d/policy.hujson
YAML
cat >"$d/policy.hujson" <<'JSON'
{"tagOwners":{"tag:sindrelink":[]},"acls":[]}
JSON
if [[ -n ${SINDRELINK_TEST_TAILSCALE:-} && -n ${SINDRELINK_TEST_TAILSCALED:-} ]]; then
  cat >"$d/policy.hujson" <<'JSON'
{"tagOwners":{"tag:sindrelink":[]},"acls":[{"action":"accept","src":["tag:sindrelink"],"dst":["tag:sindrelink:*"]}]}
JSON
fi
"$bin" --config "$d/config.yaml" serve >"$d/headscale.log" 2>&1 & pid=$!
ready=
for ((i=0;i<50;i++)); do
  if curl -fsS --cacert "$d/cert.pem" "https://127.0.0.1:$port/health" >/dev/null 2>&1; then ready=1; break; fi
  kill -0 "$pid" 2>/dev/null || break
  sleep 0.1
done
if [[ -z $ready ]]; then tail -30 "$d/headscale.log"; exit 1; fi
"$bin" --config "$d/config.yaml" apikeys create --expiration 5m -o json | python -c 'import json,sys;k=json.load(sys.stdin);assert isinstance(k,str);print(k)' >"$d/api-key"
cd "$repo"
export SINDRELINK_TEST_HEADSCALE_ORIGIN="https://127.0.0.1:$port"
export SINDRELINK_TEST_HEADSCALE_CA="$d/cert.pem"
export SINDRELINK_TEST_HEADSCALE_KEY_FILE="$d/api-key"
if [[ -n ${SINDRELINK_TEST_INSTALLED_PACKAGE:-} ]]; then
  export SINDRELINK_TEST_HEADSCALE_TLS_KEY="$d/key.pem"
  bash packaging/linux/test-install.sh "$SINDRELINK_TEST_INSTALLED_PACKAGE"
else
  go test -race -count=1 -v ./internal/mesh ./cmd/server -run '^(TestHeadscaleReal|TestMeshRealHTTP|TestTwoRealMeshNodes)$'
fi
