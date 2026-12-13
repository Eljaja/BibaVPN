#!/usr/bin/env bash
# Start the server from prebuilt images; add --mesh to include Yggdrasil.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

ENV_FILE="${ROOT}/.biba-start.env"

mesh="${BIBA_YB_MESH:-0}"
for arg in "$@"; do
  case "$arg" in
    --mesh) mesh=1 ;;
    --no-mesh) mesh=0 ;;
    -h|--help)
      echo 'Usage: [BIBA_INVITE_PUBLIC=host:port] bash start.sh [--mesh|--no-mesh]'
      echo 'Defaults to the only public interface address on port 8443 (requires iproute2 and Python 3).'
      exit 0 ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done
[[ "$mesh" == 0 || "$mesh" == 1 ]] || { echo 'BIBA_YB_MESH must be 0 or 1' >&2; exit 2; }

if [[ "$mesh" == 1 ]]; then
  BIBA_SERVER_IMAGE="${BIBA_SERVER_IMAGE:-eljaja/bibavpn-server:mesh}"
else
  BIBA_SERVER_IMAGE="${BIBA_SERVER_IMAGE:-eljaja/bibavpn-server:latest}"
fi
BIBA_MESH_IMAGE="${BIBA_MESH_IMAGE:-eljaja/bibavpn-yb-mesh:latest}"
export BIBA_SERVER_IMAGE BIBA_MESH_IMAGE
compose=(docker compose -f docker-compose.yml -f docker-compose.prebuilt.yml)

detect_invite_public() {
  local interfaces
  interfaces="$(ip -j address show up scope global)" || return 1
  python3 -c '
import ipaddress
import json
import sys

# Linux scope global includes private LAN, Docker and CGNAT addresses.
addresses = set()
for interface in json.load(sys.stdin):
    if "LOOPBACK" in interface["flags"] or interface.get("operstate") == "DOWN":
        continue
    for info in interface.get("addr_info", []):
        if info["scope"] != "global" or any(info.get(flag) for flag in
                ("temporary", "deprecated", "tentative", "dadfailed")):
            continue
        addr = ipaddress.ip_address(info["local"])
        if not addr.is_global or addr.is_multicast or addr.is_reserved:
            continue
        # Restrict IPv6 to global unicast. Older Python versions also treat
        # 6to4 and the newer documentation prefix as globally reachable.
        if addr.version == 6 and (addr not in ipaddress.ip_network("2000::/3") or
                addr.sixtofour or addr in ipaddress.ip_network("3fff::/20")):
            continue
        addresses.add(addr)
if len(addresses) != 1:
    sys.exit(1)
addr = addresses.pop()
print("[{}]:8443".format(addr) if addr.version == 6 else "{}:8443".format(addr))
' <<< "$interfaces"
}

if [[ -z "${BIBA_INVITE_PUBLIC:-}" ]]; then
  if ! BIBA_INVITE_PUBLIC="$(detect_invite_public)"; then
    echo 'Could not determine a single public address using iproute2 and Python 3.' >&2
    echo 'Set BIBA_INVITE_PUBLIC to a reachable host:port or [IPv6]:port, especially behind NAT.' >&2
    echo "Example: BIBA_INVITE_PUBLIC=vpn.example.com:8443 bash start.sh $*" >&2
    exit 2
  fi
fi
BIBA_INVITE_SNI="${BIBA_INVITE_SNI:-biba-server}"
BIBA_MAX_WS_BINARY="${BIBA_MAX_WS_BINARY:-262144}"

BIBA_TOKEN="$(openssl rand -hex 16)"
BIBA_PSK="$(openssl rand -hex 16)"
if [[ -z "${BIBA_INVITE_PASSPHRASE:-}" ]]; then
  BIBA_INVITE_PASSPHRASE="$(openssl rand -hex 24)"
fi

export BIBA_TOKEN BIBA_PSK BIBA_MAX_WS_BINARY BIBA_INVITE_PASSPHRASE BIBA_INVITE_PUBLIC BIBA_INVITE_SNI

echo "Downloading server image: $BIBA_SERVER_IMAGE" >&2
"${compose[@]}" pull biba-server >&2
BIBA_YB_MESH_ENDPOINT=""
if [[ "$mesh" == 1 ]]; then
  echo "Downloading mesh image: $BIBA_MESH_IMAGE" >&2
  "${compose[@]}" --profile yb-mesh pull yb-mesh-init >&2
  mesh_address="$("${compose[@]}" --profile yb-mesh run --pull never --rm -T --quiet yb-mesh-init init)"
  [[ "$mesh_address" =~ ^2[0-3][0-9a-fA-F:]+$ ]] || { echo 'Invalid mesh address from image' >&2; exit 1; }
  BIBA_YB_MESH_ENDPOINT="[${mesh_address}]:8443"
fi
export BIBA_YB_MESH_ENDPOINT

umask 077
{
  printf 'BIBA_TOKEN=%s\n' "$BIBA_TOKEN"
  printf 'BIBA_PSK=%s\n' "$BIBA_PSK"
  printf 'BIBA_MAX_WS_BINARY=%s\n' "$BIBA_MAX_WS_BINARY"
  printf 'BIBA_INVITE_PASSPHRASE=%s\n' "$BIBA_INVITE_PASSPHRASE"
  printf 'BIBA_INVITE_PUBLIC=%s\n' "$BIBA_INVITE_PUBLIC"
  printf 'BIBA_INVITE_SNI=%s\n' "$BIBA_INVITE_SNI"
  printf 'BIBA_YB_MESH_ENDPOINT=%s\n' "${BIBA_YB_MESH_ENDPOINT:-}"
  printf 'BIBA_SERVER_IMAGE=%s\n' "$BIBA_SERVER_IMAGE"
  printf 'BIBA_MESH_IMAGE=%s\n' "$BIBA_MESH_IMAGE"
} >"$ENV_FILE"

echo "Values saved to $ENV_FILE (do not commit)" >&2
echo "Connect: ${BIBA_INVITE_PUBLIC} (SNI: ${BIBA_INVITE_SNI})" >&2
echo "Starting biba-server (docker compose up -d)..." >&2
if [[ "$mesh" == 0 ]]; then
  "${compose[@]}" --env-file "$ENV_FILE" --profile yb-mesh stop yb-mesh
fi
"${compose[@]}" --env-file "$ENV_FILE" up -d --no-build --pull never biba-server
if [[ "$mesh" == 1 ]]; then
  "${compose[@]}" --env-file "$ENV_FILE" --profile yb-mesh up -d --no-build --pull never yb-mesh
fi

INVITE_URI=""
i=0
while [[ $i -lt 90 ]]; do
  log="$("${compose[@]}" --env-file "$ENV_FILE" logs --no-color --tail=200 biba-server 2>&1 || true)"
  if [[ "$log" =~ (biba://[^[:space:]]+) ]]; then
    INVITE_URI="${BASH_REMATCH[1]}"
    break
  fi
  sleep 1
  i=$((i + 1))
done

if [[ -z "$INVITE_URI" ]]; then
  echo "start.sh: invite URI not found in server logs" >&2
  exit 1
fi

echo ""
echo "Invite URI — encrypted one-line config for the client (paste this as the biba:// key / invite field):"
echo "$INVITE_URI"
echo ""
echo "Passphrase — secret key that decrypts the URI; share it only out-of-band, never bundled with the URI in chat or tickets:"
echo "$BIBA_INVITE_PASSPHRASE"
echo ""
