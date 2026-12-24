#!/bin/bash
# Local OpenVPN C server + raw HTTP target + two OpenVPN C clients.
#
# This is a small self-contained demo fixture for protocol / dual-session
# experiments. It does not contact any real gateway and does not require veth:
# UDP traffic between namespaces goes through a filesystem Unix datagram relay.
#
# Topology:
#   server netns: OpenVPN C server (127.0.0.1:PORT+1) + HTTP target (10.8.0.1:8080)
#   client1 netns: OpenVPN C client 1 -> relay -> server -> tun IP 10.8.0.2
#   client2 netns: OpenVPN C client 2 -> relay -> server -> tun IP 10.8.0.3
#
# Requirements: openvpn, openssl, python3, sudo -n, iproute2.
#
# Usage:
#   ./run.sh [trial-name]
#
# Env:
#   LOCAL_BASE      state directory (default /tmp/openvpn-local-env)
#   LOCAL_PORT      client listen port inside namespaces (default 11941)
#   PROBE_COUNT     probes per client (default 3)
#   PROBE_INTERVAL  seconds between probes (default 1)
#   PROBE_TIMEOUT   per-probe curl timeout seconds (default 4)
#   TARGET_FORBID   comma-separated lowercase request substrings that make the
#                   target return 400 (simulates a strict server restriction)
#   KEEP_LOGS=1     keep state directory and generated configs/logs
#   SUDO            sudo command (default "sudo -n")
set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TRIAL="${1:-local}"
LOCAL_BASE="${LOCAL_BASE:-/tmp/openvpn-local-env}"
SUDO="${SUDO:-sudo -n}"
PORT="${LOCAL_PORT:-11941}"
PROBE_COUNT="${PROBE_COUNT:-3}"
PROBE_INTERVAL="${PROBE_INTERVAL:-1}"
PROBE_TIMEOUT="${PROBE_TIMEOUT:-4}"

if ! $SUDO true 2>/dev/null; then
  echo "need passwordless sudo for network namespaces (sudo -n)" >&2
  exit 1
fi
if ! command -v openvpn >/dev/null; then
  echo "openvpn binary not found" >&2
  exit 1
fi
if ! command -v openssl >/dev/null; then
  echo "openssl binary not found" >&2
  exit 1
fi

S=$$
NS_SRV="ovsr$S"
NS_CLI1="ovc1$S"
NS_CLI2="ovc2$S"
BASE="$LOCAL_BASE/$TRIAL-$S"
mkdir -p "$BASE"

cleanup() {
  set +e
  [ -n "${TARGET_PID:-}" ] && $SUDO kill "$TARGET_PID" 2>/dev/null
  [ -n "${RELAY_SRV_PID:-}" ] && $SUDO kill "$RELAY_SRV_PID" 2>/dev/null
  [ -n "${RELAY_C1_PID:-}" ] && $SUDO kill "$RELAY_C1_PID" 2>/dev/null
  [ -n "${RELAY_C2_PID:-}" ] && $SUDO kill "$RELAY_C2_PID" 2>/dev/null
  for pf in "$BASE/server.pid" "$BASE/c1.pid" "$BASE/c2.pid"; do
    [ -f "$pf" ] && $SUDO kill "$(cat "$pf")" 2>/dev/null
  done
  for ns in "$NS_CLI1" "$NS_CLI2" "$NS_SRV"; do
    $SUDO ip netns del "$ns" 2>/dev/null
  done
  if [ "${KEEP_LOGS:-0}" != "1" ]; then
    rm -rf "$BASE" 2>/dev/null
  fi
}
trap cleanup EXIT INT TERM

# --- certificates (cached under LOCAL_BASE/certs) ----------------------------
CERT_DIR="$LOCAL_BASE/certs"
mkdir -p "$CERT_DIR"
if [ ! -f "$CERT_DIR/server.crt" ] || [ ! -f "$CERT_DIR/ca.crt" ] || [ ! -f "$CERT_DIR/ta.key" ]; then
  rm -rf "$CERT_DIR"; mkdir -p "$CERT_DIR"
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$CERT_DIR/ca.key" -out "$CERT_DIR/ca.crt" \
    -days 3650 -subj "/CN=Local OpenVPN Test CA" >/dev/null 2>&1
  cat > "$CERT_DIR/server.ext" <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
EOF
  openssl req -newkey rsa:2048 -nodes \
    -keyout "$CERT_DIR/server.key" -out "$CERT_DIR/server.csr" \
    -subj "/CN=local-openvpn-server" >/dev/null 2>&1
  openssl x509 -req -in "$CERT_DIR/server.csr" \
    -CA "$CERT_DIR/ca.crt" -CAkey "$CERT_DIR/ca.key" -CAcreateserial \
    -out "$CERT_DIR/server.crt" -days 3650 -sha256 \
    -extfile "$CERT_DIR/server.ext" >/dev/null 2>&1
  openvpn --genkey tls-auth "$CERT_DIR/ta.key" >/dev/null 2>&1
fi

cat > "$BASE/auth-verify.sh" <<'EOF'
#!/bin/sh
exit 0
EOF
chmod +x "$BASE/auth-verify.sh"
printf 'localpass\n' > "$BASE/pass.txt"
printf 'demo-user\nlocalpass\n' > "$BASE/auth.txt"
chmod 600 "$BASE/pass.txt" "$BASE/auth.txt"

cat > "$BASE/client-common.ovpn" <<EOF
client
proto udp
resolv-retry infinite
nobind
persist-key
persist-tun
cipher AES-256-GCM
data-ciphers AES-256-GCM:AES-128-GCM
auth SHA1
key-direction 1
<ca>
$(cat "$CERT_DIR/ca.crt")
</ca>
<tls-auth>
$(cat "$CERT_DIR/ta.key")
</tls-auth>
EOF

for c in 1 2; do
  cat > "$BASE/client$c.ovpn" <<EOF
dev tun
remote 127.0.0.1 $PORT udp
remote-cert-tls server
EOF
  cat "$BASE/client-common.ovpn" >> "$BASE/client$c.ovpn"
done

cat > "$BASE/server.ovpn" <<EOF
port $((PORT + 1))
proto udp
dev tun
topology subnet
server 10.8.0.0 255.255.255.0
local 127.0.0.1
ca $CERT_DIR/ca.crt
cert $CERT_DIR/server.crt
key $CERT_DIR/server.key
dh none
verify-client-cert none
username-as-common-name
duplicate-cn
script-security 3
auth-user-pass-verify $BASE/auth-verify.sh via-env
tls-auth $CERT_DIR/ta.key 0
tls-version-min 1.2
tls-version-max 1.2
cipher AES-256-GCM
data-ciphers AES-256-GCM:AES-128-GCM
auth SHA1
keepalive 2 10
push "route 10.8.0.0 255.255.255.0"
persist-key
persist-tun
verb 4
EOF

# --- namespaces and relay ----------------------------------------------------
for ns in "$NS_SRV" "$NS_CLI1" "$NS_CLI2"; do
  $SUDO ip netns add "$ns"
  $SUDO ip netns exec "$ns" ip link set lo up
done

SERVER_UNIX="$BASE/relay-server.sock"
CLIENT1_UNIX="$BASE/relay-client1.sock"
CLIENT2_UNIX="$BASE/relay-client2.sock"

$SUDO ip netns exec "$NS_SRV" python3 "$SCRIPT_DIR/relay.py" server \
  --unix "$SERVER_UNIX" --target "127.0.0.1:$((PORT + 1))" \
  > "$BASE/relay-server.log" 2>&1 &
RELAY_SRV_PID=$!
$SUDO ip netns exec "$NS_CLI1" python3 "$SCRIPT_DIR/relay.py" client \
  --listen "127.0.0.1:$PORT" --unix "$CLIENT1_UNIX" --server-sock "$SERVER_UNIX" \
  > "$BASE/relay-client1.log" 2>&1 &
RELAY_C1_PID=$!
$SUDO ip netns exec "$NS_CLI2" python3 "$SCRIPT_DIR/relay.py" client \
  --listen "127.0.0.1:$PORT" --unix "$CLIENT2_UNIX" --server-sock "$SERVER_UNIX" \
  > "$BASE/relay-client2.log" 2>&1 &
RELAY_C2_PID=$!
for _ in $(seq 1 100); do
  [ -S "$SERVER_UNIX" ] && [ -S "$CLIENT1_UNIX" ] && [ -S "$CLIENT2_UNIX" ] && break
  sleep 0.05
done

# --- server and target -------------------------------------------------------
$SUDO ip netns exec "$NS_SRV" openvpn --config "$BASE/server.ovpn" \
  --daemon "local-openvpn-$TRIAL-$S-server" \
  --writepid "$BASE/server.pid" --log "$BASE/server.log"
for _ in $(seq 1 100); do
  $SUDO ip netns exec "$NS_SRV" ip -o link show 2>/dev/null | grep -q ' tun' && break
  sleep 0.1
done

$SUDO ip netns exec "$NS_SRV" python3 "$SCRIPT_DIR/target.py" \
  --bind 0.0.0.0 --port 8080 --log "$BASE/requests.jsonl" \
  --forbid "${TARGET_FORBID:-}" \
  > "$BASE/target.log" 2>&1 &
TARGET_PID=$!
sleep 0.2

# --- two C clients -----------------------------------------------------------
start_client() {
  local ns="$1" name="$2"
  $SUDO ip netns exec "$ns" openvpn --config "$BASE/client${name}.ovpn" \
    --auth-user-pass "$BASE/auth.txt" \
    --daemon "local-openvpn-$TRIAL-$S-c$name" \
    --writepid "$BASE/c$name.pid" --log "$BASE/client$name.log"
  for _ in $(seq 1 200); do
    if $SUDO grep -q 'Initialization Sequence Completed' "$BASE/client$name.log" 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  echo "client$name connect failed"
  $SUDO tail -40 "$BASE/client$name.log" 2>/dev/null
  return 1
}

echo "=== [local-openvpn-server] srv=$NS_SRV cli1=$NS_CLI1 cli2=$NS_CLI2 port=$PORT base=$BASE ==="
start_client "$NS_CLI1" 1 || exit 1
start_client "$NS_CLI2" 2 || exit 1
$SUDO chmod -R a+rX "$BASE" 2>/dev/null || true
echo "connected: both clients up"

PROBE="http://10.8.0.1:8080/demo"
for k in $(seq 1 "$PROBE_COUNT"); do
  sleep "$PROBE_INTERVAL"
  c1=$($SUDO ip netns exec "$NS_CLI1" curl -sS -o /dev/null -w '%{http_code} %{time_total}' \
    --max-time "$PROBE_TIMEOUT" --noproxy '' "$PROBE" 2>&1 | tr '\n' ' ')
  c2=$($SUDO ip netns exec "$NS_CLI2" curl -sS -o /dev/null -w '%{http_code} %{time_total}' \
    --max-time "$PROBE_TIMEOUT" --noproxy '' "$PROBE" 2>&1 | tr '\n' ' ')
  echo "  t=$((k*PROBE_INTERVAL))s client1: $c1 | client2: $c2"
done

echo "--- HTTP requests captured by target ---"
python3 - "$BASE/requests.jsonl" <<'PY'
import json, sys
from collections import defaultdict
try:
    rows = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
except FileNotFoundError:
    rows = []
by_peer = defaultdict(int)
for row in rows:
    by_peer[row["peer"].split(":")[0]] += 1
rejected = sum(1 for row in rows if row.get("violations"))
print(f"requests: total={len(rows)} peers={dict(by_peer)} conns={len({r['conn'] for r in rows})} rejected={rejected}")
PY

echo "--- logs kept at $BASE ---"
echo "=== [local-openvpn-server] done ==="
