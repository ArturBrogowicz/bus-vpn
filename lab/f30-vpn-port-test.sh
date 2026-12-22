#!/usr/bin/env bash
# F30 test: the VPN port answers only on the interface that owns the destination address.
#
#   lab/f30-vpn-port-test.sh            as the normal user: no sudo, not the namespace lab
#
# Everything happens in a throwaway user, network and mount namespace (`unshare -Urnm`): the VM's
# real interfaces, firewall and sysctl are not touched, and all of it disappears when the script
# ends. Inside it, this machine's server is rebuilt from three namespaces:
#
#   home peer 192.168.1.20 --- enp0s3 192.168.1.50   server    192.168.56.10 enp0s8 --- host-only peer 192.168.56.20
#   (has a route to 192.168.56.10 through 192.168.1.50)  listens on 192.168.56.10:VPN_PORT
#
# The real deploy/server-net.sh is loaded, so the rule under test is the rule that is deployed.
# Each case connects with TCP and prints CONNECTED, TIMEOUT (dropped) or REFUSED (a reset came
# back). Exit 0 only when every case gave the expected answer.
set -Eeuo pipefail
SELF=$(readlink -f "${BASH_SOURCE[0]}")
if [[ ${F30_INNER:-} != 1 ]]; then
  exec env F30_INNER=1 unshare -Urnm "$SELF"
fi
PATH=/usr/sbin:/usr/bin:/sbin:/bin

SERVER_NET=$(dirname "$SELF")/../deploy/server-net.sh
TOML=$(dirname "$SELF")/../deploy/server.toml
PORT=$(sed -n 's/^VPN_PORT=\([0-9]*\).*/\1/p' "$SERVER_NET")
[[ $PORT == "$(sed -n 's/^port = \([0-9]*\).*/\1/p' "$TOML")" ]] || { echo "VPN_PORT differs from server.toml"; exit 1; }
OTHER=2200                 # stands in for SSH: a port the rule must leave alone
FAILS=0
PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT

# ---- the topology -------------------------------------------------------------------------------

wait_for_netns() {  # PID: unshare has made the new namespace (before that the PID is in ours)
  for _ in {1..50}; do
    [[ $(readlink "/proc/$1/ns/net") != "$(readlink /proc/self/ns/net)" ]] && return
    sleep 0.1
  done
  echo "namespace of $1 did not appear"; exit 1
}
unshare -n sleep 600 & HOME_PID=$!; PIDS+=("$HOME_PID")
unshare -n sleep 600 & HOSTONLY_PID=$!; PIDS+=("$HOSTONLY_PID")
wait_for_netns "$HOME_PID"
wait_for_netns "$HOSTONLY_PID"

ip link set lo up
ip link add enp0s3 type veth peer name home0
ip link add enp0s8 type veth peer name hostonly0
ip link add lan0 type dummy                       # server-net.sh up refuses without lan0
ip link set home0 netns "$HOME_PID"
ip link set hostonly0 netns "$HOSTONLY_PID"
ip addr add 192.168.1.50/24 dev enp0s3
ip addr add 192.168.56.10/24 dev enp0s8
ip addr add 10.10.20.1/24 dev lan0
ip link set enp0s3 up; ip link set enp0s8 up; ip link set lan0 up

in_home() { nsenter -t "$HOME_PID" -n "$@"; }
in_hostonly() { nsenter -t "$HOSTONLY_PID" -n "$@"; }
in_home ip link set lo up
in_home ip addr add 192.168.1.20/24 dev home0
in_home ip link set home0 up
in_home ip route add 192.168.56.10/32 via 192.168.1.50     # the home host knows the way to the VPN address
in_hostonly ip link set lo up
in_hostonly ip addr add 192.168.56.20/24 dev hostonly0
in_hostonly ip link set hostonly0 up

# The listeners. The VPN server listens on its host-only address only, like deploy/server.toml;
# the stand-in for SSH listens everywhere.
listener() {  # ADDRESS PORT
  python3 -I -c '
import socket, sys
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((sys.argv[1], int(sys.argv[2])))
s.listen(16)
while True:
    c, _ = s.accept()
    c.sendall(b"hello\n")
    c.close()
' "$1" "$2" &
  PIDS+=("$!")
}
listener 192.168.56.10 "$PORT"
listener 0.0.0.0 "$OTHER"
sleep 0.5

connect() {  # ADDRESS PORT: the answer of a TCP connect from the current namespace
  python3 -I -c '
import socket, sys
s = socket.socket()
s.settimeout(3)
try:
    s.connect((sys.argv[1], int(sys.argv[2])))
    print("CONNECTED" if s.recv(16) == b"hello\n" else "CONNECTED-BUT-NO-HELLO")
except socket.timeout:
    print("TIMEOUT")
except ConnectionRefusedError:
    print("REFUSED")
' "$1" "$2"
}

expect() {  # LABEL EXPECTED ACTUAL
  if [[ $2 == "$3" ]]; then printf '  ok    %-68s %s\n' "$1" "$3"
  else printf '  FAIL  %-68s %s (expected %s)\n' "$1" "$3" "$2"; FAILS=$((FAILS + 1)); fi
}

# The answer a peer gets: the same python snippet, run in the peer's namespace or in ours.
probe_home() { in_home bash -c "$(declare -f connect); connect $1 $2"; }
probe_hostonly() { in_hostonly bash -c "$(declare -f connect); connect $1 $2"; }
probe_local() { connect "$1" "$2"; }

# ---- the cases ----------------------------------------------------------------------------------

counter() {  # packets counted by the F30 rule, 0 when it is not loaded
  nft list chain ip busvpn input 2>/dev/null | sed -n 's/.*counter packets \([0-9]*\).*(F30).*/\1/p' | head -1 | sed 's/^$/0/' || true
}

echo "== 1. No rule loaded: both peers reach the VPN port, as the reviewer saw (this is the finding)"
nft list tables | grep -q busvpn && { echo "table busvpn exists before the test"; exit 1; }
expect "home peer      -> 192.168.56.10:$PORT" CONNECTED "$(probe_home 192.168.56.10 "$PORT")"
expect "host-only peer -> 192.168.56.10:$PORT" CONNECTED "$(probe_hostonly 192.168.56.10 "$PORT")"
expect "server itself  -> 192.168.56.10:$PORT" CONNECTED "$(probe_local 192.168.56.10 "$PORT")"

echo "== 2. The reviewer's rule as proposed, alone in a scratch table: it also drops the server's own connections"
nft -f - <<EOF
table ip f30probe {
	chain input { type filter hook input priority filter; policy accept;
		tcp dport $PORT fib daddr . iif type != local counter drop
	}
}
EOF
expect "home peer      -> 192.168.56.10:$PORT" TIMEOUT "$(probe_home 192.168.56.10 "$PORT")"
expect "host-only peer -> 192.168.56.10:$PORT" CONNECTED "$(probe_hostonly 192.168.56.10 "$PORT")"
expect "server itself  -> 192.168.56.10:$PORT (arrives on lo)" TIMEOUT "$(probe_local 192.168.56.10 "$PORT")"
nft delete table ip f30probe

echo "== 3. deploy/server-net.sh up (our rule, with the lo exemption)"
"$SERVER_NET" up
expect "home peer      -> 192.168.56.10:$PORT  (negative control)" TIMEOUT "$(probe_home 192.168.56.10 "$PORT")"
expect "host-only peer -> 192.168.56.10:$PORT  (positive control)" CONNECTED "$(probe_hostonly 192.168.56.10 "$PORT")"
expect "server itself  -> 192.168.56.10:$PORT  (arrives on lo)" CONNECTED "$(probe_local 192.168.56.10 "$PORT")"
expect "home peer      -> 192.168.1.50:$PORT   (nothing listens there: reset)" REFUSED "$(probe_home 192.168.1.50 "$PORT")"
expect "home peer      -> 192.168.1.50:$OTHER  (SSH stand-in, own address)" CONNECTED "$(probe_home 192.168.1.50 "$OTHER")"
expect "home peer      -> 192.168.56.10:$OTHER (other port, same weak-host path)" CONNECTED "$(probe_home 192.168.56.10 "$OTHER")"
dropped=$(counter)
if [[ ${dropped:-0} -ge 1 ]]; then echo "  ok    the rule's counter shows the drops: $dropped packets"
else echo "  FAIL  the rule's counter is ${dropped:-empty}, it dropped nothing"; FAILS=$((FAILS + 1)); fi
echo "-- the rule as loaded:"
nft list chain ip busvpn input | grep '(F30)' | sed 's/^[[:space:]]*/   /'

echo "== 4. Only that rule taken out of the loaded table: both peers get in again, so the rule did it"
handle=$(nft -a list chain ip busvpn input | sed -n 's/.*(F30).*# handle \([0-9]*\)$/\1/p')
nft delete rule ip busvpn input handle "$handle"
expect "home peer      -> 192.168.56.10:$PORT" CONNECTED "$(probe_home 192.168.56.10 "$PORT")"
expect "host-only peer -> 192.168.56.10:$PORT" CONNECTED "$(probe_hostonly 192.168.56.10 "$PORT")"

echo "== 5. Loaded again by up, then down: the table is gone and both get in"
"$SERVER_NET" up
expect "home peer      -> 192.168.56.10:$PORT  (rule back)" TIMEOUT "$(probe_home 192.168.56.10 "$PORT")"
"$SERVER_NET" down
nft list tables | grep -q busvpn && { echo "table busvpn is still there after down"; exit 1; }
expect "home peer      -> 192.168.56.10:$PORT  (after down)" CONNECTED "$(probe_home 192.168.56.10 "$PORT")"
expect "host-only peer -> 192.168.56.10:$PORT  (after down)" CONNECTED "$(probe_hostonly 192.168.56.10 "$PORT")"

echo
if ((FAILS == 0)); then echo "PASS: every case gave the expected answer"; else echo "FAIL: $FAILS case(s) wrong"; exit 1; fi
