#!/usr/bin/env bash
# Self-contained VPN test network built from network namespaces.
# Nothing is created, routed or filtered in the root namespace, so the SSH
# session and the VM's real interfaces are never involved.
#
#   vl-client 198.51.100.2 -- .1 vl-wan .1 -- 203.0.113.2 vl-server 10.10.20.1 -- 10.10.20.2 vl-lan
#
#   netns-lab.sh up        build the topology (exit 73 if any part of it exists)
#   netns-lab.sh down      stop every process inside it, then remove it; safe to repeat
#   netns-lab.sh status    addresses, routes and running processes
#   netns-lab.sh check     assert the starting conditions the tests rely on
#   netns-lab.sh exec <client|wan|server|lan> <command...>
#                          run a command inside one node; this script is replaced by the
#                          command, so exit code, stdin, stdout and signals pass straight through
#
# Names and addresses are global to the VM, so only one user may use the lab at a time.
# Hold a lock for the whole run:  flock lab/.lock sh -c '...up...tests...down'
# The lock file is next to this script on purpose. In /tmp or /run/lock (sticky, world-writable)
# fs.protected_regular=2 makes root get "Permission denied" on a lock file that a normal user
# created first, so a root and a non-root user cannot share a lock there. This script never
# creates the lock itself; `flock <file> <command>` opens it read-only, which works for both.
set -Eeuo pipefail
NS=(client wan server lan)
in_ns() { local n=$1; shift; ip netns exec "vl-$n" "$@"; }
exists() { ip netns list 2>/dev/null | grep -qE "^vl-$1( |$)"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

usage() { sed -n '2,14p' "$0"; }

link() {  # ns-a if-a addr-a ns-b if-b addr-b
  ip -n "vl-$1" link add "$2" type veth peer name "$5" netns "vl-$4"
  ip -n "vl-$1" addr add "$3" dev "$2"; ip -n "vl-$1" link set "$2" up
  ip -n "vl-$4" addr add "$6" dev "$5"; ip -n "vl-$4" link set "$5" up
}

up() {
  for n in "${NS[@]}"; do
    if exists "$n"; then echo "vl-$n exists, run 'down' first" >&2; exit 73; fi
  done
  # A failing step removes the partly built lab through this trap. A signal or a kill cannot be
  # handled reliably and leaves a partial lab; then 'up' refuses until 'down' has removed it.
  trap 'echo "up failed, removing the partly built lab" >&2; down' ERR
  for n in "${NS[@]}"; do ip netns add "vl-$n"; ip -n "vl-$n" link set lo up; done
  link client eth0 198.51.100.2/24 wan    c0   198.51.100.1/24
  link server eth0 203.0.113.2/24  wan    s0   203.0.113.1/24
  link lan    eth0 10.10.20.2/24   server lan0 10.10.20.1/24
  in_ns wan sysctl -qw net.ipv4.ip_forward=1
  ip -n vl-client route add default via 198.51.100.1
  ip -n vl-server route add default via 203.0.113.1
  ip -n vl-lan    route add default via 10.10.20.1
  # The server starts without forwarding on purpose: enabling it is the job of
  # the code under test. The WAN must never be able to route private addresses.
  in_ns server sysctl -qw net.ipv4.ip_forward=0
  ip -n vl-wan route add blackhole 10.0.0.0/8
  trap - ERR
}

down() {
  local rc=0 n pids
  for n in "${NS[@]}"; do
    exists "$n" || continue
    # The namespace may vanish while we look, so a failing 'ip netns pids' is not an error.
    pids=$(ip netns pids "vl-$n" 2>/dev/null) || pids=
    if [[ -n $pids ]]; then
      kill $pids 2>/dev/null || true
      for _ in 1 2 3 4 5 6 7 8 9 10; do
        [[ -z $(ip netns pids "vl-$n" 2>/dev/null) ]] && break; sleep 0.2
      done
      pids=$(ip netns pids "vl-$n" 2>/dev/null) || pids=
      [[ -z $pids ]] || kill -9 $pids 2>/dev/null || true
    fi
    # Keep going when one namespace cannot be removed, so the others are not left behind.
    ip netns del "vl-$n" || { echo "could not remove vl-$n" >&2; rc=1; }
  done
  return $rc
}

status() {
  for n in "${NS[@]}"; do
    exists "$n" || { echo "vl-$n: absent"; continue; }
    echo "== vl-$n"; ip -n "vl-$n" -br -4 addr; ip -n "vl-$n" route
    for p in $(ip netns pids "vl-$n"); do echo "pid $p: $(tr '\0' ' ' < "/proc/$p/cmdline")"; done
  done
}

check() {
  in_ns client ping -qc1 -W2 203.0.113.2 >/dev/null || fail "client cannot reach the server over the WAN"
  in_ns server ping -qc1 -W2 10.10.20.2  >/dev/null || fail "server cannot reach its LAN"
  # The ping at the end cannot see these two while forwarding is off. A route from the WAN to
  # the LAN would let the client bypass the tunnel as soon as the code under test turns
  # forwarding on, and enabling forwarding is that code's job, not the lab's.
  [[ $(in_ns server sysctl -n net.ipv4.ip_forward) == 0 ]] \
    || fail "forwarding is already on in vl-server; enabling it is the job of the code under test"
  if ip -n vl-wan route get 10.10.20.2 >/dev/null 2>&1; then
    fail "vl-wan has a route towards the LAN, so the client could bypass the tunnel"
  fi
  if in_ns client ping -qc1 -W1 10.10.20.2 >/dev/null 2>&1; then
    fail "LAN is reachable without the VPN, any tunnel test would be meaningless"
  fi
  echo "lab ok: WAN works, LAN is private"
}

run_in() {  # node command...
  local n=${1:-}
  [[ " ${NS[*]} " == *" $n "* ]] || { echo "unknown node '$n', use one of: ${NS[*]}" >&2; exit 64; }
  (( $# >= 2 )) || { echo "exec needs a command" >&2; exit 64; }
  exists "$n" || { echo "vl-$n does not exist, run 'up' first" >&2; exit 69; }
  shift
  # exec instead of a plain call: bash would stay in between and swallow signals.
  exec ip netns exec "vl-$n" "$@"
}

case ${1:-} in
  up|down|status|check) [[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 77; }; "$1" ;;
  exec) [[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 77; }; shift; run_in "$@" ;;
  *) usage; exit 64 ;;
esac
