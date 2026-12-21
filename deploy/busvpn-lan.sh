#!/usr/bin/env bash
# The private LAN of the demo, as the real server VM has it: a network namespace with one host
# (the web page) behind a veth pair. It is what vl-lan and lan0 are in the lab (lab/netns-lab.sh),
# under a name of its own so that `netns-lab.sh down` never touches it.
#
#   busvpn-lan.sh up     build it, starting from nothing
#   busvpn-lan.sh down   remove it
#
#     host namespace                      namespace busvpn-lan
#     lan0 10.10.20.1/24  <---- veth ---->  eth0 10.10.20.2/24, default route via 10.10.20.1
#
# Both can be repeated and end with exit code 0; `up` first runs `down`, so a run that was killed
# half way is repaired by the next one. Run by busvpn-lan.service (ExecStartPre and ExecStopPost),
# not by hand while the service is active. Only lan0 and the namespace busvpn-lan are touched,
# never another interface, a route of this machine or a firewall rule.
#
# The kernel removes the other end of a veth pair together with the first one, so deleting lan0 is
# enough. NetworkManager leaves lan0 alone: its udev rule 85-nm-unmanaged.rules marks every veth
# whose name does not start with eth<digit> as unmanaged.
set -Eeuo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin

NS=busvpn-lan
HOST_IF=lan0             # the name that deploy/server-net.sh expects
NS_IF=eth0
HOST_ADDR=10.10.20.1/24
NS_ADDR=10.10.20.2/24

down() {
  # Name and state are checked first: a missing one is not an error, and an error of ip that
  # is something else must not be hidden.
  if ip link show dev "$HOST_IF" >/dev/null 2>&1; then ip link del dev "$HOST_IF"; fi
  if [[ -e /run/netns/$NS ]]; then ip netns del "$NS"; fi
}

up() {
  down
  ip netns add "$NS"
  # The other end is created inside the namespace, so a name like eth0 cannot clash with one of
  # this machine.
  ip link add "$HOST_IF" type veth peer name "$NS_IF" netns "$NS"
  ip addr add "$HOST_ADDR" dev "$HOST_IF"
  ip link set dev "$HOST_IF" up
  ip -n "$NS" link set dev lo up
  ip -n "$NS" addr add "$NS_ADDR" dev "$NS_IF"
  ip -n "$NS" link set dev "$NS_IF" up
  ip -n "$NS" route add default via "${HOST_ADDR%/*}"
}

[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 77; }
case ${1:-} in
  up | down) "$1" ;;
  *) echo "usage: ${0##*/} up|down" >&2; exit 64 ;;
esac
