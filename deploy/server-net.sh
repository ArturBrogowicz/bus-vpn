#!/usr/bin/env bash
# Makes the VPN server the gateway to the private LAN, with a firewall that lets through exactly
# what the tunnel is for, and undoes it completely. The same script runs in the lab (inside
# vl-server) and on the server VM.
#
#   server-net.sh up      load the table, then switch IPv4 forwarding on
#   server-net.sh down    restore IPv4 forwarding, then delete the table
#   server-net.sh status  on or off, ip_forward, the rules with their counters
#
# up and down can be repeated, also down without up; they end with exit code 0. Exceptions: `up`
# refuses with 69 on a machine that has no lan0, and with 78 on a machine where another nftables
# table uses connection tracking or NAT (see "Connection tracking"); both before anything is
# changed. 77 is "not root", 64 is wrong usage.
# Nothing is saved over a reboot: after one the machine is as it was before `up`.
#
# - The only thing created is the nftables table `ip busvpn`; nothing else is touched or flushed.
#   No address translation: the LAN sees the client's real tunnel address.
# - ip_forward is a switch for the whole machine, so the table decides what is forwarded: only
#   tun0 to lan0 (source tunnel network, destination LAN) and the replies. The machine does not
#   become a router between its other interfaces (enp0s3 and enp0s8 on the server VM). A machine
#   that forwarded before `up` stops doing that while `up` is active; `down` writes its old value
#   back, so it forwards again, without our rules, exactly as it did.
# - Traffic to the server itself: from tun0 only ping and replies to its own connections. The
#   tunnel address answers nowhere else. The VPN port answers only on the interface that owns the
#   destination address (F30, last rule of the input chain): Linux takes a packet for any address
#   of the machine on any interface, so `listen` in server.toml does not keep the home LAN out.
#   All other input is not filtered, SSH included.
# - Connection tracking (conntrack, T18 F14): the rules need it for the tunnel only, but a single
#   `ct state` rule makes the kernel track all IPv4 traffic of the machine. A flood against the VPN
#   port, or any other port, then fills its table (65536 places, each held up to 120 s), and a full
#   table drops new connections to the machine, SSH included. So the chains notrack_in and
#   notrack_out take everything but the tunnel (tun0, and the replies from lan0 to the client) out
#   of tracking, before conntrack sees it.
# - The price: another firewall that says `ct state established` does not recognise untracked
#   packets and would cut them, SSH included. `up` therefore refuses with 78, before it changes
#   anything, while any other table has `ct`, NAT or a flowtable in it. Load such a firewall only
#   after `down`; `status` warns when one appears while we are up. Rules of iptables-legacy are
#   invisible to nft and not checked.
# - Order: rules first, then forwarding on; forwarding off, then rules removed. Whenever the
#   script stops, forwarding is not on without the rules (unless it was on before the first `up`).
# - The old value of ip_forward is kept in the comment of the table: the sysctl and the table
#   belong to the same network namespace, so the value can neither be mixed up with another
#   namespace (a file in /run is shared by the lab and the real system) nor outlive the table.
# - Interfaces are matched by name, so `up` works before tun0 exists and survives a restart of
#   the VPN server program. IPv4 only (D29); IPv6 forwarding is not touched.
set -Eeuo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin

TABLE=busvpn
TUN=tun0                 # created by the VPN server program
LAN=lan0                 # the server's interface to the private LAN
TUN_NET=10.10.10.0/24
TUN_ADDR=10.10.10.1
LAN_NET=10.10.20.0/24
VPN_PORT=8443            # the port of deploy/server.toml; deploy-server.sh refuses if they differ
FWD=/proc/sys/net/ipv4/ip_forward   # the view of the current network namespace

# What in another table depends on connection tracking: ct expressions, NAT, flow offload.
CT_USERS='(^|[[:space:]])(ct [a-z]|masquerade|snat|dnat|redirect|tproxy|flowtable|flow add)|type nat'

has_table() { nft list table ip "$TABLE" >/dev/null 2>&1; }
foreign_conntrack() {  # "family name" of the first other table that depends on tracking, or nothing
  local tables family name rules
  tables=$(nft list tables)
  while read -r _ family name; do
    [[ $family == ip && $name == "$TABLE" ]] && continue
    rules=$(nft list table "$family" "$name" 2>/dev/null || true)
    if grep -Eq "$CT_USERS" <<<"$rules"; then echo "$family $name"; return; fi
  done <<<"$tables"
}
saved() {  # the old ip_forward from the table comment, empty if there is none
  nft list table ip "$TABLE" 2>/dev/null \
    | sed -n 's/.*comment "ip_forward was \([01]\) before up".*/\1/p' || true
}

up() {
  # A machine without the LAN is not the VPN server. Refusing here means that a run by mistake,
  # on the wrong machine or before the LAN exists, changes nothing, forwarding included.
  ip link show dev "$LAN" >/dev/null 2>&1 || { echo "no interface $LAN here, nothing changed" >&2; exit 69; }
  local other; other=$(foreign_conntrack)
  if [[ -n $other ]]; then
    echo "table $other uses connection tracking; the notrack chains of $TABLE would cut its traffic, nothing changed" >&2
    exit 78
  fi
  local was; was=$(saved)
  [[ -n $was ]] || was=$(<"$FWD")   # a second `up` keeps the value of the first one
  # One transaction: either the whole table is in place or the old state stays. Add then delete
  # makes it work whether the table exists or not.
  nft -f - <<EOF
add table ip $TABLE
delete table ip $TABLE
table ip $TABLE {
	comment "ip_forward was $was before up"
	# Before conntrack (priority -200): only tunnel traffic is tracked, see the header.
	chain notrack_in {
		type filter hook prerouting priority raw; policy accept;
		iifname "$TUN" accept comment "tracked: from the tunnel"
		iifname "$LAN" ip daddr $TUN_NET accept comment "tracked: replies of the LAN to the client"
		notrack comment "not tracked: everything else"
	}
	chain notrack_out {
		type filter hook output priority raw; policy accept;
		oifname "$TUN" accept comment "tracked: the server's own connections through the tunnel"
		notrack comment "not tracked: everything else"
	}
	chain forward {
		type filter hook forward priority filter; policy accept;
		iifname "$TUN" oifname "$LAN" ip saddr $TUN_NET ip daddr $LAN_NET counter accept comment "client to LAN"
		iifname "$LAN" oifname "$TUN" ct state established,related counter accept comment "replies of the LAN to the client"
		counter drop comment "everything else that would be forwarded"
	}
	chain input {
		type filter hook input priority filter; policy accept;
		iifname "$TUN" ct state established,related counter accept comment "tunnel: replies to the server's own connections"
		iifname "$TUN" icmp type echo-request counter accept comment "tunnel: ping to the server"
		iifname "$TUN" counter drop comment "tunnel: everything else to the server"
		ip daddr $TUN_ADDR iifname != { "$TUN", "lo" } counter drop comment "tunnel address only through the tunnel"
		# F30. fib daddr . iif type = what the destination address is for the interface the packet came
		# in on: "local" only if that very interface owns the address. A packet for 192.168.56.10 that
		# comes in on enp0s3 (home LAN) is not local there, so it is dropped (no answer, no reset).
		# lo is exempt: the server's own connections to its address come in on lo.
		tcp dport $VPN_PORT iifname != "lo" fib daddr . iif type != local counter drop comment "VPN port only on the interface that owns the address (F30)"
	}
}
EOF
  echo 1 > "$FWD"
}

down() {
  has_table || return 0
  local was; was=$(saved)
  echo "${was:-0}" > "$FWD"   # without a saved value (table edited by hand) off is the safe choice
  nft delete table ip "$TABLE"
}

status() {
  local fwd; fwd=$(<"$FWD")
  if has_table; then
    if [[ $fwd == 1 ]]; then echo "server-net: on"; else echo "server-net: PARTLY on, rules are loaded but ip_forward is 0"; fi
  else
    echo "server-net: off"
    if [[ $fwd == 1 ]]; then echo "note: ip_forward is 1 and no rules of ours filter it"; fi
  fi
  echo "ip_forward = $fwd"
  if has_table; then
    local other; other=$(foreign_conntrack)
    if [[ -n $other ]]; then echo "WARNING: table $other uses connection tracking, which $TABLE takes away from its traffic; run down"; fi
    nft list table ip "$TABLE"
  fi
}

[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 77; }
case ${1:-} in
  up|down|status) "$1" ;;
  *) echo "usage: ${0##*/} up|down|status" >&2; exit 64 ;;
esac
