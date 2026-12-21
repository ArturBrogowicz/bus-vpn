#!/usr/bin/env bash
# Removes everything that deploy-server.sh and the two units made, and leaves the machine as it
# was before (T21).
#
#   sudo -n deploy/undeploy-server.sh
#
# Safe to run twice, and after a deployment that failed half way: every step first looks whether
# there is anything to do. Exit 0 when the machine is clean at the end.
#
# In this order: stop the units; take away the firewall table and the LAN (directly, so that it
# works even when a unit was killed or never installed); remove the unit files; remove /opt/busvpn
# and /etc/busvpn; remove the account busvpn. Not touched: the repository, pki/, journal entries,
# the kernel modules that server-net.sh loaded, and everything not listed above.
set -Eeuo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C

HERE=$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")
OPT=/opt/busvpn
ETC=/etc/busvpn
UNITS=/etc/systemd/system
ACCOUNT=busvpn

say() { echo "  $*"; }
trap 'echo "undeploy-server.sh: stopped at line $LINENO. Run it again" >&2' ERR

case ${1:-} in -h | --help) sed -n '2,13p' "$0"; exit 0 ;; esac
(($# == 0)) || { echo "usage: ${0##*/}" >&2; exit 64; }
[[ $EUID -eq 0 ]] || { echo "run as root: sudo -n ${0}" >&2; exit 77; }

echo "stop the units"
for unit in busvpn-server.service busvpn-lan.service; do  # the server first: it requires the LAN
  systemctl cat "$unit" >/dev/null 2>&1 || continue
  if systemctl is-active --quiet "$unit"; then say "stopping $unit"; fi
  systemctl stop "$unit"
  systemctl reset-failed "$unit" 2>/dev/null || true
done

# The unit does this by itself when it stops; here it is done again in case the unit did not run.
# Both are no-ops when there is nothing to remove. The copy in the repository is the fallback for
# a deployment that stopped before /opt/busvpn was complete.
echo "firewall table and demo LAN"
for script in server-net.sh busvpn-lan.sh; do
  tool=$OPT/$script
  [[ -x $tool ]] || tool=$HERE/$script
  "$tool" down
done
say "table busvpn and lan0 are gone, ip_forward is $(< /proc/sys/net/ipv4/ip_forward)"

echo "$UNITS"
removed=""
for unit in busvpn-server.service busvpn-lan.service; do
  if [[ -e $UNITS/$unit ]]; then rm -f -- "$UNITS/$unit"; say "removed  $UNITS/$unit"; removed=1; fi
done
if [[ -n $removed ]]; then systemctl daemon-reload; say "systemd has read the change (daemon-reload)"; fi

echo "directories"
for dir in "$OPT" "$ETC"; do
  if [[ -e $dir ]]; then rm -rf -- "$dir"; say "removed  $dir"; else say "absent  $dir"; fi
done

echo "account"
if id -u "$ACCOUNT" >/dev/null 2>&1; then
  userdel "$ACCOUNT"
  say "removed  account $ACCOUNT"
else
  say "absent  account $ACCOUNT"
fi
# userdel takes the group of the same name along; this is for a deployment that stopped between
# the two steps of useradd, or an account that somebody removed by hand.
if getent group "$ACCOUNT" >/dev/null; then groupdel "$ACCOUNT"; say "removed  group $ACCOUNT"; fi

echo "undeployed: nothing of the VPN server is left on this machine"
