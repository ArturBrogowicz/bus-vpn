#!/usr/bin/env bash
# Removes what install-client.sh made on the client VM (T22).
#
#   sudo /opt/busvpn/uninstall-client.sh        (install-client.sh puts a copy there)
#
# Removes /opt/busvpn (also this script) and /etc/busvpn, with the demo/ directory that
# install-demo.sh makes in it, and nothing else. The Debian packages stay, and the script lists
# them, so that they can be removed by hand. Safe to run twice and
# after an installation that stopped half way: every step first looks whether there is anything
# to remove. Refuses while a client is running, because its configuration would disappear under
# it; stop it with Ctrl+C first. The right to capture packets without root (D39, F37) is not
# changed here: the script only prints the two commands that take it back.
set -Eeuo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C

OPT=/opt/busvpn
ETC=/etc/busvpn
PACKAGES=(python3-venv curl tcpdump tshark iperf3 wireshark)

say() { echo "  $*"; }
trap 'echo "uninstall-client.sh: stopped at line $LINENO. Run it again" >&2' ERR

case ${1:-} in -h | --help) sed -n '2,12p' "$0"; exit 0 ;; esac
(($# == 0)) || { echo "usage: ${0##*/}" >&2; exit 64; }
[[ $EUID -eq 0 ]] || { echo "run as root: sudo ${0}" >&2; exit 77; }

# On the server VM /opt/busvpn and /etc/busvpn are the server's: undeploy-server.sh removes them.
for f in /etc/systemd/system/busvpn-server.service /etc/busvpn/server.toml /opt/busvpn/server-net.sh; do
  if [[ -e $f ]]; then
    echo "uninstall-client.sh: $f exists, so this is the server VM. Use deploy/undeploy-server.sh there" >&2
    exit 1
  fi
done
if pgrep -f "$OPT/venv/bin/busvpn client" >/dev/null; then
  echo "uninstall-client.sh: a client is running. Stop it (Ctrl+C in its terminal), then run this again" >&2
  exit 1
fi

for dir in "$OPT" "$ETC"; do
  if [[ -e $dir ]]; then rm -rf -- "$dir"; say "removed  $dir"; else say "absent  $dir"; fi
done

echo "uninstalled: nothing of the VPN client is left on this machine except the packages"
left=()
for package in "${PACKAGES[@]}"; do
  if dpkg -s "$package" >/dev/null 2>&1; then left+=("$package"); fi
done
if ((${#left[@]} > 0)); then
  echo "installed packages that stay (others may use them; remove by hand if you want):"
  echo "  sudo apt-get remove ${left[*]}"
fi

# D39 gave capture rights to a user: wireshark-common lets the group wireshark capture (debconf),
# and the user is in that group. Nothing above touches that and nothing below does either: these
# are only printed, because a script that edits groups and debconf answers is not worth the risk.
echo "Capture rights for Wireshark (D39) stay until you take them back. If you gave them here:"
echo "  sudo dpkg-reconfigure wireshark-common     (answer No)"
echo "  sudo gpasswd -d ${SUDO_USER:-USERNAME} wireshark     (takes effect at the next login)"
