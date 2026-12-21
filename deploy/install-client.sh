#!/usr/bin/env bash
# Installs the VPN client on this machine, the client VM, from an unpacked bundle (T22).
#
#   sudo ./install-client.sh [--wireshark]
#
# Run it inside the directory that the tar from deploy/client-bundle.sh unpacks to. It makes:
#   Debian packages   python3-venv curl tcpdump tshark iperf3 (and wireshark with --wireshark)
#   /opt/busvpn/      root:root 0755: a venv with the project (not editable) and python-pytun,
#                     and a copy of uninstall-client.sh
#   /etc/busvpn/      root:root 0755: client.toml, ca.crt, client.chain.crt (root 0644),
#                     client.key (root 0600)
# Nothing else: no service, no autostart, and no change to NetworkManager, an interface, a
# route, the firewall or sysctl, so it is safe to run over SSH. It does not start the client.
#
# Run again, it brings everything up to date and ends in the same state. A run that failed or
# was killed is repaired by running it again. Needs internet access (apt, and PyPI for pip).
# Undo: sudo /opt/busvpn/uninstall-client.sh
set -Eeuo pipefail
# 022: the venv must be readable. What has to be private gets its mode from `install -m`.
umask 022
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C

HERE=$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")
OPT=/opt/busvpn
ETC=/etc/busvpn
PACKAGES=(python3-venv curl tcpdump tshark iperf3)
WORK=""

say() { echo "  $*"; }
die() { echo "install-client.sh: $*" >&2; exit 1; }
cleanup() { if [[ -n $WORK ]]; then rm -rf -- "$WORK"; fi; }
trap cleanup EXIT
trap 'echo "install-client.sh: stopped at line $LINENO. Run it again to repair, or uninstall-client.sh to remove everything" >&2' ERR

for arg in "$@"; do
  case $arg in
    -h | --help) sed -n '2,17p' "$0"; exit 0 ;;
    --wireshark) PACKAGES+=(wireshark) ;;
    *) echo "usage: ${0##*/} [--wireshark]" >&2; exit 64 ;;
  esac
done
[[ $EUID -eq 0 ]] || { echo "run as root: sudo ./${0##*/}" >&2; exit 77; }

# ---- 1. look at everything before anything is changed ---------------------------------------

# On the server VM this would replace its venv and its configuration under the same names.
for f in /etc/systemd/system/busvpn-server.service /etc/busvpn/server.toml /opt/busvpn/server-net.sh; do
  [[ ! -e $f ]] || die "$f exists, so this is the server VM. The client is installed on the other machine"
done

for f in client.toml ca.crt pytun-version.txt pyproject.toml uninstall-client.sh; do
  [[ -f $HERE/$f ]] || die "$HERE/$f is missing: run this script inside the unpacked bundle of client-bundle.sh"
done
[[ -d $HERE/src/busvpn ]] || die "$HERE/src/busvpn is missing: run this script inside the unpacked bundle of client-bundle.sh"
shopt -s nullglob
keys=("$HERE"/*.key)
shopt -u nullglob
((${#keys[@]} == 1)) || die "expected exactly one NAME.key in $HERE, found ${#keys[@]}"
NAME=$(basename "${keys[0]}" .key)
CHAIN=$HERE/$NAME.chain.crt
KEY=$HERE/$NAME.key
[[ -f $CHAIN ]] || die "$CHAIN is missing"
PYTUN=$(< "$HERE/pytun-version.txt")
[[ $PYTUN =~ ^[0-9]+(\.[0-9]+)*$ ]] || die "pytun-version.txt does not hold a version number"

command -v openssl >/dev/null || die "openssl is missing: apt-get install openssl"
python3 -c 'import sys; sys.exit(sys.version_info < (3, 13))' || die "python3 is older than 3.13 (the project needs 3.13)"
# python-pytun comes as a ready-made wheel (x86_64 only); installing it never compiles anything.
[[ $(uname -m) == x86_64 ]] || die "this machine is $(uname -m): python-pytun has a ready-made wheel for x86_64 only"
[[ -x /usr/sbin/ip ]] || die "/usr/sbin/ip is missing (the client runs it): apt-get install iproute2"
[[ -c /dev/net/tun ]] || die "there is no /dev/net/tun: sudo modprobe tun"

# The certificate is good for a client now, and the key belongs to it. A clock that is behind
# shows here ("certificate is not yet valid") instead of at the first connection.
[[ $(openssl x509 -in "$CHAIN" -noout -pubkey) == "$(openssl pkey -in "$KEY" -passin pass: -pubout 2>/dev/null)" ]] \
  || die "$KEY does not belong to $CHAIN, or it is encrypted"
if ! verdict=$(openssl verify -x509_strict -purpose sslclient -CAfile "$HERE/ca.crt" \
    -untrusted "$CHAIN" "$CHAIN" 2>&1); then
  die "the certificate of $NAME is not good now: $verdict. If it says 'not yet valid', the clock of this machine is behind (date -u; compare with the server VM)"
fi

WORK=$(mktemp -d)
echo "install-client.sh: client '$NAME', python-pytun $PYTUN, this machine's clock $(date -u '+%Y-%m-%d %H:%M:%S') UTC"

# ---- helpers ----------------------------------------------------------------------------------

octal() { printf '%o' "$((8#$1))"; }  # 0644 -> 644, the way stat prints a mode

# put MODE SOURCE DEST (root:root). The new content is written next to DEST and renamed over it.
put() {
  local mode=$1 src=$2 dest=$3 state=new
  rm -f -- "$dest".new.*
  if [[ -f $dest ]] && cmp -s -- "$src" "$dest" && [[ $(stat -c '%a %U:%G' "$dest") == "$(octal "$mode") root:root" ]]; then
    say "unchanged  $dest"
    return
  fi
  if [[ -e $dest ]]; then state=updated; fi
  install -m "$mode" -o root -g root -- "$src" "$dest.new.$$"
  mv -f -- "$dest.new.$$" "$dest"
  say "$state  $dest ($mode root:root)"
}

directory() {  # directory PATH: root:root 0755
  if [[ -d $1 && $(stat -c '%a %U:%G' "$1") == "755 root:root" ]]; then say "unchanged  $1/"; return; fi
  install -d -m 755 -o root -g root -- "$1"
  say "created or repaired  $1/ (755 root:root)"
}

# pip's cache goes to the temporary directory and is deleted with it. --no-cache-dir is not
# enough: the pip that pip starts to install the build requirements ignores it and would create
# /root/.cache/pip, which uninstall-client.sh does not know about (found with deploy-server.sh).
export PIP_CACHE_DIR=$WORK/pip-cache
pip_install() {
  "$OPT/venv/bin/python" -m pip install --quiet --disable-pip-version-check "$@"
}

# ---- 2. packages ------------------------------------------------------------------------------

echo "packages: ${PACKAGES[*]}"
export DEBIAN_FRONTEND=noninteractive   # tshark and wireshark would otherwise ask a question
apt-get update -qq || echo "warning: apt-get update failed, going on with the package lists that exist" >&2
apt-get -o DPkg::Lock::Timeout=120 install -y "${PACKAGES[@]}"

# ---- 3. /opt/busvpn ---------------------------------------------------------------------------

echo "$OPT"
directory "$OPT"
if [[ ! -x $OPT/venv/bin/pip ]]; then
  python3 -m venv --clear "$OPT/venv"
  say "created  $OPT/venv"
fi
have=$("$OPT/venv/bin/python" -I -c 'import importlib.metadata as m; print(m.version("python-pytun"))' 2>/dev/null || true)
if [[ $have == "$PYTUN" ]]; then
  say "unchanged  python-pytun $PYTUN"
else
  pip_install --only-binary=python-pytun "python-pytun==$PYTUN"
  say "installed  python-pytun $PYTUN (was: ${have:-none})"
fi
# pip builds in the directory it is given, so it gets a copy: the bundle stays as it is.
mkdir "$WORK/project"
cp -r "$HERE/src" "$HERE/pyproject.toml" "$WORK/project/"
pip_install --no-deps --force-reinstall "$WORK/project"
say "installed  busvpn (not editable)"
put 755 "$HERE/uninstall-client.sh" "$OPT/uninstall-client.sh"

# ---- 4. /etc/busvpn ---------------------------------------------------------------------------

echo "$ETC"
directory "$ETC"
put 644 "$HERE/client.toml" "$ETC/client.toml"
put 644 "$HERE/ca.crt" "$ETC/ca.crt"
put 644 "$CHAIN" "$ETC/client.chain.crt"
( umask 077; put 600 "$KEY" "$ETC/client.key" )

# ---- 5. check what was made -------------------------------------------------------------------

echo "checks"
# Only root may change the code and the trust files.
loose=$(find "$OPT" "$ETC" ! -type l \( ! -user root -o -perm /022 \) -print -quit)
[[ -z $loose ]] || die "$loose is not owned by root or can be written by others"
# The program reads the installed files the way it will at the start: the same loader and the
# same TLS set-up, with all their checks of owner and mode. Nothing connects.
"$OPT/venv/bin/python" -I - "$ETC/client.toml" <<'PY' || die "the installed client does not accept its own files (message above)"
import sys
from pathlib import Path

from busvpn.config import ConfigError, load_client_config
from busvpn.tls import TlsSetupError, client_context

try:
    config = load_client_config(Path(sys.argv[1]))
    client_context(config.ca, config.cert, config.key)
except (ConfigError, TlsSetupError) as exc:
    sys.exit(f"busvpn: {exc}")
print(f"  client.toml, certificate, key and CA are accepted: server {config.server}:{config.port}, name {config.server_name!r}")
PY
"$OPT/venv/bin/busvpn" client --help >/dev/null || die "$OPT/venv/bin/busvpn does not run"
say "busvpn runs; only root can write $OPT and $ETC"

# Quoted for the shell, so that the lines can be pasted. The tar is taken to lie next to the
# directory, as in deploy/klient.md; rm -f does not mind when it is not there.
cat <<EOF
installed, not started. Next:
  sudo $OPT/venv/bin/busvpn client --config $ETC/client.toml        (Ctrl+C stops it)
Delete the bundle now. It holds the private key of '$NAME', in the unpacked directory and in the
tar that scp copied:
  rm -rf -- $(printf '%q' "$HERE")
  rm -f -- $(printf '%q' "$(dirname "$HERE")/busvpn-client-$NAME.tar")
undo everything (the packages stay): sudo $OPT/uninstall-client.sh
EOF
