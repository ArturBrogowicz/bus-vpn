#!/usr/bin/env bash
# Installs the VPN server on this machine as two systemd units, and says what it changed (T21).
#
#   sudo -n deploy/deploy-server.sh [PKI_DIR]     PKI_DIR defaults to pki/ of the repository
#
# What it makes (all of it is removed by undeploy-server.sh, which can run twice):
#   account busvpn          no login shell, no home directory, runs the server
#   /opt/busvpn/            root:root 0755: a venv with the project (not editable) and python-pytun,
#                           server-net.sh, busvpn-lan.sh, the web page of the demo LAN
#   /etc/busvpn/            root:root 0755: server.toml, ca.crt, crls.pem, server.chain.crt (root 0644),
#                           server.key (busvpn 0600)
#   /etc/systemd/system/    busvpn-lan.service and busvpn-server.service, not enabled at boot
# Only those four files of the PKI are copied. No CA key and nothing from bad/ ever leaves PKI_DIR.
#
# It stops both units while it works and does not start them. It touches no interface, route,
# firewall rule or sysctl: that happens only when the units run (server-net.sh, busvpn-lan.sh).
# Run again, it brings code and files up to date and ends in the same state. A run that failed or
# was killed is repaired by running it again. Needs internet access to PyPI, for pip.
set -Eeuo pipefail
# 022, not 077: the venv and the code must be readable by the service account. Everything that
# has to be private gets its mode from `install -m`.
umask 022
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C

HERE=$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")
ROOT=$(dirname "$HERE")
OPT=/opt/busvpn
ETC=/etc/busvpn
UNITS=/etc/systemd/system
ACCOUNT=busvpn
SERVER_NAME=vpn.bus.lab   # the name in the server certificate (scripts/pki/common.sh)
WORK=""

say() { echo "  $*"; }
die() { echo "deploy-server.sh: $*" >&2; exit 1; }
cleanup() { if [[ -n $WORK ]]; then rm -rf -- "$WORK"; fi; }
trap cleanup EXIT
trap 'echo "deploy-server.sh: stopped at line $LINENO. Run it again to repair, or undeploy-server.sh to remove everything" >&2' ERR

case ${1:-} in -h | --help) sed -n '2,18p' "$0"; exit 0 ;; esac
(($# <= 1)) || { echo "usage: ${0##*/} [PKI_DIR]" >&2; exit 64; }
[[ $EUID -eq 0 ]] || { echo "run as root: sudo -n ${0}" >&2; exit 77; }

# ---- 1. look at everything before anything is changed ---------------------------------------

[[ -d ${1:-$ROOT/pki} ]] || die "${1:-$ROOT/pki} is not a directory"
PKI=$(cd "${1:-$ROOT/pki}" && pwd)

pytun_version() {  # the version of python-pytun in the repository's .venv, from its file name
  local d
  for d in "$ROOT"/.venv/lib/python3*/site-packages/python_pytun-*.dist-info; do
    if [[ -d $d ]]; then d=${d##*/python_pytun-}; echo "${d%.dist-info}"; return; fi
  done
}
PYTUN=$(pytun_version)
[[ -n $PYTUN ]] || die "no python-pytun in $ROOT/.venv, so there is no version to pin. Create it: python3 -m venv .venv && .venv/bin/pip install -e ."

for f in root/ca.crt crls.pem server/server.chain.crt server/server.key; do
  [[ -f $PKI/$f ]] || die "$PKI/$f is missing: this is not a PKI made by scripts/pki/create.sh"
done
# The key belongs to the certificate, and the chain is good for a server called $SERVER_NAME under
# strict X.509 with the CRLs, which is what every client will check. Better to learn it here than
# from a client that cannot connect.
[[ $(openssl x509 -in "$PKI/server/server.chain.crt" -noout -pubkey) == "$(openssl pkey -in "$PKI/server/server.key" -passin pass: -pubout)" ]] \
  || die "$PKI/server/server.key does not belong to server.chain.crt, or it is encrypted (the service cannot ask for a passphrase)"
if ! verdict=$(openssl verify -x509_strict -crl_check_all -CRLfile "$PKI/crls.pem" -purpose sslserver \
    -verify_hostname "$SERVER_NAME" -CAfile "$PKI/root/ca.crt" \
    -untrusted "$PKI/server/server.chain.crt" "$PKI/server/server.chain.crt" 2>&1); then
  die "the server certificate does not verify against $PKI/root/ca.crt and crls.pem: $verdict"
fi
python3 -c 'import sys, venv; sys.exit(sys.version_info < (3, 13))' || die "python3 is older than 3.13 or has no venv module (apt-get install python3-venv)"
for tool in ip nft setpriv systemctl useradd; do command -v "$tool" >/dev/null || die "$tool is not installed"; done
# The firewall rule that keeps the home LAN away from the VPN port (F30) names the port in
# server-net.sh. A different port in server.toml would leave the real port without that rule.
FW_PORT=$(sed -n 's/^VPN_PORT=\([0-9]*\).*/\1/p' "$HERE/server-net.sh")
[[ -n $FW_PORT && $FW_PORT == "$(sed -n 's/^port = \([0-9]*\).*/\1/p' "$HERE/server.toml")" ]] \
  || die "VPN_PORT in server-net.sh and port in server.toml differ (or one is missing); the firewall rule would protect the wrong port"
LISTEN=$(sed -n 's/^listen = "\([0-9.]*\)".*/\1/p' "$HERE/server.toml")
if [[ -z $(ip -4 addr show to "$LISTEN") ]]; then
  echo "warning: $LISTEN is not an address of this machine; the server cannot start before it is" >&2
fi

WORK=$(mktemp -d)
echo "deploy-server.sh: PKI $PKI, python-pytun $PYTUN"

# ---- helpers ----------------------------------------------------------------------------------

octal() { printf '%o' "$((8#$1))"; }  # 0644 -> 644, the way stat prints a mode

# put MODE OWNER:GROUP SOURCE DEST. The new content is written next to DEST and renamed over it, so
# that nobody (the server reads crls.pem for every connection) sees a half-written file.
put() {
  local mode=$1 owner=$2 src=$3 dest=$4 state=new
  rm -f -- "$dest".new.*
  if [[ -f $dest ]] && cmp -s -- "$src" "$dest" && [[ $(stat -c '%a %U:%G' "$dest") == "$(octal "$mode") $owner" ]]; then
    say "unchanged  $dest"
    return
  fi
  if [[ -e $dest ]]; then state=updated; fi
  install -m "$mode" -o "${owner%:*}" -g "${owner#*:}" -- "$src" "$dest.new.$$"
  mv -f -- "$dest.new.$$" "$dest"
  say "$state  $dest ($mode $owner)"
}

directory() {  # directory MODE OWNER:GROUP PATH
  local mode=$1 owner=$2 path=$3
  if [[ -d $path && $(stat -c '%a %U:%G' "$path") == "$(octal "$mode") $owner" ]]; then say "unchanged  $path/"; return; fi
  install -d -m "$mode" -o "${owner%:*}" -g "${owner#*:}" -- "$path"
  say "created or repaired  $path/ ($mode $owner)"
}

# pip's cache goes to the temporary directory and is deleted with it. --no-cache-dir is not enough:
# the pip that pip starts to install the build requirements ignores it and would create
# /root/.cache/pip, which undeploy-server.sh does not know about (found in stage 2).
export PIP_CACHE_DIR=$WORK/pip-cache
pip_install() {
  "$OPT/venv/bin/python" -m pip install --quiet --disable-pip-version-check "$@"
}

# ---- 2. stop ----------------------------------------------------------------------------------

echo "stop the units"
for unit in busvpn-server.service busvpn-lan.service; do  # the server first: it requires the LAN
  systemctl cat "$unit" >/dev/null 2>&1 || continue
  if systemctl is-active --quiet "$unit"; then say "stopping $unit"; fi
  systemctl stop "$unit"
done

# ---- 3. account and /opt/busvpn ---------------------------------------------------------------

echo "account"
if id -u "$ACCOUNT" >/dev/null 2>&1; then
  say "unchanged  $ACCOUNT exists, uid $(id -u "$ACCOUNT")"
else
  useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --no-log-init "$ACCOUNT"
  say "created  account $ACCOUNT, uid $(id -u "$ACCOUNT"), no login shell, no home directory"
fi

echo "$OPT"
directory 0755 root:root "$OPT"
directory 0755 root:root "$OPT/www"
put 0755 root:root "$HERE/server-net.sh" "$OPT/server-net.sh"
put 0755 root:root "$HERE/busvpn-lan.sh" "$OPT/busvpn-lan.sh"
cat > "$WORK/index.html" <<'HTML'
<!doctype html>
<html>
<head><meta charset="utf-8"><title>BUS VPN: private LAN</title></head>
<body>
<h1>BUS VPN: private LAN</h1>
<p>This page is on 10.10.20.2, behind the VPN server. You see it because your traffic came through the tunnel.</p>
</body>
</html>
HTML
put 0644 root:root "$WORK/index.html" "$OPT/www/index.html"

if [[ ! -x $OPT/venv/bin/pip ]]; then
  python3 -m venv --clear "$OPT/venv"
  say "created  $OPT/venv"
fi
have=$("$OPT/venv/bin/python" -I -c 'import importlib.metadata as m; print(m.version("python-pytun"))' 2>/dev/null || true)
if [[ $have == "$PYTUN" ]]; then
  say "unchanged  python-pytun $PYTUN"
else
  # Only a wheel: a source package would run its setup.py as root (F39); PyPI has a cp313 wheel for x86_64.
  pip_install --only-binary=python-pytun "python-pytun==$PYTUN"
  say "installed  python-pytun $PYTUN (was: ${have:-none})"
fi
# pip builds in the directory it is given, so it gets a copy: the repository stays as it is.
mkdir "$WORK/project"
cp -r "$ROOT/src" "$ROOT/pyproject.toml" "$WORK/project/"
find "$WORK/project" -name __pycache__ -prune -exec rm -rf {} +
pip_install --no-deps --force-reinstall "$WORK/project"
say "installed  busvpn from $ROOT/src (not editable)"

# ---- 4. /etc/busvpn ---------------------------------------------------------------------------

echo "$ETC"
directory 0755 root:root "$ETC"
put 0644 root:root "$HERE/server.toml" "$ETC/server.toml"
put 0644 root:root "$PKI/root/ca.crt" "$ETC/ca.crt"
put 0644 root:root "$PKI/crls.pem" "$ETC/crls.pem"
put 0644 root:root "$PKI/server/server.chain.crt" "$ETC/server.chain.crt"
( umask 077; put 0600 "$ACCOUNT:$ACCOUNT" "$PKI/server/server.key" "$ETC/server.key" )

# ---- 5. units ---------------------------------------------------------------------------------

echo "$UNITS"
put 0644 root:root "$HERE/systemd/busvpn-lan.service" "$UNITS/busvpn-lan.service"
put 0644 root:root "$HERE/systemd/busvpn-server.service" "$UNITS/busvpn-server.service"
systemctl daemon-reload
say "systemd has read the units (daemon-reload)"

# ---- 6. check what was made -------------------------------------------------------------------

echo "checks"
# Only root may change the code and the trust files; the one exception is the server's own key.
loose=$(find "$OPT" "$ETC" ! -type l \( ! -user root -o -perm /022 \) ! -path "$ETC/server.key" -print -quit)
[[ -z $loose ]] || die "$loose is not owned by root or can be written by others"
as_service() { setpriv --reuid="$ACCOUNT" --regid="$ACCOUNT" --clear-groups "$@"; }
as_service "$OPT/venv/bin/busvpn" --help >/dev/null || die "the account $ACCOUNT cannot run $OPT/venv/bin/busvpn"
as_service test -r "$ETC/server.key" || die "the account $ACCOUNT cannot read $ETC/server.key"
say "$ACCOUNT can run busvpn and read its key; only root can write /opt/busvpn and /etc/busvpn"
for key in "$PKI/root/ca.key" "$PKI/intermediate/ca.key"; do
  if [[ -e $key ]] && as_service test -r "$key"; then
    echo "WARNING: $ACCOUNT can read $key, but the CA keys must stay out of its reach (D13)" >&2
  fi
done

cat <<EOF
deployed, not started and not enabled at boot. Next:
  sudo systemctl start busvpn-server.service     (starts busvpn-lan.service first)
  sudo systemctl status busvpn-server.service busvpn-lan.service
  sudo journalctl -u busvpn-server.service -f
  sudo systemctl stop busvpn-server.service busvpn-lan.service
undo everything: sudo -n $HERE/undeploy-server.sh
EOF
