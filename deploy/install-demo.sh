#!/usr/bin/env bash
# Installs the extra identities of the live demo on the client VM (T24a, D38).
#
#   sudo ./install-demo.sh
#
# Run it inside the directory that the tar from deploy/demo-bundle.sh unpacks to. It makes
#   /etc/busvpn/demo/   root:root 0755, holding for each of demo-revoke, expired and rogue-ca
#                       NAME.chain.crt (root 0644) and NAME.key (root 0600)
# Nothing else: no package, no service, and no change to an interface, a route, the firewall or
# sysctl, so it is safe to run over SSH. It does not start the client. At the end it prints the
# command that starts the client with each identity (--cert and --key replace the ones of
# /etc/busvpn/client.toml).
#
# It refuses on the server VM, and where the client is not installed (install-client.sh comes
# first). Everything is checked before anything is changed: every key matches its certificate and
# is no CA key, demo-revoke is good for a client now, and expired and rogue-ca are refused for the
# reason that the demo shows (a bad one that verified would show nothing).
#
# Run again, it replaces the three identities and ends in the same state: that is also how a new
# demo-revoke arrives after the old one was revoked. A run that failed or was killed is repaired
# by running it again.
# Undo: sudo rm -rf /etc/busvpn/demo (sudo /opt/busvpn/uninstall-client.sh removes it as well)
set -Eeuo pipefail
umask 022   # what has to be private gets its mode from `install -m` and a umask of 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C

HERE=$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")
OPT=/opt/busvpn
ETC=/etc/busvpn
DEMO=$ETC/demo
NAMES=(demo-revoke expired rogue-ca)
# What openssl must say about each identity (the same table as deploy/demo-bundle.sh): the exact
# reason of the refusal, or "ok" for the one that has to get in.
declare -A WANT=(
  [demo-revoke]="ok"
  [expired]="certificate has expired"
  [rogue-ca]="self-signed certificate in certificate chain"
)

say() { echo "  $*"; }
die() { echo "install-demo.sh: $*" >&2; exit 1; }
trap 'echo "install-demo.sh: stopped at line $LINENO. Run it again to repair" >&2' ERR

for arg in "$@"; do
  case $arg in
    -h | --help) sed -n '2,22p' "$0"; exit 0 ;;
    *) echo "usage: ${0##*/}" >&2; exit 64 ;;
  esac
done
[[ $EUID -eq 0 ]] || { echo "run as root: sudo ./${0##*/}" >&2; exit 77; }

# ---- 1. look at everything before anything is changed ---------------------------------------

# The server VM has its own /opt/busvpn and /etc/busvpn: nothing of the demo belongs there.
for f in /etc/systemd/system/busvpn-server.service /etc/busvpn/server.toml /opt/busvpn/server-net.sh; do
  [[ ! -e $f ]] || die "$f exists, so this is the server VM. The demo identities are installed on the client VM"
done
for f in "$ETC/client.toml" "$ETC/ca.crt" "$OPT/venv/bin/busvpn"; do
  [[ -f $f ]] || die "$f is missing, so the client is not installed on this machine. Run install-client.sh first (deploy/klient.md, chapter 2)"
done
command -v openssl >/dev/null || die "openssl is missing: apt-get install openssl"

# check_identity NAME: the files of the bundle. Trust is the root CA of the main installation, the
# one that the client itself trusts. The client has no CRL, so revocation is not seen here:
# deploy/demo-bundle.sh checked it with the CRL, on the server.
check_identity() {
  local name=$1 chain=$HERE/$1.chain.crt key=$HERE/$1.key pub out got
  [[ -f $chain && ! -L $chain && -f $key && ! -L $key ]] \
    || die "$name.chain.crt or $name.key is missing or is a symbolic link: run this script inside the unpacked bundle of demo-bundle.sh"
  pub=$(openssl x509 -in "$chain" -noout -pubkey) || die "$name.chain.crt is not a certificate"
  [[ -n $pub && $pub == "$(openssl pkey -in "$key" -passin pass: -pubout 2>/dev/null)" ]] \
    || die "$name.key does not belong to $name.chain.crt, or it is encrypted"
  [[ $(openssl x509 -in "$chain" -noout -ext basicConstraints) == *CA:FALSE* ]] \
    || die "the certificate of $name is a CA certificate, so its key would be a CA key"
  if out=$(openssl verify -x509_strict -purpose sslclient -CAfile "$ETC/ca.crt" -untrusted "$chain" "$chain" 2>&1); then
    got=ok
  else
    got=$(sed -n 's/^error [0-9]* at [0-9]* depth lookup: //;T;p;q' <<<"$out")
    got=${got:-$(tr '\n' ' ' <<<"$out")}
  fi
  if [[ $got == "${WANT[$name]}" ]]; then return; fi
  if [[ $name == demo-revoke ]]; then
    die "the certificate of $name is not good now: $got. If it says 'not yet valid', the clock of this machine is behind (date -u; compare with the server VM). If it says 'unable to get local issuer certificate', the client here trusts another root CA than the PKI of this bundle (sha256sum $ETC/ca.crt on both machines)"
  fi
  die "$name: openssl says '$got', the demo needs '${WANT[$name]}'. The demo would not show what is planned, so nothing is installed. If it says 'unable to get local issuer certificate', the client here trusts another root CA than the PKI of this bundle"
}

files=""   # the six files that are installed, one per line
for name in "${NAMES[@]}"; do
  check_identity "$name"
  files+="$name.chain.crt"$'\n'"$name.key"$'\n'
done
files=$(sort <<<"${files%$'\n'}")
# No other key or certificate may lie there: an extra key would be one that was not checked.
found=$(find "$HERE" -mindepth 1 -maxdepth 1 \( -name '*.key' -o -name '*.chain.crt' \) -printf '%f\n' | sort)
[[ $found == "$files" ]] || die "$HERE does not hold exactly the keys and certificates of demo-bundle.sh: $(diff <(echo "$files") <(echo "$found") | tr '\n' ' ' || true)"

echo "install-demo.sh: ${NAMES[*]}, this machine's clock $(date -u '+%Y-%m-%d %H:%M:%S') UTC"

# ---- helpers (the same as in install-client.sh) -----------------------------------------------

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

# ---- 2. /etc/busvpn/demo ----------------------------------------------------------------------

echo "$DEMO"
directory "$DEMO"
for name in "${NAMES[@]}"; do
  put 644 "$HERE/$name.chain.crt" "$DEMO/$name.chain.crt"
  ( umask 077; put 600 "$HERE/$name.key" "$DEMO/$name.key" )
done

# ---- 3. check what was made -------------------------------------------------------------------

echo "checks"
[[ $(find "$DEMO" -mindepth 1 -printf '%f\n' | sort) == "$files" ]] \
  || die "$DEMO holds other files than the six of the bundle: $(find "$DEMO" -mindepth 1 -printf '%f ')"
# Only root may change what the client trusts and presents.
loose=$(find "$DEMO" ! -type l \( ! -user root -o -perm /022 \) -print -quit)
[[ -z $loose ]] || die "$loose is not owned by root or can be written by others"
# The program reads the installed files the way it will at the start: the same loader with the
# --cert and --key of the command line, and the same TLS set-up, with all their checks of owner
# and mode. Nothing connects.
args=()
for name in "${NAMES[@]}"; do args+=("$DEMO/$name.chain.crt" "$DEMO/$name.key"); done
"$OPT/venv/bin/python" -I - "$ETC/client.toml" "${args[@]}" <<'PY' || die "the installed client does not accept the demo files (message above)"
import sys
from pathlib import Path

from busvpn.config import ConfigError, load_client_config
from busvpn.tls import TlsSetupError, client_context

files = [Path(arg) for arg in sys.argv[2:]]
for cert, key in zip(files[0::2], files[1::2], strict=True):
    try:
        config = load_client_config(Path(sys.argv[1]), cert, key)
        client_context(config.ca, config.cert, config.key)
    except (ConfigError, TlsSetupError) as exc:
        sys.exit(f"busvpn: {exc}")
    print(f"  {cert.name.removesuffix('.chain.crt')}: certificate and key are accepted by the client")
PY

# One line per identity, to be pasted. The tar is taken to lie next to the directory, as in
# deploy/klient.md; rm -f does not mind when it is not there.
echo "installed, nothing started. Start the client with one of them:"
for name in "${NAMES[@]}"; do
  echo "  sudo $OPT/venv/bin/busvpn client --config $ETC/client.toml --cert $DEMO/$name.chain.crt --key $DEMO/$name.key"
done
cat <<EOF
Delete the bundle now. It holds the private keys of the three identities, in the unpacked directory
and in the tar that scp copied:
  rm -rf -- $(printf '%q' "$HERE")
  rm -f -- $(printf '%q' "$(dirname "$HERE")/busvpn-demo.tar")
undo: sudo rm -rf $DEMO
EOF
