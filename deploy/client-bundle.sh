#!/usr/bin/env bash
# Packs everything that one client VM needs into a single tar file (T22).
#
#   deploy/client-bundle.sh [--pki DIR] [--out DIR] CLIENT_NAME
#
# Runs on the server VM as the normal user, never as root. CLIENT_NAME is the name given to
# scripts/pki/issue.sh (client1 and client2 exist in the development PKI). --pki DIR takes
# another PKI directory (default: pki/ of the repository), --out DIR another place for the tar
# (default: ~/busvpn-bundles/, made with mode 0700, outside the repository).
#
# Writes OUT/busvpn-client-CLIENT_NAME.tar (mode 0600), which holds:
#   the root CA certificate, CLIENT_NAME.chain.crt and CLIENT_NAME.key, client.toml (from
#   deploy/client.toml), the source of the project (src/, pyproject.toml, no __pycache__), the
#   version of python-pytun of the repository's .venv, install-client.sh and uninstall-client.sh.
# No CA key, no root-ca.pass, no CRL and nothing from bad/ ever goes in.
#
# Everything is checked on the files that are about to be packed, and nothing is written to OUT
# but the finished tar: the key matches the certificate, the chain verifies for a client under
# strict X.509 with the CRLs of the PKI (so a revoked client gets no bundle), the tree holds
# nothing but the expected names, and no file but the client's own key holds a private key.
# Run again, it replaces the tar. The tar holds a private key: it travels over SSH only and is
# deleted after the installation (deploy/klient.md).
set -Eeuo pipefail
umask 077   # everything below is private; modes that must be wider are set with install -m
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C

HERE=$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")
ROOT=$(dirname "$HERE")
SERVER_VM_USER=$(id -un)
WORK=""

die() { echo "client-bundle.sh: $*" >&2; exit 1; }
usage() { echo "usage: ${0##*/} [--pki DIR] [--out DIR] CLIENT_NAME" >&2; exit 64; }
cleanup() { if [[ -n $WORK ]]; then rm -rf -- "$WORK"; fi; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP
trap 'echo "client-bundle.sh: stopped at line $LINENO, no tar was written" >&2' ERR

PKI_ARG="" OUT_ARG="" NAME=""
while (($#)); do
  case $1 in
    -h | --help) sed -n '2,22p' "$0"; exit 0 ;;
    --pki) (($# >= 2)) || usage; PKI_ARG=$2; shift 2 ;;
    --out) (($# >= 2)) || usage; OUT_ARG=$2; shift 2 ;;
    -*) usage ;;
    *) [[ -z $NAME ]] || usage; NAME=$1; shift ;;
  esac
done
[[ -n $NAME ]] || usage
[[ $EUID -ne 0 ]] || die "run as the normal user, not as root: the bundle holds a private key and belongs in your own directory"
# The name becomes a file name and, in the certificate, the identity of the client (the same rule
# as scripts/pki/common.sh), so it must not be able to name a path.
[[ $NAME =~ ^[a-z0-9][a-z0-9_-]{0,31}$ ]] \
  || die "bad client name $(printf '%q' "$NAME"): use 1 to 32 characters from a-z 0-9 - _, starting with a letter or digit"

# ---- 1. look at the sources before anything is written ----------------------------------------

[[ -d ${PKI_ARG:-$ROOT/pki} ]] || die "${PKI_ARG:-$ROOT/pki} is not a directory"
PKI=$(cd "${PKI_ARG:-$ROOT/pki}" && pwd -P)
for f in root/ca.crt clients/"$NAME".chain.crt clients/"$NAME".key crls.pem; do
  [[ -f $PKI/$f && ! -L $PKI/$f ]] \
    || die "$PKI/$f is missing or is a symbolic link. Is this a PKI made by scripts/pki/create.sh, and does the client exist? (scripts/pki/issue.sh $PKI $NAME)"
done
for f in client.toml server.toml install-client.sh uninstall-client.sh; do
  [[ -f $HERE/$f ]] || die "$HERE/$f is missing"
done

PYTUN=""   # the version of python-pytun in the repository's .venv, from its file name (as deploy-server.sh)
for d in "$ROOT"/.venv/lib/python3*/site-packages/python_pytun-*.dist-info; do
  if [[ -d $d ]]; then PYTUN=${d##*/python_pytun-}; PYTUN=${PYTUN%.dist-info}; break; fi
done
[[ -n $PYTUN ]] || die "no python-pytun in $ROOT/.venv, so there is no version to pin. Create it: python3 -m venv .venv && .venv/bin/pip install -e ."

# The tar must not end up where git can see it (*.tar is not ignored). realpath -m resolves links
# in the part that exists, so a link into the repository does not get past this.
OUT=$(realpath -m -- "${OUT_ARG:-${HOME:?}/busvpn-bundles}")
case $OUT/ in "$ROOT"/*) die "$OUT is inside the repository $ROOT. Take a directory outside it" ;; esac

# client.toml is what the client will read. The project's own loader reads it (so a mistake is
# found here, not on the client VM) and it is compared with what the server announces.
if ! summary=$("$ROOT/.venv/bin/python" -I - "$ROOT/src" "$HERE/client.toml" "$HERE/server.toml" 2>&1 <<'PY'
import sys
from pathlib import Path

sys.path.insert(0, sys.argv[1])
from busvpn.config import ConfigError, load_client_config, load_server_config

try:
    client = load_client_config(Path(sys.argv[2]))
    server = load_server_config(Path(sys.argv[3]))
except ConfigError as exc:
    sys.exit(str(exc))
wrong = []
if client.server != server.listen:
    wrong.append(f"the client connects to {client.server}, the server listens on {server.listen}")
if client.port != server.port:
    wrong.append(f"the client uses port {client.port}, the server {server.port}")
announced = server.welcome.address.network
if client.tunnel != announced:
    wrong.append(f"the client expects the tunnel {client.tunnel}, the server announces {announced}")
if set(client.lan) != set(server.lan):
    wrong.append(f"the client's lan is {sorted(map(str, client.lan))}, the server's is {sorted(map(str, server.lan))}")
if wrong:
    sys.exit("; ".join(wrong))
lan = ", ".join(map(str, client.lan))
print(f"{client.server}:{client.port} as {client.server_name!r}, tunnel {client.tunnel}, lan {lan}")
PY
); then
  die "deploy/client.toml does not load, or does not fit deploy/server.toml: $summary"
fi

# ---- 2. put the files in a private work directory, and check what is there --------------------

mkdir -p -- "$OUT"   # umask 077: new directories are 700
[[ -O $OUT && $(stat -c %a "$OUT") == 700 ]] || die "$OUT must be your own directory with mode 700 (chmod 700 $OUT)"
rm -rf -- "$OUT"/.work.*   # what a killed run left behind
WORK=$(mktemp -d "$OUT/.work.XXXXXX")
B=$WORK/busvpn-client-$NAME
mkdir -m 700 "$B"

install -m 644 "$PKI/root/ca.crt" "$B/ca.crt"
install -m 644 "$PKI/clients/$NAME.chain.crt" "$B/$NAME.chain.crt"
install -m 600 "$PKI/clients/$NAME.key" "$B/$NAME.key"
install -m 644 "$HERE/client.toml" "$B/client.toml"
install -m 755 "$HERE/install-client.sh" "$HERE/uninstall-client.sh" "$B/"
echo "$PYTUN" > "$B/pytun-version.txt"
chmod 644 "$B/pytun-version.txt"
tar -C "$ROOT" --exclude=__pycache__ --exclude='*.egg-info' -cf - src pyproject.toml | tar -C "$B" -xf -
find "$B/src" -type d -exec chmod 755 {} +
find "$B/src" -type f -exec chmod 644 {} +
chmod 644 "$B/pyproject.toml"

# Only these names, nothing else (a file that was not planned is a file that was not checked).
expected=$(printf '%s\n' ca.crt client.toml install-client.sh pyproject.toml pytun-version.txt src uninstall-client.sh "$NAME.chain.crt" "$NAME.key" | sort)
found=$(find "$B" -mindepth 1 -maxdepth 1 -printf '%f\n' | sort)
[[ $found == "$expected" ]] || die "the bundle would hold other files than planned: $(diff <(echo "$expected") <(echo "$found") | tr '\n' ' ')"
# The forbidden things, by name and by content: a CA key, the root passphrase, anything from bad/,
# CRLs, and every private key except the one of this client. The names catch a file that is
# planned by mistake; the content check still holds when somebody puts a key under another name.
forbidden=$(find "$B" \( -iname '*.key' -o -iname '*.pass' -o -iname '*.pem' -o -iname '*.crl' \
  -o -iname 'bad' -o -iname 'root-ca*' \) ! -path "$B/$NAME.key" -print -quit)
[[ -z $forbidden ]] || die "${forbidden#"$WORK"/} must never go into a bundle (a CA key, a passphrase, a CRL or a file of bad/)"
leak=$(grep -rIl -e '-----BEGIN [A-Z ]*PRIVATE KEY-----' "$B" --exclude="$NAME.key" || true)
[[ -z $leak ]] || die "a private key is in ${leak#"$WORK"/}, which is not the key of $NAME"
# src/ holds Python files only, and there is no symbolic link anywhere.
odd=$(find "$B" \( -type l -o \( -path "$B/src/*" ! -type d ! -name '*.py' \) \) -print -quit)
[[ -z $odd ]] || die "${odd#"$WORK"/} must not go into the bundle (a link, or not a Python file)"
[[ $(grep -c -e '-----BEGIN CERTIFICATE-----' "$B/ca.crt") == 1 ]] \
  || die "ca.crt must hold exactly one certificate, the root CA (the client trusts nothing else)"

# The certificate is for this name, the key belongs to it, and the chain is good for a client
# under strict X.509 with the CRLs: the checks the server makes, here instead of at the first
# connection.
cn=$(openssl x509 -in "$B/$NAME.chain.crt" -noout -subject -nameopt RFC2253 | sed -n 's/^subject=\(.*,\)\{0,1\}CN=\([^,]*\).*/\2/p')
[[ $cn == "$NAME" ]] || die "$NAME.chain.crt is the certificate of '$cn', not of '$NAME'"
[[ $(openssl x509 -in "$B/$NAME.chain.crt" -noout -pubkey) == "$(openssl pkey -in "$B/$NAME.key" -passin pass: -pubout 2>/dev/null)" ]] \
  || die "$NAME.key does not belong to $NAME.chain.crt, or it is encrypted (this script does not handle a passphrase)"
if ! verdict=$(openssl verify -x509_strict -crl_check_all -CRLfile "$PKI/crls.pem" -purpose sslclient \
    -CAfile "$B/ca.crt" -untrusted "$B/$NAME.chain.crt" "$B/$NAME.chain.crt" 2>&1); then
  die "the certificate of $NAME does not verify against ca.crt and crls.pem: $(sed -n 's/^error [0-9]* at [0-9]* depth lookup: //p' <<<"$verdict" | head -1)"
fi

# ---- 3. the tar --------------------------------------------------------------------------------

# Owner 0: if the client VM's user unpacks with sudo, the files are root's and not a stranger's.
tar -C "$WORK" --owner=0 --group=0 --numeric-owner --sort=name -cf "$WORK/bundle.tar" "busvpn-client-$NAME"
chmod 600 "$WORK/bundle.tar"
TAR=$OUT/busvpn-client-$NAME.tar
mv -f -- "$WORK/bundle.tar" "$TAR"

cat <<EOF
bundle for '$NAME' (checked: key matches, chain verifies for a client with the CRLs, no CA key)
  $TAR  ($(stat -c %a "$TAR"), $(tar -tf "$TAR" | wc -l) entries, $(stat -c %s "$TAR") bytes)
  certificate: $(openssl x509 -in "$B/$NAME.chain.crt" -noout -serial -enddate | tr '\n' ' ')
  client.toml: $summary
  python-pytun $PYTUN
The tar holds the private key of '$NAME': it travels over SSH only and is deleted after the
installation. On the client VM (deploy/klient.md):
  scp $SERVER_VM_USER@$(sed -n 's/^server = "\([0-9.]*\)".*/\1/p' "$HERE/client.toml"):$TAR .
EOF

# F35: two things for a person to compare by eye on the client VM. The tar carries the trust anchor
# and code that root installs, and travels by scp after a first-use "yes" to the host key. The
# fingerprints are what scp shows at that question; the checksum is what the client must get for
# the tar. Reading them must not fail the script: the tar is finished at this point.
echo "Compare by eye on the client VM, before you trust what arrived:"
echo "  1. host key fingerprint, when scp asks 'Are you sure you want to continue connecting':"
shown=""
for k in /etc/ssh/ssh_host_*_key.pub; do
  if [[ -r $k ]]; then echo "     $(ssh-keygen -lf "$k" 2>&1 || true)"; shown=1; fi
done
[[ -n $shown ]] || echo "     no readable /etc/ssh/ssh_host_*_key.pub here: do not answer yes, look for the key by hand"
echo "  2. checksum, with sha256sum on the client VM before tar -xf:"
echo "     $(cd "$OUT" && sha256sum "${TAR##*/}")"
