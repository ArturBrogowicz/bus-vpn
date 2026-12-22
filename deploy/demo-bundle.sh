#!/usr/bin/env bash
# Packs the extra client identities of the live demo into one tar (T24a, D38).
#
#   deploy/demo-bundle.sh [--pki DIR] [--out DIR]
#
# Runs on the server VM as the normal user, never as root. --pki DIR takes another PKI directory
# (default: pki/ of the repository), --out DIR another place for the tar (default:
# ~/busvpn-bundles/, made with mode 0700, outside the repository).
#
# The client VM shows three identities next to its own one (bus-client):
#   demo-revoke  issued here by scripts/pki/issue.sh. It connects, is revoked live with
#                deploy/publish-crl.sh demo-revoke, and is refused after that.
#   expired      pki/bad/expired: refused, the certificate has expired.
#   rogue-ca     pki/bad/rogue-ca: refused, the CA that issued it is not ours.
# If demo-revoke is missing, revoked or expired, a new one is issued and the script says
# "re-issued", otherwise "kept". The new certificate has a new serial number and the CRL of the
# server lists the old one only, so the server needs no action: no restart, no new CRL.
#
# Writes OUT/busvpn-demo.tar (mode 0600) with the directory busvpn-demo/: the three NAME.chain.crt
# and NAME.key, and install-demo.sh. A CA key, a CRL and any other file never go in.
#
# Everything is checked on the files that are about to be packed, and nothing is written to OUT
# but the finished tar. Every key matches its certificate, and no certificate is a CA. demo-revoke
# verifies for a client with the root CA and the CRLs of the PKI. expired and rogue-ca are refused
# for exactly the reason that the demo shows: an identity that suddenly verifies would show
# nothing. The two bad ones are checked before demo-revoke is issued, so a failure leaves the PKI
# as it was. Run again, it replaces the tar. The tar holds private keys: it travels over SSH only
# and is deleted after the installation (deploy/klient.md, chapter 6).
set -Eeuo pipefail
umask 077   # everything below is private; modes that must be wider are set with install -m
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C

HERE=$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")
ROOT=$(dirname "$HERE")
SERVER_VM_USER=$(id -un)
NAMES=(demo-revoke expired rogue-ca)
# What openssl must say about each identity, as the server's checks see it: the exact reason of
# the refusal, or "ok" for the identity that has to get in.
declare -A WANT=(
  [demo-revoke]="ok"
  [expired]="certificate has expired"
  [rogue-ca]="self-signed certificate in certificate chain"
)
WORK=""

die() { echo "demo-bundle.sh: $*" >&2; exit 1; }
usage() { echo "usage: ${0##*/} [--pki DIR] [--out DIR]" >&2; exit 64; }
cleanup() { if [[ -n $WORK ]]; then rm -rf -- "$WORK"; fi; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP
trap 'echo "demo-bundle.sh: stopped at line $LINENO, no tar was written" >&2' ERR

PKI_ARG="" OUT_ARG=""
while (($#)); do
  case $1 in
    -h | --help) sed -n '2,28p' "$0"; exit 0 ;;
    --pki) (($# >= 2)) || usage; PKI_ARG=$2; shift 2 ;;
    --out) (($# >= 2)) || usage; OUT_ARG=$2; shift 2 ;;
    *) usage ;;
  esac
done
[[ $EUID -ne 0 ]] || die "run as the normal user, not as root: the bundle holds private keys and belongs in your own directory"

# ---- 1. look at the sources before anything is written ----------------------------------------

[[ -d ${PKI_ARG:-$ROOT/pki} ]] || die "${PKI_ARG:-$ROOT/pki} is not a directory"
PKI=$(cd "${PKI_ARG:-$ROOT/pki}" && pwd -P)
for f in root/ca.crt crls.pem bad/expired.chain.crt bad/expired.key bad/rogue-ca.chain.crt bad/rogue-ca.key; do
  [[ -f $PKI/$f && ! -L $PKI/$f ]] \
    || die "$PKI/$f is missing or is a symbolic link. Is this a PKI made by scripts/pki/create.sh?"
done
for f in client.toml install-demo.sh; do
  [[ -f $HERE/$f ]] || die "$HERE/$f is missing"
done
[[ -x $ROOT/scripts/pki/issue.sh ]] || die "$ROOT/scripts/pki/issue.sh is missing"

# The tar must not end up where git can see it (*.tar is not ignored). realpath -m resolves links
# in the part that exists, so a link into the repository does not get past this.
OUT=$(realpath -m -- "${OUT_ARG:-${HOME:?}/busvpn-bundles}")
case $OUT/ in "$ROOT"/*) die "$OUT is inside the repository $ROOT. Take a directory outside it" ;; esac

# ---- helpers ----------------------------------------------------------------------------------

# What openssl says about a client certificate chain: "ok", or the reason of the refusal. The same
# checks as the server makes: strict X.509, the purpose, the CRL of every CA in the chain, and
# the root alone as the trust anchor. The chain file is passed as "untrusted" because that is
# what a TLS peer sends.
verdict() {  # CHAIN_FILE
  local out got
  if out=$(openssl verify -x509_strict -crl_check_all -CRLfile "$PKI/crls.pem" -purpose sslclient \
      -CAfile "$PKI/root/ca.crt" -untrusted "$1" "$1" 2>&1); then
    echo ok
    return
  fi
  got=$(sed -n 's/^error [0-9]* at [0-9]* depth lookup: //;T;p;q' <<<"$out")
  echo "${got:-$(tr '\n' ' ' <<<"$out")}"
}

# The files of NAME in the bundle directory: the key belongs to the certificate, the certificate
# is not a CA (so the key is no CA key), and openssl says what the demo needs it to say.
check_identity() {  # NAME
  local name=$1 chain=$B/$1.chain.crt key=$B/$1.key pub got
  pub=$(openssl x509 -in "$chain" -noout -pubkey) || die "$name.chain.crt is not a certificate"
  [[ -n $pub && $pub == "$(openssl pkey -in "$key" -passin pass: -pubout 2>/dev/null)" ]] \
    || die "$name.key does not belong to $name.chain.crt, or it is encrypted (this script does not handle a passphrase)"
  [[ $(openssl x509 -in "$chain" -noout -ext basicConstraints) == *CA:FALSE* ]] \
    || die "the certificate of $name is a CA certificate, so its key would be a CA key"
  got=$(verdict "$chain")
  if [[ $got != "${WANT[$name]}" ]]; then
    if [[ $name == demo-revoke ]]; then
      die "$name: openssl says '$got', the demo needs '${WANT[$name]}'. Check the PKI: scripts/pki/check.sh $PKI (a CRL that has run out: scripts/pki/refresh-crl.sh $PKI)"
    fi
    die "$name: openssl says '$got', the demo needs '${WANT[$name]}'. The demo would not show what is planned, so nothing is packed"
  fi
}

# ---- 2. the work directory, and the two bad identities ----------------------------------------

mkdir -p -- "$OUT"   # umask 077: new directories are 700
[[ -O $OUT && $(stat -c %a "$OUT") == 700 ]] || die "$OUT must be your own directory with mode 700 (chmod 700 $OUT)"
rm -rf -- "$OUT"/.work.*   # what a killed run left behind
WORK=$(mktemp -d "$OUT/.work.XXXXXX")
B=$WORK/busvpn-demo
mkdir -m 700 "$B"

for name in expired rogue-ca; do
  install -m 644 "$PKI/bad/$name.chain.crt" "$B/$name.chain.crt"
  install -m 600 "$PKI/bad/$name.key" "$B/$name.key"
  check_identity "$name"
done

# ---- 3. demo-revoke: keep it, or issue it anew ------------------------------------------------

DEMO=demo-revoke
src_chain=$PKI/clients/$DEMO.chain.crt
src_key=$PKI/clients/$DEMO.key
why=""   # why a new one is needed; empty: the present one is kept
if [[ ! -e $src_chain && ! -e $src_key ]]; then
  why="there was none"
else
  for f in "$src_chain" "$src_key"; do
    [[ -f $f && ! -L $f ]] || die "$f is missing or is a symbolic link (one file of the pair is gone: look in $PKI/clients/ and $PKI/clients/revoked/)"
  done
  now=$(verdict "$src_chain")
  case $now in
    ok) ;;
    "certificate revoked") why="the old one was revoked" ;;
    "certificate has expired") why="the old one had expired" ;;
    *) die "the certificate of $DEMO fails for a reason that a new certificate would not cure: $now. See scripts/pki/check.sh $PKI" ;;
  esac
fi
if [[ -n $why ]]; then
  # issue.sh lets a revoked or expired name have a new certificate, with a new key and a new serial,
  # and moves the old files to clients/revoked/. It refuses a name that still has a valid one.
  if ! issued=$("$ROOT/scripts/pki/issue.sh" "$PKI" "$DEMO" 2>&1); then
    die "scripts/pki/issue.sh refused to issue $DEMO: $issued"
  fi
  issued=${issued%%$'\ngive '*}   # its last lines tell what to hand over to a client, which is not this
  mapfile -t lines <<<"$issued"
  printf '  issue.sh: %s\n' "${lines[@]}"
  state="re-issued ($why)"
else
  state="kept"
fi
install -m 644 "$src_chain" "$B/$DEMO.chain.crt"
install -m 600 "$src_key" "$B/$DEMO.key"
install -m 755 "$HERE/install-demo.sh" "$B/install-demo.sh"
check_identity "$DEMO"
cn=$(openssl x509 -in "$B/$DEMO.chain.crt" -noout -subject -nameopt RFC2253 | sed -n 's/^subject=\(.*,\)\{0,1\}CN=\([^,]*\).*/\2/p')
[[ $cn == "$DEMO" ]] || die "$DEMO.chain.crt is the certificate of '$cn', not of '$DEMO'"

# ---- 4. what is in the bundle directory -------------------------------------------------------

# Only these names, nothing else (a file that was not planned is a file that was not checked).
planned=install-demo.sh
excludes=()   # grep: the three keys are the only files that may hold a private key
for name in "${NAMES[@]}"; do
  planned+=$'\n'"$name.chain.crt"$'\n'"$name.key"
  excludes+=(--exclude="$name.key")
done
expected=$(sort <<<"$planned")
found=$(find "$B" -mindepth 1 -printf '%f\n' | sort)
[[ $found == "$expected" ]] || die "the bundle would hold other files than planned: $(diff <(echo "$expected") <(echo "$found") | tr '\n' ' ' || true)"
# By name (a CA key, the root passphrase, a CRL) and by content (a private key under another name,
# or a second one in a file). Every key file holds exactly one key, and no other file holds one.
forbidden=$(find "$B" \( -iname 'ca.*' -o -iname '*.pass' -o -iname '*.pem' -o -iname '*.crl' -o -iname 'root-ca*' \) -print -quit)
[[ -z $forbidden ]] || die "${forbidden#"$WORK"/} must never go into a bundle (a CA key or certificate, a passphrase or a CRL)"
leak=$(grep -rIl -e '-----BEGIN [A-Z ]*PRIVATE KEY-----' "$B" "${excludes[@]}" || true)
[[ -z $leak ]] || die "a private key is in ${leak#"$WORK"/}, which is not one of the three keys"
for name in "${NAMES[@]}"; do
  [[ $(grep -c -e '-----BEGIN [A-Z ]*PRIVATE KEY-----' "$B/$name.key") == 1 ]] || die "$name.key must hold exactly one private key"
done
[[ $(find "$B" -type l -print -quit) == "" ]] || die "there is a symbolic link in the bundle"

# ---- 5. the tar --------------------------------------------------------------------------------

# Owner 0: if the client VM's user unpacks with sudo, the files are root's and not a stranger's.
tar -C "$WORK" --owner=0 --group=0 --numeric-owner --sort=name -cf "$WORK/bundle.tar" busvpn-demo
chmod 600 "$WORK/bundle.tar"
TAR=$OUT/busvpn-demo.tar
mv -f -- "$WORK/bundle.tar" "$TAR"

cat <<EOF
demo identities (checked: keys match, no CA key, demo-revoke verifies with the CRL, the two bad ones are refused for the planned reason)
  $DEMO: $state, $(openssl x509 -in "$B/$DEMO.chain.crt" -noout -serial -enddate | tr '\n' ' ')
  expired:  refused, ${WANT[expired]}
  rogue-ca: refused, ${WANT[rogue-ca]}
  $TAR  ($(stat -c %a "$TAR"), $(tar -tf "$TAR" | wc -l) entries, $(stat -c %s "$TAR") bytes)
After a re-issue the server needs nothing: the new certificate has a new serial number that the
CRL in /etc/busvpn does not list. The tar holds private keys: it travels over SSH only and is
deleted after the installation. On the client VM (deploy/klient.md, chapter 6):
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
