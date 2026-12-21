#!/usr/bin/env bash
# Revokes a client and puts the result into effect on the server VM, in one command (T21, F3, F12).
#
#   deploy/publish-crl.sh [--pki PKI_DIR] CLIENT_NAME      run as the normal user, not with sudo
#
# 1. scripts/pki/revoke.sh signs a new CRL with the intermediate key and writes PKI_DIR/crls.pem.
#    It runs as the owner of PKI_DIR, so that no file of the PKI becomes root's.
# 2. The new crls.pem goes to /etc/busvpn/crls.pem by writing a temporary file in /etc/busvpn and
#    renaming it over the old one. The server reads that file for every new connection, so it
#    never sees a missing or half-written file (F12). Never rm and cp.
# 3. busvpn-server.service is restarted if it runs. The server checks the CRL at the handshake
#    only, so a session that is already open would otherwise go on (D14, F3). The restart ends it,
#    and every other client connects again by itself.
#
# PKI_DIR defaults to pki/ of the repository. Run twice, it does the same again: revoke.sh says
# "already revoked", and a run that stopped before the install is completed by the next one.
# Needs sudo (without a password) for step 2 and 3 only.
set -Eeuo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C

HERE=$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")
ROOT=$(dirname "$HERE")
ETC=/etc/busvpn
UNIT=busvpn-server.service

die() { echo "publish-crl.sh: $*" >&2; exit 1; }
usage() { echo "usage: ${0##*/} [--pki PKI_DIR] CLIENT_NAME" >&2; exit 64; }

pki=$ROOT/pki
while (($#)); do
  case $1 in
    --pki) (($# >= 2)) || usage; pki=$2; shift 2 ;;
    -h | --help) sed -n '2,17p' "$0"; exit 0 ;;
    -*) usage ;;
    *) break ;;
  esac
done
(($# == 1)) || usage
name=$1
[[ -d $pki ]] || die "$pki is not a directory"
pki=$(cd "$pki" && pwd)

as_root() { if [[ $EUID -eq 0 ]]; then "$@"; else sudo -n "$@"; fi; }
owner=$(stat -c %U "$pki")
as_owner() {  # the CA files stay the owner's: run as root, a new index.txt or .tmp would be root's
  if [[ $EUID -eq 0 && $owner != root ]]; then runuser -u "$owner" -- "$@"; else "$@"; fi
}

# Without a deployment there is nothing to publish to. Better to learn it before the revocation.
[[ -d $ETC ]] || die "$ETC does not exist: deploy first with deploy/deploy-server.sh"

as_owner "$ROOT/scripts/pki/revoke.sh" "$pki" "$name"

# The name of the temporary file starts with a dot and ends in .new, so nothing reads it by accident.
# The script in single quotes is meant to be: $1 and $2 are the arguments of that inner bash.
# shellcheck disable=SC2016
as_root bash -c '
  set -e
  tmp=$(mktemp "$2/.crls.pem.XXXXXX.new")
  install -m 0644 -o root -g root -- "$1" "$tmp"
  mv -f -- "$tmp" "$2/crls.pem"
' _ "$pki/crls.pem" "$ETC"
cmp -s -- "$pki/crls.pem" "$ETC/crls.pem" || die "$ETC/crls.pem differs from $pki/crls.pem after the install"
echo "installed $ETC/crls.pem ($(stat -c '%a %U:%G' "$ETC/crls.pem"))"

if systemctl is-active --quiet "$UNIT"; then
  as_root systemctl restart "$UNIT"
  echo "restarted $UNIT: every open session has ended, also one of $name; the other clients connect again by themselves"
else
  echo "$UNIT is not running: $name is refused at its next connection"
fi
