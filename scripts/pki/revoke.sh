#!/usr/bin/env bash
# Revoke a client and publish the new CRL bundle. One command, no root passphrase.
#
#   revoke.sh <dir> <client-name>
#
# The root CRL is kept as it is (it only lists revoked CAs); a fresh intermediate CRL, signed with
# the intermediate key, is put next to it in crls.pem. The server reads crls.pem at its next
# connection (D14). A session that is already open is not cut.
# Safe to run twice: it records what is missing and always republishes, so a run that was
# interrupted between "revoked" and "published" is completed by running it again.
# shellcheck source=common.sh
source "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/common.sh"

(($# == 2)) || { echo "usage: $(basename "$0") <dir> <client-name>" >&2; exit 64; }
name=$2
valid_name "$name"
dir=$(abs "$1")
require_pki "$dir"
lock "$dir/intermediate"
scratch "$dir"

now=$(date -u +%y%m%d%H%M%SZ)
found=""
while read -r status expiry revoked serial; do
  found=1
  if [[ $status == R ]]; then
    echo "$name (serial $serial) was already revoked on $(pretty "$revoked")"
  elif [[ $expiry > $now ]]; then
    ca_openssl "$dir/intermediate" -revoke "$dir/intermediate/newcerts/$serial.pem"
    echo "revoked $name (serial $serial)"
  else
    echo "$name (serial $serial) expired on $(pretty "$expiry"); nothing to revoke"
  fi
done < <(client_entries "$dir" "$name")
if [[ -z $found ]]; then
  known=""
  for f in "$dir"/clients/*.chain.crt; do
    if [[ -e $f ]]; then known+="$(basename "$f" .chain.crt) "; fi
  done
  die "no certificate was ever issued for $name. Known clients: ${known:-none}"
fi

renew_crl "$dir" intermediate
publish_crls "$dir"
crl_summary "$dir"
