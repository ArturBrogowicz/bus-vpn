#!/usr/bin/env bash
# Issue one more client certificate. Issuing IS the permission to connect (D12, D13): anyone who
# holds the resulting .chain.crt and .key can open a tunnel until revoke.sh withdraws it.
#
#   issue.sh <dir> <client-name>
#
# Needs only the intermediate key, not the root passphrase.
# shellcheck source=common.sh
source "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/common.sh"

(($# == 2)) || { echo "usage: $(basename "$0") <dir> <client-name>" >&2; exit 64; }
name=$2
valid_name "$name"
dir=$(abs "$1")
require_pki "$dir"
lock "$dir/intermediate"
scratch "$dir"

# A name that has a valid certificate is refused. A name whose certificates were revoked or have
# expired is allowed: the new certificate has a new key and a new serial number, the old one stays
# on the CRL (or expired) and stays refused. Its files are moved to clients/revoked/, not overwritten.
# openssl keeps an expired certificate as "valid" in its database until -updatedb marks it expired,
# and its own uniqueness guard would then refuse the new one.
ca_openssl "$dir/intermediate" -updatedb
now=$(date -u +%y%m%d%H%M%SZ)
previous=()
while read -r status expiry revoked serial; do
  if [[ $status == V && $expiry > $now ]]; then
    die "$name already has a valid certificate (serial $serial, valid until $(pretty "$expiry")). Revoke it first (revoke.sh $dir $name) or choose another name."
  fi
  if [[ $status == R ]]; then previous+=("serial $serial, revoked on $(pretty "$revoked")")
  else previous+=("serial $serial, expired on $(pretty "$expiry")"); fi
done < <(client_entries "$dir" "$name")

issue_client "$dir" "$name" "$tmp/$name"       # nothing is touched in clients/ until this has worked

if [[ -e $dir/clients/$name.key || -e $dir/clients/$name.chain.crt ]]; then
  tag=$(date -u +%Y%m%dT%H%M%SZ)
  if [[ -e $dir/clients/$name.chain.crt ]]; then
    tag=$(openssl x509 -in "$dir/clients/$name.chain.crt" -noout -serial | cut -d= -f2)
  fi
  mkdir -p -m 700 "$dir/clients/revoked"
  for f in "$name.key" "$name.chain.crt"; do
    if [[ -e $dir/clients/$f ]]; then mv "$dir/clients/$f" "$dir/clients/revoked/${f/./.$tag.}"; fi
  done
fi
mv "$tmp/$name.key" "$dir/clients/$name.key"
mv "$tmp/$name.chain.crt" "$dir/clients/$name.chain.crt"

echo "issued $name: $(openssl x509 -in "$dir/clients/$name.chain.crt" -noout -serial -enddate | tr '\n' ' ')"
if ((${#previous[@]} > 0)); then
  echo "note: the name $name was used before:"
  printf '  %s\n' "${previous[@]}"
  echo "  The old certificates stay unusable. This one is independent (new key, new serial)."
  echo "  The old key and certificate files were moved to $dir/clients/revoked/."
fi
echo "give $name only these files from $dir, over a channel nobody else can read:"
echo "  clients/$name.chain.crt  clients/$name.key  root/ca.crt"
