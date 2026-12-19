#!/usr/bin/env bash
# Create a new PKI: Root CA, Intermediate CA, the server certificate for vpn.bus.lab, the clients
# client1 and client2, the CRL bundle and the negative set for tests.
#
#   create.sh <dir> [--root-pass-file FILE]
#
# The Root CA key is always encrypted. Without --root-pass-file the passphrase is asked on the
# terminal (twice). Refuses to touch an existing PKI. Everything is built in a hidden directory
# inside <dir>, checked, and only then moved into place, so a failure leaves nothing that looks
# like a finished PKI.
# shellcheck source=common.sh
source "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/common.sh"

usage() { echo "usage: $(basename "$0") <dir> [--root-pass-file FILE]" >&2; exit 64; }
dir="" passfile=""
while (($#)); do
  case $1 in
    --root-pass-file) (($# >= 2)) || usage; passfile=$2; shift 2 ;;
    -*) usage ;;
    *) [[ -z $dir ]] || usage; dir=$1; shift ;;
  esac
done
[[ -n $dir ]] || usage

for item in root intermediate server clients bad crls.pem; do
  [[ ! -e $dir/$item ]] || die "refusing to overwrite: $dir/$item exists. Nothing was changed. Use another directory."
done
get_root_pass "$passfile" new      # before anything is created, so a typo costs nothing

created="" stage="" moved=()
cleanup() {
  local rc=$? m
  if ((rc != 0)); then
    for m in "${moved[@]}"; do rm -rf "${dir:?}/$m"; done
    echo "$(basename "$0"): failed, no PKI was created in $dir" >&2
  fi
  if [[ -n $stage ]]; then rm -rf "$stage"; fi
  if ((rc != 0)) && [[ -n $created ]]; then rmdir "$dir" 2>/dev/null || true; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

if [[ ! -d $dir ]]; then mkdir -p -m 755 "$dir"; created=1; fi
dir=$(abs "$dir")
lock "$dir"
rm -rf "$dir"/.stage.*        # left behind by a run that was killed with kill -9
stage=$(mktemp -d "$dir/.stage.XXXXXX")
tmp=$stage/.tmp; mkdir -m 700 "$tmp"
root=$stage/root int=$stage/intermediate

# ---- the two CAs -----------------------------------------------------------------------------
# root/ is world-readable because it holds the trust anchor; its key is encrypted and mode 0600.
# intermediate/ is private: its key has no passphrase (revocation must work without the root).
ca_init "$root" 755
ca_init "$int" 700
new_root_key "$root/ca.key"
root_openssl req -new -key "$root/ca.key" -passin fd:3 -subj "/O=$ORG/CN=$ROOT_CN" -out "$tmp/root.csr"
sign "$root" "$tmp/root.csr" root "$root/ca.crt" "$NOT_BEFORE" "$(date_in "$ROOT_DAYS")" -selfsign -keyfile "$root/ca.key"
new_key "$int/ca.key"
openssl req -new -key "$int/ca.key" -subj "/O=$ORG/CN=$INT_CN" -out "$tmp/int.csr"
sign "$root" "$tmp/int.csr" intermediate "$int/ca.crt" "$NOT_BEFORE" "$(date_in "$INT_DAYS")"
chmod 644 "$root/ca.crt" "$int/ca.crt"

# ---- server and clients ----------------------------------------------------------------------
mkdir -m 755 "$stage/server" "$stage/clients" "$stage/bad"
leaf "$int" server "/O=$ORG/CN=$SERVER_NAME" "$stage/server/server" "$NOT_BEFORE" "$(date_in "$SERVER_DAYS")"
for name in client1 client2; do issue_client "$stage" "$name" "$stage/clients/$name"; done

# ---- negative set: every entry must be refused, each for its own reason ------------------------
leaf "$int" client "/O=$NEG_ORG/CN=expired" "$stage/bad/expired" "$(date_in -40)" "$(date_in -10)"
# A server certificate used as a client certificate: wrong purpose. It is made for another name
# ([wrongname]), so it is no second valid identity for vpn.bus.lab if the file is used as a server.
leaf "$int" wrongname "/O=$NEG_ORG/CN=wrong-eku" "$stage/bad/wrong-eku" "$NOT_BEFORE" "$(date_in "$CLIENT_DAYS")"
leaf "$int" client "/O=$NEG_ORG/CN=revoked" "$stage/bad/revoked" "$NOT_BEFORE" "$(date_in "$CLIENT_DAYS")"
ca_openssl "$int" -revoke "$stage/bad/revoked.chain.crt"      # reads the first certificate: the leaf
# A valid certificate for the wrong server name (the client's hostname test).
leaf "$int" wrongname "/O=$NEG_ORG/CN=$OTHER_NAME" "$stage/bad/wrong-name" "$NOT_BEFORE" "$(date_in "$SERVER_DAYS")"
# Another CA with the same name as ours but another key. Its key lives in $tmp and is deleted.
rogue=$tmp/rogue
ca_init "$rogue" 700
new_key "$rogue/ca.key"
openssl req -new -key "$rogue/ca.key" -subj "/O=$ORG/CN=$INT_CN" -out "$tmp/rogue.csr"
sign "$rogue" "$tmp/rogue.csr" root "$rogue/ca.crt" "$NOT_BEFORE" "$(date_in 365)" -selfsign -keyfile "$rogue/ca.key"
leaf "$rogue" client "$(client_subject client1)" "$stage/bad/rogue-ca" "$NOT_BEFORE" "$(date_in "$CLIENT_DAYS")"

# ---- revocation lists ------------------------------------------------------------------------
# The expired ones first, so that the live CRLs carry the higher CRL numbers.
for ca in root intermediate; do
  ca_openssl "$stage/$ca" -gencrl -crl_lastupdate "$(date_in -60)" -crl_nextupdate "$(date_in -30)" -out "$tmp/$ca.expired.crl"
done
cat "$tmp/root.expired.crl" "$tmp/intermediate.expired.crl" > "$stage/bad/crls-expired.pem"
renew_crl "$stage" root
renew_crl "$stage" intermediate
cp "$root/ca.crl" "$stage/bad/crls-no-intermediate.pem"      # a CRL for the root only: the intermediate's is missing
chmod 644 "$stage"/bad/*.pem "$stage"/bad/*.crt "$stage"/clients/*.crt "$stage"/server/*.crt
publish_crls "$stage"

echo "--- self-check (openssl verify -x509_strict -crl_check_all) ---"
check_pki "$stage"
((CHECK_FAILS == 0)) || die "the self-check found $CHECK_FAILS problem(s); nothing was installed"

# ---- install: crls.pem last --------------------------------------------------------------------
for item in root intermediate server clients bad crls.pem; do
  mv -T "$stage/$item" "$dir/$item"
  moved+=("$item")
done
cat <<MSG
PKI ready in $dir
  server needs:  root/ca.crt  server/server.chain.crt  server/server.key  crls.pem (re-read at every connection)
  a client needs: root/ca.crt  clients/<name>.chain.crt  clients/<name>.key   (its own pair only)
  never leaves the CA: root/ca.key (encrypted), intermediate/ca.key
  tests only: bad/
issue.sh and revoke.sh do not need the root passphrase; refresh-crl.sh does (at the latest in $((INT_CRL_DAYS)) days).
MSG
