#!/usr/bin/env bash
# Renew both CRLs before they expire, and publish the bundle. An expired CRL makes the server
# refuse every client (D13), so run this at least every INT_CRL_DAYS (30) days. The root
# passphrase is needed because the root CRL is signed by the root key.
#
#   refresh-crl.sh <dir> [--root-pass-file FILE]
#
# A running server picks the new file up at its next connection (D14).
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
dir=$(abs "$dir")
require_pki "$dir"
get_root_pass "$passfile" existing
check_root_pass "$dir"
lock "$dir/intermediate"
scratch "$dir"

renew_crl "$dir" root
renew_crl "$dir" intermediate
publish_crls "$dir"
crl_summary "$dir"
