#!/usr/bin/env bash
# Verify a PKI with openssl: server and clients are accepted (or show "certificate revoked"), every
# entry of the negative set is refused for its own reason, keys have mode 600, the root key is
# encrypted. Prints one line per check, never a key; exit status 1 if any check failed.
#
#   check.sh <dir>
# shellcheck source=common.sh
source "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/common.sh"

(($# == 1)) || { echo "usage: $(basename "$0") <dir>" >&2; exit 64; }
dir=$(abs "$1")
require_pki "$dir"
check_pki "$dir"
((CHECK_FAILS == 0)) || { echo "$CHECK_FAILS check(s) failed" >&2; exit 1; }
