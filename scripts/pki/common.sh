# shellcheck shell=bash
# Shared by create.sh, issue.sh, revoke.sh, refresh-crl.sh and check.sh. Sourced, never run.
#
# Layout of a PKI directory <dir>:
#   root/ca.crt  root/ca.key  root/ca.crl      Root CA. The key is ENCRYPTED with a passphrase (D13)
#   intermediate/                               issuing CA: ca.crt, ca.crl, database, and ca.key
#                                               WITHOUT passphrase (mode 0600, directory 0700), so that
#                                               issuing and revoking work without the root key
#   server/server.chain.crt  server/server.key
#   clients/<name>.chain.crt clients/<name>.key (clients/revoked/ keeps replaced pairs)
#   crls.pem                                    root CRL + intermediate CRL, the only CRL file the
#                                               server reads (D14)
#   bad/                                        negative set, for tests only
#
# Access control (D12, D13): there is no list of allowed clients. Issuing a certificate IS the
# permission to connect, and publishing a CRL that lists it IS the only way to take it back.

set -euo pipefail
umask 077          # keys, databases and scratch files are private; public files get chmod 644
export LC_ALL=C    # stable regex ranges, date and awk behaviour

ORG="BUS TLS VPN lab"
NEG_ORG="$ORG negative test"      # the negative set uses another O, so its names never clash with client names
ROOT_CN="BUS VPN Root CA"
INT_CN="BUS VPN Intermediate CA"
SERVER_NAME="vpn.bus.lab"         # D28: DNS entry only
OTHER_NAME="other.bus.lab"        # name in the "wrong server name" certificate
ROOT_DAYS=1825 INT_DAYS=730 SERVER_DAYS=365 CLIENT_DAYS=180
# The root CRL changes only when an intermediate is revoked, so it lives long. The intermediate CRL
# is the one that grows; it is renewed by every revoke.sh. An expired CRL locks out every client
# (fail closed), so refresh-crl.sh has to run before the shorter of the two runs out.
ROOT_CRL_DAYS=365 INT_CRL_DAYS=30
ROOT_PASS=""      # kept in a shell variable only: never exported, never in argv, never in a file
tmp=""

die() { echo "$(basename "$0"): $*" >&2; exit 1; }

date_in() { date -u -d "$1 days" +%Y%m%d%H%M%SZ; }   # now plus N days (N may be negative), openssl format
# notBefore is one day in the past. The two VMs do not share a clock, and a certificate that is
# valid "from now" is rejected as "not yet valid" by a machine whose clock is a few seconds behind.
NOT_BEFORE=$(date_in -1)
pretty() { echo "20${1:0:2}-${1:2:2}-${1:4:2} ${1:6:2}:${1:8:2} UTC"; }   # from index.txt format YYMMDDHHMMSSZ

abs() { [[ -d $1 ]] || die "$1 is not a directory"; (cd "$1" && pwd); }

valid_name() {
  # Names become file names and the certificate's common name, which the server uses as the
  # client's identity. Lower case only, so "Client1" and "client1" cannot be two identities
  # that look alike; no dot, slash, space or leading dash.
  [[ $1 =~ ^[a-z0-9][a-z0-9_-]{0,31}$ ]] \
    || die "bad client name $(printf '%q' "$1"): use 1 to 32 characters from a-z 0-9 - _, starting with a letter or digit"
}
client_subject() { echo "/O=$ORG/CN=$1"; }

require_pki() {
  local f
  for f in root/ca.crt intermediate/ca.crt intermediate/ca.key intermediate/index.txt crls.pem; do
    [[ -f $1/$f ]] || die "$1 is not a PKI made by create.sh (missing $f)"
  done
  [[ $(stat -c %a "$1/intermediate/ca.key") == @(400|600) ]] \
    || die "$1/intermediate/ca.key must have mode 600 (run: chmod 600 $1/intermediate/ca.key)"
}

# Scratch space lives inside the PKI directory, so no key is ever written to /tmp, and is removed
# on every way out. After kill -9 a directory stays behind; the next run (it holds the lock) removes it.
scratch() {
  rm -rf "$1"/.tmp.*
  tmp=$(mktemp -d "$1/.tmp.XXXXXX")
  trap 'rm -rf "$tmp"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM HUP
}

# One operation at a time per PKI: index.txt and the serial files are not safe for two writers.
lock() {  # <directory to lock>
  exec 9< "$1"
  flock -n 9 || die "another operation is running on this PKI (lock held on $1); try again when it has finished"
}

# ---- root passphrase -------------------------------------------------------------------------

get_root_pass() {  # <pass-file or ""> <new|existing>
  local file=$1 mode=$2 again
  if [[ -n $file ]]; then
    [[ -f $file ]] || die "root passphrase file $file does not exist"
    [[ $(stat -c %a "$file") == @(400|600) ]] \
      || die "root passphrase file $file must have mode 600 (run: chmod 600 $file)"
    IFS= read -r ROOT_PASS < "$file" || true      # the last line may have no newline
  else
    { : < /dev/tty; } 2>/dev/null || die "no terminal to ask for the root passphrase; use --root-pass-file FILE"
    read -rsp "Root CA passphrase: " ROOT_PASS < /dev/tty; echo >&2
    if [[ $mode == new ]]; then
      read -rsp "Repeat passphrase: " again < /dev/tty; echo >&2
      [[ $again == "$ROOT_PASS" ]] || die "the two passphrases differ; nothing was created"
    fi
  fi
  [[ -n $ROOT_PASS ]] || die "the root passphrase is empty"
  [[ $mode == existing ]] || ((${#ROOT_PASS} >= 12)) || die "the root passphrase needs at least 12 characters"
}

# The passphrase reaches openssl through a pipe on fd 3 ("-passin fd:3"). It is not in the
# argument list (ps), not in the environment, and not in a file.
root_openssl() { openssl "$@" 3< <(printf '%s\n' "$ROOT_PASS"); }

check_root_pass() {  # <pki-dir>
  root_openssl pkey -in "$1/root/ca.key" -passin fd:3 -noout -check >/dev/null 2>&1 \
    || die "cannot open $1/root/ca.key: wrong passphrase, or the file is damaged"
}

# ---- certificate authorities -----------------------------------------------------------------

ca_conf() {  # <ca-dir>: write the "openssl ca" configuration for that CA, print its path
  local ca=$1 f
  f="$tmp/$(basename "$1").cnf"   # generated per run, so moving a PKI directory leaves no stale paths
  [[ -f $f ]] || cat > "$f" <<CNF
[ca]
default_ca = this
[this]
database = $ca/index.txt
new_certs_dir = $ca/newcerts
serial = $ca/serial
crlnumber = $ca/crlnumber
certificate = $ca/ca.crt
private_key = $ca/ca.key
default_md = sha256
policy = policy
# A second valid certificate under the same subject is refused by openssl itself, as a second
# guard behind the check in issue.sh. A revoked or expired one does not block a new one.
unique_subject = yes
crl_extensions = crl_ext
[policy]
organizationName = optional
commonName = supplied
[crl_ext]
# The CRL says which key signed it, so a CRL of another CA with the same name is not mistaken for ours.
authorityKeyIdentifier = keyid:always
CNF
  echo "$f"
}

ext_conf() {  # write the certificate extensions once per run, print the path
  local f=$tmp/ext.cnf
  [[ -f $f ]] || cat > "$f" <<CNF
# No crlDistributionPoints and no authorityInfoAccess on purpose: nothing is fetched from the
# network. The server reads the CRL file itself (D14), and OCSP is out of scope.

[root]
# CA:TRUE says this certificate may sign other certificates. "critical" makes a verifier that does
# not know the extension reject the certificate instead of ignoring it. pathlen:1 allows exactly
# one CA level below (the intermediate), so a stolen intermediate cannot create further CAs.
basicConstraints = critical,CA:TRUE,pathlen:1
# The key may sign certificates and CRLs and nothing else, never a TLS handshake.
keyUsage = critical,keyCertSign,cRLSign
# SKI names this key, AKI names the key that signed it. Python 3.13 (strict X.509) rejects a chain
# without them, and they let OpenSSL pick the right issuer when two CAs carry the same name.
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always

[intermediate]
# pathlen:0: this CA can issue end-entity certificates only.
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always

[server]
# CA:FALSE: a leaf can never act as a CA, whatever its owner wants.
basicConstraints = critical,CA:FALSE
# digitalSignature is all TLS 1.3 asks of an EC key: the handshake is signed, keys are agreed
# ephemerally. No keyEncipherment, that is for RSA key transport.
keyUsage = critical,digitalSignature
# serverAuth only: a stolen client certificate cannot be used to pose as the server, because the
# purpose is checked on both sides.
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
# The client matches the name it expects against this DNS entry; the common name is ignored.
# No IP entry (D28): addresses differ between lab and demo, the name does not.
subjectAltName = DNS:$SERVER_NAME

[wrongname]
# As [server] but for another name: the client must refuse it for "Hostname mismatch". Also the
# profile of bad/wrong-eku, so that no certificate of the negative set is a server for $SERVER_NAME.
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
subjectAltName = DNS:$OTHER_NAME

[client]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
# clientAuth only: the server accepts nothing else (D13). A server certificate does not open the
# tunnel. There is no SAN: the identity of a client is the common name, which is the file name.
extendedKeyUsage = clientAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
CNF
  echo "$f"
}

# openssl ca for one CA. Only the root key has a passphrase.
ca_openssl() {  # <ca-dir> <openssl ca arguments...>
  local ca=$1 cmd=(openssl)
  shift
  if [[ $ca == */root ]]; then cmd=(root_openssl); set -- -passin fd:3 "$@"; fi
  "${cmd[@]}" ca -config "$(ca_conf "$ca")" "$@" 2>"$tmp/ca.log" \
    || { cat "$tmp/ca.log" >&2; die "openssl ca failed in $ca (output above)"; }
}

ca_init() {  # <ca-dir> <mode>
  mkdir -m "$2" "$1" "$1/newcerts"
  : > "$1/index.txt"
  openssl rand -hex 8 > "$1/serial"     # random start: serial numbers do not repeat after a re-create
  echo 01 > "$1/crlnumber"
}

new_key() {  # <file>: EC P-256, mode 0600, never printed
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1"
  chmod 600 "$1"
}

new_root_key() {  # <file>: encrypted PKCS#8, AES-256, PBKDF2 with 600000 rounds
  # genpkey alone would use 2048 rounds; this makes guessing the passphrase from a stolen file 300 times slower.
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
    | root_openssl pkcs8 -topk8 -v2 aes-256-cbc -iter 600000 -passout fd:3 -out "$1"
  chmod 600 "$1"
}

sign() {  # <ca-dir> <csr> <section> <out> <notBefore> <notAfter> [openssl ca arguments...]
  local ca=$1 csr=$2 section=$3 out=$4 from=$5 to=$6
  shift 6
  ca_openssl "$ca" -batch -notext -extfile "$(ext_conf)" -extensions "$section" \
    -startdate "$from" -enddate "$to" -in "$csr" -out "$out" "$@"
}

leaf() {  # <ca-dir> <section> <subject> <out-prefix> <notBefore> <notAfter>: new key, certificate, chain file
  local ca=$1 section=$2 subject=$3 prefix=$4
  shift 4
  new_key "$prefix.key"
  openssl req -new -key "$prefix.key" -subj "$subject" -out "$tmp/leaf.csr"
  sign "$ca" "$tmp/leaf.csr" "$section" "$tmp/leaf.crt" "$@"
  # Leaf first, then its issuer: the order a peer sends them on the wire. Without the issuer
  # in the file the other side cannot build the chain to the root.
  cat "$tmp/leaf.crt" "$ca/ca.crt" > "$prefix.chain.crt"
  chmod 644 "$prefix.chain.crt"
}

issue_client() {  # <pki-dir> <name> <out-prefix>
  leaf "$1/intermediate" client "$(client_subject "$2")" "$3" "$NOT_BEFORE" "$(date_in "$CLIENT_DAYS")"
}

client_entries() {  # <pki-dir> <name>: "status expiry revoked serial" for each certificate ever issued under that name
  awk -F'\t' -v subject="$(client_subject "$2")" \
    '$6 == subject { print $1, $2, ($3 == "" ? "-" : $3), $4 }' "$1/intermediate/index.txt"
}

# ---- revocation lists ------------------------------------------------------------------------

check_crl() {  # <ca-dir> <crl>: signed by that CA and still valid
  local next end
  openssl crl -in "$2" -noout -CAfile "$1/ca.crt" -verify >/dev/null 2>&1 \
    || die "$2 is not a CRL signed by $1/ca.crt"
  next=$(openssl crl -in "$2" -noout -nextupdate | cut -d= -f2)
  end=$(date -d "$next" +%s)
  ((end > $(date +%s))) || die "the CRL of $1 expired on $next, so crls.pem was NOT updated. Run: $(dirname "${BASH_SOURCE[0]}")/refresh-crl.sh $(dirname "$1") (needs the root passphrase); it also publishes revocations that are already recorded"
  ((end - $(date +%s) > 14 * 86400)) || echo "warning: the CRL of $1 runs out on $next; renew it with: refresh-crl.sh $(dirname "$1")" >&2
}

renew_crl() {  # <pki-dir> root|intermediate: sign a fresh CRL and install it as <ca>/ca.crl
  local d=$1 ca=$2 days=$INT_CRL_DAYS
  if [[ $ca == root ]]; then days=$ROOT_CRL_DAYS; fi
  # thisUpdate one hour back: tolerates a clock that is a little behind, e.g. after a VM restore.
  ca_openssl "$d/$ca" -gencrl -crldays "$days" -crl_lastupdate "$(date -u -d '1 hour ago' +%Y%m%d%H%M%SZ)" -out "$tmp/$ca.crl"
  check_crl "$d/$ca" "$tmp/$ca.crl"
  chmod 644 "$tmp/$ca.crl"
  mv -f "$tmp/$ca.crl" "$d/$ca/ca.crl"
}

# The server reads crls.pem anew for every connection. It must never see a missing or half-written
# file, so the new bundle is written next to it and put in place with rename(2), which is atomic.
# $tmp is inside <dir>, hence on the same file system.
publish_crls() {  # <pki-dir>
  local d=$1 ca
  for ca in root intermediate; do check_crl "$d/$ca" "$d/$ca/ca.crl"; done
  cat "$d/root/ca.crl" "$d/intermediate/ca.crl" > "$tmp/crls.new"
  chmod 644 "$tmp/crls.new"
  sync "$tmp/crls.new"
  mv -f "$tmp/crls.new" "$d/crls.pem"
}

crl_summary() {  # <pki-dir>
  echo "published $1/crls.pem: root CRL valid until $(openssl crl -in "$1/root/ca.crl" -noout -nextupdate | cut -d= -f2)," \
    "intermediate CRL valid until $(openssl crl -in "$1/intermediate/ca.crl" -noout -nextupdate | cut -d= -f2)"
}

# ---- verification ----------------------------------------------------------------------------
# The same checks the Python server and client make: strict X.509, purpose, revocation on every
# CA of the chain, and only the root as trust anchor. The peer's chain file is passed as
# "untrusted" because that is what a TLS peer sends.

verify() {  # <pki-dir> <purpose> <crl-file> <chain-file> [more openssl verify arguments...]
  local d=$1 purpose=$2 crl=$3 chain=$4
  shift 4
  openssl verify -x509_strict -crl_check_all -CRLfile "$crl" -purpose "$purpose" \
    -CAfile "$d/root/ca.crt" -untrusted "$chain" "$@" "$chain" 2>&1
}

reason() { sed -n 's/^error [0-9]* at [0-9]* depth lookup: //p' <<<"$1" | head -1; }

CHECK_FAILS=0
note() {  # ok|FAIL <what> <detail>
  printf '%-5s %-30s %s\n' "$1" "$2" "$3"
  if [[ $1 != ok ]]; then CHECK_FAILS=$((CHECK_FAILS + 1)); fi
}

expect_refused() {  # <label> <expected reason> <verify arguments...>
  local label=$1 want=$2 out got
  shift 2
  if out=$(verify "$@"); then note FAIL "$label" "was accepted, expected: $want"; return; fi
  got=$(reason "$out")
  if [[ $got == "$want" ]]; then note ok "$label" "refused: $got"
  else note FAIL "$label" "refused for '$got', expected '$want'"; fi
}

check_pki() {  # <pki-dir>: sets CHECK_FAILS
  local d=$1 crl=$1/crls.pem f name out mode accepted
  CHECK_FAILS=0
  if out=$(verify "$d" sslserver "$crl" "$d/server/server.chain.crt" -verify_hostname "$SERVER_NAME"); then
    note ok "server $SERVER_NAME" "accepted (purpose sslserver, hostname checked)"
  else note FAIL "server $SERVER_NAME" "$(reason "$out")"; fi
  for f in "$d"/clients/*.chain.crt; do
    [[ -e $f ]] || break
    name=$(basename "$f" .chain.crt)
    if out=$(verify "$d" sslclient "$crl" "$f"); then note ok "client $name" "accepted (purpose sslclient)"
    elif [[ $(reason "$out") == "certificate revoked" ]]; then note ok "client $name" "revoked: certificate revoked"
    else note FAIL "client $name" "$(reason "$out")"; fi
  done
  expect_refused "bad/expired" "certificate has expired" "$d" sslclient "$crl" "$d/bad/expired.chain.crt"
  expect_refused "bad/wrong-eku" "unsuitable certificate purpose" "$d" sslclient "$crl" "$d/bad/wrong-eku.chain.crt"
  expect_refused "bad/revoked" "certificate revoked" "$d" sslclient "$crl" "$d/bad/revoked.chain.crt"
  expect_refused "bad/rogue-ca" "self-signed certificate in certificate chain" "$d" sslclient "$crl" "$d/bad/rogue-ca.chain.crt"
  expect_refused "bad/wrong-name (server)" "hostname mismatch" "$d" sslserver "$crl" "$d/bad/wrong-name.chain.crt" -verify_hostname "$SERVER_NAME"
  expect_refused "bad/crls-expired.pem" "CRL has expired" "$d" sslclient "$d/bad/crls-expired.pem" "$d/clients/client1.chain.crt"
  expect_refused "bad/crls-no-intermediate.pem" "unable to get certificate CRL" "$d" sslclient "$d/bad/crls-no-intermediate.pem" "$d/clients/client1.chain.crt"
  # Files of bad/ are copied around for demo scenes. None of them may pass as the server.
  accepted=""
  for f in "$d"/bad/*.chain.crt; do
    if verify "$d" sslserver "$crl" "$f" -verify_hostname "$SERVER_NAME" >/dev/null; then accepted+="$(basename "$f" .chain.crt) "; fi
  done
  if [[ -z $accepted ]]; then note ok "bad/* as $SERVER_NAME" "none is accepted as the server"
  else note FAIL "bad/* as $SERVER_NAME" "accepted as the server: $accepted"; fi

  # Keys: mode 0600, the root key encrypted, the others intact. Only the first line of the root key is read.
  while read -r f; do
    mode=$(stat -c %a "$f")
    if [[ $mode != 600 ]]; then note FAIL "${f#"$d"/}" "mode $mode, expected 600"; continue; fi
    if [[ $f == "$d/root/ca.key" ]]; then
      if [[ $(head -n1 "$f") == "-----BEGIN ENCRYPTED PRIVATE KEY-----" ]]; then note ok "root/ca.key" "encrypted, mode 600"
      else note FAIL "root/ca.key" "is NOT encrypted"; fi
    elif openssl pkey -in "$f" -noout -check >/dev/null 2>&1; then :
    else note FAIL "${f#"$d"/}" "openssl pkey -check failed"; fi
  done < <(find "$d" -mindepth 2 -maxdepth 3 -name '*.key' -not -path "$d/.*")
  mode=$(stat -c %a "$d/intermediate")
  if [[ $mode == 700 ]]; then note ok "intermediate/" "directory mode 700, other accounts cannot reach its key"
  else note FAIL "intermediate/" "directory mode $mode, expected 700"; fi
}
