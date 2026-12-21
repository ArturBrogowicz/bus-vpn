"""TLS settings of the VPN: the only module that touches ssl options.

Client and server get a finished SSLContext from here, and the name of the peer is read with
peer_name(). Access control rests on this module, because D12 has no list of allowed clients:
a client may connect exactly when its certificate chains to our root, is valid now, has the
purpose clientAuth and is not on the CRL.

Everything fails closed. A missing file, a key that other accounts can read, a CA, CRL or
certificate that other accounts can write, a CRL that is empty or holds something else: no
context is built, and the message names the file and the remedy. There is no fallback to a
weaker mode. Messages never contain key material or a passphrase.

A problem with a file is always a TlsSetupError, also when the file is replaced while it is being
read. The server then refuses that one connection and goes on, which is why no OSError may leave
server_context() or client_context().
"""

import errno
import logging
import os
import re
import shlex
import ssl
import stat
from pathlib import Path
from typing import cast

log = logging.getLogger(__name__)

# Group and others. A private key must have none of these bits.
_GROUP_OTHERS = 0o077

# Write bits of group and others. The CA, the CRL and the certificate chain are public and may be
# read by anybody, but whoever can write them decides who is trusted: a root of his own, an older
# CRL that lets a revoked client in again, or a truncated one.
_GROUP_OTHERS_WRITE = 0o022

# What the name of a peer may look like. It ends up in log lines, in the question "is this the
# same client again?" and in the address assignment, so only plain characters are allowed. The
# names that scripts/pki/issue.sh creates are a subset (lower case, at most 32 characters).
_NAME = re.compile(r"[A-Za-z0-9._-]{1,64}")


class TlsSetupError(Exception):
    """A TLS file or setting is unusable. The message names the file and the remedy."""


class PassphraseNeeded(TlsSetupError):
    """The private key is encrypted and the passphrase is missing or wrong.

    Only client_context raises it. The command line asks once and keeps the answer in memory,
    so that reconnects do not ask again.
    """


# ---- contexts -------------------------------------------------------------------------------


def server_context(ca: Path, cert: Path, key: Path, crl: Path) -> ssl.SSLContext:
    """Context for one incoming connection.

    Call it again for every connection (D14): the CRL is read from the file at this moment, and
    a client that was revoked a second ago is refused at its next connection. A context that is
    kept longer keeps the CRL it was built with.

    Raises TlsSetupError for any problem with a file, also for a CRL that is replaced just now.
    """
    ctx = _base_context(ssl.PROTOCOL_TLS_SERVER, ca)
    # CHECK_CHAIN: look every certificate of the chain up in the CRL of its issuer, not only the
    # client's own. Without it a revoked intermediate CA would go unnoticed. The price is that
    # each CA needs a current CRL in the file: an expired or incomplete bundle refuses everybody.
    ctx.verify_flags |= ssl.VERIFY_CRL_CHECK_CHAIN
    # No session tickets. A resumed TLS 1.3 session skips the certificate check, and with it the
    # CRL, so a client revoked in the meantime could come back with a ticket from before.
    ctx.num_tickets = 0
    _load_crl(ctx, crl)
    try:
        _load_identity(ctx, cert, key, None)
    except PassphraseNeeded as exc:
        # The server runs unattended and has no way to ask. A plain TlsSetupError tells the
        # command line not to prompt.
        raise TlsSetupError(
            f"server key {key} is encrypted, but the server cannot ask for a passphrase. "
            "Store it without passphrase, mode 0600, readable only by the service account"
        ) from exc
    return ctx


def client_context(
    ca: Path,
    cert: Path,
    key: Path,
    passphrase: str | None = None,
    keylog: Path | None = None,
) -> ssl.SSLContext:
    """Context for a connection to the server. Pass server_hostname to wrap_socket.

    The client does not read a CRL: it refuses a server by name and chain only. A revoked server
    certificate would not be noticed (not covered by D12 to D14).
    """
    ctx = _base_context(ssl.PROTOCOL_TLS_CLIENT, ca)
    # The name in the certificate must be the configured server name (D28). Without it any
    # server with a certificate from our CA could pose as this one. check_hostname is already
    # on in a client context; it is set here so that the line can be seen.
    ctx.check_hostname = True
    # Only subjectAltName counts. By default OpenSSL falls back to the common name when the
    # certificate has no SAN, so a certificate that merely carries the name in its subject
    # would pass. Our server certificate has the name as a DNS entry (D28).
    ctx.hostname_checks_common_name = False
    _load_identity(ctx, cert, key, passphrase)
    if keylog is not None:
        # Last, so that a setup that fails leaves no key log file behind.
        _enable_keylog(ctx, keylog)
    return ctx


def _base_context(protocol: int, ca: Path) -> ssl.SSLContext:
    # SSLContext() and not create_default_context(). The latter loads the system CAs, so that
    # every public CA could vouch for a client, and copies the file name from the environment
    # variable SSLKEYLOGFILE into the context, which would write session keys behind our back.
    ctx = ssl.SSLContext(protocol)
    # TLS 1.3 only (D15). Cipher suites and key exchange groups stay at the OpenSSL defaults
    # (D16). With a lower minimum, an attacker could talk a peer down to TLS 1.2.
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    # Both sides must show a certificate. On the server this is what makes the TLS mutual: a
    # client without certificate would otherwise get in. On the client it refuses an
    # unverified server.
    ctx.verify_mode = ssl.CERT_REQUIRED
    # STRICT enforces the X.509 rules that OpenSSL otherwise forgives (key identifiers, key usage
    # and critical basic constraints of CA certificates, no explicit curve parameters). Only
    # create_default_context() turns it on, so it has to be named here.
    ctx.verify_flags |= ssl.VERIFY_X509_STRICT
    # PARTIAL_CHAIN lets any certificate in the trust store act as a trust anchor, also an
    # intermediate CA or a single leaf. We want the root to be the only anchor (D11), and the
    # intermediate to come from the peer. create_default_context() turns this flag on.
    ctx.verify_flags &= ~ssl.VERIFY_X509_PARTIAL_CHAIN
    _load_root(ctx, ca)
    return ctx


# ---- files ----------------------------------------------------------------------------------


def _stat_readable(path: Path, what: str, remedy: str) -> os.stat_result:
    """Check that path is a readable regular file and return its stat."""
    try:
        # stat() follows symbolic links, so a link is judged by the file it points to. That is
        # the file OpenSSL will read, and the one chmod changes.
        info = path.stat()
    except OSError as exc:
        raise TlsSetupError(f"{what} {path}: {exc.strerror or exc}. {remedy}") from exc
    if not stat.S_ISREG(info.st_mode):
        raise TlsSetupError(f"{what} {path} is not a regular file. {remedy}")
    if not os.access(path, os.R_OK):
        raise TlsSetupError(
            f"{what} {path} cannot be read by this account. "
            "Check its owner and mode, or run the VPN as the account that owns it"
        )
    return info


def _stat_trusted(path: Path, what: str, remedy: str) -> os.stat_result:
    """Like _stat_readable, and group and others must not be able to write the file.

    Read-only files (0444) and the usual 0644 pass. The owner is not checked: in the lab the
    server runs as root on files of the user, and who owns the files is part of the deployment.
    """
    info = _stat_readable(path, what, remedy)
    mode = info.st_mode & 0o777
    if mode & _GROUP_OTHERS_WRITE:
        raise TlsSetupError(
            f"{what} {path} can be written by group or others (mode {mode:04o}), so they "
            f"could change whom the program trusts. Run: chmod go-w {shlex.quote(str(path))}"
        )
    return info


def _read_failed(what: str, path: Path, exc: OSError, remedy: str) -> TlsSetupError:
    """The file passed the checks a moment ago and then could not be opened or read.

    So it was removed, replaced or changed in between, for example while a CRL was published.
    OpenSSL's loaders raise OSError without the file name, hence the name is added here.
    """
    return TlsSetupError(
        f"cannot read {what} {path}: {exc.strerror or exc}. The file was removed or changed "
        f"while it was being loaded. {remedy}"
    )


def _load_root(ctx: ssl.SSLContext, ca: Path) -> None:
    remedy = "Use root/ca.crt from the PKI directory"
    _stat_trusted(ca, "CA certificate", remedy)
    try:
        ctx.load_verify_locations(cafile=str(ca))
    except ssl.SSLError as exc:
        raise TlsSetupError(f"CA certificate {ca} holds no PEM certificate. {remedy}") from exc
    except OSError as exc:  # after SSLError, which is an OSError, too
        raise _read_failed("CA certificate", ca, exc, remedy) from exc
    roots = ctx.get_ca_certs()
    # Exactly one certificate, a CA, self-signed: the root. Anything else would silently change
    # who is trusted (D11), or make every handshake fail with a message that does not say why.
    if (
        ctx.cert_store_stats()["x509"] != 1
        or len(roots) != 1
        or roots[0]["subject"] != roots[0]["issuer"]
    ):
        raise TlsSetupError(
            f"CA certificate {ca} must hold exactly one certificate, the self-signed root CA. "
            f"The intermediate CA is sent by the peer and is not trusted on its own. {remedy}"
        )


def _load_crl(ctx: ssl.SSLContext, crl: Path) -> None:
    remedy = "Publish it with scripts/pki/refresh-crl.sh <pki-dir>"
    info = _stat_trusted(crl, "CRL file", remedy)
    if info.st_size == 0:
        raise TlsSetupError(
            f"CRL file {crl} is empty. Without a CRL no revoked client could be recognised, "
            f"so the server refuses to start. {remedy}"
        )
    before = ctx.cert_store_stats()
    try:
        ctx.load_verify_locations(cafile=str(crl))
    except ssl.SSLError as exc:
        raise TlsSetupError(f"CRL file {crl} holds no PEM CRL. {remedy}") from exc
    except OSError as exc:  # for example a CRL that is being published right now (D14)
        raise _read_failed("CRL file", crl, exc, remedy) from exc
    after = ctx.cert_store_stats()
    # The same call loads certificates, too, and every self-signed certificate in the file would
    # become a trust anchor. Whoever can write the CRL file must not be able to add trust.
    if after["x509"] != before["x509"]:
        raise TlsSetupError(
            f"CRL file {crl} contains a certificate. Only CRLs may be in it, because the server "
            f"would trust the certificate. {remedy}"
        )
    if after["crl"] == before["crl"]:
        raise TlsSetupError(f"CRL file {crl} holds no CRL. {remedy}")


def _load_identity(ctx: ssl.SSLContext, cert: Path, key: Path, passphrase: str | None) -> None:
    _stat_trusted(cert, "certificate chain", "Use the .chain.crt file from the PKI directory")
    _require_private(key, "private key", "Use the .key file that belongs to the certificate")

    asked = False

    def password() -> bytes:
        # Passing any callback stops OpenSSL from asking on the terminal itself, which would
        # block the program with a prompt that nobody sees (service, or output redirected).
        nonlocal asked
        asked = True
        if passphrase is None:
            raise PassphraseNeeded(f"private key {key} is encrypted and needs its passphrase")
        return passphrase.encode()

    try:
        ctx.load_cert_chain(certfile=str(cert), keyfile=str(key), password=password)
    except ssl.SSLError as exc:
        if getattr(exc, "reason", None) == "KEY_VALUES_MISMATCH":
            raise TlsSetupError(
                f"certificate {cert} and private key {key} do not belong together. "
                "Use the key that was issued together with the certificate"
            ) from exc
        if asked:
            # OpenSSL reports a failed decryption as a bare "PEM lib", like a damaged file. It
            # called us for the passphrase, so the key is encrypted and this is the likely cause.
            raise PassphraseNeeded(
                f"wrong passphrase for private key {key}, or the file is damaged"
            ) from exc
        raise TlsSetupError(f"cannot load {cert} and {key}: {exc}. Both must be PEM files") from exc
    except OSError as exc:
        # The file vanished or changed between the checks above and now. The error does not say
        # which of the two files it was (its filename is None), so both are named.
        raise TlsSetupError(
            f"cannot read certificate chain {cert} or private key {key}: {exc.strerror or exc}. "
            "One of them was removed or changed while it was being loaded. Both must stay in "
            "place and readable"
        ) from exc


def _require_private(path: Path, what: str, remedy: str) -> None:
    """A private key may be read by its owner only: group and others must have no access."""
    mode = _stat_readable(path, what, remedy).st_mode & 0o777
    if mode & _GROUP_OTHERS:
        raise TlsSetupError(
            f"{what} {path} is accessible to group or others (mode {mode:04o}). "
            f"Run: chmod 600 {shlex.quote(str(path))}"
        )


def _enable_keylog(ctx: ssl.SSLContext, path: Path) -> None:
    """Write the session keys of this client to path (D18). For lab debugging only."""
    # OpenSSL would create the file itself, with the umask of the process, usually 0644. So it
    # is created here with 0600. A symbolic link is refused: in a shared directory somebody could
    # point it at a file that we would then write into.
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    except OSError as exc:
        why = "it is a symbolic link" if exc.errno == errno.ELOOP else exc.strerror
        raise TlsSetupError(
            f"cannot use {path} as TLS key log: {why}. Choose another path"
        ) from exc
    try:
        info = os.fstat(fd)
    finally:
        os.close(fd)
    if not stat.S_ISREG(info.st_mode):
        raise TlsSetupError(f"TLS key log {path} is not a regular file. Choose another path")
    mode = info.st_mode & 0o777
    # A file that already exists keeps the rights it has. It is not used silently, because
    # whoever can read it can decrypt the captured traffic.
    if mode & _GROUP_OTHERS:
        raise TlsSetupError(
            f"TLS key log {path} already exists and is accessible to group or others "
            f"(mode {mode:04o}). Delete it, or run: chmod 600 {shlex.quote(str(path))}"
        )
    try:
        ctx.keylog_filename = str(path)  # OpenSSL opens the file by name once more
    except OSError as exc:
        raise TlsSetupError(
            f"cannot use {path} as TLS key log: {exc.strerror or exc}. Choose another path"
        ) from exc
    log.warning(
        "TLS session keys are written to %s. Whoever reads that file can decrypt the traffic "
        "of these connections. Use it for lab debugging only and delete it afterwards.",
        path,
    )


# ---- identity of the peer -------------------------------------------------------------------


def peer_name(sock: ssl.SSLSocket) -> str:
    """Return the common name of the peer's verified certificate (the identity, D12).

    The name is taken from the certificate that the handshake has verified, never from data the
    peer sends. Anything ambiguous or empty is refused: the caller then closes the connection.
    """
    cert = sock.getpeercert()
    if not cert:
        # Also what getpeercert() returns when the context did not verify the certificate.
        raise TlsSetupError("the peer has no verified certificate, so it has no name")
    # The documented shape of the subject: a tuple of RDNs, each a tuple of (attribute, value).
    # typeshed types every value of the dict as a union, hence the cast.
    subject = cast(tuple[tuple[tuple[str, str], ...], ...], cert.get("subject", ()))
    names = [value for rdn in subject for attribute, value in rdn if attribute == "commonName"]
    if len(names) != 1:
        raise TlsSetupError(
            f"the peer certificate must have exactly one common name, it has {len(names)}"
        )
    if not _NAME.fullmatch(names[0]):
        # ascii() escapes control characters, so the name cannot forge a log line.
        raise TlsSetupError(
            f"the common name {ascii(names[0])} of the peer certificate is not usable as a name. "
            "Use 1 to 64 characters from A-Z a-z 0-9 . _ -"
        )
    return names[0]


# ---- why was a certificate refused? ---------------------------------------------------------

_WE_REFUSED = "The peer's certificate was refused: "
_THEY_REFUSED = "The peer refused our certificate: "

_UNKNOWN_ISSUER = (
    "it was not issued by our root CA, or the intermediate certificate is missing from the "
    "chain file"
)
_CLOCKS = "check the clocks of both machines"

# Local refusals, by OpenSSL's X509_V_ERR code. The codes are part of OpenSSL's ABI.
_VERIFY_CODES = {
    2: _UNKNOWN_ISSUER,  # UNABLE_TO_GET_ISSUER_CERT
    18: _UNKNOWN_ISSUER,  # DEPTH_ZERO_SELF_SIGNED_CERT
    19: _UNKNOWN_ISSUER,  # SELF_SIGNED_CERT_IN_CHAIN, what a certificate of another CA gives
    20: _UNKNOWN_ISSUER,  # UNABLE_TO_GET_ISSUER_CERT_LOCALLY
    21: _UNKNOWN_ISSUER,  # UNABLE_TO_VERIFY_LEAF_SIGNATURE
    9: f"it is not valid yet ({_CLOCKS})",  # CERT_NOT_YET_VALID
    10: "it has expired",  # CERT_HAS_EXPIRED
    23: "it has been revoked",  # CERT_REVOKED
    26: (  # INVALID_PURPOSE
        "it is not meant for this use (a client certificate cannot be a server certificate, "
        "and the reverse)"
    ),
    62: "it does not match the configured server name",  # HOSTNAME_MISMATCH
    3: (  # UNABLE_TO_GET_CRL
        "this side has no CRL for the CA that issued it (the CRL file needs one for the root "
        "and one for the intermediate CA)"
    ),
    11: f"this side's CRL is not valid yet ({_CLOCKS})",  # CRL_NOT_YET_VALID
    12: (  # CRL_HAS_EXPIRED
        "this side's CRL has expired (renew it with scripts/pki/refresh-crl.sh <pki-dir>)"
    ),
}

# What the other side tells us in a TLS alert, by the reason that Python reports. In TLS 1.3 the
# client gets it only at its first read, after wrap_socket() has returned. The server also gets
# alerts: when a client refuses the server's certificate. A refused certificate can be ours for
# more than one cause, and the alert does not say which, so the text names the usual ones.
_ALERTS = {
    "TLSV13_ALERT_CERTIFICATE_REQUIRED": "we sent none, but the peer requires one",
    "SSLV3_ALERT_BAD_CERTIFICATE": "it is invalid, or its name does not match",
    "SSLV3_ALERT_UNSUPPORTED_CERTIFICATE": (
        "it is not meant for this use (a client certificate cannot be a server certificate, "
        "and the reverse)"
    ),
    "SSLV3_ALERT_CERTIFICATE_REVOKED": "it has been revoked",
    "SSLV3_ALERT_CERTIFICATE_EXPIRED": (
        f"it has expired or is not valid yet ({_CLOCKS}); or the server's CRL has expired"
    ),
    "SSLV3_ALERT_CERTIFICATE_UNKNOWN": "the peer gave no reason",
    "TLSV1_ALERT_UNKNOWN_CA": (
        "the peer does not trust the CA that issued it; or the server's CRL file is incomplete"
    ),
    "TLSV1_ALERT_ACCESS_DENIED": "the peer denied access",
}


def refusal_reason(exc: ssl.SSLError) -> str | None:
    """A sentence for the user if the error means that a certificate was refused, else None.

    Covers both directions: the peer's certificate that we refused (a verification error raised
    here, such as a wrong server name) and our certificate that the peer refused (an alert from
    the peer). Such an error will not go away by itself, so the client must not retry it.
    Protocol errors, for example a peer that offers only TLS 1.2, give None.
    """
    if isinstance(exc, ssl.SSLCertVerificationError):
        # A code that is not in the table (for example a violation of the strict X.509 rules)
        # still counts as a refusal, with the text that OpenSSL gives.
        why = _VERIFY_CODES.get(exc.verify_code) or (
            f"it failed verification ({exc.verify_message.rstrip('.')})"
        )
        return f"{_WE_REFUSED}{why}."
    # getattr: only errors that come out of OpenSSL carry a reason, and this function must not
    # fail on the error that decides whether the client retries.
    reason = getattr(exc, "reason", None)
    if reason == "PEER_DID_NOT_RETURN_A_CERTIFICATE":
        return f"{_WE_REFUSED}the peer sent none, but a certificate is required."
    if reason in _ALERTS:
        return f"{_THEY_REFUSED}{_ALERTS[reason]}."
    return None
