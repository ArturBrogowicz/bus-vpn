"""Unit tests of busvpn.tls: real contexts, real handshakes over a socket pair, no root.

TLS 1.3 detail that shapes these tests: the client finishes its handshake before the server has
judged its certificate. When the server refuses, wrap_socket() on the client returns normally
and the alert arrives at the first read. So every test connects, and then the client reads.
"""

from __future__ import annotations

import logging
import os
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import pytest

from busvpn.tls import (
    TlsSetupError,
    client_context,
    peer_name,
    refusal_reason,
    server_context,
)

if TYPE_CHECKING:
    from conftest import Pki

SERVER_NAME = "vpn.bus.lab"
WELCOME = (
    b"welcome"  # stands for the WELCOME frame: the client waits for it before it is "connected"
)
TIMEOUT = 10
KEY_PASSPHRASE = "key-passphrase-for-tests"

cannot_be_unreadable_for_root = pytest.mark.skipif(
    os.geteuid() == 0, reason="root can read every file, so an unreadable file cannot be made"
)


# ---- helpers --------------------------------------------------------------------------------


@dataclass
class Outcome:
    """What both ends saw during one connection."""

    server_error: ssl.SSLError | None = None  # the server's handshake failed
    peer: str | None = None  # peer_name() on the server, when it accepted
    client_error: ssl.SSLError | None = None  # the client's own handshake failed
    read_error: ssl.SSLError | None = None  # the client's first read failed (an alert)
    data: bytes = b""  # what the client received after the handshake
    server_name: str | None = None  # peer_name() on the client
    version: str | None = None
    session: ssl.SSLSession | None = None  # the client's session after the first read
    client_reused: bool = False
    server_reused: bool = False


def connect(
    server: ssl.SSLContext,
    client: ssl.SSLContext,
    *,
    hostname: str = SERVER_NAME,
    session: ssl.SSLSession | None = None,
) -> Outcome:
    """Handshake over a socket pair, then the server sends WELCOME and the client reads it."""
    out = Outcome()
    server_sock, client_sock = socket.socketpair()
    server_sock.settimeout(TIMEOUT)
    client_sock.settimeout(TIMEOUT)
    crashed: list[BaseException] = []

    def serve() -> None:
        try:
            with server.wrap_socket(server_sock, server_side=True) as conn:
                out.peer = peer_name(conn)
                out.server_reused = conn.session_reused
                conn.sendall(WELCOME)
                try:
                    conn.recv(1)  # until the client closes
                except (ssl.SSLError, OSError):
                    pass
        except ssl.SSLError as exc:
            out.server_error = exc
        except BaseException as exc:  # a bug in the test or in peer_name must not pass silently
            crashed.append(exc)
        finally:
            server_sock.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        try:
            conn = client.wrap_socket(client_sock, server_hostname=hostname, session=session)
        except ssl.SSLError as exc:
            out.client_error = exc
        else:
            try:
                out.server_name = peer_name(conn)
                out.data = conn.recv(len(WELCOME))
                out.version = conn.version()
                out.session = conn.session
                out.client_reused = conn.session_reused
            except ssl.SSLError as exc:
                out.read_error = exc
            finally:
                conn.close()
    finally:
        client_sock.close()
    thread.join(TIMEOUT)
    assert not thread.is_alive(), "the server side of the test did not finish"
    if crashed:
        raise crashed[0]
    return out


def good_server(pki: Pki) -> ssl.SSLContext:
    return server_context(pki.ca, *pki.server, pki.crl)


def good_client(pki: Pki, name: str = "client1") -> ssl.SSLContext:
    return client_context(pki.ca, *pki.client(name))


def bare_client(
    pki: Pki,
    cert: tuple[Path, Path] | None = None,
    max_version: ssl.TLSVersion | None = None,
) -> ssl.SSLContext:
    """A client made by hand, for peers that busvpn.tls would never build."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(pki.ca)
    if cert is not None:
        ctx.load_cert_chain(*cert)
    if max_version is not None:
        ctx.maximum_version = max_version
    return ctx


def bare_server(
    pki: Pki, max_version: ssl.TLSVersion, *, verify_clients: bool = False
) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.maximum_version = max_version
    ctx.load_cert_chain(*pki.server)
    if verify_clients:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(pki.ca)
    return ctx


def sentence(exc: ssl.SSLError | None) -> str:
    """refusal_reason() of an error that must exist and must be a refusal."""
    assert exc is not None
    reason = refusal_reason(exc)
    assert reason is not None, f"not recognised as a refusal: {exc}"
    return reason


def has_flags(ctx: ssl.SSLContext, flags: ssl.VerifyFlags) -> bool:
    """All bits of flags are set in ctx.verify_flags.

    `ctx.verify_flags & flags` is not enough for a flag of several bits: VERIFY_CRL_CHECK_CHAIN
    is VERIFY_CRL_CHECK_LEAF plus one more bit, so the test would also pass with LEAF alone.
    """
    return ctx.verify_flags & flags == flags


def copy_with_mode(source: Path, target: Path, mode: int) -> Path:
    shutil.copy(source, target)
    target.chmod(mode)
    return target


def write_file(path: Path, content: bytes | str, mode: int = 0o644) -> Path:
    """A file with an explicit mode. The umask of the process (0002 or 0022) must not decide
    whether a trust file passes the mode check, so tests never rely on it."""
    path.write_bytes(content.encode() if isinstance(content, str) else content)
    path.chmod(mode)
    return path


def issue_leaf(
    pki: Pki, tmp_path: Path, name: str, extensions: str, subject: str
) -> tuple[Path, Path]:
    """A leaf signed by the intermediate, with extensions that scripts/pki never writes.

    Returns the chain file and the key. The PKI itself is not changed.
    """
    key, csr, crt, ext = (tmp_path / f"{name}.{kind}" for kind in ("key", "csr", "crt", "cnf"))
    ext.write_text(extensions)
    openssl = ["openssl"]
    subprocess.run(
        [*openssl, "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"]
        + ["-nodes", "-keyout", str(key), "-out", str(csr), "-subj", subject],
        check=True,
        capture_output=True,
    )
    intermediate = pki.dir / "intermediate"
    subprocess.run(
        [*openssl, "x509", "-req", "-in", str(csr), "-days", "5", "-extfile", str(ext)]
        + ["-CA", str(intermediate / "ca.crt"), "-CAkey", str(intermediate / "ca.key")]
        + ["-set_serial", "0x" + os.urandom(7).hex(), "-out", str(crt)],
        check=True,
        capture_output=True,
    )
    chain = tmp_path / f"{name}.chain.crt"
    write_file(chain, crt.read_bytes() + (intermediate / "ca.crt").read_bytes())
    return chain, key


def run_python(
    script: str, *args: str, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    """Run a script as a program that has no terminal and no stdin.

    A hidden password prompt would then fail visibly (text on stderr) instead of waiting for
    somebody who is not there. -P keeps the current directory out of the import path.
    """
    return subprocess.run(
        [sys.executable, "-P", "-c", script, *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
        start_new_session=True,  # no controlling terminal: OpenSSL cannot open /dev/tty
        env={**os.environ, **(env or {})},
    )


# A whole connection of client1 in a fresh process, with the options that are given. It prints
# what the client context raised, or the name that the server read from the certificate.
HANDSHAKE_PROGRAM = """
import socket, sys, threading
from pathlib import Path
from busvpn.tls import client_context, peer_name, server_context

ca, crl, server_cert, server_key, client_cert, client_key = map(Path, sys.argv[1:7])
passphrase = sys.argv[7] or None
keylog = Path(sys.argv[8]) if sys.argv[8] else None
try:
    client = client_context(ca, client_cert, client_key, passphrase, keylog)
except Exception as exc:
    print(f"{type(exc).__name__}: {exc}")
    raise SystemExit(0)
server = server_context(ca, server_cert, server_key, crl)
a, b = socket.socketpair()
peer = []
def serve():
    with server.wrap_socket(a, server_side=True) as conn:
        peer.append(peer_name(conn))
        conn.sendall(b"hi")
        try:
            conn.recv(1)  # until the client closes
        except OSError:
            pass
thread = threading.Thread(target=serve)
thread.start()
with client.wrap_socket(b, server_hostname="vpn.bus.lab") as conn:
    conn.recv(2)
thread.join()
print("peer=" + peer[0])
"""


def handshake_program(
    pki: Pki,
    client: tuple[Path, Path],
    *,
    passphrase: str = "",
    keylog: Path | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    paths = [pki.ca, pki.crl, *pki.server, *client]
    return run_python(HANDSHAKE_PROGRAM, *map(str, paths), passphrase, str(keylog or ""), env=env)


@pytest.fixture
def encrypted_client(pki: Pki, tmp_path: Path) -> tuple[Path, Path]:
    """The key of client1 encrypted with KEY_PASSPHRASE (AES-256), with its certificate."""
    chain, key = pki.client("client1")
    encrypted = tmp_path / "client1.enc.key"
    subprocess.run(
        ["openssl", "pkcs8", "-topk8", "-v2", "aes-256-cbc", "-in", str(key)]
        + ["-out", str(encrypted), "-passout", "env:KEY_PASSPHRASE"],
        check=True,
        capture_output=True,
        env={**os.environ, "KEY_PASSPHRASE": KEY_PASSPHRASE},
    )
    encrypted.chmod(0o600)
    return chain, encrypted


# ---- 1. the good case -----------------------------------------------------------------------


@pytest.mark.parametrize("name", ["client1", "client2"])
def test_valid_client_is_accepted_over_tls13(pki: Pki, name: str) -> None:
    out = connect(good_server(pki), good_client(pki, name))
    assert out.server_error is None and out.client_error is None and out.read_error is None
    assert out.data == WELCOME
    assert out.peer == name  # from the verified certificate
    assert out.version == "TLSv1.3"


def test_client_reads_the_server_name_from_its_certificate(pki: Pki) -> None:
    assert connect(good_server(pki), good_client(pki)).server_name == SERVER_NAME


# ---- 2. what the server refuses, and what the client sees ----------------------------------

# label: what the client presents. Columns: OpenSSL's text on the server (or the reason, if there
# is no verification error), the sentence from refusal_reason on the server, the alert that the
# client reads, and the sentence from refusal_reason on the client.
REFUSED_BY_SERVER = [
    pytest.param(
        "no certificate",
        "PEER_DID_NOT_RETURN_A_CERTIFICATE",
        "the peer sent none",
        "TLSV13_ALERT_CERTIFICATE_REQUIRED",
        "the peer requires one",
        id="no-certificate",
    ),
    pytest.param(
        "expired",
        "certificate has expired",
        "it has expired",
        "SSLV3_ALERT_CERTIFICATE_EXPIRED",
        "it has expired",
        id="expired",
    ),
    pytest.param(
        "wrong-eku",
        "unsuitable certificate purpose",
        "not meant for this use",
        "SSLV3_ALERT_UNSUPPORTED_CERTIFICATE",
        "not meant for this use",
        id="wrong-eku",
    ),
    pytest.param(
        "server certificate",
        "unsuitable certificate purpose",
        "not meant for this use",
        "SSLV3_ALERT_UNSUPPORTED_CERTIFICATE",
        "not meant for this use",
        id="server-certificate-as-client",
    ),
    pytest.param(
        "revoked",
        "certificate revoked",
        "it has been revoked",
        "SSLV3_ALERT_CERTIFICATE_REVOKED",
        "it has been revoked",
        id="revoked",
    ),
    pytest.param(
        "rogue-ca",
        "self-signed certificate in certificate chain",
        "not issued by our root CA",
        "TLSV1_ALERT_UNKNOWN_CA",
        "does not trust the CA",
        id="rogue-ca",
    ),
]


def presented(pki: Pki, label: str) -> ssl.SSLContext:
    if label == "no certificate":
        return bare_client(pki)
    if label == "server certificate":
        return client_context(pki.ca, *pki.server)
    return client_context(pki.ca, *pki.bad(label))


@pytest.mark.parametrize(
    ("label", "server_says", "server_text", "alert", "client_text"), REFUSED_BY_SERVER
)
def test_server_refuses_for_the_exact_reason(
    pki: Pki, label: str, server_says: str, server_text: str, alert: str, client_text: str
) -> None:
    out = connect(good_server(pki), presented(pki, label))

    # The server: the reason, and nobody was named.
    assert out.server_error is not None
    assert server_says in str(out.server_error)
    is_verification_error = isinstance(out.server_error, ssl.SSLCertVerificationError)
    assert is_verification_error == (label != "no certificate")
    assert server_text in sentence(out.server_error)
    assert out.peer is None

    # The client: its handshake went through, the refusal arrives at the first read.
    assert out.client_error is None
    assert out.data == b""
    assert out.read_error is not None
    assert getattr(out.read_error, "reason", None) == alert
    assert client_text in sentence(out.read_error)


# ---- 3. what the client refuses -------------------------------------------------------------

# label: the certificate that the server shows. Columns: OpenSSL's verify text at the client,
# the sentence from refusal_reason at the client, the alert that the server gets, and the sentence
# from refusal_reason at the server.
REFUSED_BY_CLIENT = [
    pytest.param(
        "wrong-name",
        "Hostname mismatch",
        "does not match the configured server name",
        "SSLV3_ALERT_BAD_CERTIFICATE",
        "invalid, or its name does not match",
        id="wrong-name",
    ),
    pytest.param(
        "rogue-ca",
        "self-signed certificate in certificate chain",
        "not issued by our root CA",
        "TLSV1_ALERT_UNKNOWN_CA",
        "does not trust the CA",
        id="rogue-ca",
    ),
    pytest.param(
        "client certificate",
        "unsuitable certificate purpose",
        "not meant for this use",
        "SSLV3_ALERT_UNSUPPORTED_CERTIFICATE",
        "not meant for this use",
        id="client-certificate-as-server",
    ),
]


@pytest.mark.parametrize(
    ("label", "client_says", "client_text", "alert", "server_text"), REFUSED_BY_CLIENT
)
def test_client_refuses_a_bad_server_for_its_own_reason(
    pki: Pki, label: str, client_says: str, client_text: str, alert: str, server_text: str
) -> None:
    cert = pki.client("client2") if label == "client certificate" else pki.bad(label)
    server = server_context(pki.ca, *cert, pki.crl)
    out = connect(server, good_client(pki))

    # The client refuses on its own, during the handshake, before it sends anything.
    assert isinstance(out.client_error, ssl.SSLCertVerificationError)
    assert client_says in out.client_error.verify_message
    assert client_text in sentence(out.client_error)
    assert out.data == b""

    # The server only learns it from the alert.
    assert out.peer is None
    assert getattr(out.server_error, "reason", None) == alert
    assert server_text in sentence(out.server_error)


def test_client_refuses_a_name_that_is_not_the_configured_one(pki: Pki) -> None:
    """The certificate is the right one, but the user configured another server name (D28)."""
    out = connect(good_server(pki), good_client(pki), hostname="other.bus.lab")
    assert isinstance(out.client_error, ssl.SSLCertVerificationError)
    assert out.client_error.verify_code == 62  # HOSTNAME_MISMATCH
    assert "configured server name" in sentence(out.client_error)


def test_client_needs_server_hostname(pki: Pki) -> None:
    """Forgetting the name is an error, not a connection without a name check."""
    a, b = socket.socketpair()
    a.settimeout(1)  # without the name check there would be a handshake, and nobody answers it
    with a, b, pytest.raises(ValueError, match="server_hostname"):
        good_client(pki).wrap_socket(a)


def test_client_ignores_the_common_name_of_a_server(pki: Pki, tmp_path: Path) -> None:
    """A server certificate without subjectAltName whose common name fits is still refused."""
    extensions = (
        "basicConstraints = critical,CA:FALSE\nkeyUsage = critical,digitalSignature\n"
        "extendedKeyUsage = serverAuth\nsubjectKeyIdentifier = hash\n"
        "authorityKeyIdentifier = keyid:always\n"
    )
    cert = issue_leaf(pki, tmp_path, "cn-only", extensions, f"/O=test/CN={SERVER_NAME}")
    server = server_context(pki.ca, *cert, pki.crl)
    out = connect(server, good_client(pki))
    assert isinstance(out.client_error, ssl.SSLCertVerificationError)
    assert out.client_error.verify_code == 62

    # Control: the certificate is fine when the common name is allowed to count, so the refusal
    # above is caused by that one setting and by nothing else.
    lenient = good_client(pki)
    lenient.hostname_checks_common_name = True
    assert connect(server, lenient).peer == "client1"


# A leaf without Authority Key Identifier: OpenSSL accepts it, the strict X.509 rules do not.
NO_AKI = (
    "basicConstraints = critical,CA:FALSE\nkeyUsage = critical,digitalSignature\n"
    "extendedKeyUsage = {purpose}\nauthorityKeyIdentifier = none\n"
)


def test_strict_x509_rules_are_enforced_by_the_server(pki: Pki, tmp_path: Path) -> None:
    extensions = NO_AKI.format(purpose="clientAuth")
    cert = issue_leaf(pki, tmp_path, "no-aki", extensions, "/O=test/CN=no-aki")
    out = connect(good_server(pki), client_context(pki.ca, *cert))
    assert isinstance(out.server_error, ssl.SSLCertVerificationError)
    assert out.server_error.verify_message == "Missing Authority Key Identifier"
    assert "failed verification" in sentence(
        out.server_error
    )  # a refusal, although not in the table
    assert out.peer is None

    # Control: without STRICT the very same certificate is accepted, so the refusal above comes
    # from that one flag and not from another defect of the certificate.
    lax = good_server(pki)
    lax.verify_flags &= ~ssl.VERIFY_X509_STRICT
    assert connect(lax, client_context(pki.ca, *cert)).peer == "no-aki"


def test_strict_x509_rules_are_enforced_by_the_client(pki: Pki, tmp_path: Path) -> None:
    extensions = NO_AKI.format(purpose="serverAuth") + f"subjectAltName = DNS:{SERVER_NAME}\n"
    cert = issue_leaf(pki, tmp_path, "no-aki", extensions, "/O=test/CN=no-aki")
    server = server_context(pki.ca, *cert, pki.crl)
    out = connect(server, good_client(pki))
    assert isinstance(out.client_error, ssl.SSLCertVerificationError)
    assert out.client_error.verify_message == "Missing Authority Key Identifier"

    lax = good_client(pki)
    lax.verify_flags &= ~ssl.VERIFY_X509_STRICT
    assert connect(server, lax).server_name == "no-aki"


# ---- 4. TLS 1.2 is refused, in both directions ---------------------------------------------


def test_client_that_offers_only_tls12_is_refused(pki: Pki) -> None:
    old_client = bare_client(pki, pki.client("client1"), ssl.TLSVersion.TLSv1_2)
    out = connect(good_server(pki), old_client)
    assert getattr(out.server_error, "reason", None) == "UNSUPPORTED_PROTOCOL"
    assert getattr(out.client_error, "reason", None) == "TLSV1_ALERT_PROTOCOL_VERSION"
    assert out.peer is None and out.data == b""
    # Not a matter of certificates, so the caller does not treat it as one.
    assert refusal_reason(cast(ssl.SSLError, out.server_error)) is None
    assert refusal_reason(cast(ssl.SSLError, out.client_error)) is None


def test_server_that_offers_only_tls12_is_refused(pki: Pki) -> None:
    out = connect(bare_server(pki, ssl.TLSVersion.TLSv1_2), good_client(pki))
    assert getattr(out.client_error, "reason", None) == "TLSV1_ALERT_PROTOCOL_VERSION"
    assert getattr(out.server_error, "reason", None) == "UNSUPPORTED_PROTOCOL"
    assert out.peer is None and out.data == b""
    assert refusal_reason(cast(ssl.SSLError, out.client_error)) is None


def test_two_tls12_peers_do_connect(pki: Pki) -> None:
    """Control for the two tests above: it is the version that is refused, not the test setup."""
    old_server = bare_server(pki, ssl.TLSVersion.TLSv1_2, verify_clients=True)
    old_client = bare_client(pki, pki.client("client1"), ssl.TLSVersion.TLSv1_2)
    out = connect(old_server, old_client)
    assert out.version == "TLSv1.2" and out.data == WELCOME and out.peer == "client1"


# ---- 5. revocation and session tickets ------------------------------------------------------


def test_revocation_counts_at_the_next_context_and_needs_no_restart(pki_copy: Pki) -> None:
    client1, client2 = good_client(pki_copy, "client1"), good_client(pki_copy, "client2")
    before = good_server(pki_copy)
    assert connect(before, client2).peer == "client2"

    pki_copy.run("revoke.sh", "client2")

    after = good_server(pki_copy)  # the only thing that is made anew; the client contexts stay
    refused = connect(after, client2)
    assert isinstance(refused.server_error, ssl.SSLCertVerificationError)
    assert refused.server_error.verify_message == "certificate revoked"
    assert "it has been revoked" in sentence(refused.server_error)
    assert getattr(refused.read_error, "reason", None) == "SSLV3_ALERT_CERTIFICATE_REVOKED"
    assert refused.peer is None
    assert connect(after, client1).peer == "client1"  # only the revoked one is shut out

    # A context made earlier keeps the CRL it was built with. This is why the server builds a
    # new one for every connection (D14).
    assert connect(before, client2).peer == "client2"


def test_server_issues_no_session_tickets(pki: Pki) -> None:
    """The ticket is what would let a client skip the certificate check later."""
    out = connect(good_server(pki), good_client(pki))
    assert out.session is not None
    assert not out.session.has_ticket


def test_a_session_is_never_resumed_by_one_context(pki: Pki) -> None:
    """Strongest form: even the same server context, with the same client, starts from scratch."""
    server, client = good_server(pki), good_client(pki)
    first = connect(server, client)
    assert first.session is not None
    second = connect(server, client, session=first.session)
    assert second.peer == "client1"  # a full handshake, with the certificate check
    assert not second.client_reused and not second.server_reused


def test_a_revoked_client_cannot_come_back_with_an_old_session(pki_copy: Pki) -> None:
    client2 = good_client(pki_copy, "client2")
    first = connect(good_server(pki_copy), client2)
    assert first.peer == "client2" and first.session is not None

    pki_copy.run("revoke.sh", "client2")

    second = connect(good_server(pki_copy), client2, session=first.session)
    assert isinstance(second.server_error, ssl.SSLCertVerificationError)
    assert second.server_error.verify_message == "certificate revoked"
    assert second.peer is None and not second.client_reused
    assert getattr(second.read_error, "reason", None) == "SSLV3_ALERT_CERTIFICATE_REVOKED"


# ---- 6. the CRL file ------------------------------------------------------------------------


def test_missing_crl_is_a_setup_error(pki: Pki, tmp_path: Path) -> None:
    missing = tmp_path / "crls.pem"
    with pytest.raises(TlsSetupError) as info:
        server_context(pki.ca, *pki.server, missing)
    assert str(missing) in str(info.value)
    assert "refresh-crl.sh" in str(info.value)


def test_empty_crl_is_a_setup_error(pki: Pki, tmp_path: Path) -> None:
    empty = write_file(tmp_path / "crls.pem", b"")
    with pytest.raises(TlsSetupError) as info:
        server_context(pki.ca, *pki.server, empty)
    assert str(empty) in str(info.value)
    assert "is empty" in str(info.value)  # not "empty" alone: the test's own path contains it


@cannot_be_unreadable_for_root
def test_unreadable_crl_is_a_setup_error(pki: Pki, tmp_path: Path) -> None:
    crl = copy_with_mode(pki.crl, tmp_path / "crls.pem", 0o000)
    with pytest.raises(TlsSetupError) as info:
        server_context(pki.ca, *pki.server, crl)
    assert str(crl) in str(info.value)
    assert "cannot be read" in str(info.value)


def test_crl_that_is_a_directory_is_a_setup_error(pki: Pki, tmp_path: Path) -> None:
    with pytest.raises(TlsSetupError, match="not a regular file"):
        server_context(pki.ca, *pki.server, tmp_path)


def test_crl_file_without_a_crl_is_a_setup_error(pki: Pki, tmp_path: Path) -> None:
    garbage = write_file(tmp_path / "crls.pem", "this is not a CRL\n")
    with pytest.raises(TlsSetupError, match="holds no PEM CRL"):
        server_context(pki.ca, *pki.server, garbage)


def test_crl_file_cannot_add_a_trust_anchor(pki: Pki, tmp_path: Path) -> None:
    """The CRL file is read with the call that also loads certificates. A certificate in it must
    not become trusted: whoever can write that file could otherwise let in clients of another CA."""
    rogue = write_file(
        tmp_path / "crls.pem", pki.crl.read_bytes() + pki.bad("rogue-ca")[0].read_bytes()
    )
    with pytest.raises(TlsSetupError) as info:
        server_context(pki.ca, *pki.server, rogue)
    assert str(rogue) in str(info.value)
    assert "contains a certificate" in str(info.value)


@pytest.mark.parametrize(
    ("bundle", "openssl_says", "alert"),
    [
        pytest.param(
            "crls-expired", "CRL has expired", "SSLV3_ALERT_CERTIFICATE_EXPIRED", id="expired"
        ),
        pytest.param(
            "crls-no-intermediate",
            "unable to get certificate CRL",
            "TLSV1_ALERT_UNKNOWN_CA",
            id="no-intermediate",
        ),
    ],
)
def test_a_bad_crl_bundle_refuses_every_client(
    pki: Pki, bundle: str, openssl_says: str, alert: str
) -> None:
    """The context is built, because only the handshake can tell. Then nobody gets in."""
    broken = server_context(pki.ca, *pki.server, pki.bad_crl(bundle))
    for name in ("client1", "client2"):
        assert connect(good_server(pki), good_client(pki, name)).peer == name  # the same clients
        out = connect(broken, good_client(pki, name))
        assert isinstance(out.server_error, ssl.SSLCertVerificationError)
        assert out.server_error.verify_message == openssl_says
        assert "CRL" in sentence(out.server_error)  # the operator is told which file to look at
        assert out.peer is None and out.data == b""
        assert getattr(out.read_error, "reason", None) == alert


def test_the_intermediate_ca_is_checked_against_the_crl_of_the_root(
    pki: Pki, tmp_path: Path
) -> None:
    """CHECK_LEAF looks up only the client's certificate, in the CRL of its issuer. CHECK_CHAIN
    also looks up the intermediate CA in the CRL of the root, and that is how a revoked
    intermediate is noticed. The bundle here holds the intermediate's CRL and not the root's:
    enough for the leaf, not for the chain."""
    bundle = copy_with_mode(pki.dir / "intermediate" / "ca.crl", tmp_path / "crls.pem", 0o644)
    server = server_context(pki.ca, *pki.server, bundle)
    out = connect(server, good_client(pki))
    assert isinstance(out.server_error, ssl.SSLCertVerificationError)
    assert out.server_error.verify_message == "unable to get certificate CRL"
    assert "CRL" in sentence(out.server_error)
    assert out.peer is None and out.data == b""
    assert getattr(out.read_error, "reason", None) == "TLSV1_ALERT_UNKNOWN_CA"

    # Control: with only the leaf checked, the same bundle lets the same client in. So the
    # refusal above comes from the check of the intermediate and from nothing else.
    leaf_only = server_context(pki.ca, *pki.server, bundle)
    leaf_only.verify_flags &= ~ssl.VERIFY_CRL_CHECK_CHAIN
    leaf_only.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
    assert connect(leaf_only, good_client(pki)).peer == "client1"


# ---- 6. key files, certificates and the CA --------------------------------------------------


def identity(pki: Pki, side: str, tmp_path: Path, mode: int = 0o600) -> tuple[Path, Path]:
    """Copies of the certificate chain and key of one side, the key with the given mode."""
    cert, key = pki.server if side == "server" else pki.client("client1")
    return (
        copy_with_mode(cert, tmp_path / "cert.crt", 0o644),
        copy_with_mode(key, tmp_path / "private.key", mode),
    )


def build(pki: Pki, side: str, cert: Path, key: Path) -> ssl.SSLContext:
    if side == "server":
        return server_context(pki.ca, cert, key, pki.crl)
    return client_context(pki.ca, cert, key)


@pytest.mark.parametrize("side", ["server", "client"])
@pytest.mark.parametrize("mode", [0o400, 0o600])
def test_key_that_only_the_owner_can_access_is_accepted(
    pki: Pki, tmp_path: Path, side: str, mode: int
) -> None:
    cert, key = identity(pki, side, tmp_path, mode)
    assert isinstance(build(pki, side, cert, key), ssl.SSLContext)


@pytest.mark.parametrize("side", ["server", "client"])
@pytest.mark.parametrize("mode", [0o640, 0o644, 0o604, 0o660, 0o666, 0o610, 0o601])
def test_key_with_any_group_or_other_access_is_refused(
    pki: Pki, tmp_path: Path, side: str, mode: int
) -> None:
    cert, key = identity(pki, side, tmp_path, mode)
    with pytest.raises(TlsSetupError) as info:
        build(pki, side, cert, key)
    message = str(info.value)
    assert str(key) in message  # the file
    assert f"{mode:04o}" in message  # what is wrong
    assert f"chmod 600 {key}" in message  # the remedy
    assert "PRIVATE KEY" not in message


def test_key_path_with_spaces_gives_a_command_that_can_be_pasted(pki: Pki, tmp_path: Path) -> None:
    folder = tmp_path / "my keys"
    folder.mkdir()
    cert, key = identity(pki, "client", folder, 0o644)
    with pytest.raises(TlsSetupError) as info:
        build(pki, "client", cert, key)
    assert f"chmod 600 '{key}'" in str(info.value)


def test_symbolic_link_to_a_key_is_judged_by_the_file_behind_it(pki: Pki, tmp_path: Path) -> None:
    cert, key = identity(pki, "client", tmp_path, 0o600)
    link = tmp_path / "link.key"
    link.symlink_to(key)  # a link itself always shows mode 0777
    assert isinstance(client_context(pki.ca, cert, link), ssl.SSLContext)

    key.chmod(0o644)
    with pytest.raises(TlsSetupError) as info:
        client_context(pki.ca, cert, link)
    assert str(link) in str(info.value)  # the name that the user configured
    assert f"chmod 600 {link}" in str(info.value)  # chmod follows the link, as the check does


@pytest.mark.parametrize("side", ["server", "client"])
def test_missing_key_is_a_setup_error(pki: Pki, tmp_path: Path, side: str) -> None:
    cert, key = identity(pki, side, tmp_path)
    key.unlink()
    with pytest.raises(TlsSetupError) as info:
        build(pki, side, cert, key)
    assert str(key) in str(info.value) and "No such file" in str(info.value)


@pytest.mark.parametrize("side", ["server", "client"])
def test_key_that_is_a_directory_is_a_setup_error(pki: Pki, tmp_path: Path, side: str) -> None:
    cert, _ = identity(pki, side, tmp_path)
    folder = tmp_path / "dir.key"
    folder.mkdir()
    with pytest.raises(TlsSetupError, match="not a regular file") as info:
        build(pki, side, cert, folder)
    assert str(folder) in str(info.value)


@cannot_be_unreadable_for_root
@pytest.mark.parametrize("side", ["server", "client"])
def test_unreadable_key_is_a_setup_error(pki: Pki, tmp_path: Path, side: str) -> None:
    cert, key = identity(pki, side, tmp_path, 0o000)
    with pytest.raises(TlsSetupError, match="cannot be read") as info:
        build(pki, side, cert, key)
    assert str(key) in str(info.value)


@pytest.mark.parametrize("side", ["server", "client"])
def test_missing_certificate_is_a_setup_error(pki: Pki, tmp_path: Path, side: str) -> None:
    cert, key = identity(pki, side, tmp_path)
    cert.unlink()
    with pytest.raises(TlsSetupError) as info:
        build(pki, side, cert, key)
    assert str(cert) in str(info.value) and ".chain.crt" in str(info.value)


def test_certificate_and_key_that_do_not_belong_together(pki: Pki, tmp_path: Path) -> None:
    cert, _ = identity(pki, "client", tmp_path)
    other_key = copy_with_mode(pki.client("client2")[1], tmp_path / "client2.key", 0o600)
    with pytest.raises(TlsSetupError) as info:
        client_context(pki.ca, cert, other_key)
    assert str(cert) in str(info.value) and str(other_key) in str(info.value)
    assert "do not belong together" in str(info.value)


def test_files_that_are_not_pem_are_setup_errors(pki: Pki, tmp_path: Path) -> None:
    cert, key = identity(pki, "client", tmp_path)
    junk = write_file(tmp_path / "junk", "not a pem file\n", 0o600)
    with pytest.raises(TlsSetupError, match="Both must be PEM files"):
        client_context(pki.ca, junk, key)
    with pytest.raises(TlsSetupError, match="Both must be PEM files"):
        client_context(pki.ca, cert, junk)


def test_missing_ca_is_a_setup_error(pki: Pki, tmp_path: Path) -> None:
    missing = tmp_path / "ca.crt"
    for build_context in (
        lambda: server_context(missing, *pki.server, pki.crl),
        lambda: client_context(missing, *pki.client("client1")),
    ):
        with pytest.raises(TlsSetupError) as info:
            build_context()
        assert str(missing) in str(info.value) and "root/ca.crt" in str(info.value)


def test_ca_file_that_is_not_pem_is_a_setup_error(pki: Pki, tmp_path: Path) -> None:
    junk = write_file(tmp_path / "ca.crt", "not a certificate\n")
    with pytest.raises(TlsSetupError, match="holds no PEM certificate"):
        client_context(junk, *pki.client("client1"))


@pytest.mark.parametrize("wrong", ["intermediate", "server-chain", "client-chain"])
def test_only_the_root_may_be_the_trust_anchor(pki: Pki, wrong: str) -> None:
    """The intermediate must come from the peer. With it in the trust store, every certificate it
    issued would be trusted without the root, and a revoked intermediate would still count."""
    ca = {
        "intermediate": pki.dir / "intermediate" / "ca.crt",
        "server-chain": pki.server[0],
        "client-chain": pki.client("client1")[0],
    }[wrong]
    with pytest.raises(TlsSetupError) as info:
        client_context(ca, *pki.client("client1"))
    assert str(ca) in str(info.value)
    assert "exactly one certificate, the self-signed root CA" in str(info.value)
    with pytest.raises(TlsSetupError, match="self-signed root CA"):
        server_context(ca, *pki.server, pki.crl)


def test_contexts_hold_nothing_but_our_root(pki: Pki) -> None:
    """No system CAs: a certificate of any public CA must not be able to open the tunnel."""
    root = ssl.PEM_cert_to_DER_cert(pki.ca.read_text())
    for ctx in (good_server(pki), good_client(pki)):
        assert ctx.cert_store_stats()["x509"] == 1
        assert ctx.get_ca_certs(binary_form=True) == [root]


# ---- 6. passphrase of the key ---------------------------------------------------------------


def test_without_a_callback_openssl_would_ask_on_the_terminal(
    encrypted_client: tuple[Path, Path],
) -> None:
    """Control for the tests below: this is what happens when nobody takes the prompt away."""
    cert, key = encrypted_client
    result = run_python(
        "import ssl, sys\n"
        "try:\n"
        "    ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_cert_chain(sys.argv[1], sys.argv[2])\n"
        "except Exception as exc:\n"
        "    print(type(exc).__name__)\n",
        str(cert),
        str(key),
    )
    assert "Enter PEM pass phrase" in result.stderr


def test_encrypted_key_without_passphrase_raises_instead_of_asking(
    pki: Pki, encrypted_client: tuple[Path, Path]
) -> None:
    result = handshake_program(pki, encrypted_client)
    assert result.stdout.startswith("PassphraseNeeded:")
    assert "needs its passphrase" in result.stdout
    assert str(encrypted_client[1]) in result.stdout
    assert "pass phrase" not in result.stderr  # nothing was asked


def test_wrong_passphrase_raises_instead_of_asking(
    pki: Pki, encrypted_client: tuple[Path, Path]
) -> None:
    result = handshake_program(pki, encrypted_client, passphrase="not-the-passphrase")
    assert result.stdout.startswith("PassphraseNeeded:")
    assert "wrong passphrase" in result.stdout
    assert "not-the-passphrase" not in result.stdout + result.stderr
    assert "pass phrase" not in result.stderr


def test_right_passphrase_opens_the_key_and_the_tunnel_connection_works(
    pki: Pki, encrypted_client: tuple[Path, Path]
) -> None:
    result = handshake_program(pki, encrypted_client, passphrase=KEY_PASSPHRASE)
    assert result.stdout.strip() == "peer=client1", result.stderr
    assert KEY_PASSPHRASE not in result.stdout + result.stderr
    assert result.stderr == ""


def test_passphrase_for_a_key_without_one_is_ignored(pki: Pki) -> None:
    result = handshake_program(pki, pki.client("client1"), passphrase="not needed")
    assert result.stdout.strip() == "peer=client1"


def test_encrypted_key_on_the_server_is_no_reason_to_ask(
    pki: Pki, tmp_path: Path, encrypted_client: tuple[Path, Path]
) -> None:
    """The server cannot ask, so it must not raise the exception that makes the CLI prompt."""
    result = run_python(
        "import sys\n"
        "from pathlib import Path\n"
        "from busvpn.tls import PassphraseNeeded, TlsSetupError, server_context\n"
        "ca, crl, cert, key = map(Path, sys.argv[1:5])\n"
        "try:\n"
        "    server_context(ca, cert, key, crl)\n"
        "except PassphraseNeeded:\n"
        "    print('PassphraseNeeded')\n"
        "except TlsSetupError as exc:\n"
        "    print('TlsSetupError:', exc)\n",
        str(pki.ca),
        str(pki.crl),
        str(encrypted_client[0]),
        str(encrypted_client[1]),
    )
    assert result.stdout.startswith("TlsSetupError:")
    assert "cannot ask for a passphrase" in result.stdout
    assert "pass phrase" not in result.stderr


# ---- 6. key log: only on request ------------------------------------------------------------


@pytest.fixture
def umask_022() -> Iterator[None]:
    old = os.umask(0o022)  # what most accounts have: a new file would be 0644
    yield
    os.umask(old)


def test_environment_variable_sslkeylogfile_has_no_effect(pki: Pki, tmp_path: Path) -> None:
    named = tmp_path / "from-environment.log"
    env = {"SSLKEYLOGFILE": str(named)}

    # Control: the factory that the standard library recommends would obey the variable.
    standard = run_python("import ssl; ssl.create_default_context(); print('made')", env=env)
    assert standard.stdout.strip() == "made"
    assert named.exists(), "the control does not work: the variable is not honoured at all"
    named.unlink()

    # Our contexts: a whole connection, and the file is not there.
    result = handshake_program(pki, pki.client("client1"), env=env)
    assert result.stdout.strip() == "peer=client1", result.stderr
    assert not named.exists()


def test_contexts_do_not_write_keys_by_default(pki: Pki) -> None:
    assert good_client(pki).keylog_filename is None
    assert good_server(pki).keylog_filename is None


def test_keylog_is_created_private_announced_and_filled(
    pki: Pki, tmp_path: Path, umask_022: None, caplog: pytest.LogCaptureFixture
) -> None:
    path = tmp_path / "keys.log"
    with caplog.at_level(logging.WARNING, logger="busvpn.tls"):
        client = client_context(pki.ca, *pki.client("client1"), keylog=path)
    assert path.stat().st_mode & 0o777 == 0o600  # not 0644, although the umask says so
    warning = "\n".join(r.getMessage() for r in caplog.records if r.levelno == logging.WARNING)
    assert str(path) in warning and "decrypt" in warning

    assert connect(good_server(pki), client).peer == "client1"
    lines = path.read_text().splitlines()
    assert any(line.startswith("CLIENT_HANDSHAKE_TRAFFIC_SECRET ") for line in lines)
    assert path.stat().st_mode & 0o777 == 0o600


def test_keylog_file_that_exists_with_wider_rights_is_refused(pki: Pki, tmp_path: Path) -> None:
    path = tmp_path / "keys.log"
    path.write_text("old content\n")
    path.chmod(0o644)
    with pytest.raises(TlsSetupError) as info:
        client_context(pki.ca, *pki.client("client1"), keylog=path)
    assert str(path) in str(info.value) and f"chmod 600 {path}" in str(info.value)
    assert path.read_text() == "old content\n"  # not touched, not tightened behind the user's back
    assert path.stat().st_mode & 0o777 == 0o644


def test_keylog_file_that_exists_with_private_rights_is_appended_to(
    pki: Pki, tmp_path: Path
) -> None:
    path = tmp_path / "keys.log"
    path.write_text("# first run\n")
    path.chmod(0o600)
    client = client_context(pki.ca, *pki.client("client1"), keylog=path)
    connect(good_server(pki), client)
    assert path.read_text().startswith("# first run\n")
    assert "CLIENT_HANDSHAKE_TRAFFIC_SECRET" in path.read_text()


def test_keylog_symbolic_link_is_refused(pki: Pki, tmp_path: Path) -> None:
    target = tmp_path / "somewhere-else"
    target.write_text("do not touch\n")
    link = tmp_path / "keys.log"
    link.symlink_to(target)
    with pytest.raises(TlsSetupError, match="symbolic link"):
        client_context(pki.ca, *pki.client("client1"), keylog=link)
    assert target.read_text() == "do not touch\n"


def test_keylog_directory_is_refused(pki: Pki, tmp_path: Path) -> None:
    with pytest.raises(TlsSetupError, match="Is a directory"):
        client_context(pki.ca, *pki.client("client1"), keylog=tmp_path)


def test_failed_setup_leaves_no_keylog_file_behind(pki: Pki, tmp_path: Path) -> None:
    path = tmp_path / "keys.log"
    with pytest.raises(TlsSetupError):
        client_context(pki.ca, tmp_path / "missing.crt", tmp_path / "missing.key", keylog=path)
    assert not path.exists()


# ---- 7. trust files: nobody else may write them, and they may change while we read ---------

# (side, file) of the files that decide who is trusted: the CA, the CRL, the certificate chain.
# The client has no CRL. The private key has its own, stricter rule (section 6).
TRUST_FILES = [
    pytest.param("server", "ca", id="server-ca"),
    pytest.param("server", "crl", id="server-crl"),
    pytest.param("server", "cert", id="server-chain"),
    pytest.param("client", "ca", id="client-ca"),
    pytest.param("client", "cert", id="client-chain"),
]
# Everything that a context reads from disk.
LOADED_FILES = [
    *TRUST_FILES,
    pytest.param("server", "key", id="server-key"),
    pytest.param("client", "key", id="client-key"),
]
# Which loader of the ssl module reads which file.
LOADER = {
    "ca": "load_verify_locations",
    "crl": "load_verify_locations",
    "cert": "load_cert_chain",
    "key": "load_cert_chain",
}


@dataclass
class Files:
    """Private copies of the files of one side, so that a test may break them."""

    side: str
    ca: Path
    crl: Path
    cert: Path
    key: Path

    def path(self, name: str) -> Path:
        return cast(Path, getattr(self, name))

    def context(self) -> ssl.SSLContext:
        if self.side == "server":
            return server_context(self.ca, self.cert, self.key, self.crl)
        return client_context(self.ca, self.cert, self.key)


def copies(pki: Pki, side: str, tmp_path: Path) -> Files:
    cert, key = pki.server if side == "server" else pki.client("client1")
    return Files(
        side,
        ca=copy_with_mode(pki.ca, tmp_path / "ca.crt", 0o644),
        crl=copy_with_mode(pki.crl, tmp_path / "crls.pem", 0o644),
        cert=copy_with_mode(cert, tmp_path / "cert.crt", 0o644),
        key=copy_with_mode(key, tmp_path / "private.key", 0o600),
    )


@pytest.mark.parametrize(("side", "name"), TRUST_FILES)
@pytest.mark.parametrize("mode", [0o664, 0o646, 0o666, 0o620, 0o602])
def test_trust_file_that_group_or_others_can_write_is_refused(
    pki: Pki, tmp_path: Path, side: str, name: str, mode: int
) -> None:
    """Whoever can write the CA, the CRL or the chain decides who may connect: a root of his own,
    an older CRL that lets a revoked client in again, or a truncated one."""
    files = copies(pki, side, tmp_path)
    path = files.path(name)
    path.chmod(mode)
    with pytest.raises(TlsSetupError) as info:
        files.context()
    message = str(info.value)
    assert str(path) in message  # the file
    assert f"(mode {mode:04o})" in message  # what is wrong with it
    assert "can be written by group or others" in message
    assert f"chmod go-w {path}" in message  # the remedy

    # Control: the same file with the usual mode is fine, so the refusal came from the mode alone.
    path.chmod(0o644)
    assert isinstance(files.context(), ssl.SSLContext)


@pytest.mark.parametrize(("side", "name"), TRUST_FILES)
@pytest.mark.parametrize("mode", [0o644, 0o444, 0o640, 0o600])
def test_trust_file_that_only_its_owner_can_write_is_accepted(
    pki: Pki, tmp_path: Path, side: str, name: str, mode: int
) -> None:
    """Read access of others is no harm (the files are public), and 0444 is what the PKI of the
    tests is made of. The owner is not checked: that is a matter of the deployment."""
    files = copies(pki, side, tmp_path)
    files.path(name).chmod(mode)
    assert isinstance(files.context(), ssl.SSLContext)


def test_symbolic_link_to_a_trust_file_is_judged_by_the_file_behind_it(
    pki: Pki, tmp_path: Path
) -> None:
    files = copies(pki, "server", tmp_path)
    link = tmp_path / "link.crt"
    link.symlink_to(files.ca)  # a link itself always shows mode 0777
    target, files.ca = files.ca, link
    assert isinstance(files.context(), ssl.SSLContext)

    target.chmod(0o666)
    with pytest.raises(TlsSetupError) as info:
        files.context()
    assert str(link) in str(info.value) and "(mode 0666)" in str(info.value)


def vanish(path: Path) -> None:
    path.unlink()


def lock(path: Path) -> None:
    path.chmod(0o000)


def turn_into_directory(path: Path) -> None:
    path.unlink()
    path.mkdir()


# What happens to a file between our checks and the moment OpenSSL opens it. The error is what
# OpenSSL really raises: an OSError of the matching kind, without a file name.
FAULTS = [
    pytest.param(vanish, FileNotFoundError, "No such file or directory", id="missing"),
    pytest.param(
        lock,
        PermissionError,
        "Permission denied",
        id="unreadable",
        marks=cannot_be_unreadable_for_root,
    ),
    pytest.param(turn_into_directory, IsADirectoryError, "Is a directory", id="directory"),
]


def watch_loader(
    monkeypatch: pytest.MonkeyPatch,
    loader: str,
    target: Path | None = None,
    fault: Callable[[Path], None] | None = None,
) -> list[OSError]:
    """Wrap ssl.SSLContext.<loader> and return the list of the OSErrors that the real loader
    raised (an SSLError is also an OSError, but it is not what is counted here).

    With a target and a fault, fault(target) runs right before the real loader opens the target.
    That is the moment after the checks of busvpn.tls, which the race in the field falls into.
    """
    original = getattr(ssl.SSLContext, loader)
    raised: list[OSError] = []

    def watched(self: ssl.SSLContext, *args: Any, **kwargs: Any) -> Any:
        named = {str(argument) for argument in (*args, *kwargs.values())}
        if fault is not None and target is not None and str(target) in named:
            fault(target)
        try:
            return original(self, *args, **kwargs)
        except OSError as exc:
            if not isinstance(exc, ssl.SSLError):
                raised.append(exc)
            raise

    monkeypatch.setattr(ssl.SSLContext, loader, watched)
    return raised


@pytest.mark.parametrize(("side", "name"), LOADED_FILES)
@pytest.mark.parametrize(("fault", "error", "text"), FAULTS)
def test_a_file_that_goes_wrong_while_it_is_loaded_is_a_setup_error(
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    side: str,
    name: str,
    fault: Callable[[Path], None],
    error: type[OSError],
    text: str,
) -> None:
    """Without this the server would stop (F12): it catches TlsSetupError for one connection."""
    files = copies(pki, side, tmp_path)
    path = files.path(name)
    raised = watch_loader(monkeypatch, LOADER[name], path, fault)

    with pytest.raises(TlsSetupError) as info:
        files.context()  # an OSError would end the test here, with its own type

    # The window was met: OpenSSL's own loader raised exactly this error, and not one of the
    # checks that come before it. So the test cannot pass without the handling.
    assert len(raised) == 1 and type(raised[0]) is error
    assert info.value.__cause__ is raised[0]
    message = str(info.value)
    assert str(path) in message  # OpenSSL does not name the file, so we do
    assert text in message
    assert "removed or changed while it was being loaded" in message


def test_a_crl_that_is_replaced_again_and_again_gives_only_setup_errors(
    pki: Pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F12 as the review saw it: `rm crls.pem; cp new crls.pem` in a loop while contexts are
    built. Every call must end in a context or in a TlsSetupError. The calls that fell into the
    window between our check and OpenSSL's open are counted, and the test runs until there is at
    least one, so that it cannot pass without having met the race."""
    files = copies(pki, "server", tmp_path)
    good = files.crl.read_bytes()
    raised = watch_loader(monkeypatch, "load_verify_locations")
    stop = threading.Event()
    writer_failed: list[BaseException] = []

    def replace_the_file() -> None:
        try:
            while not stop.is_set():
                files.crl.unlink(missing_ok=True)
                fd = os.open(files.crl, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
                with os.fdopen(fd, "wb") as handle:
                    handle.write(good)
        except BaseException as exc:
            writer_failed.append(exc)

    writer = threading.Thread(target=replace_the_file, daemon=True)
    writer.start()
    built = refused = 0
    wrong: list[Exception] = []
    started = time.monotonic()
    try:
        # About 2 s, and more if the window has not been hit yet, but not for ever.
        while (elapsed := time.monotonic() - started) < 2 or (not raised and elapsed < 30):
            try:
                files.context()
                built += 1
            except TlsSetupError:
                refused += 1
            except Exception as exc:  # what must not happen: it would end the server
                wrong.append(exc)
    finally:
        stop.set()
        writer.join(10)
    calls = built + refused + len(wrong)
    print(f"{calls} calls: {built} built, {refused} refused, window hit {len(raised)} times")

    assert not writer_failed, f"the thread that replaces the file failed: {writer_failed}"
    assert not wrong, f"{len(wrong)} calls raised something else than TlsSetupError: {wrong[:3]}"
    assert raised, "the race was never met, so this test says nothing. Run it again"
    assert refused >= len(raised)  # every OSError that OpenSSL raised ended as a refusal


@cannot_be_unreadable_for_root
def test_a_key_log_that_openssl_cannot_open_is_a_setup_error(
    pki: Pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The key log is checked and then opened by OpenSSL by name: it can change in between."""
    path = tmp_path / "keys.log"
    original = ssl.SSLContext.keylog_filename  # the descriptor of the C class

    def locked_in_between(self: ssl.SSLContext, value: str) -> None:
        path.chmod(0o000)
        original.__set__(self, value)

    monkeypatch.setattr(
        ssl.SSLContext,
        "keylog_filename",
        property(lambda self: original.__get__(self), locked_in_between),
    )
    with pytest.raises(TlsSetupError) as info:
        client_context(pki.ca, *pki.client("client1"), keylog=path)
    assert str(path) in str(info.value) and "Permission denied" in str(info.value)


# ---- the settings themselves ----------------------------------------------------------------


@pytest.mark.parametrize("side", ["server", "client"])
def test_both_contexts_are_tls13_mutual_strict_and_trust_only_the_root(pki: Pki, side: str) -> None:
    ctx = good_server(pki) if side == "server" else good_client(pki)
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_3
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert has_flags(ctx, ssl.VERIFY_X509_STRICT)
    assert not ctx.verify_flags & ssl.VERIFY_X509_PARTIAL_CHAIN  # a single bit


def test_server_checks_the_crl_of_every_ca_and_resumes_nothing(pki: Pki) -> None:
    ctx = good_server(pki)
    assert has_flags(ctx, ssl.VERIFY_CRL_CHECK_CHAIN)
    assert ctx.num_tickets == 0
    assert ctx.cert_store_stats()["crl"] == 2  # root and intermediate


def test_client_checks_the_name_and_reads_no_crl(pki: Pki) -> None:
    ctx = good_client(pki)
    assert ctx.check_hostname
    assert not ctx.hostname_checks_common_name
    # It has no CRL, so any CRL check, of the leaf or of the chain, would fail every server.
    assert not ctx.verify_flags & (ssl.VERIFY_CRL_CHECK_LEAF | ssl.VERIFY_CRL_CHECK_CHAIN)


# ---- peer_name ------------------------------------------------------------------------------


class FakeSocket:
    """Stands for an SSLSocket: peer_name only asks it for the certificate."""

    def __init__(self, cert: dict[str, object] | None) -> None:
        self.cert = cert

    def getpeercert(self) -> dict[str, object] | None:
        return self.cert


def name_of(*attributes: tuple[tuple[str, str], ...]) -> str:
    """peer_name of a fake peer whose subject has these RDNs."""
    return peer_name(cast(ssl.SSLSocket, FakeSocket({"subject": attributes})))


def cn(value: str) -> tuple[tuple[str, str], ...]:
    return (("commonName", value),)


def test_peer_name_takes_the_common_name_among_other_attributes() -> None:
    assert name_of((("organizationName", "BUS"),), cn("client1")) == "client1"


@pytest.mark.parametrize("value", ["client1", "a", "vpn.bus.lab", "x_y-z", "C" * 64])
def test_peer_name_accepts_plain_names(value: str) -> None:
    assert name_of(cn(value)) == value


@pytest.mark.parametrize("cert", [None, {}], ids=["none", "empty"])
def test_peer_name_refuses_a_connection_without_a_verified_certificate(
    cert: dict[str, object] | None,
) -> None:
    with pytest.raises(TlsSetupError, match="no verified certificate"):
        peer_name(cast(ssl.SSLSocket, FakeSocket(cert)))


def test_peer_name_refuses_a_certificate_without_a_common_name() -> None:
    with pytest.raises(TlsSetupError, match="exactly one common name, it has 0"):
        name_of((("organizationName", "BUS"),))
    with pytest.raises(TlsSetupError, match="exactly one common name, it has 0"):
        peer_name(cast(ssl.SSLSocket, FakeSocket({"issuer": cn("x")})))  # no subject at all


def test_peer_name_refuses_two_common_names() -> None:
    """Which one is the identity? Neither: a CA that signs this is not ours, or is confused."""
    with pytest.raises(TlsSetupError, match="it has 2"):
        name_of(cn("client1"), cn("client2"))
    with pytest.raises(TlsSetupError, match="it has 2"):
        name_of((("commonName", "client1"), ("commonName", "client2")))  # one multi-valued RDN
    with pytest.raises(TlsSetupError, match="it has 2"):
        name_of(cn("client1"), cn("client1"))


@pytest.mark.parametrize(
    "value",
    [
        "",
        " ",
        "client1 ",
        " client1",
        "cli ent",
        "client1\n",
        "klient\u0142",
        "C" * 65,
        "a/b",
        "a\x00b",
    ],
)
def test_peer_name_refuses_names_that_are_empty_or_unusual(value: str) -> None:
    with pytest.raises(TlsSetupError, match="not usable as a name") as info:
        name_of(cn(value))
    assert "\n" not in str(info.value)  # a name cannot forge a second log line


def test_peer_name_of_a_real_connection_is_the_certificate_name_not_data_from_the_peer(
    pki: Pki,
) -> None:
    out = connect(good_server(pki), good_client(pki, "client2"))
    assert out.peer == "client2"


# ---- refusal_reason -------------------------------------------------------------------------


def verify_error(code: int, message: str) -> ssl.SSLCertVerificationError:
    exc = ssl.SSLCertVerificationError(1, f"certificate verify failed: {message}")
    exc.verify_code, exc.verify_message = code, message
    return exc


def test_refusal_reason_names_clocks_for_a_certificate_that_is_not_valid_yet() -> None:
    """The two VMs have separate clocks: a client that runs ahead gets this one."""
    assert "check the clocks" in sentence(verify_error(9, "certificate is not yet valid"))


def test_refusal_reason_covers_codes_that_are_not_in_the_table() -> None:
    reason = sentence(verify_error(85, "Missing Authority Key Identifier"))
    assert "Missing Authority Key Identifier" in reason
    assert reason.endswith(".") and ".." not in reason


@pytest.mark.parametrize(
    ("code", "message", "expected"),
    [
        (2, "unable to get issuer certificate", "not issued by our root CA"),
        (18, "self-signed certificate", "not issued by our root CA"),
        (20, "unable to get local issuer certificate", "intermediate certificate is missing"),
        (21, "unable to verify the first certificate", "not issued by our root CA"),
        (11, "CRL is not yet valid", "check the clocks"),
    ],
)
def test_refusal_reason_covers_the_other_verification_codes(
    code: int, message: str, expected: str
) -> None:
    assert expected in sentence(verify_error(code, message))


@pytest.mark.parametrize(
    ("reason", "expected"),
    [
        ("SSLV3_ALERT_CERTIFICATE_UNKNOWN", "gave no reason"),
        ("TLSV1_ALERT_ACCESS_DENIED", "denied access"),
    ],
)
def test_refusal_reason_covers_the_other_alerts(reason: str, expected: str) -> None:
    exc = ssl.SSLError(1, f"[SSL: {reason}]")
    exc.reason = reason  # what OpenSSL sets on the errors that it raises
    assert expected in sentence(exc)


@pytest.mark.parametrize(
    "exc",
    [
        ssl.SSLError(1, "plain"),  # no reason at all
        ssl.SSLZeroReturnError(6, "closed"),
        ssl.SSLEOFError(8, "EOF"),
        ssl.SSLWantReadError(2, "again"),
    ],
    ids=["plain", "zero-return", "eof", "want-read"],
)
def test_refusal_reason_is_none_for_errors_that_are_not_about_certificates(
    exc: ssl.SSLError,
) -> None:
    assert refusal_reason(exc) is None
