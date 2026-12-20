"""R4, R9, R10, D11 to D13, D15, D28: who may come in, and whose server this is.

Each case is refused for its own reason, and the reason is checked on both sides: the sentence that
the user reads at the client (exit code 4 when the server refused our certificate, 3 when we refused
the server's: D32) and the line that the operator reads
in the log of the server. "The connection failed" proves nothing, because it is also what happens
when the lab is broken. After every refusal the same lab must still serve a good client (the
control), and no tun0 may have existed at any moment on the refused machine.

What OpenSSL says, for orientation (the programs translate it, see busvpn.tls.refusal_reason):

    case                server                              client
    bad/expired         certificate has expired             alert certificate expired
    bad/wrong-eku       unsuitable certificate purpose      alert unsupported certificate
    bad/revoked         certificate revoked                 alert certificate revoked
    bad/rogue-ca        self-signed certificate in chain    alert unknown CA
    no certificate      peer did not return a certificate   alert certificate required
    TLS 1.2 only        unsupported protocol                alert protocol version
"""

import re
import signal
import subprocess
from pathlib import Path

import pytest
from conftest import SCRIPTS, Pki

from .harness import TUNNEL_SERVER, Lab, Program
from .tools import peer_result

# What a refusal says, by case: a phrase that only this reason has. The first group is what the
# server logs about a certificate that it refused, the second what the client prints when the
# server's alert comes back, the third what the client prints about a server certificate that it
# refused itself. A line must have the phrase of its own case and none of the others.
SERVER_LOG = {
    "expired": r"it has expired\.",
    "wrong-eku": r"it is not meant for this use",
    "revoked": r"it has been revoked\.",
    "rogue-ca": r"it was not issued by our root CA",
    "no-cert": r"the peer sent none, but a certificate is required",
}
CLIENT_SENTENCE = {
    "expired": r"it has expired or is not valid yet",
    "wrong-eku": r"it is not meant for this use",
    "revoked": r"it has been revoked\.",
    "rogue-ca": r"the peer does not trust the CA that issued it",
}
OWN_REFUSAL = {
    "wrong-name": r"it does not match the configured server name",
    "rogue-ca": r"it was not issued by our root CA",
    "expired": r"it has expired\.",
    "client-certificate": r"it is not meant for this use",
}
# What the server logs when the client refuses its certificate: the client's alert, whose wording
# is less exact than the client's own sentence (an alert names a class of error, not the error).
SERVER_SEES_ALERT = {
    "wrong-name": r"it is invalid, or its name does not match",
    "rogue-ca": r"the peer does not trust the CA that issued it",
    "expired": r"it has expired or is not valid yet",
    "client-certificate": r"it is not meant for this use",
}


def says_only(text: str, own: str, phrases: dict[str, str]) -> None:
    """`text` has the phrase of case `own` and no phrase of another case."""
    assert re.search(phrases[own], text), f"{own}: expected /{phrases[own]}/ in {text!r}"
    others = [name for name, phrase in phrases.items() if name != own and re.search(phrase, text)]
    assert not others, f"{own}: {text!r} also has the phrase of {others}"


def nothing_opened(lab: Lab, before: dict[str, object], events: str) -> None:
    """No tun0 at any moment on the client's machine, and nothing else changed there either."""
    assert "tun0" not in events, f"the client opened a device:\n{events}"
    assert lab.net_state("client") == before


def serves_a_good_client(lab: Lab, server: Program) -> None:
    """The control: the server is alive, and client1 gets in and can ping through the tunnel."""
    assert server.alive
    client = lab.client()
    assert lab.ping("client", TUNNEL_SERVER, count=3).received == 3
    assert client.stop(signal.SIGINT) == 0
    assert "session started: 'client1'" in server.log


# ---- B: the server refuses a client ---------------------------------------------------------


@pytest.mark.parametrize("case", ["expired", "wrong-eku", "revoked", "rogue-ca"])
def test_a_bad_client_certificate_is_refused_for_its_own_reason(
    lab: Lab, pki: Pki, case: str
) -> None:
    """R4, R9, D11, D12, D13. The real client with a certificate of the negative set: exit code 4,
    the sentence for this reason (and no other), the reason in the log of the server, no tun0, no
    session, and the server serves client1 afterwards."""
    server = lab.server()
    before = lab.net_state("client")
    watch = lab.watch_links("client")  # records every interface that appears, from now on

    client = lab.client(pki.bad(case), wait=False)
    assert client.wait_exit(timeout=15) == 4, client.failure_text("exit code is not 4")
    sentence = client.log.strip()
    assert sentence.startswith("busvpn: error: The peer refused our certificate: "), sentence
    assert "\n" not in sentence, "the user gets one sentence"
    says_only(sentence, case, CLIENT_SENTENCE)

    seen = server.wait_for(
        r"WARNING connection from \S+ closed: The peer's certificate was refused: .*", timeout=5
    )
    says_only(seen[0], case, SERVER_LOG)
    assert "session started" not in server.log

    nothing_opened(lab, before, watch.events)
    serves_a_good_client(lab, server)


@pytest.mark.parametrize(
    ("mode", "alert", "line"),
    [
        (
            "no-cert",
            "TLSV13_ALERT_CERTIFICATE_REQUIRED",
            r"WARNING connection from \S+ closed: The peer's certificate was refused: "
            r"the peer sent none, but a certificate is required\.",
        ),
        (
            "tls12",
            "TLSV1_ALERT_PROTOCOL_VERSION",
            # Before the login a TLS error that is no certificate refusal is debug output, so
            # that anybody can fill the log by connecting. The operator needs -v to see it.
            r"DEBUG connection from \S+ closed: TLS error during the TLS handshake: "
            r"UNSUPPORTED_PROTOCOL\. This program needs a peer that speaks TLS 1.3",
        ),
    ],
    ids=["no-certificate", "tls12-only"],
)
def test_a_client_without_a_certificate_or_with_tls12_is_refused_for_that_reason(
    lab: Lab, mode: str, alert: str, line: str
) -> None:
    """R4, R9, D12, D15. What the real client cannot do, a small peer does with `ssl`: connect
    without any certificate, or with a valid one but TLS 1.2 at most. The server's alert and its
    log line name the reason, nothing logs in, and the server serves client1 afterwards."""
    server = lab.server(verbose=mode == "tls12")
    before = lab.net_state("client")
    watch = lab.watch_links("client")

    peer = lab.peer(mode)
    assert peer.wait_exit(timeout=15) == 4, peer.failure_text("the server did not refuse it")
    result = peer_result(peer)
    assert result["alert"] == alert, result  # what the server told the peer, in OpenSSL's words
    server.wait_for(line, timeout=5)
    assert "session started" not in server.log

    nothing_opened(lab, before, watch.events)
    serves_a_good_client(lab, server)


# ---- C: the client refuses a server ---------------------------------------------------------


def expired_server_certificate(pki: Pki, out: Path) -> tuple[Path, Path]:
    """A certificate for vpn.bus.lab, made by the intermediate CA of this copy, that ended ten
    days ago. The negative set has no expired server certificate, and its expired client
    certificate would be refused for its purpose before its date."""
    code = """
        source "$1/common.sh"
        tmp=$(mktemp -d "$2/.tmp.XXXXXX"); trap 'rm -rf "$tmp"' EXIT
        leaf "$2/intermediate" server "/O=$NEG_ORG/CN=$SERVER_NAME" "$3" \\
            "$(date_in -40)" "$(date_in -10)"
    """
    prefix = out / "expired-server"
    done = subprocess.run(
        ["bash", "-c", code, "bash", str(SCRIPTS), str(pki.dir), str(prefix)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
    return Path(f"{prefix}.chain.crt"), Path(f"{prefix}.key")


@pytest.mark.parametrize("case", list(OWN_REFUSAL))
def test_a_client_refuses_a_server_that_is_not_ours(lab_copy: Lab, case: str) -> None:
    """R9, D11, D13, D28. The real server program, started with the wrong certificate (it accepts
    any file whose key matches), against the real client: a name that is not vpn.bus.lab, a
    certificate of another CA, an expired one, and the valid certificate of client2, which a
    client must not be able to use to play the server. Exit code 3, the client's own sentence, no
    tun0: whoever sits on the path can show a certificate, so this is no answer of the real server
    and not final (D32; it was exit code 4 before). The control is the right certificate on the
    same lab."""
    lab, pki = lab_copy, lab_copy.pki
    identities = {
        "wrong-name": pki.bad("wrong-name"),
        "rogue-ca": pki.bad("rogue-ca"),
        "expired": expired_server_certificate(pki, lab.tmp),
        "client-certificate": pki.client("client2"),
    }
    cert, key = identities[case]
    wrong = lab.server(cert=str(cert), key=str(key))
    before = lab.net_state("client")
    watch = lab.watch_links("client")

    client = lab.client(wait=False)
    assert client.wait_exit(timeout=15) == 3, client.failure_text("exit code is not 3")
    sentence = client.log.strip()
    assert sentence.startswith("busvpn: error: The peer's certificate was refused: "), sentence
    assert "\n" not in sentence, "the user gets one sentence"
    says_only(sentence, case, OWN_REFUSAL)
    # The server sees the client's alert and says so, which is the operator's hint.
    seen = wrong.wait_for(
        r"WARNING connection from \S+ closed: The peer refused our certificate: .*", timeout=5
    )
    says_only(seen[0], case, SERVER_SEES_ALERT)
    assert "session started" not in wrong.log
    nothing_opened(lab, before, watch.events)

    # The control: the same client and lab with the right server certificate. The refusal was
    # about the server's certificate, not about the client's settings or the lab.
    assert wrong.stop(signal.SIGINT) == 0
    serves_a_good_client(lab, lab.server())
