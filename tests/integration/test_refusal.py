"""R4, R9: a client with a certificate that the server must refuse. This file is the pattern for
T12: the same steps for every bad certificate, each with its own reason on both sides.

The reason is the point. "The connection failed" is also what happens when the lab is broken, the
server is down or the certificate is fine and something else is wrong.
"""

import signal

from conftest import Pki

from .harness import Lab


def test_revoked_certificate_is_refused_for_that_reason(lab: Lab, pki: Pki) -> None:
    """R4. A client whose certificate is on the CRL: exit code 4 (do not try again), the sentence
    for the user, the reason in the log of the server, and no tun0 at any moment."""
    server = lab.server()
    before = lab.net_state("client")
    watch = lab.watch_links("client")  # records every interface that appears, from now on

    client = lab.client(pki.bad("revoked"), wait=False)
    assert client.wait_exit(timeout=15) == 4, client.failure_text("exit code is not 4")
    # What the user reads, and what the operator reads. Both name the revocation and nothing else.
    assert (
        client.log.strip()
        == "busvpn: error: The peer refused our certificate: it has been revoked."
    )
    server.wait_for(
        r"WARNING connection from \S+ closed: "
        r"The peer's certificate was refused: it has been revoked\.",
        timeout=5,
    )
    assert "session started" not in server.log

    # No tun0 at any moment, and nothing else changed.
    assert "tun0" not in watch.events, f"the client opened a device:\n{watch.events}"
    assert lab.net_state("client") == before

    # The control for the two lines above, with the same lab: the monitor does record a tun0,
    # and the server is still working, when the certificate is a good one.
    mark = watch.mark()
    good = lab.client()
    assert "tun0" in watch.events_since(mark)
    assert good.stop(signal.SIGINT) == 0
    assert "session started: 'client1'" in server.log
