"""R4, D12, D13, D14: the CRL is the only way to lock a client out, so it must work when it is
supposed to and must never be silently skipped.

* An expired CRL, and a CRL without the intermediate CA's list, let nobody in. The reason is in the
  log of the server, the client gets an alert that cannot tell these two from a bad certificate
  (the server's log can), and the first good CRL that appears opens the door again without a
  restart.
* A CRL file that vanishes refuses that connection only. The server lives on.
* Revocation takes effect at the next login, without a restart, and does not cut a session that is
  open: that is the documented limit of D14 ("cutting a running session on revocation" is out of
  scope).
"""

import re
import shutil
import signal

import pytest

from .harness import TUNNEL_SERVER, Lab
from .test_identity import nothing_opened, serves_a_good_client

REFUSED = r"WARNING connection from \S+ closed: The peer's certificate was refused: "


@pytest.mark.parametrize(
    ("bundle", "server_says", "client_says"),
    [
        (
            "crls-expired",
            r"this side's CRL has expired \(renew it with scripts/pki/refresh-crl\.sh "
            r"<pki-dir>\)\.",
            r"or the server's CRL has expired\.",
        ),
        (
            "crls-no-intermediate",
            r"this side has no CRL for the CA that issued it \(the CRL file needs one for the root "
            r"and one for the intermediate CA\)\.",
            r"or the server's CRL file is incomplete\.",
        ),
    ],
    ids=["expired", "without-intermediate"],
)
def test_a_bad_crl_locks_everybody_out_until_a_good_one_is_published(
    lab_copy: Lab, bundle: str, server_says: str, client_says: str
) -> None:
    """R4, D13, D14. With an expired CRL, or one that lacks the intermediate CA's list, a valid
    client1 is refused: exit code 4, the reason in the log of the server and a hint at the
    server's CRL in the client's sentence, no tun0. Then the good bundle is written to the same
    file, and the same server process lets client1 in at its next login (D14: no restart)."""
    lab, pki = lab_copy, lab_copy.pki
    crl = lab.tmp / "crl.pem"
    shutil.copy(pki.bad_crl(bundle), crl)
    server = lab.server(crl=str(crl))
    pid = server.pid
    before = lab.net_state("client")
    watch = lab.watch_links("client")

    client = lab.client(wait=False)
    assert client.wait_exit(timeout=15) == 4, client.failure_text("exit code is not 4")
    assert client.log.strip().startswith("busvpn: error: The peer refused our certificate: ")
    assert re.search(client_says, client.log), client.log
    server.wait_for(REFUSED + server_says, timeout=5)
    assert "session started" not in server.log
    nothing_opened(lab, before, watch.events)

    shutil.copy(pki.crl, crl)  # the good bundle, over the same path
    serves_a_good_client(lab, server)
    assert server.pid == pid and server.alive


def test_a_vanished_crl_file_refuses_that_connection_and_the_server_lives_on(
    lab_copy: Lab,
) -> None:
    """R4, D13. The CRL file is deleted while the server runs: that connection gets no TLS
    context and is refused, with the file named in the log (error level), and the client is told
    that it may try again (exit code 3, the problem is not its certificate). The server keeps
    running, and when the file is back client1 gets in."""
    lab, pki = lab_copy, lab_copy.pki
    crl = lab.tmp / "crl.pem"
    shutil.copy(pki.crl, crl)
    server = lab.server(crl=str(crl))
    pid = server.pid
    first = lab.client()  # the control: with the file, client1 works
    assert lab.ping("client", TUNNEL_SERVER, count=3).received == 3
    assert first.stop(signal.SIGINT) == 0
    server.wait_for(r"session of 'client1' ended", timeout=5)

    crl.unlink()
    client = lab.client(wait=False)
    assert client.wait_exit(timeout=15) == 3, client.failure_text("exit code is not 3")
    assert client.log.strip().startswith("busvpn: error: connection lost: ")
    server.wait_for(
        rf"ERROR refused the connection from \S+, no TLS context: CRL file {crl}: "
        r"No such file or directory",
        timeout=5,
    )
    assert server.alive and server.pid == pid
    assert server.log.count("session started") == 1, "the refused connection got a session"

    shutil.copy(pki.crl, crl)
    serves_a_good_client(lab, server)
    assert server.pid == pid


def test_revocation_works_at_the_next_login_without_a_restart(lab_copy: Lab) -> None:
    """R4, D12, D14. client1 works; scripts/pki/revoke.sh revokes it on a copy of the PKI. The
    session that is open stays (documented: it is not cut), a new connection with the revoked
    certificate is refused for that reason and does not replace the open session, and after the
    session ended client1 is refused at its next login. client2 still gets in, and the server is
    the same process throughout."""
    lab, pki = lab_copy, lab_copy.pki
    server = lab.server()
    pid = server.pid
    client1 = lab.client()
    assert lab.ping("client", TUNNEL_SERVER, count=3).received == 3

    assert "revoked client1" in pki.run("revoke.sh", "client1")

    # D14: an open session is not cut. It still carries packets after the revocation.
    assert lab.ping("client", TUNNEL_SERVER, count=3).received == 3
    assert client1.alive
    # A new connection with the revoked certificate is refused before the server asks whose
    # session it replaces (from another machine, so that it has no tun0 of its own to clash with).
    again = lab.client(node="wan", wait=False, lan=[])
    assert again.wait_exit(timeout=15) == 4, again.failure_text("exit code is not 4")
    assert (
        again.log.strip() == "busvpn: error: The peer refused our certificate: it has been revoked."
    )
    server.wait_for(REFUSED + r"it has been revoked\.", timeout=5)
    assert "replaced" not in server.log
    assert lab.ping("client", TUNNEL_SERVER, count=3).received == 3  # the open session is intact

    assert client1.stop(signal.SIGINT) == 0
    server.wait_for(r"session of 'client1' ended", timeout=5)
    before = lab.net_state("client")
    watch = lab.watch_links("client")
    refused = lab.client(wait=False)
    assert refused.wait_exit(timeout=15) == 4, refused.failure_text("exit code is not 4")
    assert (
        refused.log.strip()
        == "busvpn: error: The peer refused our certificate: it has been revoked."
    )
    nothing_opened(lab, before, watch.events)

    # client2 was not revoked, and the server never restarted.
    client2 = lab.client(pki.client("client2"))
    assert lab.ping("client", TUNNEL_SERVER, count=3).received == 3
    assert "session started: 'client2'" in server.log
    assert client2.stop(signal.SIGINT) == 0
    assert server.alive and server.pid == pid
