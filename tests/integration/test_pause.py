"""R6: a peer that hangs for a moment (stopped, not dead) does not end the tunnel.

SIGSTOP is also how the later tests make a server that is silent while the TCP connection stays
open (T14). It is here because the harness has to do it without leaving a stopped process behind.
"""

from functools import partial
from pathlib import Path

from .harness import TUNNEL_SERVER, Lab, Program, Tunnel, wait_until


def state(pid: int) -> str:
    """The state letter of a process in /proc: R, S, D, T (stopped), Z (zombie)."""
    return Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()[0]


def test_a_server_that_hangs_for_a_moment_comes_back(lab: Lab, tunnel: Tunnel) -> None:
    """R6. While the server is stopped nothing is answered; after it continues, the same session
    carries pings again, and neither the server nor the sudo around it stays stopped."""
    server, client = tunnel
    assert lab.ping("client", TUNNEL_SERVER).received == 3, "no answer before the pause"

    server.pause()
    # The guard against false success: the process really is stopped, and that is why it is silent.
    assert state(server.pid) == "T"
    assert lab.ping("client", TUNNEL_SERVER).received == 0

    server.resume()
    assert_running(server)
    wait_until(
        "an answer after the pause",
        lambda: lab.ping("client", TUNNEL_SERVER, count=1, wait=1.0).received == 1,
    )
    assert client.alive and server.alive
    assert server.log.count("session started") == 1, "the client had to log in again"


def assert_running(program: Program) -> None:
    """Neither the program nor the sudo around it is stopped (see Program.resume)."""
    for pid in (program.pid, program.sudo_pid):
        wait_until(f"process {pid} to run", partial(is_running, pid), timeout=5)


def is_running(pid: int) -> bool:
    return state(pid) != "T"
