"""R5, D02, T13 finding F7: deploy/server-net.sh never leaves forwarding on without its rules, also
when a step fails halfway.

The header of the script promises an order: "rules first, then forwarding on; forwarding off, then
rules removed. Whenever the script stops, forwarding is not on without the rules (unless it was on
before the first `up`)". A test that only runs `up` and `down` in a healthy lab cannot see the
order: both orders end in the same state. So a step is made to fail in the middle, in the server
namespace, and the state that is left is looked at.

How the failure gets in. The script sets its own PATH, so a shim `nft` in front of PATH would not be
found. A bash function named `nft` is found first, whatever PATH says, and bash takes it from the
environment (`BASH_FUNC_nft%%`, set with `env` in front of the script). The function fails the one
call that the test names and passes every other call on to the real nft (`command nft`), so the
script itself, which is not changed, runs exactly as it does for real up to that call.

Both orders are checked from the outside: only what a failed run leaves behind is compared with
what the order promises, so a script in which the two steps are swapped fails these tests (T17b has
the breakage).
"""

import subprocess

import pytest

from .harness import SERVER_NET, Lab

TABLE_LOADING = " -f "  # `nft -f - <<EOF` of `up`
TABLE_DELETING = " delete "  # `nft delete table ip busvpn` of `down`
MESSAGE = "nft: injected failure"
# The shim, as the text of one environment variable. A call that contains `match` fails with code 1
# and says so; with `after` the real nft runs first, as if the script had been stopped right behind
# that step. Everything else goes to the real nft.
NFT_SHIM = (
    'BASH_FUNC_nft%%=() {{ case " $* " in *"{match}"*) {real}echo "{message}: $*" >&2; return 1;;'
    ' esac; command nft "$@"; }}'
)


def failing_nft(match: str, *, after: bool = False) -> str:
    real = 'command nft "$@" >/dev/null; ' if after else ""
    return NFT_SHIM.format(match=match, real=real, message=MESSAGE)


def forwarding(lab: Lab) -> str:
    """ip_forward as the kernel of vl-server says it."""
    return lab.run("server", "/usr/sbin/sysctl", "-n", "net.ipv4.ip_forward").stdout.strip()


def rules_loaded(lab: Lab) -> bool:
    return (
        lab.run("server", "/usr/sbin/nft", "list", "table", "ip", "busvpn", check=False).returncode
        == 0
    )


def server_net(lab: Lab, action: str, shim: str | None = None) -> subprocess.CompletedProcess[str]:
    """deploy/server-net.sh <action> in vl-server, with the shim in its environment if there is
    one. The exit code is the result, not an error."""
    command = ["env", shim] if shim else []
    return lab.run("server", *command, str(SERVER_NET), action, check=False)


def state(lab: Lab) -> tuple[str, bool]:
    """(ip_forward, the table is loaded): all that the script is about."""
    return forwarding(lab), rules_loaded(lab)


def assert_failed_at_the_injected_step(done: subprocess.CompletedProcess[str]) -> None:
    """The reason of the refusal is the shim and nothing else: not "no lan0" (69), not "run as
    root" (77), not a wrong call (64), and not another error of nft."""
    assert done.returncode == 1, f"exit code {done.returncode}:\n{done.stdout}{done.stderr}"
    assert MESSAGE in done.stderr, f"the script did not reach the failing step:\n{done.stderr}"


def test_an_up_whose_rules_cannot_be_loaded_leaves_forwarding_as_it_was(lab: Lab) -> None:
    """T13 F7, header of server-net.sh. Loading the table fails: the script ends with an error and
    ip_forward is still 0, so that nothing is forwarded without the rules. The same script without
    the failure is the control: it does switch forwarding on, so that "still 0" is not just a
    script that never does it."""
    assert state(lab) == ("0", False), "the lab does not start as the test needs it"

    done = server_net(lab, "up", failing_nft(TABLE_LOADING))

    assert_failed_at_the_injected_step(done)
    assert state(lab) == ("0", False), (
        "after an up that failed at loading the rules, forwarding is "
        f"{forwarding(lab)} and the table is {'loaded' if rules_loaded(lab) else 'not loaded'}"
    )

    # The control, and a way back: the very same call without the failure works.
    assert server_net(lab, "up").returncode == 0
    assert state(lab) == ("1", True)
    assert server_net(lab, "down").returncode == 0
    assert state(lab) == ("0", False)


@pytest.mark.parametrize("was", ["0", "1"])
def test_a_down_whose_table_cannot_be_deleted_has_put_forwarding_back_first(
    lab: Lab, was: str
) -> None:
    """T13 F7. The table cannot be deleted: forwarding is already back at the value that it had
    before `up` (0 on a machine that did not forward, 1 on one that did), and the rules are still
    there. A script that deletes first leaves forwarding as `up` set it. With the old value 1 the
    test also shows that `down` writes back what it saved and not a fixed 0."""
    lab.run("server", "/usr/sbin/sysctl", "-qw", f"net.ipv4.ip_forward={was}")
    assert server_net(lab, "up").returncode == 0
    assert state(lab) == ("1", True), "up did not switch forwarding on: nothing to put back"

    done = server_net(lab, "down", failing_nft(TABLE_DELETING))

    assert_failed_at_the_injected_step(done)
    assert rules_loaded(lab), "the table is gone, so the deletion was not the step that failed"
    assert forwarding(lab) == was, (
        f"the table could not be deleted and forwarding is {forwarding(lab)}, "
        f"not the {was} that it was before up"
    )

    # The same call without the failure finishes the job, and a second one has nothing to do.
    for _ in range(2):
        assert server_net(lab, "down").returncode == 0
        assert state(lab) == (was, False)


def test_a_down_that_stops_right_after_the_table_is_gone_leaves_forwarding_off(lab: Lab) -> None:
    """T13 F7, the invariant itself. The deletion succeeds and the script stops there (a signal, a
    full disk, a failing next step): the table is gone, and forwarding must not be on without it.
    This is what the order "forwarding off, then rules removed" is for. With the order swapped
    the table is gone and ip_forward is still 1: the machine forwards everything between its
    interfaces."""
    assert server_net(lab, "up").returncode == 0
    assert state(lab) == ("1", True)

    done = server_net(lab, "down", failing_nft(TABLE_DELETING, after=True))

    assert_failed_at_the_injected_step(done)
    assert not rules_loaded(lab), "the table is still there, so the script stopped before it"
    assert forwarding(lab) == "0", "forwarding is on and no rule of ours filters it"
