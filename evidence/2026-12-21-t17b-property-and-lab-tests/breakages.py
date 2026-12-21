# ruff: noqa: E501  (the edits quote lines of the product verbatim)
"""Deliberate breakages of the product on copies of the project; the T17b tests must go red.

    .venv/bin/python evidence/2026-12-21-t17b-property-and-lab-tests/breakages.py <scratch-dir> [name ...]

Needs the lab (sudo -n) and about 10 minutes for all of them. Nothing in the project is changed.

For each breakage: a fresh copy of `src tests scripts lab config deploy pyproject.toml` in
<scratch-dir>/copies, one or two edits of the product, and the tests that are supposed to notice,
run from the copy with PYTHONPATH pointing into the copy (the first line of each log says where
busvpn was imported from). `lab/.lock` of the copy is a symlink to the project's lock, so a run of
the copy and a run of the project never use the lab at the same time. Writes one log per breakage
and a summary to <scratch-dir>/breaks-out. A breakage is "ok" when every test named in `red` is among
the failures; any other failure is listed too.
"""

import os
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[2]
SCRATCH = Path(sys.argv[1])  # an empty directory of your own: the copies and the logs go there
VENV_PYTHON = PROJECT / ".venv" / "bin" / "python"
OUT = SCRATCH / "breaks-out"
OUT.mkdir(exist_ok=True)
COPIED = ("src", "tests", "scripts", "lab", "config", "deploy", "pyproject.toml")

SERVER_UNIT = "tests/unit/test_server.py"
CLIENT_UNIT = "tests/unit/test_client.py"
FLOOD = "tests/integration/test_flood.py"
ORDER = "tests/integration/test_gateway_order.py"
SCRIPT = "deploy/server-net.sh"

Edit = tuple[str, str, str] | tuple[str, Callable[[str], str]]


def old_rule_literal(text: str) -> str:
    """The method of the product before T15 (git show 1c27f64^:src/busvpn/server.py), word for
    word, in the place of `_evict_one`, under the name that `_accept` calls."""
    old = subprocess.run(
        ["git", "show", "1c27f64^:src/busvpn/server.py"],
        cwd=PROJECT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    method = old[old.index("    def _evict_oldest(self)") : old.index("    def _expire_handshakes")]
    method = method.replace("def _evict_oldest(", "def _evict_one(")
    start, end = text.index("    def _evict_one(self)"), text.index("    def _expire_handshakes")
    return (
        text[:start]
        + "    _evicted = 0  # was set in __init__ before T15\n\n"
        + method
        + text[end:]
    )


# name -> edits, the tests to run (pytest arguments), the tests that must be red (name fragments)
BREAKS: dict[str, dict] = {
    "server-passes-any-source": dict(
        edits=[
            (
                "src/busvpn/server.py",
                "self._inbound = PacketRule(sources=(client,), destinations=reachable, mtu=mtu)",
                'self._inbound = PacketRule(sources=(IPv4Network("0.0.0.0/0"),), destinations=reachable, mtu=mtu)  # BREAKAGE',
            )
        ],
        tests=[SERVER_UNIT, "-k", "after_the_login_write_nothing_forbidden"],
        # Only the frames test is required: random bytes seldom contain a packet from a wrong
        # source that is otherwise sound, so test_arbitrary_bytes was red for this breakage with
        # 10 of 12 seeds (see README.md). It is aimed at framing, not at the source check.
        red=["test_frames_of_any_kind"],
    ),
    "server-frames-after-close-are-handled": dict(
        edits=[
            (
                "src/busvpn/link.py",
                "    for kind, payload in frames:\n        if kind is FrameType.DATA:\n            if session.accept(payload) and not tun.write(payload):",
                "    closing = None\n    for kind, payload in frames:\n        if kind is FrameType.DATA:\n            if session.accept(payload) and not tun.write(payload):",
            ),
            (
                "src/busvpn/link.py",
                "            return CloseReason(payload[0])\n",
                "            closing = CloseReason(payload[0])  # BREAKAGE: no return\n",
            ),
            (
                "src/busvpn/link.py",
                '            raise FramingError("WELCOME frame after login")\n    return None',
                '            raise FramingError("WELCOME frame after login")\n    return closing',
            ),
        ],
        tests=[SERVER_UNIT, "-k", "after_the_login_write_nothing_forbidden"],
        red=["test_frames_of_any_kind"],
    ),
    "server-loop-does-not-survive-a-protocol-violation": dict(
        edits=[
            (
                "src/busvpn/server.py",
                '        except FramingError as exc:\n            self._close(conn, f"protocol violation: {exc}", CloseReason.PROTOCOL_ERROR)',
                "        except FramingError:\n            raise  # BREAKAGE",
            )
        ],
        tests=[SERVER_UNIT, "-k", "after_the_login_write_nothing_forbidden"],
        red=["test_frames_of_any_kind", "test_arbitrary_bytes"],
    ),
    "client-passes-any-source": dict(
        edits=[
            (
                "src/busvpn/client.py",
                "inbound = PacketRule(sources=reachable, destinations=(mine,), mtu=welcome.mtu)",
                'inbound = PacketRule(sources=(IPv4Network("0.0.0.0/0"),), destinations=(mine,), mtu=welcome.mtu)  # BREAKAGE',
            )
        ],
        tests=[CLIENT_UNIT, "-k", "after_the_login_write_nothing_forbidden"],
        red=["test_frames_of_any_kind"],  # the raw-bytes test is not required, as for the server
    ),
    "client-protocol-violation-is-not-final": dict(
        edits=[
            (
                "src/busvpn/client.py",
                "    link.close(CloseReason.PROTOCOL_ERROR)\n    return LinkClosed(why, final=True)",
                "    link.close(CloseReason.PROTOCOL_ERROR)\n    return LinkClosed(why, final=False)  # BREAKAGE",
            )
        ],
        tests=[CLIENT_UNIT, "-k", "after_the_login_write_nothing_forbidden"],
        red=["test_frames_of_any_kind", "test_arbitrary_bytes"],
    ),
    "client-frames-after-close-are-handled": dict(
        edits=[
            (
                "src/busvpn/link.py",
                "    for kind, payload in frames:\n        if kind is FrameType.DATA:\n            if session.accept(payload) and not tun.write(payload):",
                "    closing = None\n    for kind, payload in frames:\n        if kind is FrameType.DATA:\n            if session.accept(payload) and not tun.write(payload):",
            ),
            (
                "src/busvpn/link.py",
                "            return CloseReason(payload[0])\n",
                "            closing = CloseReason(payload[0])  # BREAKAGE: no return\n",
            ),
            (
                "src/busvpn/link.py",
                '            raise FramingError("WELCOME frame after login")\n    return None',
                '            raise FramingError("WELCOME frame after login")\n    return closing',
            ),
        ],
        tests=[CLIENT_UNIT, "-k", "after_the_login_write_nothing_forbidden"],
        red=["test_frames_of_any_kind"],
    ),
    # Added after the review of T17b: the property tests found this only by chance, and the
    # per-seed results before and after the fix of the helpers are in the README.
    "welcome-after-login-ignored": dict(
        edits=[
            (
                "src/busvpn/link.py",
                '            raise FramingError("WELCOME frame after login")\n    return None',
                "            pass  # BREAKAGE: a WELCOME after the login is ignored\n    return None",
            )
        ],
        tests=[
            SERVER_UNIT,
            CLIENT_UNIT,
            "-k",
            "test_frames_of_any_kind_after_the_login_write_nothing_forbidden",
        ],
        red=[
            "test_server.py::test_frames_of_any_kind_after_the_login",
            "test_client.py::test_frames_of_any_kind_after_the_login",
        ],
    ),
    "eviction-closes-the-oldest-of-all": dict(
        edits=[
            (
                "src/busvpn/server.py",
                "        victim = min((c for c in pending if held[c.ip] == most), key=lambda c: c.deadline)",
                "        victim = min(pending, key=lambda c: c.deadline)  # BREAKAGE: the old rule, the message stays",
            )
        ],
        tests=[FLOOD],
        red=["test_a_real_client_on_a_slow_line"],
    ),
    "eviction-is-the-old-method-verbatim": dict(
        edits=[("src/busvpn/server.py", old_rule_literal)],
        tests=[FLOOD],
        red=["test_a_real_client_on_a_slow_line"],
    ),
    "order-up-swapped": dict(
        edits=[
            (
                SCRIPT,
                "  nft -f - <<EOF\nadd table ip $TABLE",
                '  echo 1 > "$FWD"  # BREAKAGE\n  nft -f - <<EOF\nadd table ip $TABLE',
            ),
            (SCRIPT, 'EOF\n  echo 1 > "$FWD"\n}', "EOF\n}"),
        ],
        tests=[ORDER],
        red=["test_an_up_whose_rules_cannot_be_loaded"],
    ),
    "order-down-swapped": dict(
        edits=[
            (
                SCRIPT,
                '  echo "${was:-0}" > "$FWD"   # without a saved value (table edited by hand) off is the safe choice\n  nft delete table ip "$TABLE"',
                '  nft delete table ip "$TABLE"  # BREAKAGE\n  echo "${was:-0}" > "$FWD"',
            )
        ],
        tests=[ORDER],
        red=[
            "test_a_down_whose_table_cannot_be_deleted_has_put_forwarding_back_first[0]",
            "test_a_down_that_stops_right_after",
        ],
    ),
    "down-writes-0-and-not-the-saved-value": dict(
        edits=[(SCRIPT, 'echo "${was:-0}" > "$FWD"', 'echo 0 > "$FWD"')],
        tests=[ORDER],
        red=["test_a_down_whose_table_cannot_be_deleted_has_put_forwarding_back_first[1]"],
    ),
}


def run(name: str) -> str:
    spec = BREAKS[name]
    target = SCRATCH / "copies" / name
    target.mkdir(parents=True)
    for item in COPIED:
        source = PROJECT / item
        if source.is_dir():
            shutil.copytree(source, target / item, ignore=shutil.ignore_patterns("__pycache__"))
        else:
            shutil.copy2(source, target / item)
    lock = target / "lab" / ".lock"
    lock.unlink(missing_ok=True)
    lock.symlink_to(PROJECT / "lab" / ".lock")
    for edit in spec["edits"]:
        path = target / edit[0]
        text = path.read_text()
        if len(edit) == 2:
            changed = edit[1](text)
        else:
            _, old, new = edit
            assert text.count(old) == 1, (
                f"{name}: {old!r} occurs {text.count(old)} times in {edit[0]}"
            )
            changed = text.replace(old, new)
        assert changed != text, f"{name}: the edit changed nothing"
        path.write_text(changed)
    env = {**os.environ, "PYTHONPATH": str(target / "src"), "PYTHONDONTWRITEBYTECODE": "1"}
    where = subprocess.run(
        [str(VENV_PYTHON), "-B", "-c", "import busvpn; print(busvpn.__file__)"],
        env=env,
        capture_output=True,
        text=True,
        cwd=target,
    ).stdout.strip()
    assert where.startswith(str(target)), f"{name}: busvpn comes from {where}"
    started = time.monotonic()
    done = subprocess.run(
        [
            str(VENV_PYTHON),
            "-B",
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
            "--tb=short",
            "-rf",
            *spec["tests"],
        ],
        env=env,
        capture_output=True,
        text=True,
        cwd=target,
        timeout=900,
    )
    (OUT / f"{name}.log").write_text(f"busvpn from: {where}\n{done.stdout}\n{done.stderr}")
    tail = done.stdout.strip().splitlines()[-1] if done.stdout.strip() else "(no output)"
    failed = re.findall(r"^FAILED (\S+)", done.stdout, re.MULTILINE)
    missing = [fragment for fragment in spec["red"] if not any(fragment in f for f in failed)]
    verdict = "ok" if not missing and failed else f"NOT RED: {missing}"
    return (
        f"{name}: {verdict}; exit {done.returncode}, {tail} [{time.monotonic() - started:.0f} s], copy {target}\n    "
        + "\n    ".join(failed)
    )


if __name__ == "__main__":
    (SCRATCH / "copies").mkdir(exist_ok=True)
    names = sys.argv[2:] or list(BREAKS)
    for name in names:
        result = run(name)
        print(result, flush=True)
        with (OUT / "summary.txt").open("a") as summary:
            summary.write(result + "\n")
