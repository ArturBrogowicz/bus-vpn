"""Fixtures shared by all tests: a throw-away PKI made by the real scripts/pki/create.sh.

`pki` is built once per test run and is read-only. A test that revokes or issues something
uses `pki_copy`, which is a fresh writable copy for that test.
"""

import shutil
import subprocess
from collections.abc import Iterator
from dataclasses import dataclass, replace
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts" / "pki"

# Only for this test PKI. create.sh wants at least 12 characters.
ROOT_PASSPHRASE = "test-root-passphrase"


@dataclass(frozen=True)
class Pki:
    """Paths into one PKI directory made by scripts/pki/create.sh."""

    dir: Path
    root_pass_file: Path  # for refresh-crl.sh; create.sh, issue.sh and revoke.sh do not need it

    @property
    def ca(self) -> Path:
        return self.dir / "root" / "ca.crt"

    @property
    def crl(self) -> Path:
        return self.dir / "crls.pem"

    @property
    def server(self) -> tuple[Path, Path]:
        """Certificate chain and key of the server, vpn.bus.lab."""
        return self.dir / "server" / "server.chain.crt", self.dir / "server" / "server.key"

    def client(self, name: str) -> tuple[Path, Path]:
        """Certificate chain and key of a client: client1 and client2 exist."""
        return self.dir / "clients" / f"{name}.chain.crt", self.dir / "clients" / f"{name}.key"

    def bad(self, name: str) -> tuple[Path, Path]:
        """An entry of the negative set: expired, wrong-eku, revoked, wrong-name or rogue-ca."""
        return self.dir / "bad" / f"{name}.chain.crt", self.dir / "bad" / f"{name}.key"

    def bad_crl(self, name: str) -> Path:
        """A broken CRL bundle: crls-expired or crls-no-intermediate."""
        return self.dir / "bad" / f"{name}.pem"

    def run(self, script: str, *args: str) -> str:
        """Run a script of scripts/pki on this PKI, for example run("revoke.sh", "client2")."""
        result = subprocess.run(
            [str(SCRIPTS / script), str(self.dir), *args],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if result.returncode != 0:
            pytest.fail(f"{script} failed ({result.returncode}):\n{result.stderr}")
        return result.stdout


def _permissions(root: Path, *, add: int = 0, remove: int = 0) -> None:
    for path in [root, *root.rglob("*")]:
        if not path.is_symlink():
            path.chmod((path.stat().st_mode | add) & ~remove)


@pytest.fixture(scope="session")
def pki(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Pki]:
    """A complete PKI: root, intermediate, server, client1, client2, CRL and the negative set.

    Read-only: nothing in it can be changed, so no test can spoil it for the others.
    """
    base = tmp_path_factory.mktemp("pki")
    pass_file = base / "root-ca.pass"
    pass_file.write_text(ROOT_PASSPHRASE + "\n")
    pass_file.chmod(0o600)
    directory = base / "pki"
    result = subprocess.run(
        [str(SCRIPTS / "create.sh"), str(directory), "--root-pass-file", str(pass_file)],
        capture_output=True,
        text=True,
        timeout=120,
    )
    if result.returncode != 0:
        pytest.fail(f"create.sh failed ({result.returncode}):\n{result.stdout}\n{result.stderr}")
    _permissions(directory, remove=0o222)
    try:
        yield Pki(directory, pass_file)
    finally:
        _permissions(directory, add=0o200)  # so that the temporary directory can be removed


@pytest.fixture
def pki_copy(pki: Pki, tmp_path: Path) -> Pki:
    """A writable copy of `pki` for one test, for example to revoke a client in it."""
    target = tmp_path / "pki"
    shutil.copytree(pki.dir, target, copy_function=shutil.copy)
    _permissions(target, add=0o200)
    return replace(pki, dir=target)


# ---- integration tests: marker and skip ---------------------------------------------------------

INTEGRATION = Path(__file__).resolve().parent / "integration"
LAB_SCRIPT = Path(__file__).resolve().parents[1] / "lab" / "netns-lab.sh"


def _lab_unavailable() -> str | None:
    """Why the namespace lab cannot be used here, or None if it can.

    `status` only reads, and it needs the same right as every other lab command: root through
    `sudo -n`. sudo asks for no password here, so a missing right shows as a failure, not a hang.
    """
    try:
        done = subprocess.run(
            ["sudo", "-n", str(LAB_SCRIPT), "status"],
            capture_output=True,
            text=True,
            timeout=30,
            stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"the namespace lab needs `sudo -n {LAB_SCRIPT} status`, which cannot run: {exc}"
    if done.returncode != 0:
        why = (done.stderr.strip() or done.stdout.strip()).splitlines()[:1]
        return (
            f"the namespace lab needs root without a password: `sudo -n {LAB_SCRIPT} status` "
            f"failed ({done.returncode}): {why[0] if why else 'no message'}"
        )
    return None


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Every test below tests/integration needs the lab, so it carries the marker `netns`
    (pytest -m netns, pytest -m 'not netns'). Without a working `sudo -n` they are skipped."""
    for item in items:
        if INTEGRATION in item.path.parents:
            item.add_marker(pytest.mark.netns)
    wanting_lab = [item for item in items if item.get_closest_marker("netns")]
    if wanting_lab and (reason := _lab_unavailable()):
        for item in wanting_lab:
            item.add_marker(pytest.mark.skip(reason=reason))
