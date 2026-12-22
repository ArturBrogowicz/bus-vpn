#!/usr/bin/env python3
"""T23: look for key material in everything that git would commit from this directory.

    cd evidence/2026-12-21-t23-two-machines
    python3 -I -B scan_keys.py            # prints the result; exit 0 only if nothing is found
    python3 -I -B scan_keys.py > runs/key-scan.txt

Searched: the markers of a private key and of a TLS key log (the same set as K2 in client.py),
and any PEM block that is not a certificate. Three groups, each file read as bytes:
  1. what git would commit (tracked, or untracked and not ignored), without the scripts of this
     directory and this script's own output, which write the markers as patterns;
  2. files here that .gitignore keeps out (captures, tars): for information, they stay local;
  3. the members of every tar, captures included (the client's tar is what leaves the client VM).
The markers are written in pieces below so that this file does not match itself.
"""

from __future__ import annotations

import re
import subprocess
import sys
import tarfile
from pathlib import Path

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
MARKERS = [
    ("PRIVATE", " KEY-----"),
    ("CLIENT", "_RANDOM"),
    ("TRAFFIC", "_SECRET"),
    ("EXPORTER", "_SECRET"),
    ("SSL", "KEYLOG"),
]
PEM = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----")
OWN_OUTPUT = Path("runs") / "key-scan.txt"
SCRIPTS = {
    "client.py",
    "server.py",
    "crosscheck.py",
    "common.py",
    "rehearse.py",
    "rehearse-all.sh",
    "scan_keys.py",
    "figures.py",
    "extract_client.py",
}


def git_files(*options: str) -> list[Path]:
    out = subprocess.run(
        ["git", "ls-files", "-z", *options, "--exclude-standard", "--", "."],
        cwd=HERE,
        capture_output=True,
        check=True,
    ).stdout
    return sorted(Path(name.decode()) for name in out.split(b"\0") if name)


def findings(data: bytes) -> list[str]:
    found = [text for text in ("".join(marker) for marker in MARKERS) if text.encode() in data]
    found += [f"PEM block {kind.decode()}" for kind in PEM.findall(data) if kind != b"CERTIFICATE"]
    return found


def main() -> int:
    problems: list[str] = []
    to_commit = [
        path
        for path in git_files("--cached", "--others")
        if path != OWN_OUTPUT and not (path.parent == Path(".") and path.name in SCRIPTS)
    ]
    total = 0
    for path in to_commit:
        data = (HERE / path).read_bytes()
        total += len(data)
        problems += [f"{path}: {item}" for item in findings(data)]
    print(f"group 1, what git would commit: {len(to_commit)} files, {total} bytes")

    ignored = git_files("--others", "--ignored")
    total = 0
    for path in ignored:
        data = (HERE / path).read_bytes()
        total += len(data)
        problems += [f"{path} (ignored, local): {item}" for item in findings(data)]
    print(f"group 2, ignored by .gitignore, local only: {len(ignored)} files, {total} bytes")

    members = 0
    for path in (p for p in ignored if p.suffix == ".tar"):
        with tarfile.open(HERE / path) as archive:
            for member in archive:
                handle = archive.extractfile(member) if member.isfile() else None
                if handle is None:
                    continue
                members += 1
                problems += [f"{path}:{member.name}: {item}" for item in findings(handle.read())]
    print(f"group 3, members of the tars: {members} files")

    print(f"markers searched: {len(MARKERS)} and any PEM block that is not a certificate")
    for problem in problems:
        print(f"FOUND  {problem}")
    print("RESULT: clean, nothing found" if not problems else f"RESULT: {len(problems)} finding(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
