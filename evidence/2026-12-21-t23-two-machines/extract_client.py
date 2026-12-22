#!/usr/bin/env python3
"""T23: unpack the text results of a client tar next to it, so that they can be committed.

    cd evidence/2026-12-21-t23-two-machines
    python3 -B extract_client.py runs/two-vms/client/t23-client-*.tar

The tar came from another machine, so nothing is extracted by tarfile: each member is read in
memory and written by this script, and only if it is a plain file under the one directory that the
client script makes, with a name that stays inside the destination. Captures (`*.pcap`) are left in
the tar: they are not committed (`.gitignore`). Besides the files it writes `tar-info.txt` with the
size, the time stamp and the sha256 of the tar, which stays out of git too.

Existing files are never overwritten with other content: a second run on the same tar changes
nothing. Exit code 0: done. 2: the tar is not what the client script makes, or a file differs.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
import tarfile
from datetime import datetime
from pathlib import Path, PurePosixPath

sys.dont_write_bytecode = True

MEMBER_LIMIT = 50_000_000  # a member larger than this is not what the client script writes


class Unusable(Exception):
    pass


def wanted(name: str) -> PurePosixPath | None:
    """The path inside the destination, or None for a member that is left in the tar (captures).
    Raises Unusable for a name that must not be written."""
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or len(path.parts) < 2:
        raise Unusable(f"unsafe or unexpected member name: {name!r}")
    inside = PurePosixPath(*path.parts[1:])
    if inside.suffix in (".pcap", ".pcapng") or inside.parts[0] == "pcaps":
        return None
    return inside


def unpack(tar_path: Path, destination: Path) -> tuple[int, int, int]:
    """(written, unchanged, left in the tar). Every member is checked before the first file is
    written, so a tar that is refused leaves nothing behind."""
    files: list[tuple[Path, bytes]] = []
    left = 0
    top: str | None = None
    with tarfile.open(tar_path) as archive:
        for member in archive:
            first = PurePosixPath(member.name).parts[0] if member.name else ""
            if top is None:
                top = first
            if first != top or not top.startswith("t23-client-"):
                raise Unusable(f"{member.name!r} is not under one t23-client-* directory")
            if member.isdir():
                continue
            if not member.isfile() or member.size > MEMBER_LIMIT:
                raise Unusable(f"{member.name!r} is not a plain file of a sane size")
            inside = wanted(member.name)
            if inside is None:
                left += 1
                continue
            handle = archive.extractfile(member)
            if handle is None:
                raise Unusable(f"{member.name!r} cannot be read")
            files.append((destination.joinpath(*inside.parts), handle.read()))
    for target, data in files:
        if target.exists() and target.read_bytes() != data:
            raise Unusable(f"{target} exists with other content")
    written = 0
    for target, data in files:
        if target.exists():
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        target.chmod(0o644)
        written += 1
    return written, len(files) - written, left


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("tar", type=Path)
    parser.add_argument("--into", type=Path, help="destination (default: the directory of the tar)")
    args = parser.parse_args()
    destination = args.into or args.tar.parent
    try:
        written, unchanged, left = unpack(args.tar, destination)
        stat = args.tar.stat()
        digest = hashlib.sha256(args.tar.read_bytes()).hexdigest()
    except (OSError, tarfile.TarError, Unusable) as exc:
        print(f"ERROR  {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    stamp = datetime.fromtimestamp(stat.st_mtime).astimezone().isoformat(timespec="seconds")
    (destination / "tar-info.txt").write_text(
        f"{digest}  {args.tar.name}\n"
        f"size {stat.st_size} bytes, modification time of the file {stamp}\n"
        "not committed: the tar holds captures (*.pcap), see .gitignore; the text results are "
        "next to this file\n"
    )
    print(
        f"{args.tar.name}: {written} files written, {unchanged} already there, {left} captures "
        f"left in the tar; tar-info.txt: sha256 {digest[:16]}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
