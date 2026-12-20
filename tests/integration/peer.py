"""A peer that does what the real client never would. A test starts it inside a lab node; it is not
a test itself. It reports as one line, `result: {json}`, and ends with 0, or with 4 when the
server refused it by a TLS alert (as the real client does).

    peer.py hostile <json>   log in with a valid certificate through the product's own
                             busvpn.tls and busvpn.framing, then send raw frames
    peer.py no-cert <json>   TLS 1.3 without a client certificate
    peer.py tls12 <json>     a valid certificate, but TLS 1.2 and nothing newer

The json holds server, port, server_name, ca, cert, key and what the mode reads. The two refusals
use ssl directly because the product's client_context cannot be made to do this, which is the
point. They still check the server: its certificate against our CA and the name.
"""

import json
import socket
import ssl
import sys
from pathlib import Path
from typing import Any

from busvpn.framing import CloseReason, FrameDecoder, FrameType, FramingError
from busvpn.tls import client_context

REFUSED = 4


def connect(settings: dict[str, Any], ctx: ssl.SSLContext) -> ssl.SSLSocket:
    raw = socket.create_connection((settings["server"], settings["port"]), timeout=10)
    return ctx.wrap_socket(raw, server_hostname=settings["server_name"])


def refused(exc: ssl.SSLError) -> int:
    """The server's alert, as OpenSSL names it. The test reads this line."""
    print(f"result: {json.dumps({'alert': getattr(exc, 'reason', None), 'message': str(exc)})}")
    return REFUSED


def hostile(settings: dict[str, Any]) -> int:
    """Send frames[] (hex, each a whole frame with its header) right after the login. Then read
    until `expect` DATA frames came back (or one has the text `until`), the server sent CLOSE or
    ended the connection."""
    ctx = client_context(Path(settings["ca"]), Path(settings["cert"]), Path(settings["key"]))
    result: dict[str, Any] = {"welcome": False, "data": [], "close": None, "end": None}
    with connect(settings, ctx) as tls:
        tls.settimeout(settings.get("timeout", 10))
        decoder = FrameDecoder()

        def read() -> list[tuple[FrameType, bytes]]:
            try:
                data = tls.recv(65536)
            except ssl.SSLError as exc:  # also an alert, such as a refused certificate
                result["end"] = f"alert {getattr(exc, 'reason', exc)}"
                return []
            except TimeoutError:
                result["end"] = "timeout"
                return []
            if not data:
                result["end"] = "eof"
                return []
            try:
                return decoder.feed(data)
            except FramingError as exc:
                result["end"] = f"broken frame: {exc}"
                return []

        def enough(data: list[str]) -> bool:
            """`expect` DATA frames came back, or one of them has the marker `until`: the reply
            to the last packet that was sent, which comes after the answers to all earlier ones."""
            if settings.get("until"):
                return any(settings["until"].encode().hex() in payload for payload in data)
            return len(data) >= settings.get("expect", 0)

        pending = read()
        while not pending and result["end"] is None:
            pending = read()
        result["welcome"] = bool(pending) and pending[0][0] is FrameType.WELCOME
        pending = pending[1:]
        if result["welcome"]:
            for frame in settings["frames"]:
                tls.sendall(bytes.fromhex(frame))
        while True:
            for kind, payload in pending:
                if kind is FrameType.DATA:
                    result["data"].append(payload.hex())
                elif kind is FrameType.CLOSE:
                    result["close"] = CloseReason(payload[0]).name
                    result["end"] = "close"
            if result["end"] is not None or enough(result["data"]):
                break
            pending = read()
        if result["end"] is None:
            result["end"] = "expected frames received"
    print(f"result: {json.dumps(result)}")
    return 0


def plain_client(settings: dict[str, Any], *, certificate: bool, version: ssl.TLSVersion) -> int:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # verifies the chain and the name
    ctx.minimum_version = ctx.maximum_version = version  # exactly this version
    ctx.load_verify_locations(cafile=settings["ca"])
    if certificate:
        ctx.load_cert_chain(settings["cert"], settings["key"])
    try:
        with connect(settings, ctx) as tls:
            tls.settimeout(10)
            tls.recv(1)  # in TLS 1.3 the alert of a refused client certificate comes here
    except ssl.SSLError as exc:
        return refused(exc)
    print(f"result: {json.dumps({'alert': None, 'message': 'the server accepted us'})}")
    return 0


def main() -> int:
    mode, settings = sys.argv[1], json.loads(sys.argv[2])
    if mode == "hostile":
        return hostile(settings)
    if mode == "no-cert":
        return plain_client(settings, certificate=False, version=ssl.TLSVersion.TLSv1_3)
    if mode == "tls12":
        return plain_client(settings, certificate=True, version=ssl.TLSVersion.TLSv1_2)
    print(f"unknown mode {mode!r}", file=sys.stderr)
    return 64


if __name__ == "__main__":
    sys.exit(main())
