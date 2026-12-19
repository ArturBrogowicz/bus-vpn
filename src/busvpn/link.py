"""One TLS connection for a single-threaded event loop, and the steps that feed it from the TUN.

The loop owns the selector. For each link it registers link.events() and, when the socket is
ready, calls receive() and flush(), both: the mask does not say which of them was waiting.
Four traps shape this module:

1. select() sees the kernel's socket buffer, not OpenSSL's. After a TLS record was read only
   partly, decrypted bytes wait inside OpenSSL while select() reports nothing. So receive()
   reads until recv() says "nothing more". To keep a busy direction from starving the other
   it stops after MAX_READS_PER_CALL reads, and has_backlog() tells the loop to call it again
   at once instead of waiting for the network.
2. Reading can need the socket to be writable and writing can need it to be readable (TLS 1.3
   key updates). The mask is built from what the last attempt asked for.
3. SSLSocket.send() takes all of its data or raises, and after the exception it must be called
   again with the same bytes in front. So the output buffer keeps its front until a send succeeds.
4. The output buffer is bounded. When it is full the loop stops reading the TUN device; the
   kernel queue then drops packets and the TCP inside the tunnel slows down.
"""

import logging
import signal
import socket
import ssl
from collections.abc import Callable
from selectors import EVENT_READ, EVENT_WRITE

from busvpn.framing import CloseReason, Frame, FrameDecoder, FrameType, FramingError, encode
from busvpn.session import Session
from busvpn.tls import refusal_reason
from busvpn.tun import TunDevice

log = logging.getLogger(__name__)

# A TLS record holds at most 16 KiB. Reading a whole record at a time leaves nothing behind in
# OpenSSL, but receive() does not rely on that: the tests read less on purpose.
READ_SIZE = WRITE_SIZE = 16384
MAX_READS_PER_CALL = 8  # 128 KiB, about 90 full packets, before the loop looks at anything else
PACKETS_PER_CALL = 64  # the same limit for the TUN device
# tun_to_link stops reading the TUN device at this much queued output. The limit is exceeded by
# at most one frame (1403 bytes), read just before it was reached, plus the few bytes of the
# control frames that the loop queues itself.
OUTPUT_LIMIT = 128 * 1024


class LinkClosed(Exception):
    """The connection is over; the message is the sentence for the log and for the user.

    refusal is the text of tls.refusal_reason() when a certificate was refused.

    final says whether trying again can help. False: the network failed or the peer went away
    (reset, silence, time-out, a CLOSE frame with reason SHUTDOWN), the next attempt may work.
    True: the peer will answer the same way again (a refused certificate, a peer that does not
    speak TLS 1.3 or our frames, BUSY, REPLACED), so a client must not reconnect on its own. A
    refusal is always final, so the two cannot disagree.
    """

    def __init__(self, message: str, refusal: str | None = None, final: bool = False) -> None:
        super().__init__(message)
        self.refusal = refusal
        self.final = final or refusal is not None


class Link:
    """A TLS connection that speaks frames. The socket is connected and was wrapped with
    do_handshake_on_connect=False. Call close() on every way out."""

    def __init__(self, sock: ssl.SSLSocket) -> None:
        sock.setblocking(False)
        # Without it the kernel holds back a small write until the previous one is
        # acknowledged, and every ping would wait for that.
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self._sock = sock
        self._decoder = FrameDecoder()
        self._out = bytearray()  # frames not yet accepted by the socket
        self._established = False  # handshake finished
        # What the last read (or handshake) and the last write attempt waited for. Before the
        # first handshake step we do not know, so we ask for both.
        self._read_needs = EVENT_READ | EVENT_WRITE
        self._write_needs = EVENT_WRITE
        self._backlog = False  # receive() stopped at its limit, more may be waiting
        self._end: LinkClosed | None = None  # the connection is over; receive() reports it

    def fileno(self) -> int:
        return self._sock.fileno()

    def events(self) -> int:
        """The selectors mask this link needs now. Register it again after every call."""
        return self._read_needs | (self._write_needs if self._out else 0)

    def has_backlog(self) -> bool:
        """True: call receive() again now, with a select() timeout of 0."""
        return self._backlog or self._end is not None

    def has_room(self) -> bool:
        """False: stop reading the TUN device until flush() has made room."""
        return len(self._out) < OUTPUT_LIMIT

    @property
    def queued(self) -> int:
        """Bytes waiting for the socket."""
        return len(self._out)

    def handshake(self) -> bool:
        """One step of the TLS handshake. True when it is finished.

        A client's handshake ends before the server has judged its certificate (TLS 1.3); a
        refusal arrives with the first receive(). Wait for WELCOME before saying "connected".
        """
        try:
            self._sock.do_handshake()
        except ssl.SSLWantReadError:
            self._read_needs = EVENT_READ
            return False
        except ssl.SSLWantWriteError:
            self._read_needs = EVENT_WRITE
            return False
        except OSError as exc:
            raise _closed(exc, "during the TLS handshake") from exc
        self._read_needs = EVENT_READ
        self._established = True
        log.debug("TLS handshake finished: %s, %s", self._sock.version(), self._sock.cipher())
        return True

    def receive(self) -> list[Frame]:
        """Every frame that is available now, up to the limit (then has_backlog() is True).

        Raises LinkClosed when the connection is over, FramingError when the peer sent something
        that is not a frame. Frames that arrived before the end, such as a CLOSE frame, are
        returned first; the next call reports the end. A failed flush() is reported here too.
        """
        frames: list[Frame] = []
        try:
            self._read_frames(frames)
        except LinkClosed as end:
            self._end = self._end or end  # the first cause counts
        if self._end is not None and not frames:
            raise self._end
        return frames

    def _read_frames(self, frames: list[Frame]) -> None:
        self._backlog = False
        for _ in range(MAX_READS_PER_CALL):
            try:
                data = self._sock.recv(READ_SIZE)
            except ssl.SSLWantReadError:
                self._read_needs = EVENT_READ
                return  # everything that has arrived has been read
            except ssl.SSLWantWriteError:
                self._read_needs = EVENT_WRITE
                return
            except OSError as exc:
                raise _closed(exc, "while reading") from exc
            if not data:
                raise _peer_gone("while reading")
            self._read_needs = EVENT_READ
            frames += self._decoder.feed(data)
        self._backlog = True  # stopped by the limit: OpenSSL may still hold data

    def send(self, frame: bytes) -> None:
        """Queue one frame. It leaves with the next flush(); a batch of frames shares records."""
        self._out += frame

    def flush(self) -> None:
        """Hand the queued bytes to the socket until it is full. Never raises: a broken
        connection is reported by receive(), after a CLOSE frame that the peer sent before."""
        while self._out and self._end is None:
            # One record at a time, so at most one half-sent record is in flight. After WANT_*
            # the same bytes are in front again, as OpenSSL needs.
            try:
                sent = self._sock.send(bytes(self._out[:WRITE_SIZE]))
            except ssl.SSLWantWriteError:
                self._write_needs = EVENT_WRITE
                return
            except ssl.SSLWantReadError:
                self._write_needs = EVENT_READ
                return
            except OSError as exc:
                self._end = _closed(exc, "while writing")
                return
            self._write_needs = EVENT_WRITE
            del self._out[:sent]

    def close(self, reason: CloseReason | None = None) -> None:
        """Close the socket. With a reason, first try once to tell the peer; never waits.
        A full socket loses the CLOSE frame, and the peer then sees a lost connection."""
        if self._sock.fileno() == -1:  # closed already
            return
        if reason is not None and self._established:
            self.send(encode(FrameType.CLOSE, bytes([reason])))
            self.flush()
        log.debug("link closed (%d bytes were still queued)", len(self._out))
        self._sock.close()


# What OpenSSL says when the peer offers TLS 1.2 only (the first two, as the client or the
# server sees it) or does not speak TLS at all, for example a web server.
_NOT_TLS13 = {"TLSV1_ALERT_PROTOCOL_VERSION", "UNSUPPORTED_PROTOCOL", "WRONG_VERSION_NUMBER"}


def _peer_gone(where: str) -> LinkClosed:
    # The goodbye is a CLOSE frame (see frames_to_tun). An end without one is a lost connection,
    # whatever TCP and TLS say about it.
    return LinkClosed(f"connection lost: the peer ended the connection {where}, no CLOSE frame")


def _closed(exc: OSError, where: str) -> LinkClosed:
    """The sentence for an error of the socket. It never contains data from the packets."""
    if isinstance(exc, ssl.SSLEOFError | ssl.SSLZeroReturnError):
        return _peer_gone(where)
    if isinstance(exc, ssl.SSLError):
        refusal = refusal_reason(exc)
        if refusal is not None:
            return LinkClosed(refusal, refusal)
        # Not a refusal of a certificate, so the peer does not speak the protocol we need, for
        # example TLS 1.2 only, or no TLS at all. The same peer will do it again.
        reason = getattr(exc, "reason", None) or exc
        hint = ". This program needs a peer that speaks TLS 1.3" if reason in _NOT_TLS13 else ""
        return LinkClosed(f"TLS error {where}: {reason}{hint}", final=True)
    if isinstance(exc, ConnectionResetError | BrokenPipeError | ConnectionAbortedError):
        return LinkClosed(f"connection lost: reset by the peer {where}")
    return LinkClosed(f"connection lost: {exc.strerror or exc} {where}")


def stop_on_signal(stop: Callable[[], None]) -> None:
    """From now on SIGINT and SIGTERM call stop(), which must only set a flag and wake the loop.
    A flag cannot fail, so a second signal during the clean-up changes nothing and cannot cause
    a traceback in the middle of it."""
    for number in (signal.SIGINT, signal.SIGTERM):
        signal.signal(number, lambda _number, _frame: stop())


def tun_to_link(tun: TunDevice, session: Session, link: Link) -> None:
    """Read packets while there are some and the link has room, then send them as one batch.
    After PACKETS_PER_CALL packets it stops; the TUN device stays readable, so select() returns."""
    for _ in range(PACKETS_PER_CALL):
        if not link.has_room():
            break
        packet = tun.read()
        if packet is None:
            break
        frame = session.wrap(packet)
        if frame is not None:
            link.send(frame)
    link.flush()  # once for the batch: many small packets travel in a few records


def frames_to_tun(frames: list[Frame], session: Session, tun: TunDevice) -> CloseReason | None:
    """Write the DATA frames to the TUN device. Returns the reason if the peer sent CLOSE.

    After login only DATA, KEEPALIVE (nothing to do) and CLOSE are valid; WELCOME is a protocol
    violation (FramingError). Frames after CLOSE are not processed.
    """
    for kind, payload in frames:
        if kind is FrameType.DATA:
            if session.accept(payload) and not tun.write(payload):
                session.refused_by_kernel(len(payload))
        elif kind is FrameType.CLOSE:
            return CloseReason(payload[0])
        elif kind is FrameType.WELCOME:
            raise FramingError("WELCOME frame after login")
    return None
