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

Below the class are the steps that both programs take, so that client and server cannot differ:
discard_queued, tun_to_link, receive_frames (with the dead peer check), keep_alive, frames_to_tun.
"""

import logging
import signal
import socket
import ssl
from collections.abc import Callable
from selectors import EVENT_READ, EVENT_WRITE

from busvpn.framing import CloseReason, Frame, FrameDecoder, FrameType, FramingError, encode
from busvpn.session import Heartbeat, Session
from busvpn.tls import refusal_reason
from busvpn.tun import TunDevice

log = logging.getLogger(__name__)

# A TLS record holds at most 16 KiB. Reading a whole record at a time leaves nothing behind in
# OpenSSL, but receive() does not rely on that: the tests read less on purpose.
READ_SIZE = WRITE_SIZE = 16384
MAX_READS_PER_CALL = 8  # 128 KiB, about 90 full packets, before the loop looks at anything else
PACKETS_PER_CALL = 64  # the same limit for the TUN device
MAX_DISCARD = 1000  # packets thrown away per call of discard_queued(); the kernel keeps 500
# tun_to_link stops reading the TUN device at this much queued output. The limit is exceeded by
# at most one frame (1403 bytes), read just before it was reached, plus the few bytes of the
# control frames that the loop queues itself.
OUTPUT_LIMIT = 128 * 1024


class LinkClosed(Exception):
    """The connection is over; the message is the sentence for the log and for the user.

    refusal is the text of tls.refusal_reason() when a certificate was refused.

    final says whether the real peer has told us no (D32), so that a client must not reconnect
    on its own. False is the default and covers everything that anybody could have caused: the
    network failed, the peer went away (reset, silence, time-out, a CLOSE frame with reason
    SHUTDOWN), a TLS error or alert in the handshake (before the keys exist anybody on the
    network can send one), a certificate that this side refused. True is only an answer that
    cannot be forged and that does not pass by itself: our certificate refused by an alert after
    the handshake, REPLACED (otherwise two clients with one certificate would push each other out
    in a loop), a protocol violation, a tunnel that does not fit, and BUSY at the first attempt.
    BUSY is the one answer that does pass: after a session has existed, the client treats it as
    a failure like the others and tries again (D35), because the place that another client took
    while this one was cut off is free again after the server's silence limit. A refusal is not
    final by itself: it is the text, `final` is the decision, and the client makes it
    (client._ended_by).
    """

    def __init__(self, message: str, refusal: str | None = None, final: bool = False) -> None:
        super().__init__(message)
        self.refusal = refusal
        self.final = final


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
            client = not self._sock.server_side
            raise _closed(exc, "during the TLS handshake", handshake=True, client=client) from exc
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


def _closed(exc: OSError, where: str, handshake: bool = False, client: bool = False) -> LinkClosed:
    """The sentence for an error of the socket, and whether it is final (see LinkClosed).

    handshake: the error came out of the TLS handshake; client: and this is the client's end of
    it. It never contains data from the packets.
    """
    if isinstance(exc, ssl.SSLEOFError | ssl.SSLZeroReturnError):
        return _peer_gone(where)
    if isinstance(exc, ssl.SSLError):
        return _tls_error(exc, where, handshake, client)
    if isinstance(exc, ConnectionResetError | BrokenPipeError | ConnectionAbortedError):
        return LinkClosed(f"connection lost: reset by the peer {where}")
    return LinkClosed(f"connection lost: {exc.strerror or exc} {where}")


def _tls_error(exc: ssl.SSLError, where: str, handshake: bool, client: bool) -> LinkClosed:
    reason = getattr(exc, "reason", None) or exc
    refusal = refusal_reason(exc)
    if refusal is None:
        # Not about a certificate: a damaged record, a peer that offers TLS 1.2 only, or no TLS
        # at all. Somebody on the path can cause every one of them, so a retry is allowed.
        hint = ". This program needs a peer that speaks TLS 1.3" if reason in _NOT_TLS13 else ""
        return LinkClosed(f"TLS error {where}: {reason}{hint}")
    if isinstance(exc, ssl.SSLCertVerificationError):
        # Our verdict on the certificate that was shown to us. It is certain, but it says
        # nothing about the real server: whoever is on the path can show another certificate.
        return LinkClosed(refusal, refusal)
    if handshake and client:
        # An alert before the keys exist is a plaintext record that anybody can forge. Claiming
        # "the server refused us" would be a statement that nothing proves.
        return LinkClosed(
            f"received the TLS alert {reason} {where}. Before the keys exist anybody on the "
            "network can send an alert, so it is not proven that the server sent it"
        )
    # After the handshake the alert is protected by the keys: the peer itself said no. In the
    # handshake of the server it is only a log line, and a client's end is not a decision.
    return LinkClosed(refusal, refusal, final=not handshake)


def stop_on_signal(stop: Callable[[], None]) -> None:
    """From now on SIGINT and SIGTERM call stop(), which must only set a flag and wake the loop.
    A flag cannot fail, so a second signal during the clean-up changes nothing and cannot cause
    a traceback in the middle of it. For the server, whose loop is the only place where it
    waits. The client waits in many places and uses an exception (client.end_on_signal)."""
    for number in (signal.SIGINT, signal.SIGTERM):
        signal.signal(number, lambda _number, _frame: stop())


def discard_queued(tun: TunDevice) -> int:
    """Read and throw away what waits in the kernel's queue for the tunnel; returns how many.

    Packets that were queued while nobody carried them are stale (a ping answered 20 s late is
    worse than a lost one), and may be meant for somebody else than the next peer. It stops at
    MAX_DISCARD, so that a flood that never ends cannot keep the caller here.
    """
    for count in range(MAX_DISCARD):
        if tun.read() is None:
            return count
    return MAX_DISCARD


def tun_to_link(tun: TunDevice, session: Session, link: Link) -> bool:
    """Read packets while there are some and the link has room, then send them as one batch.
    After PACKETS_PER_CALL packets it stops; the TUN device stays readable, so select() returns.
    True if at least one frame was queued, for the heartbeat: it counts as a frame sent."""
    queued = False
    for _ in range(PACKETS_PER_CALL):
        if not link.has_room():
            break
        packet = tun.read()
        if packet is None:
            break
        frame = session.wrap(packet)
        if frame is not None:
            link.send(frame)
            queued = True
    link.flush()  # once for the batch: many small packets travel in a few records
    return queued


def receive_frames(link: Link, heartbeat: Heartbeat, now: float, who: str) -> list[Frame]:
    """link.receive(), plus the dead peer check. `who` is "the server" or "the client".

    The read comes first. A program that was frozen for a minute (laptop asleep, SIGSTOP) has
    its peer's keepalives waiting in the socket, and the clock says that nothing arrived for a
    minute. Only a read that brings nothing, after DEAD_AFTER of silence, ends the session. The end
    is not final: a new connection may work once the network is back.
    """
    frames = link.receive()
    if frames:
        heartbeat.frame_received(now)
    elif heartbeat.peer_silent(now):
        raise LinkClosed(
            f"connection lost: nothing has arrived from {who} for "
            f"{heartbeat.silence(now):.0f} s, the network or {who} is probably down"
        )
    return frames


def keep_alive(link: Link, heartbeat: Heartbeat, now: float) -> None:
    """Queue a KEEPALIVE if this side has sent nothing for a while and nothing waits for the
    socket (Heartbeat.keepalive_due). The caller flushes."""
    if heartbeat.keepalive_due(now, link.queued):
        log.debug("nothing sent for a while, queueing a KEEPALIVE")
        link.send(encode(FrameType.KEEPALIVE))
        heartbeat.frame_sent(now)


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
