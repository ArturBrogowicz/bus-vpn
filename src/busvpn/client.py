"""The VPN client: connects, logs in, carries packets, and connects again when the line breaks.

The states and the way from one to the next. _stay_connected() is the loop that does it:

    first login      any failure ends the program with its reason (exit code 3 or 4)
    connected        carries packets (Client). Ends by a signal, or with a LinkClosed:
                       final (the real server said no, D32): the program ends, exit code 4
                       any other end: the connection is interrupted
    interrupted      tun0 and its routes stay, so private traffic is dropped by the kernel
                     and cannot leave unencrypted. Pause 1, 2, 4, 8, 16, 30, 30 ... s (Backoff),
                     then an attempt: TCP, TLS handshake, WELCOME.
                       WELCOME that fits the first one: connected again, the row starts anew
                       final: the program ends
                       any other failure, also BUSY (D35): back to the pause

The order of the first login is the one of the plan (section 1, "Session"):

1. TCP connect, TLS handshake and WELCOME, each with a time limit. Until WELCOME has arrived
   nothing on this system is changed. A finished client handshake does not say that the server
   accepted our certificate (TLS 1.3, see link.py), so only WELCOME counts as the login.
2. The tunnel network in WELCOME is compared with the configured one. Then the machine is
   prepared, in this order (routes.py): a check that no route of the machine would win against
   ours, the TUN device, the routes, and the kernel's answer that they work. Only then
   "connected" is said.
3. From the moment tun0 exists, a RouteWatch (routes.py, D33) checks the routes and compares the
   policy rules with those of the start whenever the kernel reports a change, in every state
   below: carrying packets, but also in the pause between attempts and while an attempt waits for
   connect, handshake or WELCOME. The route that a new network hands out would arrive exactly
   when the connection broke. Every wait goes through _wait(), which is why the connect is not
   blocking.
4. The loop of the Client class carries packets. When this side has sent nothing for a while it
   sends a KEEPALIVE, and when nothing has arrived for longer the server counts as dead
   (session.Heartbeat).

What a reconnect may and may not do (D32). Anybody on the network can forge a TLS alert before the
keys exist, show a certificate of its own, or cut the connection. So only an answer that
provably comes from the real server ends the program (LinkClosed.final): it is protected by the
keys of a completed handshake. Everything else is the network's business, and the client waits
for it to heal. After login the server is trusted no further than the packet rules allow, and
everything from it is checked first.

BUSY is the exception among the answers of the server (D35). At the first attempt it is final, as
the user is looking at the screen. After a session has existed it is only the place that another
client took while this one was cut off, and the server frees it again, so it is retried like any
other failure: ending for good would remove tun0, and the private traffic would follow the default
route unencrypted (F1) without anybody attacking. REPLACED stays final, so that two clients with
one certificate cannot push each other out in a loop.

When the client ends after it has been connected, it says that the tunnel is gone and that the
private traffic is not protected now (run_client), in the words of RouteWatch.poll(): "The VPN has
stopped: traffic for ... is not protected now".
"""

import errno
import logging
import os
import selectors
import signal
import socket
import ssl
import time
from collections.abc import Callable
from dataclasses import dataclass
from ipaddress import IPv4Network
from selectors import EVENT_READ, EVENT_WRITE
from typing import NoReturn

from busvpn import routes
from busvpn.config import ClientConfig
from busvpn.framing import CloseReason, Frame, FrameType, FramingError, Welcome
from busvpn.link import (
    Link,
    LinkClosed,
    discard_queued,
    frames_to_tun,
    keep_alive,
    receive_frames,
    tun_to_link,
)
from busvpn.packets import PacketRule
from busvpn.session import Session
from busvpn.tun import TunDevice

log = logging.getLogger(__name__)

# Seconds. The server gives a handshake 10 s as well (server.HANDSHAKE_TIMEOUT).
CONNECT_TIMEOUT = 10.0
HANDSHAKE_TIMEOUT = 10.0
WELCOME_TIMEOUT = 10.0

# The pause before the next attempt starts here, doubles, and stops growing here.
RETRY_FIRST = 1.0
RETRY_LONGEST = 30.0

# What a CLOSE frame of the server means for the user, and whether it is final (D32). SHUTDOWN
# is the server's own business: it will be back. The others are the server saying no. BUSY is
# final only as long as nothing has been connected yet: _ended_by() makes it a passing state after
# that (D35).
_SERVER_CLOSED = {
    CloseReason.SHUTDOWN: ("the server is shutting down", False),
    CloseReason.BUSY: ("the server is busy, another client is connected", True),
    CloseReason.REPLACED: ("the server replaced this connection by a newer one", True),
    CloseReason.PROTOCOL_ERROR: ("the server reports a protocol error", True),
}

# What the selector's `data` says about a registered file.
_LINK, _TUN, _WATCH, _SOURCE = "link", "tun", "watch", "source"


def end_on_signal() -> None:
    """From now on the first SIGINT or SIGTERM raises KeyboardInterrupt in the main thread,
    wherever it is: at the passphrase question, in connect(), the handshake, the set-up, the
    loop or the pause. Every wait of the client ends the same way, and the `finally` blocks and
    `with` statements on the way out do the clean-up. It also works when the program started as
    a background job with SIGINT ignored, because the handler is set here, not inherited.

    A second signal does nothing: it must not cut the clean-up and cause a traceback. (The
    server has one place where it waits and uses a flag instead, see link.stop_on_signal.)
    """
    arrived = False

    def handler(number: int, frame: object) -> None:
        nonlocal arrived
        if not arrived:
            arrived = True
            raise KeyboardInterrupt

    for number in (signal.SIGINT, signal.SIGTERM):
        signal.signal(number, handler)


class Backoff:
    """The pauses between attempts: RETRY_FIRST, doubled each time, never more than RETRY_LONGEST
    (1, 2, 4, 8, 16, 30, 30 ... s). Every interruption gets a new one, so a login starts the row
    again. No random part: there is one client and one server (D03), no crowd to spread out."""

    def __init__(self) -> None:
        self._next = RETRY_FIRST

    def next(self) -> float:
        pause = self._next
        self._next = min(self._next * 2, RETRY_LONGEST)
        return pause


@dataclass
class Login:
    """A connection that the server has accepted: WELCOME, and the frames that came behind it."""

    link: Link
    welcome: Welcome
    early: list[Frame]
    at: float  # time.monotonic() of WELCOME; the server's clock for this session started then
    tls: str  # what was negotiated, for the log: "TLSv1.3 TLS_AES_256_GCM_SHA384"


def run_client(config: ClientConfig, ctx: ssl.SSLContext) -> None:
    """The client program, from the first TCP connect to the end.

    Returns when SIGINT or SIGTERM ended it (the caller has called end_on_signal()). Raises
    LinkClosed when the first attempt failed or the server said no (the final value tells which
    of the two codes of cli.py to use), TunError when the device cannot be opened or used,
    RouteError when the routes of the machine do not allow the VPN, at the start or later, while
    the client runs (RouteWatch). On every way out the server is told if it can be, and the
    device is removed.

    From "connected" on, every way out says that the tunnel is gone (D35, F1): the device is
    removed, and the traffic for the private networks follows the default route, unencrypted.
    Nothing is said before that, because nothing was protected yet. A RouteError already says it
    in its message (RouteWatch.poll()). A signal is the user's own wish, so it is an INFO line;
    every other end is an ERROR, because the protection is lost without being asked.
    """
    connected = False  # a session has existed: from then on the end says that the tunnel is gone
    try:
        # Open before the first check of the routes, so that nothing can slip in after it. Opening
        # also reads the policy rules: they are the rules of the start, taken before the login.
        with routes.RouteWatch() as watch:
            first = _log_in(config, ctx, None, watch)
            try:
                routes.refuse_conflicts((config.tunnel, *config.lan))
                with TunDevice(config.tun, first.welcome.address, first.welcome.mtu) as tun:
                    # On a failure here the device is closed, and the kernel removes the routes.
                    routes.add_routes(tun.name, config.lan)
                    server = first.welcome.server
                    watch.start(tun.name, server, config.tunnel, config.lan)
                    _say_connected(config, first)
                    connected = True
                    _stay_connected(config, ctx, tun, first, watch)
            finally:
                # Each session closes its own link. This one is for a failed set-up above.
                first.link.close(CloseReason.SHUTDOWN)
    except KeyboardInterrupt:
        log.info("stopped on request")
        if connected:
            log.info(_gone(config))
    except routes.RouteError:
        raise  # says it already (RouteWatch.poll()), with the reason of the end in front of it
    except Exception:
        if connected:  # the device is closed by now, so the sentence is true
            log.error(_gone(config))
        raise


def _gone(config: ClientConfig) -> str:
    """The sentence for every end after a session has existed. It is the one of
    RouteWatch.poll(), word for word, so that the user learns one sentence."""
    networks = ", ".join(str(network) for network in (config.tunnel, *config.lan))
    return f"The VPN has stopped: traffic for {networks} is not protected now"


def _stay_connected(
    config: ClientConfig,
    ctx: ssl.SSLContext,
    tun: TunDevice,
    login: Login,
    watch: routes.RouteWatch,
) -> NoReturn:
    """The states of the module docstring. Leaves only by an exception: a signal, or a final end."""
    first = login.welcome
    while True:
        end = _carry(config, tun, login, watch)
        interrupted = time.monotonic()
        log.warning(
            "the connection ended: %s. Traffic for the tunnel is held back, not sent in the "
            "clear: %s and its routes stay",
            end,
            tun.name,
        )
        login = _reconnect(config, ctx, first, watch)
        # What was queued for the tunnel meanwhile is stale, and the TCP inside the tunnel will
        # send it again if it still matters.
        if thrown := discard_queued(tun):
            log.info("%d packets were thrown away that waited for the tunnel", thrown)
        log.info(
            "connected again after %.0f s without a tunnel, %s",
            time.monotonic() - interrupted,
            login.tls,
        )


def _carry(
    config: ClientConfig, tun: TunDevice, login: Login, watch: routes.RouteWatch
) -> LinkClosed:
    """Carry packets until the connection ends. Returns why, unless the end is final: that is
    raised. The link is closed in every case, before anything else is done."""
    try:
        session = _session(config, login.welcome, login.at)
        Client(login.link, session, tun, watch).run(login.early)
    except LinkClosed as end:
        if end.final:
            raise
        return end
    finally:
        login.link.close(CloseReason.SHUTDOWN)


def _reconnect(
    config: ClientConfig, ctx: ssl.SSLContext, first: Welcome, watch: routes.RouteWatch
) -> Login:
    """Pause, attempt, pause, attempt ... until the server logs us in. Raises LinkClosed only for
    a final end: BUSY is not one here (D35). A signal ends the pause or the attempt at once, with
    KeyboardInterrupt, and so does a route that leads around the tunnel (RouteError)."""
    backoff = Backoff()
    attempt = 0
    while True:
        pause = backoff.next()
        log.info("next attempt in %g s", pause)
        _wait(watch, pause)
        attempt += 1
        try:
            return _log_in(config, ctx, first, watch)
        except LinkClosed as end:
            if end.final:
                raise
            log.warning("attempt %d failed: %s", attempt, end)


def _say_connected(config: ClientConfig, login: Login) -> None:
    welcome = login.welcome
    # The name is the one the certificate was checked against (D28): the handshake would not
    # have finished with another. TLS 1.3 only (tls.py), so "TLSv1.3" is a fact, not a hope.
    log.info(
        "connected to %s:%d (certificate for %r verified, %s) as %s, tunnel %s, server %s, "
        "MTU %d, networks behind it: %s",
        config.server,
        config.port,
        config.server_name,
        login.tls,
        welcome.address.ip,
        config.tunnel,
        welcome.server,
        welcome.mtu,
        ", ".join(map(str, config.lan)) or "none",
    )


def _log_in(
    config: ClientConfig, ctx: ssl.SSLContext, first: Welcome | None, watch: routes.RouteWatch
) -> Login:
    """TCP, TLS handshake, WELCOME: one attempt. `first` is the WELCOME of the first login, or
    None if this is it. A failure is a LinkClosed, and the link is closed."""
    tls = _connect(config, ctx, watch)
    link = Link(tls)
    try:
        _wait_for(
            watch, link, link.handshake, HANDSHAKE_TIMEOUT, "the TLS handshake did not finish"
        )
        welcome, early = _read_welcome(watch, link, session_existed=first is not None)
        if problem := _welcome_problem(welcome, config.tunnel, first):
            raise _refuse(link, problem)
        return Login(link, welcome, early, time.monotonic(), _tls_text(tls))
    except BaseException:  # also a signal: the server is told as far as it can be
        link.close(CloseReason.SHUTDOWN)
        raise


def _connect(config: ClientConfig, ctx: ssl.SSLContext, watch: routes.RouteWatch) -> ssl.SSLSocket:
    """The TCP connection and the TLS socket. The handshake itself comes later, step by step."""
    address = (str(config.server), config.port)
    try:
        sock = _tcp_connect(watch, address)
    except OSError as exc:  # refused, no route, time-out: the network, so a new try may work
        reason = "timed out" if isinstance(exc, TimeoutError) else exc.strerror or exc
        raise LinkClosed(f"cannot reach the server {address[0]}:{address[1]}: {reason}") from exc
    try:
        # The name is checked against the certificate (D28); the address we connected to is not.
        name = config.server_name
        tls = ctx.wrap_socket(sock, server_hostname=name, do_handshake_on_connect=False)
    except OSError as exc:
        # The peer can reset the connection between connect() and here: wrap_socket() asks the
        # socket for its peer and fails with ECONNRESET. The network again, so a new try may work.
        reason = exc.strerror or exc
        raise LinkClosed(f"connection lost before the TLS handshake: {reason}") from exc
    finally:
        # After a success this does nothing, because wrap_socket() took the descriptor over. After
        # a failure, or a signal in the middle of it, it is what closes the socket.
        sock.close()
    return tls


def _tls_text(tls: ssl.SSLSocket) -> str:
    """The version and the cipher suite of a finished handshake, for the log."""
    cipher = tls.cipher()
    return f"{tls.version()} {cipher[0] if cipher else '?'}"


def _tcp_connect(watch: routes.RouteWatch, address: tuple[str, int]) -> socket.socket:
    """connect() in steps, so that _wait() can end it: the attempt may be waiting for a server that
    does not answer, and a route that leads around the tunnel must not wait for it. The errors are
    those of socket.create_connection(): an OSError, and TimeoutError after CONNECT_TIMEOUT."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setblocking(False)
        error = sock.connect_ex(address)
        if error == errno.EINPROGRESS:
            if not _wait(watch, CONNECT_TIMEOUT, sock, EVENT_WRITE):
                raise TimeoutError
            error = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
        if error:
            raise OSError(error, os.strerror(error))
    except BaseException:
        sock.close()
        raise
    return sock


def _wait_for[T](
    watch: routes.RouteWatch, link: Link, step: Callable[[], T], limit: float, what: str
) -> T:
    """Call step() until it returns something true, and wait for the socket in between.

    It blocks, but the limit ends it, and so does a signal (KeyboardInterrupt).
    """
    deadline = time.monotonic() + limit
    while not (result := step()):
        left = deadline - time.monotonic()
        if left <= 0:
            raise LinkClosed(f"{what} within {limit:g} s")
        # With a backlog OpenSSL may hold data that select() cannot see (link.py, trap 1).
        _wait(watch, 0 if link.has_backlog() else left, link, link.events())
    return result


def _wait(
    watch: routes.RouteWatch,
    seconds: float,
    source: socket.socket | Link | None = None,
    events: int = EVENT_READ,
) -> bool:
    """The one place where the client sleeps outside its loop: in the pause, in connect(), in the
    handshake and for WELCOME. Waits until `source` is ready for `events`, which is True, or for
    `seconds`. A signal ends it (KeyboardInterrupt), and so does a route that leads around the
    tunnel (RouteError from the watch, which is then asked to check)."""
    deadline = time.monotonic() + seconds
    with selectors.DefaultSelector() as selector:
        selector.register(watch, EVENT_READ, _WATCH)
        if source is not None:
            selector.register(source, events, _SOURCE)
        while (left := deadline - time.monotonic()) > 0:
            ready = {key.data for key, _ in selector.select(left)}
            if _WATCH in ready:
                watch.poll()
            if _SOURCE in ready:
                return True
    return False


def _read_welcome(
    watch: routes.RouteWatch, link: Link, session_existed: bool
) -> tuple[Welcome, list[Frame]]:
    """Wait for WELCOME. Returns it with the frames that arrived behind it. `session_existed` is
    False for the first login only."""
    try:
        frames = _wait_for(watch, link, link.receive, WELCOME_TIMEOUT, "the server sent no WELCOME")
        (kind, payload), *later = frames
        if kind is FrameType.CLOSE:  # the server says why it will not go on, for example BUSY
            raise _ended_by(CloseReason(payload[0]), session_existed)
        if kind is not FrameType.WELCOME:
            raise FramingError(f"{kind.name} frame before WELCOME")
        return Welcome.unpack(payload), later
    except FramingError as exc:
        raise _refuse(link, f"the server broke the protocol: {exc}") from exc


def _welcome_problem(welcome: Welcome, tunnel: IPv4Network, first: Welcome | None) -> str | None:
    """Why this WELCOME cannot be used, or None.

    The first one must be for the configured tunnel: the configuration decides what the tunnel
    is, and a server that offers another network could route part of the client's traffic where
    the user did not expect it. A later one must be the same as the first, because the device
    and the routes were made for that one and are not changed while the client runs.
    """
    if first is None:
        if welcome.address.network == tunnel:
            return None
        return (
            f"the server offers the tunnel network {welcome.address.network}, "
            f"the configuration expects {tunnel}"
        )
    changed = [
        f"{what} {now} instead of {before}"
        for what, before, now in (
            ("address", first.address, welcome.address),
            ("server address", first.server, welcome.server),
            ("MTU", first.mtu, welcome.mtu),
        )
        if before != now
    ]
    if not changed:
        return None
    return (
        f"after the reconnect the server offers another tunnel ({', '.join(changed)}). The "
        "device and the routes of this client were made for the first one, so the client "
        "must be started again"
    )


def _session(config: ClientConfig, welcome: Welcome, logged_in: float) -> Session:
    """Packet rules: we send from our address to the server or the networks behind it, and
    accept only the reverse."""
    mine, server = (IPv4Network(f"{ip}/32") for ip in (welcome.address.ip, welcome.server))
    reachable = (server, *config.lan)
    outbound = PacketRule(sources=(mine,), destinations=reachable, mtu=welcome.mtu)
    inbound = PacketRule(sources=reachable, destinations=(mine,), mtu=welcome.mtu)
    return Session(config.server_name, outbound, inbound, logged_in)


def _ended_by(reason: CloseReason, session_existed: bool) -> LinkClosed:
    """The end that a CLOSE frame of the server means. `session_existed`: this client has been
    connected before, which is when BUSY is not final (D35)."""
    sentence, final = _SERVER_CLOSED[reason]
    if reason is CloseReason.BUSY and session_existed:
        final = False  # another client took our place while we were cut off, and it will leave
    return LinkClosed(sentence, final=final)


def _refuse(link: Link, why: str) -> LinkClosed:
    """The server broke the rules or offers what we cannot take. It is told, and the end is
    final: the real server said so by what it sent."""
    link.close(CloseReason.PROTOCOL_ERROR)
    return LinkClosed(why, final=True)


class Client:
    """The session after login. One loop serves the link and the TUN device, as in server.py."""

    def __init__(
        self, link: Link, session: Session, tun: TunDevice, watch: routes.RouteWatch
    ) -> None:
        self._link = link
        self._session = session
        self._tun = tun
        self._watch = watch
        self._tun_watched = False
        self._selector = selectors.DefaultSelector()
        self._selector.register(link, EVENT_READ, _LINK)
        self._selector.register(watch, EVENT_READ, _WATCH)

    def run(self, early: list[Frame]) -> NoReturn:
        """Carry packets until the connection ends, which is a LinkClosed, or a signal.

        `early` are the frames that arrived together with WELCOME.
        """
        try:
            self._deliver(early)
            while True:
                self._step()
        except FramingError as exc:
            raise _refuse(self._link, f"the server broke the protocol: {exc}") from exc
        finally:
            self._selector.close()
            end = self._session.summary("to server", "from server", time.monotonic())
            log.info("session ended: %s", end)

    def _step(self) -> None:
        link, heartbeat = self._link, self._session.heartbeat
        self._selector.modify(link, link.events(), _LINK)
        self._watch_tun()
        # Sleep until the network has something, or until the next KEEPALIVE or the end of the
        # server's silence is due, whichever comes first.
        wait = 0 if link.has_backlog() else heartbeat.seconds_to_next(time.monotonic(), link.queued)
        ready = {key.data for key, _ in self._selector.select(wait)}
        if _WATCH in ready:
            self._watch.poll()  # before any packet moves: a route may lead around the tunnel
        now = time.monotonic()
        # Also read when only the silence is over: receive_frames() reads first and decides
        # afterwards, so that frames waiting in the socket after a pause of this program count.
        if _LINK in ready or link.has_backlog() or heartbeat.peer_silent(now):
            self._deliver(receive_frames(link, heartbeat, now, "the server"))
        if _TUN in ready and tun_to_link(self._tun, self._session, link):
            heartbeat.frame_sent(now)
        keep_alive(link, heartbeat, now)
        link.flush()

    def _watch_tun(self) -> None:
        # The TUN device is read only while the link has room: the kernel queue then fills and
        # drops, and the TCP inside the tunnel slows down (link.py, trap 4).
        want = self._link.has_room()
        if want != self._tun_watched:
            if want:
                self._selector.register(self._tun, EVENT_READ, _TUN)
            else:
                self._selector.unregister(self._tun)
            self._tun_watched = want

    def _deliver(self, frames: list[Frame]) -> None:
        reason = frames_to_tun(frames, self._session, self._tun)
        if reason is not None:
            raise _ended_by(reason, session_existed=True)
