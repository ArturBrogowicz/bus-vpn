"""The VPN client: connects to the server, logs in and carries packets for one session.

The order is the one of the plan (section 1, "Session"):

1. TCP connect, TLS handshake and WELCOME, each with a time limit. Until WELCOME has arrived
   nothing on this system is changed. A finished client handshake does not say that the server
   accepted our certificate (TLS 1.3, see link.py), so only WELCOME counts as the login.
2. The tunnel network in WELCOME is compared with the configured one. Then the machine is
   prepared, in this order (routes.py): a check that no route of the machine would win against
   ours, the TUN device, the routes, and the kernel's answer that they work. Only then
   "connected" is said.
3. The loop of link.py carries packets until a signal or the end of the connection.

Every end of the connection is a LinkClosed. Its `final` value says whether another attempt can
help, so that a reconnect loop (T14) does not have to read sentences. After login the server is
trusted no further than the packet rules allow, and everything from it is checked first.
"""

import contextlib
import logging
import selectors
import socket
import ssl
import time
from collections.abc import Callable
from ipaddress import IPv4Network
from selectors import EVENT_READ

from busvpn import routes
from busvpn.config import ClientConfig
from busvpn.framing import CloseReason, Frame, FrameType, FramingError, Welcome
from busvpn.link import Link, LinkClosed, frames_to_tun, stop_on_signal, tun_to_link
from busvpn.packets import PacketRule
from busvpn.session import Session
from busvpn.tun import TunDevice

log = logging.getLogger(__name__)

# Seconds. The server gives a handshake 10 s as well (server.HANDSHAKE_TIMEOUT).
CONNECT_TIMEOUT = 10.0
HANDSHAKE_TIMEOUT = 10.0
WELCOME_TIMEOUT = 10.0

# What a CLOSE frame of the server means for the user, and whether trying again can help.
_SERVER_CLOSED = {
    CloseReason.SHUTDOWN: ("the server is shutting down", False),
    CloseReason.BUSY: ("the server is busy, another client is connected", True),
    CloseReason.REPLACED: ("the server replaced this connection by a newer one", True),
    CloseReason.PROTOCOL_ERROR: ("the server reports a protocol error", True),
}

# What the selector's `data` says about a registered file that is not the link.
_LINK, _WAKE, _TUN = "link", "wake", "tun"


def run_client(config: ClientConfig, ctx: ssl.SSLContext) -> None:
    """The client program, from TCP connect to the end.

    Returns when SIGINT or SIGTERM stopped it in the loop. Raises LinkClosed when the connection
    ended, TunError when the device cannot be opened or used, RouteError when the routes of the
    machine do not allow the VPN. Before the loop runs a signal arrives as KeyboardInterrupt: the
    caller must make SIGTERM do that (cli.py), because it is the only way to end a connect() or a
    handshake that is waiting for its time limit. On every way out the server is told if it can
    be, and the device is removed.
    """
    link = _connect(config, ctx)
    try:
        welcome, early = _log_in(link, config)
        routes.refuse_conflicts((config.tunnel, *config.lan))
        with TunDevice(config.tun, welcome.address, welcome.mtu) as tun:
            # On a failure here the device is closed, and the kernel removes the routes with it.
            routes.add_routes(tun.name, config.lan)
            routes.verify_routes(tun.name, welcome.server, config.lan)
            log.info(
                "connected to %s:%d as %s, tunnel %s, server %s, MTU %d, networks behind it: %s",
                config.server,
                config.port,
                welcome.address.ip,
                config.tunnel,
                welcome.server,
                welcome.mtu,
                ", ".join(map(str, config.lan)) or "none",
            )
            client = Client(link, _session(config, welcome), tun)
            stop_on_signal(client.stop)
            client.run(early)
    finally:
        # Nothing happens if the connection is over, or if _refuse() has told the server why.
        link.close(CloseReason.SHUTDOWN)


def _connect(config: ClientConfig, ctx: ssl.SSLContext) -> Link:
    """The TCP connection and the TLS socket. The handshake itself comes later, step by step."""
    address = (str(config.server), config.port)
    try:
        sock = socket.create_connection(address, CONNECT_TIMEOUT)
    except OSError as exc:  # refused, no route, time-out: the network, so a new try may work
        reason = "timed out" if isinstance(exc, TimeoutError) else exc.strerror or exc
        raise LinkClosed(f"cannot reach the server {address[0]}:{address[1]}: {reason}") from exc
    # The name is checked against the certificate (D28); the address we connected to is not.
    tls = ctx.wrap_socket(sock, server_hostname=config.server_name, do_handshake_on_connect=False)
    return Link(tls)


def _wait_for[T](link: Link, step: Callable[[], T], limit: float, what: str) -> T:
    """Call step() until it returns something true, and wait for the socket in between.

    Only for the start. It blocks, but the limit ends it, and so does a signal (KeyboardInterrupt).
    """
    deadline = time.monotonic() + limit
    with selectors.DefaultSelector() as selector:
        selector.register(link, EVENT_READ)
        while not (result := step()):
            left = deadline - time.monotonic()
            if left <= 0:
                raise LinkClosed(f"{what} within {limit:g} s")
            selector.modify(link, link.events())
            # With a backlog OpenSSL may hold data that select() cannot see (link.py, trap 1).
            selector.select(0 if link.has_backlog() else left)
    return result


def _log_in(link: Link, config: ClientConfig) -> tuple[Welcome, list[Frame]]:
    """TLS handshake, then WELCOME. Returns it with the frames that arrived behind it."""
    _wait_for(link, link.handshake, HANDSHAKE_TIMEOUT, "the TLS handshake did not finish")
    try:
        frames = _wait_for(link, link.receive, WELCOME_TIMEOUT, "the server sent no WELCOME")
        (kind, payload), *later = frames
        if kind is FrameType.CLOSE:  # the server says why it will not go on, for example BUSY
            raise _ended_by(CloseReason(payload[0]))
        if kind is not FrameType.WELCOME:
            raise FramingError(f"{kind.name} frame before WELCOME")
        welcome = Welcome.unpack(payload)
    except FramingError as exc:
        raise _refuse(link, f"the server broke the protocol: {exc}") from exc
    # The configuration decides what the tunnel is. A server that offers another network could
    # route part of the client's traffic where the user did not expect it.
    if welcome.address.network != config.tunnel:
        raise _refuse(
            link,
            f"the server offers the tunnel network {welcome.address.network}, "
            f"the configuration expects {config.tunnel}",
        )
    return welcome, later


def _session(config: ClientConfig, welcome: Welcome) -> Session:
    """Packet rules: we send from our address to the server or the networks behind it, and
    accept only the reverse."""
    mine, server = (IPv4Network(f"{ip}/32") for ip in (welcome.address.ip, welcome.server))
    reachable = (server, *config.lan)
    outbound = PacketRule(sources=(mine,), destinations=reachable, mtu=welcome.mtu)
    inbound = PacketRule(sources=reachable, destinations=(mine,), mtu=welcome.mtu)
    return Session(config.server_name, outbound, inbound)


def _ended_by(reason: CloseReason) -> LinkClosed:
    sentence, final = _SERVER_CLOSED[reason]
    return LinkClosed(sentence, final=final)


def _refuse(link: Link, why: str) -> LinkClosed:
    """The server broke the rules or offers what we cannot take. It is told and will be the same
    next time, so the end is final."""
    link.close(CloseReason.PROTOCOL_ERROR)
    return LinkClosed(why, final=True)


class Client:
    """The session after login. One loop serves the link and the TUN device, as in server.py."""

    def __init__(self, link: Link, session: Session, tun: TunDevice) -> None:
        self._link = link
        self._session = session
        self._tun = tun
        self._stopping = False
        self._tun_watched = False
        # stop() writes a byte here to wake up select(); a signal alone would not, see stop().
        self._wake_r, self._wake_w = socket.socketpair()
        self._wake_r.setblocking(False)
        self._wake_w.setblocking(False)
        self._selector = selectors.DefaultSelector()
        self._selector.register(link, EVENT_READ, _LINK)
        self._selector.register(self._wake_r, EVENT_READ, _WAKE)

    def stop(self) -> None:
        """Make run() return. Safe in a signal handler and from another thread."""
        self._stopping = True
        # Since PEP 475 select() is restarted after a signal handler has run, so the flag alone
        # would be seen only when something else wakes the loop up.
        with contextlib.suppress(OSError):  # buffer full: it is awake anyway; or already closed
            self._wake_w.send(b"x")

    def run(self, early: list[Frame]) -> None:
        """Carry packets until stop() (returns) or the end of the connection (raises LinkClosed).

        `early` are the frames that arrived together with WELCOME.
        """
        try:
            self._deliver(early)
            while not self._stopping:
                self._step()
            log.info("stopped on request")
        except FramingError as exc:
            raise _refuse(self._link, f"the server broke the protocol: {exc}") from exc
        finally:
            self._selector.close()
            self._wake_r.close()
            self._wake_w.close()
            log.info("session ended: %s", self._session.summary("to server", "from server"))

    def _step(self) -> None:
        self._selector.modify(self._link, self._link.events(), _LINK)
        self._watch_tun()
        wait = 0 if self._link.has_backlog() else None
        ready = {key.data for key, _ in self._selector.select(wait)}
        if _WAKE in ready:
            self._wake_r.recv(4096)
        if _LINK in ready or self._link.has_backlog():
            self._deliver(self._link.receive())
            self._link.flush()
        if _TUN in ready:
            tun_to_link(self._tun, self._session, self._link)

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
            raise _ended_by(reason)
