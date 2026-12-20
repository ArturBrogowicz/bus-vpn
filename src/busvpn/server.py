"""The VPN server: accepts connections, checks the login and carries packets for one client.

One thread and one selector serve everything. The loop is the one described in link.py. A
connection is first "pending" (TLS handshake, with a time limit and a limit on their number);
when the handshake is done and the name is known it becomes the active session or is closed.
D03 allows one active session. Its state is kept in one Connection object, so that more of them
could be added later, but nothing here is prepared for it.

The active session is kept alive and watched by session.Heartbeat: a KEEPALIVE when the server
has sent nothing for a while, and the end of the session when nothing has arrived for longer.
Only that session ends; the place is free for the next client.

What a stranger can do to the server, and what stops it. Memory and open files: at most
MAX_PENDING connections that have not logged in, each with a time limit. A real client's place
in the handshake: when all places are taken, the oldest connection of the address with the most
of them is closed (_evict_one). The log: every line that such a connection causes is subject to
a limit (_stranger, linebudget.py); lines about a session are not.

Nothing a connection does may end the server or block the others. The only error that ends the
program is one of the TUN device, because then no session could work.
"""

import contextlib
import logging
import selectors
import signal
import socket
import ssl
import time
from collections import Counter
from dataclasses import dataclass
from ipaddress import IPv4Network
from selectors import EVENT_READ

from busvpn.config import ServerConfig
from busvpn.framing import CloseReason, FrameType, FramingError, encode
from busvpn.linebudget import LineBudget
from busvpn.link import (
    Link,
    LinkClosed,
    discard_queued,
    frames_to_tun,
    keep_alive,
    receive_frames,
    stop_on_signal,
    tun_to_link,
)
from busvpn.packets import PacketRule
from busvpn.session import Session
from busvpn.tls import TlsSetupError, peer_name, server_context
from busvpn.tun import TunDevice, TunError

log = logging.getLogger(__name__)

HANDSHAKE_TIMEOUT = 10.0  # seconds from accept() to the end of the TLS handshake
MAX_PENDING = 8  # connections that may be in the handshake at the same time
# The log lines that connections without a login may cause: this many in a window of this many
# seconds (linebudget.py). Three or four refusals one after the other are all written.
LOG_LIMIT = 10
LOG_WINDOW = 5.0

# What the selector's `data` says about a registered file that is not a connection.
_LISTENER, _WAKE, _TUN = "listener", "wake", "tun"


@dataclass(eq=False)
class Connection:
    """One accepted TCP connection, from accept() to close. session is set at login."""

    sock: ssl.SSLSocket
    link: Link
    address: str  # "ip:port" of the peer, for the log
    deadline: float  # the handshake must be finished by this time (time.monotonic)
    session: Session | None = None

    @property
    def ip(self) -> str:
        """The address of the peer without the port: a program opens a new port for every try."""
        return self.address.rpartition(":")[0]

    @property
    def peer(self) -> str | None:
        """The name from the certificate, once the login is done."""
        return self.session.peer if self.session else None


class Server:
    def __init__(
        self, config: ServerConfig, tun: TunDevice, handshake_timeout: float = HANDSHAKE_TIMEOUT
    ) -> None:
        self._config = config
        self._tun = tun
        self._handshake_timeout = handshake_timeout
        # What the client may send and receive. The kernel of the server answers for the
        # server's own tunnel address; the LAN behind it is reached by forwarding (T10).
        welcome = config.welcome
        server, client = (IPv4Network(f"{ip}/32") for ip in (welcome.server, welcome.address.ip))
        reachable = (server, *config.lan)
        mtu = welcome.mtu
        self._outbound = PacketRule(sources=reachable, destinations=(client,), mtu=mtu)
        self._inbound = PacketRule(sources=(client,), destinations=reachable, mtu=mtu)
        self._conns: set[Connection] = set()  # every open connection, pending or active
        self._active: Connection | None = None
        self._stopping = False
        self._discarded = 0  # packets thrown away since the last session started
        self._budget = LineBudget(LOG_LIMIT, LOG_WINDOW)
        self._tun_watched = False
        # Reuse of the address is on, so a restart does not wait for old connections to time out.
        address = (str(config.listen), config.port)
        try:
            self._listener = socket.create_server(address, family=socket.AF_INET)
        except OSError as exc:
            raise OSError(f"cannot listen on {address[0]}:{address[1]}: {exc.strerror}") from exc
        self._listener.setblocking(False)
        self.port = self._listener.getsockname()[1]
        # stop() writes a byte here to wake up select(); a signal alone would not, see stop().
        self._wake_r, self._wake_w = socket.socketpair()
        self._wake_r.setblocking(False)
        self._wake_w.setblocking(False)
        self._selector = selectors.DefaultSelector()
        self._selector.register(self._listener, EVENT_READ, _LISTENER)
        self._selector.register(self._wake_r, EVENT_READ, _WAKE)
        log.info(
            "listening on %s:%d (IPv4 only); a client can reach %s",
            config.listen,
            self.port,
            ", ".join(str(network) for network in (welcome.server, *config.lan)),
        )

    @property
    def pending(self) -> int:
        """Connections that are still in the TLS handshake."""
        return sum(conn.session is None for conn in self._conns)

    def run(self) -> None:
        """Serve until stop(). Closes everything on every way out, also after an exception."""
        try:
            while not self._stopping:
                self._step()
        finally:
            self._shutdown()

    def stop(self) -> None:
        """Make run() return. Safe in a signal handler and from another thread."""
        self._stopping = True
        # Since PEP 475 select() is restarted after a signal handler has run, so the flag alone
        # would be seen only when something else wakes the loop up.
        with contextlib.suppress(OSError):  # buffer full: it is awake anyway; or already closed
            self._wake_w.send(b"x")

    # ---- the loop ---------------------------------------------------------------------------

    def _step(self) -> None:
        for conn in self._conns:
            self._selector.modify(conn.link, conn.link.events(), conn)
        self._watch_tun()
        ready = {key.data for key, _ in self._selector.select(self._timeout())}
        now = time.monotonic()
        if _WAKE in ready:
            self._wake_r.recv(4096)
        if _LISTENER in ready:
            self._accept()
        for conn in list(self._conns):
            # An earlier connection of this round may have closed this one (replaced). A session
            # is also served when only its silence is over: receive_frames() reads first and
            # decides afterwards, so that frames waiting in the socket after a pause count.
            if conn in self._conns and (
                conn in ready or conn.link.has_backlog() or self._is_silent(conn, now)
            ):
                self._serve(conn, now)
        if _TUN in ready:
            self._read_tun(now)
        self._send_keepalive(now)
        self._expire_handshakes()
        self._report_left_out(now)

    def _watch_tun(self) -> None:
        # Without a session the TUN device is read to throw the packets away. With one it is read
        # only while its link has room: the kernel queue then fills and drops (link.py, trap 4).
        active = self._active
        want = active is None or active.link.has_room()
        if want != self._tun_watched:
            if want:
                self._selector.register(self._tun, EVENT_READ, _TUN)
            else:
                self._selector.unregister(self._tun)
            self._tun_watched = want

    def _timeout(self) -> float | None:
        """How long select() may sleep: until the first handshake deadline, the moment at which
        lines that were left out are to be counted, or the next moment at which the active
        session needs a KEEPALIVE or has been silent too long."""
        if any(conn.link.has_backlog() for conn in self._conns):
            return 0
        now = time.monotonic()
        waits = [conn.deadline - now for conn in self._conns if conn.session is None]
        if (due := self._budget.report_due()) is not None:
            waits.append(due - now)
        active = self._active
        if active is not None:
            assert active.session is not None  # an active connection always has its session
            waits.append(active.session.heartbeat.seconds_to_next(now, active.link.queued))
        return max(0.0, min(waits)) if waits else None

    @staticmethod
    def _is_silent(conn: Connection, now: float) -> bool:
        return conn.session is not None and conn.session.heartbeat.peer_silent(now)

    # ---- new connections --------------------------------------------------------------------

    def _accept(self) -> None:
        try:
            sock, peer = self._listener.accept()
        except OSError as exc:  # the peer left before we got to it
            self._stranger(logging.WARNING, "accept failed: %s", exc)
            return
        address = f"{peer[0]}:{peer[1]}"
        if self.pending >= MAX_PENDING:
            self._evict_one()
        config = self._config
        try:
            # A new context for every connection: it reads the CRL as it is now (D14).
            ctx = server_context(config.ca, config.cert, config.key, config.crl)
        except TlsSetupError as exc:
            self._stranger(
                logging.ERROR, "refused the connection from %s, no TLS context: %s", address, exc
            )
            sock.close()
            return
        tls = None
        try:
            tls = ctx.wrap_socket(sock, server_side=True, do_handshake_on_connect=False)
            deadline = time.monotonic() + self._handshake_timeout
            conn = Connection(tls, Link(tls), address, deadline)
        except OSError as exc:
            self._stranger(
                logging.WARNING, "cannot start the TLS handshake with %s: %s", address, exc
            )
            (tls or sock).close()
            return
        self._conns.add(conn)
        self._selector.register(conn.link, conn.link.events(), conn)

    def _evict_one(self) -> None:
        """Make room for a new connection: close the oldest pending connection of the address
        that holds the most of them. The address is the IP without the port, because a program
        opens a new port for every try.

        Closing the new connection would let MAX_PENDING silent ones lock every real client out
        for HANDSHAKE_TIMEOUT. Closing the oldest of all is not enough: a handshake over a slow
        line takes a round trip (80 ms), and 140 connections per second use up 8 places in 57 ms,
        so the real client is the oldest when its turn comes. One attacker holds most of the places
        himself, so now he is the one who loses. With the same number at several addresses the
        oldest of their connections goes, which for one connection each is the oldest of all. A
        session is never pending, so never evicted.

        Not solved: many attackers with an address each, and one behind the same NAT address as
        the real client. That needs protection in front of the server (F6, accepted in DECISIONS).
        Memory and open files stay bounded.
        """
        pending = [c for c in self._conns if c.session is None]
        held = Counter(c.ip for c in pending)
        most = max(held.values())
        victim = min((c for c in pending if held[c.ip] == most), key=lambda c: c.deadline)
        self._close(
            victim,
            f"{MAX_PENDING} handshakes are pending, this is the oldest of the {most} from "
            f"{victim.ip}, closed to make room",
            level=logging.WARNING,
        )

    def _expire_handshakes(self) -> None:
        now = time.monotonic()
        for conn in [c for c in self._conns if c.session is None and c.deadline <= now]:
            self._close(conn, f"no TLS handshake within {self._handshake_timeout:g} s")

    # ---- one connection ---------------------------------------------------------------------

    def _serve(self, conn: Connection, now: float) -> None:
        """The socket of conn is ready: one step of the login, or carry frames."""
        try:
            session = conn.session
            if session is None:
                if not conn.link.handshake():
                    return
                session = self._admit(conn)
                if session is None:
                    return
            self._carry(conn, session, now)
        except LinkClosed as end:
            # A refusal is a security event and stays a warning. A peer that leaves or talks
            # garbage before the login is ordinary: debug only.
            if end.refusal:
                level = logging.WARNING
            else:
                level = logging.INFO if conn.session else logging.DEBUG
            self._close(conn, str(end), level=level)
        except FramingError as exc:
            self._close(conn, f"protocol violation: {exc}", CloseReason.PROTOCOL_ERROR)
        except TunError:
            raise
        except Exception:
            # A bug in the handling of one connection must not take the others down.
            say = log.log if conn.session else self._stranger
            say(
                logging.ERROR,
                "internal error with %s, closing this connection only",
                conn.address,
                exc_info=True,
            )
            self._close(conn, "internal error")

    def _admit(self, conn: Connection) -> Session | None:
        """The handshake is done: who is it, and may it have the session? None means refused."""
        try:
            name = peer_name(conn.sock)
        except TlsSetupError as exc:
            self._close(conn, str(exc), CloseReason.PROTOCOL_ERROR, logging.WARNING)
            return None
        old = self._active
        if old is not None and old.peer != name:
            why = f"{name!r} is refused, the session of {old.peer!r} is active (busy)"
            self._close(conn, why, CloseReason.BUSY, logging.WARNING)
            return None
        if old is not None:
            # The same client again, perhaps after a network cut that this side has not noticed.
            why = f"replaced by a new connection of {name!r} from {conn.address}"
            self._close(old, why, CloseReason.REPLACED)
        return self._start(conn, name)

    def _start(self, conn: Connection, name: str) -> Session:
        # What the kernel queued for the tunnel so far was meant for the previous client, or for
        # nobody. This client may be somebody else and must not receive it.
        self._discard_queued()
        if self._discarded:
            log.info("%d packets were thrown away while no client was connected", self._discarded)
            self._discarded = 0
        session = Session(name, self._outbound, self._inbound, time.monotonic())
        conn.session = session
        self._active = conn
        welcome = self._config.welcome
        conn.link.send(encode(FrameType.WELCOME, welcome.pack()))  # leaves with the next flush
        cipher = conn.sock.cipher()
        log.info(
            "session started: %r from %s, address %s, %s %s",
            name,
            conn.address,
            welcome.address.ip,
            conn.sock.version(),
            cipher[0] if cipher else "?",
        )
        return session

    def _carry(self, conn: Connection, session: Session, now: float) -> None:
        frames = receive_frames(conn.link, session.heartbeat, now, "the client")
        reason = frames_to_tun(frames, session, self._tun)
        if reason is None:
            conn.link.flush()
        else:
            self._close(conn, f"the client ended it: {reason.name}")

    def _read_tun(self, now: float) -> None:
        active = self._active
        if active is None:
            self._discard_queued()
        else:
            assert active.session is not None  # an active connection always has its session
            if tun_to_link(self._tun, active.session, active.link):
                active.session.heartbeat.frame_sent(now)

    def _send_keepalive(self, now: float) -> None:
        active = self._active
        if active is not None:
            assert active.session is not None  # an active connection always has its session
            keep_alive(active.link, active.session.heartbeat, now)
            active.link.flush()

    def _stranger(self, level: int, text: str, *args: object, exc_info: bool = False) -> None:
        """Log a line that a connection without a login can cause, within the limit of
        LOG_LIMIT lines per LOG_WINDOW (linebudget.py). With -v every line is written.

        Lines about a session never come here: each of them matters, so none is left out.
        """
        if not log.isEnabledFor(level):  # not written anyway: no place is used, nothing is counted
            return
        # -v sets the level to DEBUG (cli.py). Whoever asks for everything gets everything.
        now = time.monotonic()
        self._report_left_out(now)  # a window that is over is closed before the next line
        if log.isEnabledFor(logging.DEBUG) or self._budget.allow(now):
            log.log(level, text, *args, exc_info=exc_info)

    def _report_left_out(self, now: float) -> None:
        if count := self._budget.left_out(now):
            log.warning(
                "%d more log lines about connections without a login were left out within %g s "
                "(refused certificates, handshake errors, connections closed to make room). "
                "-v writes all of them",
                count,
                LOG_WINDOW,
            )

    def _discard_queued(self) -> None:
        self._discarded += discard_queued(self._tun)

    def _close(
        self,
        conn: Connection,
        why: str,
        reason: CloseReason | None = None,
        level: int = logging.INFO,
    ) -> None:
        """End a connection, tell the peer why if there is a reason, and log it."""
        if conn not in self._conns:  # closed already: closing twice is harmless
            return
        self._conns.remove(conn)
        self._selector.unregister(conn.link)
        conn.link.close(reason)
        session = conn.session
        if session is None:
            self._stranger(level, "connection from %s closed: %s", conn.address, why)
            return
        if conn is self._active:
            self._active = None
        log.log(
            level,
            "session of %r ended: %s. %s",
            session.peer,
            why,
            session.summary("to client", "from client", time.monotonic()),
        )

    def _shutdown(self) -> None:
        self._listener.close()  # no new connections, then tell every client
        for conn in list(self._conns):
            self._close(conn, "the server is shutting down", CloseReason.SHUTDOWN)
        # Nobody will ask later: what was left out in a window that is still open is counted now.
        self._report_left_out(float("inf"))
        self._selector.close()
        self._wake_r.close()
        self._wake_w.close()
        log.info("server stopped")


def serve(config: ServerConfig) -> int:
    """The server program. Returns the exit code.

    Raises TlsSetupError, TunError or OSError if it cannot start. The order matters: the TLS
    files are checked first, so that a wrong file stops the program before a device exists.
    """
    # Until the loop runs, both signals interrupt the start like Ctrl+C. TunDevice closes the
    # device when that happens, and nothing else is open yet.
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        server_context(config.ca, config.cert, config.key, config.crl)  # again per connection
        with TunDevice(config.tun, config.server_interface, config.welcome.mtu) as tun:
            server = Server(config, tun)
            stop_on_signal(server.stop)
            server.run()
    except KeyboardInterrupt:
        log.info("stopped during the start, nothing was left open")
    return 0
