"""The TUN device: the only place where the VPN meets the kernel's IP stack.

Packets read here are the plaintext IP packets of local applications. Encryption happens later,
inside the TLS socket. This module knows nothing about frames, TLS or sessions.

The kernel removes the interface and the routes of its subnet when the file descriptor is
closed, also when the process is killed. Routes towards other networks are not covered by this.
"""

import errno
import ipaddress
import logging
import os
from pathlib import Path
from types import TracebackType
from typing import Self

import pytun

log = logging.getLogger(__name__)

# One read() returns one packet and silently cuts it if the buffer is too small. 65535 is the
# largest IP packet, so no MTU setting can make us cut one.
_READ_SIZE = 65535

# The kernel's switch for IPv6 on one device. It belongs to that device and goes away with it.
_IPV6_CONF = Path("/proc/sys/net/ipv6/conf")

# Errors of write() that concern this one packet only, so the caller can drop it and go on:
# EINVAL: the kernel does not accept it as an IP packet (empty, or not version 4 or 6).
# EAGAIN: the kernel's queue is full.
# Everything else (EIO when the interface was set down, EBADFD when the device is gone) means
# that the device itself is broken. That must end the session visibly, not drop every packet.
_PACKET_REFUSED = (errno.EINVAL, errno.EAGAIN)


class TunError(Exception):
    """The TUN device cannot be opened, configured or used. The message says what to do."""


class TunDevice:
    """A TUN device with an address, usable as a context manager."""

    def __init__(self, name: str, address: ipaddress.IPv4Interface, mtu: int) -> None:
        dev = _open(name)
        try:
            _configure(dev, address, mtu)
        except BaseException:
            # Not only errors: a signal handler may raise during setup. In every case the
            # half-configured device must not stay open, because the kernel would keep the
            # interface and its name for as long as the descriptor lives.
            dev.close()
            raise
        self._dev: pytun.TunTapDevice | None = dev
        self.name: str = dev.name
        log.info("opened TUN device %s with %s, MTU %d", self.name, address, mtu)

    def fileno(self) -> int:
        return int(self._device().fileno())

    def read(self) -> bytes | None:
        """Return one whole packet, or None if nothing is waiting."""
        dev = self._device()
        try:
            packet: bytes = dev.read(_READ_SIZE)
        except OSError as exc:
            # pytun raises its own error here, which is an OSError but not a BlockingIOError.
            if exc.errno == errno.EAGAIN:
                return None
            raise TunError(f"cannot read from TUN device {self.name}: {exc}") from exc
        return packet

    def write(self, packet: bytes) -> bool:
        """Hand one packet to the kernel. False means this packet was refused; see above."""
        dev = self._device()
        try:
            dev.write(packet)
        except OSError as exc:
            if exc.errno in _PACKET_REFUSED:
                # Debug level: a peer that sends garbage must not be able to flood the log.
                log.debug("%s refused a packet of %d bytes: %s", self.name, len(packet), exc)
                return False
            raise TunError(f"cannot write to TUN device {self.name}: {exc}") from exc
        return True

    def close(self) -> None:
        """Remove the interface. Safe to call twice."""
        dev, self._dev = self._dev, None
        if dev is None:
            return
        dev.close()
        log.info("closed TUN device %s", self.name)

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    def _device(self) -> pytun.TunTapDevice:
        if self._dev is None:
            raise TunError(f"TUN device {self.name} is closed")
        return self._dev


def _open(name: str) -> pytun.TunTapDevice:
    # IFF_NO_PI: without it every packet starts with four extra bytes of packet information.
    try:
        return pytun.TunTapDevice(name=name, flags=pytun.IFF_TUN | pytun.IFF_NO_PI)
    except OSError as exc:
        raise TunError(f"cannot create TUN device {name!r}: {_open_hint(exc)}") from exc


def _open_hint(exc: OSError) -> str:
    if exc.errno in (errno.EPERM, errno.EACCES):
        return "permission denied. Run as root or give the process CAP_NET_ADMIN"
    if exc.errno in (errno.ENOENT, errno.ENODEV):
        return "/dev/net/tun is not available. Load the kernel module with 'modprobe tun'"
    if exc.errno == errno.EBUSY:
        return "the name is already in use. Stop the other VPN process or choose another name"
    return str(exc)


def _disable_ipv6(name: str) -> None:
    """Switch IPv6 off on this device (D34), so that the kernel sends no IPv6 packets of its own
    into it. They would be dropped anyway (D29), but as a warning at every start. It must happen
    before up(), because the kernel talks from then on. Never an error: the packet rules drop
    IPv6 in any case. Only this device is touched, never `all` or `default`.
    """
    switch = _IPV6_CONF / name / "disable_ipv6"
    try:
        switch.write_text("1")
    except FileNotFoundError:
        log.debug("%s does not exist: this kernel has no IPv6, nothing to switch off", switch)
    except OSError as exc:
        log.warning(
            "cannot switch IPv6 off on %s: %s. The kernel may send IPv6 packets of its own into "
            "the tunnel. They are dropped and counted as 'not IPv4', nothing gets through",
            name,
            exc.strerror or exc,
        )


def _configure(dev: pytun.TunTapDevice, address: ipaddress.IPv4Interface, mtu: int) -> None:
    _disable_ipv6(dev.name)
    try:
        dev.addr = str(address.ip)
        # The netmask must be set before up(). The kernel adds the on-link route of the subnet
        # when the interface comes up, from the mask it has at that moment, and a TUN device
        # starts with a mask of /32, which gives no route at all.
        dev.netmask = str(address.netmask)
        dev.mtu = mtu
        dev.up()
        # Non-blocking, so that one event loop can serve the TUN device and the socket.
        os.set_blocking(dev.fileno(), False)
        # The descriptor must not leak into a helper process: the device would then outlive us.
        os.set_inheritable(dev.fileno(), False)
    except OSError as exc:
        raise TunError(
            f"cannot configure TUN device {dev.name} with {address}, MTU {mtu}: {exc}"
        ) from exc
