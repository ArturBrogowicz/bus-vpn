"""Unit tests of busvpn.tun. They run without root against a stand-in for pytun's device.

The behaviour of the real kernel device (route, MTU, packets, cleanup after kill) is checked in
the namespace lab, not here.
"""

import errno
import ipaddress
import logging
import os
from collections.abc import Callable, Iterator
from typing import Any

import pytest
import pytun

from busvpn.tun import TunDevice, TunError

ADDRESS = ipaddress.IPv4Interface("10.10.10.2/24")
MTU = 1400
PACKET = b"\x45" + b"\x00" * 19  # looks like the start of an IPv4 packet


def os_error(code: int) -> pytun.Error:
    """The exception that pytun raises: an OSError subclass, not a BlockingIOError."""
    return pytun.Error(code, os.strerror(code))


class FakeDevice:
    """Records what tun.py does to a device and fails on demand.

    It holds a real descriptor (a pipe), so that tun.py can really make it non-blocking.
    """

    fail_on: str | None = None  # name of the attribute or method that fails
    fail_with: BaseException = os_error(errno.EINVAL)

    def __init__(self, name: str, flags: int) -> None:
        self.flags = flags
        self.name = name.replace("%d", "3")  # the kernel replaces %d by a free number
        self.incoming: list[bytes | OSError] = []  # what read() returns, front first
        self.write_error: OSError | None = None
        self.written: list[bytes] = []
        self.read_size = 0
        self.is_up = False
        self.at_up: tuple[Any, Any, Any] = (None, None, None)
        self.close_calls = 0
        self._fds = os.pipe()
        os.set_inheritable(self._fds[0], True)  # as pytun leaves its descriptor

    def __setattr__(self, key: str, value: Any) -> None:
        if key == self.fail_on:
            raise self.fail_with
        super().__setattr__(key, value)

    def up(self) -> None:
        if self.fail_on == "up":
            raise self.fail_with
        self.at_up = (self.addr, self.netmask, self.mtu)
        self.is_up = True

    def fileno(self) -> int:
        return self._fds[0]

    def read(self, size: int) -> bytes:
        self.read_size = size
        if not self.incoming:
            raise os_error(errno.EAGAIN)
        item = self.incoming.pop(0)
        if isinstance(item, OSError):
            raise item
        return item

    def write(self, packet: bytes) -> int:
        if self.write_error is not None:
            raise self.write_error
        self.written.append(packet)
        return len(packet)

    def close(self) -> None:
        self.close_calls += 1
        if self.close_calls == 1:
            for fd in self._fds:
                os.close(fd)


@pytest.fixture
def devices(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[FakeDevice]]:
    """Replaces pytun.TunTapDevice; the list holds every device that tun.py opened."""
    created: list[FakeDevice] = []

    def factory(name: str = "", flags: int = 0) -> FakeDevice:
        created.append(FakeDevice(name, flags))
        return created[-1]

    monkeypatch.setattr(pytun, "TunTapDevice", factory)
    yield created
    for dev in created:
        dev.close()


@pytest.fixture
def tun(devices: list[FakeDevice]) -> Iterator[TunDevice]:
    with TunDevice("tun0", ADDRESS, MTU) as device:
        yield device


@pytest.fixture
def fake(devices: list[FakeDevice], tun: TunDevice) -> FakeDevice:
    return devices[0]


# --- opening and configuring ---


def test_opens_a_tun_device_without_packet_information(
    devices: list[FakeDevice], tun: TunDevice
) -> None:
    # Without IFF_NO_PI every packet read would start with four extra bytes.
    assert devices[0].flags == pytun.IFF_TUN | pytun.IFF_NO_PI


def test_sets_address_netmask_and_mtu_before_bringing_the_device_up(fake: FakeDevice) -> None:
    # The kernel adds the on-link route when the device comes up, with the mask it has then.
    assert fake.at_up == ("10.10.10.2", "255.255.255.0", 1400)
    assert fake.is_up


def test_descriptor_is_non_blocking_and_not_inherited(fake: FakeDevice, tun: TunDevice) -> None:
    assert tun.fileno() == fake.fileno()
    assert os.get_blocking(fake.fileno()) is False
    assert os.get_inheritable(fake.fileno()) is False


def test_name_is_the_name_the_kernel_chose(devices: list[FakeDevice]) -> None:
    with TunDevice("tun%d", ADDRESS, MTU) as device:
        assert device.name == "tun3"


@pytest.mark.parametrize("step", ["addr", "netmask", "mtu", "up"])
def test_failure_half_way_through_setup_leaves_no_open_device(
    monkeypatch: pytest.MonkeyPatch, devices: list[FakeDevice], step: str
) -> None:
    monkeypatch.setattr(FakeDevice, "fail_on", step)
    with pytest.raises(
        TunError, match=r"tun0.*10\.10\.10\.2/24.*MTU 1400.*Invalid argument"
    ) as info:
        TunDevice("tun0", ADDRESS, MTU)
    assert isinstance(info.value.__cause__, pytun.Error)
    assert devices[0].close_calls == 1


def test_a_signal_during_setup_closes_the_device_and_is_not_swallowed(
    monkeypatch: pytest.MonkeyPatch, devices: list[FakeDevice]
) -> None:
    # A signal handler that raises KeyboardInterrupt or SystemExit is no OSError.
    monkeypatch.setattr(FakeDevice, "fail_on", "mtu")
    monkeypatch.setattr(FakeDevice, "fail_with", KeyboardInterrupt())
    with pytest.raises(KeyboardInterrupt):
        TunDevice("tun0", ADDRESS, MTU)
    assert devices[0].close_calls == 1


@pytest.mark.parametrize(
    ("code", "hint"),
    [
        (errno.EPERM, "CAP_NET_ADMIN"),
        (errno.EACCES, "CAP_NET_ADMIN"),
        (errno.ENOENT, "modprobe tun"),
        (errno.ENODEV, "modprobe tun"),
        (errno.EBUSY, "already in use"),
        (errno.EMFILE, "Too many open files"),  # no special advice: the system's text is used
    ],
)
def test_open_failure_names_the_device_and_what_to_do(
    monkeypatch: pytest.MonkeyPatch, code: int, hint: str
) -> None:
    def refuse(name: str = "", flags: int = 0) -> None:
        raise os_error(code)

    monkeypatch.setattr(pytun, "TunTapDevice", refuse)
    with pytest.raises(TunError, match=r"'tun0'") as info:
        TunDevice("tun0", ADDRESS, MTU)
    assert hint in str(info.value)
    assert isinstance(info.value.__cause__, pytun.Error)


@pytest.mark.skipif(os.geteuid() == 0, reason="as root the device would really be created")
def test_real_library_refuses_a_normal_user_with_an_understandable_message() -> None:
    with pytest.raises(TunError, match=r"'busvpn-unit'.*CAP_NET_ADMIN"):
        TunDevice("busvpn-unit", ADDRESS, MTU)


# --- read ---


def test_read_returns_one_whole_packet_per_call(fake: FakeDevice, tun: TunDevice) -> None:
    fake.incoming = [PACKET, PACKET + b"\x01"]
    assert tun.read() == PACKET
    assert tun.read() == PACKET + b"\x01"
    # A smaller buffer would silently cut the packet.
    assert fake.read_size >= 65535


def test_read_returns_none_when_nothing_waits(tun: TunDevice) -> None:
    assert tun.read() is None


def test_read_failure_other_than_an_empty_queue_is_a_tun_error(
    fake: FakeDevice, tun: TunDevice
) -> None:
    fake.incoming = [os_error(errno.EIO)]
    with pytest.raises(TunError, match=r"read from TUN device tun0.*Input/output error"):
        tun.read()


# --- write ---


def test_write_hands_the_packet_to_the_device(fake: FakeDevice, tun: TunDevice) -> None:
    assert tun.write(PACKET) is True
    assert fake.written == [PACKET]


@pytest.mark.parametrize("code", [errno.EINVAL, errno.EAGAIN])
def test_write_returns_false_when_the_kernel_refuses_this_packet(
    fake: FakeDevice, tun: TunDevice, code: int
) -> None:
    fake.write_error = os_error(code)
    assert tun.write(b"") is False


@pytest.mark.parametrize("code", [errno.EIO, errno.EBADFD])
def test_write_failure_of_the_device_itself_is_a_tun_error(
    fake: FakeDevice, tun: TunDevice, code: int
) -> None:
    # Returning False here would drop every packet from now on without anyone noticing.
    fake.write_error = os_error(code)
    with pytest.raises(TunError, match=r"write to TUN device tun0") as info:
        tun.write(PACKET)
    assert isinstance(info.value.__cause__, pytun.Error)


def test_refused_packet_is_logged_with_reason_but_without_contents(
    fake: FakeDevice, tun: TunDevice, caplog: pytest.LogCaptureFixture
) -> None:
    fake.write_error = os_error(errno.EINVAL)
    with caplog.at_level(logging.DEBUG, logger="busvpn.tun"):
        tun.write(b"SECRET-PAYLOAD")
    assert "tun0 refused a packet of 14 bytes" in caplog.text
    assert "Invalid argument" in caplog.text
    assert "SECRET-PAYLOAD" not in caplog.text


# --- closing ---


def test_close_is_safe_to_call_twice(fake: FakeDevice, tun: TunDevice) -> None:
    tun.close()
    tun.close()
    assert fake.close_calls == 1


def test_leaving_the_with_block_closes_the_device_also_after_an_exception(
    devices: list[FakeDevice],
) -> None:
    with pytest.raises(RuntimeError), TunDevice("tun0", ADDRESS, MTU):
        raise RuntimeError("the session failed")
    assert devices[0].close_calls == 1


@pytest.mark.parametrize(
    "use",
    [
        lambda device: device.fileno(),
        lambda device: device.read(),
        lambda device: device.write(PACKET),
    ],
    ids=["fileno", "read", "write"],
)
def test_use_after_close_is_a_tun_error(tun: TunDevice, use: Callable[[TunDevice], object]) -> None:
    tun.close()
    with pytest.raises(TunError, match=r"TUN device tun0 is closed"):
        use(tun)
