from __future__ import annotations

import logging
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from scapy.all import IP, TCP, UDP, IPv6

from realtime_ids.capture import PacketCapture, drop_privileges


def test_packet_capture_accepts_ipv4_and_ipv6_tcp_and_drops_non_tcp() -> None:
    capture = PacketCapture(max_queue_size=4)
    ipv4_tcp = IP(src="1.1.1.1", dst="2.2.2.2") / TCP(sport=10, dport=20)
    ipv6_tcp = IPv6(src="2001:db8::1", dst="2001:db8::2") / TCP(sport=11, dport=443)
    ipv4_udp = IP(src="1.1.1.1", dst="2.2.2.2") / UDP(sport=10, dport=53)
    ipv6_udp = IPv6(src="2001:db8::1", dst="2001:db8::2") / UDP(sport=10, dport=53)

    capture.packet_callback(ipv4_udp)
    capture.packet_callback(ipv6_udp)
    assert capture.packet_queue.qsize() == 0

    capture.packet_callback(ipv4_tcp)
    capture.packet_callback(ipv6_tcp)
    assert capture.packet_queue.qsize() == 2


def test_packet_capture_double_start_stops_prior_sniffer() -> None:
    first_sniffer = MagicMock()
    first_sniffer.running = True
    second_sniffer = MagicMock()
    second_sniffer.running = True

    capture = PacketCapture()
    with (
        patch("realtime_ids.capture.list_interfaces", return_value=["eth0"]),
        patch(
            "realtime_ids.capture.AsyncSniffer",
            side_effect=[first_sniffer, second_sniffer],
        ),
    ):
        capture.start_capture("eth0")
        capture.start_capture("eth0")
        first_sniffer.start.assert_called_once()
        first_sniffer.stop.assert_called_once()
        second_sniffer.start.assert_called_once()

        capture.stop()
        second_sniffer.stop.assert_called_once()


def test_packet_capture_rejects_non_positive_queue_size() -> None:
    with pytest.raises(ValueError, match="max_queue_size"):
        PacketCapture(max_queue_size=0)


def test_drop_privileges_noop_when_not_root() -> None:
    with (
        patch("realtime_ids.capture.os.geteuid", return_value=1000),
        patch("realtime_ids.capture.os.setgroups") as mock_groups,
        patch("realtime_ids.capture.os.setgid") as mock_gid,
        patch("realtime_ids.capture.os.setuid") as mock_uid,
    ):
        assert drop_privileges("nobody") is False
        mock_groups.assert_not_called()
        mock_gid.assert_not_called()
        mock_uid.assert_not_called()


def test_drop_privileges_with_explicit_username() -> None:
    call_order: list[tuple[str, object]] = []
    fake_pw = SimpleNamespace(pw_uid=65534, pw_gid=65534)

    with (
        patch("realtime_ids.capture.os.geteuid", return_value=0),
        patch("realtime_ids.capture.pwd.getpwnam", return_value=fake_pw),
        patch(
            "realtime_ids.capture.os.setgroups",
            side_effect=lambda g: call_order.append(("setgroups", g)),
        ),
        patch(
            "realtime_ids.capture.os.setgid",
            side_effect=lambda g: call_order.append(("setgid", g)),
        ),
        patch(
            "realtime_ids.capture.os.setuid",
            side_effect=lambda u: call_order.append(("setuid", u)),
        ),
    ):
        assert drop_privileges("nobody") is True

    assert call_order == [
        ("setgroups", []),
        ("setgid", 65534),
        ("setuid", 65534),
    ]


def test_drop_privileges_with_sudo_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SUDO_UID", "1001")
    monkeypatch.setenv("SUDO_GID", "1002")
    call_order: list[tuple[str, object]] = []

    with (
        patch("realtime_ids.capture.os.geteuid", return_value=0),
        patch(
            "realtime_ids.capture.os.setgroups",
            side_effect=lambda g: call_order.append(("setgroups", g)),
        ),
        patch(
            "realtime_ids.capture.os.setgid",
            side_effect=lambda g: call_order.append(("setgid", g)),
        ),
        patch(
            "realtime_ids.capture.os.setuid",
            side_effect=lambda u: call_order.append(("setuid", u)),
        ),
    ):
        assert drop_privileges(None) is True

    assert call_order == [
        ("setgroups", []),
        ("setgid", 1002),
        ("setuid", 1001),
    ]


def test_drop_privileges_warns_when_root_without_target(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.delenv("SUDO_UID", raising=False)
    monkeypatch.delenv("SUDO_GID", raising=False)
    test_logger = logging.getLogger("test_drop_privileges_warn")

    with (
        caplog.at_level(logging.WARNING, logger="test_drop_privileges_warn"),
        patch("realtime_ids.capture.os.geteuid", return_value=0),
        patch("realtime_ids.capture.os.setuid") as mock_uid,
    ):
        assert drop_privileges(None, logger=test_logger) is False
        mock_uid.assert_not_called()

    assert any("root" in record.message for record in caplog.records)


def test_drop_privileges_rejects_unknown_or_root_username() -> None:
    with (
        patch("realtime_ids.capture.os.geteuid", return_value=0),
        patch("realtime_ids.capture.pwd.getpwnam", side_effect=KeyError("missing")),
        pytest.raises(ValueError, match="no encontrado"),
    ):
        drop_privileges("ghost_user")

    root_pw = SimpleNamespace(pw_uid=0, pw_gid=0)
    with (
        patch("realtime_ids.capture.os.geteuid", return_value=0),
        patch("realtime_ids.capture.pwd.getpwnam", return_value=root_pw),
        pytest.raises(ValueError, match="root"),
    ):
        drop_privileges("root")
