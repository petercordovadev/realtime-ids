from __future__ import annotations

import json
import signal
import threading
import time
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from scapy.all import IP, TCP, UDP, IPv6

from realtime_ids import cli
from realtime_ids.capture import PacketCapture
from realtime_ids.ids import IntrusionDetectionSystem
from realtime_ids.models import IDSConfig, TelegramConfig


def _parse_alert_lines(log_file: Path) -> list[dict[str, Any]]:
    parsed: list[dict[str, Any]] = []
    for line in log_file.read_text(encoding="utf-8").splitlines():
        if " - WARNING - " in line:
            parsed.append(json.loads(line.split(" - WARNING - ", 1)[1]))
        elif " - CRITICAL - " in line:
            parsed.append(json.loads(line.split(" - CRITICAL - ", 1)[1]))
    return parsed


def test_mock_simulation_detects_signatures_and_anomalies(tmp_path: Path) -> None:
    log_file = tmp_path / "sim_alerts.log"
    ids = IntrusionDetectionSystem(config=IDSConfig(log_file=str(log_file)))

    summary = ids.run_mock_simulation(verbose=False)

    assert summary["packets_processed"] == 40
    assert summary["signature_threats"] > 0
    assert summary["anomaly_threats"] > 0
    assert summary["threats_detected"] == summary["signature_threats"] + summary["anomaly_threats"]

    lines = log_file.read_text(encoding="utf-8").splitlines()
    # Sin duplicados WARNING + CRITICAL: exactamente una línea por alerta
    assert len(lines) == summary["threats_detected"]

    parsed = _parse_alert_lines(log_file)
    assert len(parsed) == summary["threats_detected"]

    rules_found = {
        entry["details"].get("rule")
        for entry in parsed
        if entry["threat_type"] == "signature"
    }
    assert "syn_flood" in rules_found
    assert "port_scan" in rules_found
    assert any(entry["threat_type"] == "anomaly" for entry in parsed)

    # El SYN flood distribuido del mock debe atribuirse a múltiples fuentes, no solo a la última IP
    syn_entries = [e for e in parsed if e["details"].get("rule") == "syn_flood"]
    assert syn_entries
    assert all(str(e["source_ip"]).startswith("distributed (") for e in syn_entries)
    assert all(e["source_port"] is None for e in syn_entries)
    assert syn_entries[0]["details"]["source_count"] >= 20
    assert len(syn_entries[0]["details"]["sample_sources"]) > 1

    # Los paquetes de tráfico normal (192.168.1.1 y 192.168.1.3) no deben generar falsos positivos
    flagged_sources = {entry["source_ip"] for entry in parsed}
    assert "192.168.1.1" not in flagged_sources
    assert "192.168.1.3" not in flagged_sources


def test_distributed_vs_single_source_syn_flood_attribution(tmp_path: Path) -> None:
    log_file = tmp_path / "syn_attr.log"
    ids = IntrusionDetectionSystem(
        config=IDSConfig(
            log_file=str(log_file),
            syn_flood_window_count=5,
        ),
        train_baseline=False,
    )

    # Escenario 1: SYN flood desde una única IP
    for idx in range(5):
        pkt = IP(src="10.9.9.1", dst="192.168.1.10") / TCP(sport=5000 + idx, dport=80, flags="S")
        pkt.time = 1000.0 + (idx * 0.01)
        ids.process_packet(pkt)

    # Escenario 2: SYN flood distribuido desde 5 IPs distintas hacia otro destino
    for idx in range(5):
        pkt = IP(src=f"10.8.0.{idx + 1}", dst="192.168.1.20") / TCP(
            sport=6000 + idx,
            dport=443,
            flags="S",
        )
        pkt.time = 1001.0 + (idx * 0.01)
        ids.process_packet(pkt)

    ids.stop()
    parsed = _parse_alert_lines(log_file)
    single_alerts = [e for e in parsed if e["destination_ip"] == "192.168.1.10"]
    dist_alerts = [e for e in parsed if e["destination_ip"] == "192.168.1.20"]

    assert len(single_alerts) == 1
    assert single_alerts[0]["source_ip"] == "10.9.9.1"
    assert single_alerts[0]["source_port"] == 5004

    assert len(dist_alerts) == 1
    assert dist_alerts[0]["source_ip"] == "distributed (5 sources)"
    assert dist_alerts[0]["source_port"] is None
    assert dist_alerts[0]["details"]["source_count"] == 5
    assert dist_alerts[0]["details"]["sample_sources"] == [
        "10.8.0.1",
        "10.8.0.2",
        "10.8.0.3",
        "10.8.0.4",
        "10.8.0.5",
    ]


def test_ids_processes_ipv6_threats(tmp_path: Path) -> None:
    log_file = tmp_path / "ipv6_alerts.log"
    ids = IntrusionDetectionSystem(
        config=IDSConfig(log_file=str(log_file), port_scan_unique_ports=4),
        train_baseline=False,
    )

    for idx, dport in enumerate([22, 80, 443, 8080]):
        pkt = IPv6(src="2001:db8::beef", dst="2001:db8::cafe") / TCP(
            sport=43210,
            dport=dport,
            flags="S",
        )
        pkt.time = 2000.0 + (idx * 0.05)
        ids.process_packet(pkt)

    ids.stop()
    parsed = _parse_alert_lines(log_file)
    assert len(parsed) == 1
    assert parsed[0]["source_ip"] == "2001:db8::beef"
    assert parsed[0]["destination_ip"] == "2001:db8::cafe"
    assert parsed[0]["details"]["rule"] == "port_scan"


def test_ids_reusable_after_stop_and_mock_simulation(tmp_path: Path) -> None:
    log_file = tmp_path / "reuse_alerts.log"
    ids = IntrusionDetectionSystem(config=IDSConfig(log_file=str(log_file)))

    summary1 = ids.run_mock_simulation(verbose=False)
    count_after_first = len(_parse_alert_lines(log_file))
    assert count_after_first == summary1["threats_detected"]

    # Reutilización directa tras run_mock_simulation() (que llamó a close())
    summary2 = ids.run_mock_simulation(verbose=False)
    count_after_second = len(_parse_alert_lines(log_file))
    assert count_after_second == count_after_first + summary2["threats_detected"]

    # Reutilización tras stop() explícito
    ids.stop()
    for idx, dport in enumerate([21, 22, 23, 25, 53, 80, 110, 143, 443, 3306]):
        pkt = IP(src="10.10.10.10", dst="192.168.1.2") / TCP(sport=3333, dport=dport, flags="S")
        pkt.time = 9_999_999.0 + (idx * 0.01)
        ids.process_packet(pkt)
    ids.stop()

    count_after_third = len(_parse_alert_lines(log_file))
    assert count_after_third > count_after_second


def test_ids_queue_processing_and_privilege_drop_order(tmp_path: Path) -> None:
    log_file = tmp_path / "queue_alerts.log"
    ids = IntrusionDetectionSystem(
        config=IDSConfig(log_file=str(log_file), drop_user="nobody"),
    )

    pkt1 = IP(src="192.168.1.1", dst="192.168.1.2") / TCP(sport=1111, dport=80, flags="A")
    pkt1.time = 500.0
    pkt2 = IP(src="192.168.1.1", dst="192.168.1.2") / TCP(sport=1111, dport=80, flags="A")
    pkt2.time = 501.0

    ids.packet_capture.packet_queue.put(pkt1)
    ids.packet_capture.packet_queue.put(pkt2)

    events: list[str] = []

    with (
        patch.object(
            ids.packet_capture,
            "start_capture",
            side_effect=lambda iface: events.append(f"start:{iface}"),
        ) as mock_start,
        patch(
            "realtime_ids.ids.drop_privileges",
            side_effect=lambda user, logger=None: events.append(f"drop:{user}") or True,
        ) as mock_drop,
        patch.object(ids.packet_capture, "stop") as mock_stop,
    ):
        processed = ids.start(max_packets=2)

    assert processed == 2
    mock_start.assert_called_once_with("eth0")
    mock_drop.assert_called_once()
    mock_stop.assert_called_once()
    assert events == ["start:eth0", "drop:nobody"]


def test_ids_handles_sigterm_cleanly_and_restores_handler(tmp_path: Path) -> None:
    log_file = tmp_path / "sigterm_alerts.log"
    ids = IntrusionDetectionSystem(config=IDSConfig(log_file=str(log_file)))
    original_handler = signal.getsignal(signal.SIGTERM)

    def send_sigterm() -> None:
        time.sleep(0.05)
        signal.raise_signal(signal.SIGTERM)

    trigger = threading.Thread(target=send_sigterm, daemon=True)
    with (
        patch.object(ids.packet_capture, "start_capture"),
        patch("realtime_ids.ids.drop_privileges", return_value=False),
        patch.object(ids.packet_capture, "stop") as mock_stop,
    ):
        trigger.start()
        processed = ids.start()
        trigger.join(timeout=2.0)

    assert processed == 0
    mock_stop.assert_called_once()
    assert signal.getsignal(signal.SIGTERM) == original_handler


def test_packet_capture_queue_callback_and_drop_counter() -> None:
    capture = PacketCapture(max_queue_size=1)
    tcp_pkt1 = IP(src="1.1.1.1", dst="2.2.2.2") / TCP(sport=10, dport=20)
    tcp_pkt2 = IP(src="1.1.1.1", dst="2.2.2.2") / TCP(sport=11, dport=20)
    udp_pkt = IP(src="1.1.1.1", dst="2.2.2.2") / UDP(sport=10, dport=53)

    capture.packet_callback(udp_pkt)
    assert capture.packet_queue.qsize() == 0

    capture.packet_callback(tcp_pkt1)
    capture.packet_callback(tcp_pkt2)
    assert capture.packet_queue.qsize() == 1
    assert capture.dropped_packets == 1


def test_cli_mock_and_list_interfaces(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with patch("realtime_ids.cli.list_interfaces", return_value=["lo", "eth0"]):
        assert cli.main(["--list-interfaces"]) == 0
    out = capsys.readouterr().out
    assert "eth0" in out

    log_file = tmp_path / "cli_mock.log"
    assert cli.main(["mock", "--quiet", "--log-file", str(log_file)]) == 0
    assert log_file.exists()


def test_cli_telegram_missing_credentials_returns_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
    monkeypatch.delenv("TELEGRAM_CHAT_ID", raising=False)

    exit_code = cli.main(
        [
            "mock",
            "--quiet",
            "--log-file",
            str(tmp_path / "tg.log"),
            "--telegram",
            "--env-file",
            str(tmp_path / "nonexistent.env"),
        ]
    )
    assert exit_code == 1
    assert "TELEGRAM_BOT_TOKEN" in capsys.readouterr().err


def test_models_and_cli_reject_invalid_non_positive_thresholds(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(ValueError, match="window_seconds"):
        IDSConfig(window_seconds=0.0)
    with pytest.raises(ValueError, match="syn_flood_rate"):
        IDSConfig(syn_flood_rate=-5.0)
    with pytest.raises(ValueError, match="syn_flood_window_count"):
        IDSConfig(syn_flood_window_count=0)
    with pytest.raises(ValueError, match="port_scan_rate"):
        IDSConfig(port_scan_rate=0.0)
    with pytest.raises(ValueError, match="port_scan_unique_ports"):
        IDSConfig(port_scan_unique_ports=-1)
    with pytest.raises(ValueError, match="timeout_seconds"):
        TelegramConfig(timeout_seconds=0.0)
    with pytest.raises(ValueError, match="cooldown_seconds"):
        TelegramConfig(cooldown_seconds=-1.0)

    invalid_cli_cases = [
        ["live", "--window-seconds", "0"],
        ["live", "--syn-threshold", "-1"],
        ["live", "--syn-window-count", "0"],
        ["live", "--port-scan-rate", "0"],
        ["live", "--port-scan-ports", "0"],
        ["mock", "--telegram-cooldown", "-5"],
        ["mock", "--telegram-min-confidence", "1.5"],
    ]
    for argv in invalid_cli_cases:
        code = cli.main(argv)
        err = capsys.readouterr().err
        assert code == 1, f"Se esperaba código 1 para {argv}"
        assert "Error:" in err
