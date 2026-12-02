from __future__ import annotations

import email.message
import json
import threading
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch
from urllib import error as urllib_error

import pytest

from realtime_ids.alerts import AlertSystem, TelegramNotifier
from realtime_ids.models import AlertRecord, PacketInfo, TelegramConfig, Threat


def _sample_packet_info() -> PacketInfo:
    return PacketInfo(
        source_ip="10.0.0.5",
        destination_ip="192.168.1.2",
        source_port=54321,
        destination_port=80,
    )


def _sample_alert(
    source_ip: str = "10.0.0.5",
    destination_ip: str = "192.168.1.2",
    rule: str = "port_scan",
    confidence: float = 1.0,
) -> AlertRecord:
    return AlertRecord(
        timestamp="2026-01-01T00:00:00+00:00",
        threat_type="signature",
        source_ip=source_ip,
        destination_ip=destination_ip,
        source_port=54321,
        destination_port=80,
        confidence=confidence,
        details=Threat(type="signature", rule=rule, confidence=confidence),
    )


def _ok_response() -> MagicMock:
    mock_response = MagicMock()
    mock_response.status = 200
    mock_response.__enter__.return_value = mock_response
    mock_response.__exit__.return_value = None
    return mock_response


def test_alert_system_writes_single_log_entry_with_appropriate_level(tmp_path: Path) -> None:
    log_file = tmp_path / "alerts.log"
    with AlertSystem(log_file=log_file) as alerts:
        medium_threat = Threat(type="anomaly", score=-0.65, confidence=0.65)
        high_threat = Threat(type="signature", rule="syn_flood", confidence=1.0)

        alerts.generate_alert(medium_threat, _sample_packet_info())
        alerts.generate_alert(high_threat, _sample_packet_info())

        assert any(isinstance(h, RotatingFileHandler) for h in alerts.logger.handlers)
        assert alerts.alert_count == 2

    lines = log_file.read_text(encoding="utf-8").splitlines()
    # Exactamente 1 WARNING para amenaza media y 1 CRITICAL para amenaza de alta confianza
    assert len(lines) == 2
    assert " - WARNING - " in lines[0]
    assert " - CRITICAL - " in lines[1]

    first_json = json.loads(lines[0].split(" - WARNING - ", 1)[1])
    assert first_json["source_ip"] == "10.0.0.5"
    assert first_json["destination_port"] == 80
    assert first_json["threat_type"] == "anomaly"

    second_json = json.loads(lines[1].split(" - CRITICAL - ", 1)[1])
    assert second_json["threat_type"] == "signature"
    assert second_json["details"]["rule"] == "syn_flood"


def test_alert_system_no_duplicate_handlers_across_instances(tmp_path: Path) -> None:
    log_a = tmp_path / "a.log"
    log_b = tmp_path / "b.log"
    with AlertSystem(log_file=log_a) as alerts_a, AlertSystem(log_file=log_b) as alerts_b:
        threat = Threat(type="anomaly", score=-0.6, confidence=0.6)
        alerts_a.generate_alert(threat, _sample_packet_info())
        alerts_b.generate_alert(threat, _sample_packet_info())

    assert len(log_a.read_text(encoding="utf-8").splitlines()) == 1
    assert len(log_b.read_text(encoding="utf-8").splitlines()) == 1


def test_telegram_notifier_sends_payload_and_respects_cooldown(tmp_path: Path) -> None:
    now = [100.0]
    notifier = TelegramNotifier(
        bot_token="secret-bot-token",
        chat_id="99887766",
        min_confidence=0.8,
        cooldown_seconds=30.0,
        clock=lambda: now[0],
    )

    captured_requests: list[Any] = []

    def fake_urlopen(req: Any, timeout: float = 5.0) -> Any:
        captured_requests.append((req, timeout))
        return _ok_response()

    log_file = tmp_path / "tg_alerts.log"
    with (
        patch("realtime_ids.alerts.urllib_request.urlopen", side_effect=fake_urlopen),
        AlertSystem(log_file=log_file, notifiers=[notifier]) as alerts,
    ):
        threat = Threat(
            type="signature",
            rule="syn_flood",
            confidence=1.0,
            description="Posible ataque SYN flood detectado",
        )
        # Primer envío: debe encolarse y enviarse
        alerts.generate_alert(threat, _sample_packet_info())
        assert notifier.flush(timeout=2.0)
        assert len(captured_requests) == 1

        # Segundo envío dentro del cooldown hacia mismo destino (incluso desde otra IP): suprimido
        now[0] += 10.0
        other_src = PacketInfo(
            source_ip="10.0.0.99",
            destination_ip="192.168.1.2",
            source_port=11111,
            destination_port=80,
        )
        alerts.generate_alert(threat, other_src)
        assert notifier.flush(timeout=2.0)
        assert len(captured_requests) == 1

        # Después del cooldown: debe enviarse nuevamente
        now[0] += 25.0
        alerts.generate_alert(threat, _sample_packet_info())
        assert notifier.flush(timeout=2.0)
        assert len(captured_requests) == 2

    req, timeout = captured_requests[0]
    assert req.full_url == "https://api.telegram.org/botsecret-bot-token/sendMessage"
    assert timeout == 5.0
    body = json.loads(req.data.decode("utf-8"))
    assert body["chat_id"] == "99887766"
    assert "syn_flood" in body["text"]
    assert "10.0.0.5:54321" in body["text"]
    assert "192.168.1.2:80" in body["text"]


def test_telegram_notifier_is_non_blocking_with_slow_network() -> None:
    started = threading.Event()
    release = threading.Event()

    def slow_urlopen(req: Any, timeout: float = 5.0) -> Any:
        started.set()
        release.wait(timeout=3.0)
        return _ok_response()

    notifier = TelegramNotifier(
        bot_token="tok-nonblock",
        chat_id="123",
        min_confidence=0.5,
        cooldown_seconds=0.0,
    )
    try:
        with patch("realtime_ids.alerts.urllib_request.urlopen", side_effect=slow_urlopen):
            t0 = time.monotonic()
            enqueued = notifier.send(_sample_alert())
            elapsed = time.monotonic() - t0

            assert enqueued is True
            assert elapsed < 0.2
            assert started.wait(timeout=1.0)
            release.set()
            assert notifier.flush(timeout=2.0)
            assert notifier.sent_count == 1
    finally:
        release.set()
        notifier.close(timeout=2.0)


def test_telegram_notifier_bounded_queue_drops_when_full() -> None:
    started = threading.Event()
    release = threading.Event()

    def slow_urlopen(req: Any, timeout: float = 5.0) -> Any:
        started.set()
        release.wait(timeout=3.0)
        return _ok_response()

    notifier = TelegramNotifier(
        bot_token="tok-bounded",
        chat_id="123",
        min_confidence=0.5,
        cooldown_seconds=0.0,
        max_queue_size=1,
    )
    try:
        with patch("realtime_ids.alerts.urllib_request.urlopen", side_effect=slow_urlopen):
            # 1er elemento tomado por el worker (bloqueado en slow_urlopen)
            assert notifier.enqueue(_sample_alert(source_ip="10.0.0.1")) is True
            assert started.wait(timeout=1.0)
            # 2do elemento ocupa el único hueco de la cola (maxsize=1)
            assert notifier.enqueue(_sample_alert(source_ip="10.0.0.2")) is True
            # 3er elemento debe descartarse sin bloquear
            assert notifier.enqueue(_sample_alert(source_ip="10.0.0.3")) is False
            assert notifier.dropped_count == 1
            release.set()
            assert notifier.flush(timeout=2.0)
            assert notifier.sent_count == 2
    finally:
        release.set()
        notifier.close(timeout=2.0)


def test_telegram_notifier_backoff_429_and_circuit_breaker() -> None:
    now = [1000.0]
    notifier = TelegramNotifier(
        bot_token="tok-cb",
        chat_id="123",
        min_confidence=0.5,
        cooldown_seconds=0.0,
        backoff_base_seconds=2.0,
        backoff_max_seconds=30.0,
        failure_threshold=2,
        circuit_open_seconds=20.0,
        clock=lambda: now[0],
    )

    headers_429 = email.message.Message()
    headers_429["Retry-After"] = "5"
    err_429 = urllib_error.HTTPError(
        url="https://api.telegram.org/bottok-cb/sendMessage",
        code=429,
        msg="Too Many Requests",
        hdrs=headers_429,
        fp=None,
    )

    responses: list[Any] = [err_429, urllib_error.URLError("timeout"), _ok_response()]

    def fake_urlopen(req: Any, timeout: float = 5.0) -> Any:
        nxt = responses.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt

    try:
        with patch("realtime_ids.alerts.urllib_request.urlopen", side_effect=fake_urlopen):
            # Fallo #1 (HTTP 429 con Retry-After: 5)
            assert notifier.enqueue(_sample_alert(source_ip="10.0.0.1")) is True
            assert notifier.flush(timeout=2.0)
            assert notifier.failed_count == 1
            assert notifier.consecutive_failures == 1
            assert notifier.backoff_until == pytest.approx(1005.0)
            assert not notifier.is_circuit_open

            # Durante backoff se descarta sin bloquear ni llamar a la API
            now[0] = 1002.0
            assert notifier.enqueue(_sample_alert(source_ip="10.0.0.2")) is False
            assert notifier.dropped_count == 1

            # Tras vencer Retry-After, fallo #2 abre el circuit breaker (failure_threshold=2)
            now[0] = 1006.0
            assert notifier.enqueue(_sample_alert(source_ip="10.0.0.3")) is True
            assert notifier.flush(timeout=2.0)
            assert notifier.failed_count == 2
            assert notifier.is_circuit_open

            # Mientras el circuit breaker está abierto (hasta 1026.0), rechaza alertas
            now[0] = 1015.0
            assert notifier.enqueue(_sample_alert(source_ip="10.0.0.4")) is False
            assert notifier.dropped_count == 2

            # Al vencer el circuit breaker, un envío exitoso restablece el estado
            now[0] = 1027.0
            assert not notifier.is_circuit_open
            assert notifier.enqueue(_sample_alert(source_ip="10.0.0.5")) is True
            assert notifier.flush(timeout=2.0)
            assert notifier.sent_count == 1
            assert notifier.consecutive_failures == 0
    finally:
        notifier.close(timeout=2.0)


def test_telegram_notifier_respects_min_confidence() -> None:
    notifier = TelegramNotifier(bot_token="tok", chat_id="123", min_confidence=0.85)
    try:
        with patch("realtime_ids.alerts.urllib_request.urlopen") as mock_open:
            sent = notifier.send(
                {
                    "timestamp": "2026-01-01T00:00:00+00:00",
                    "threat_type": "anomaly",
                    "source_ip": "1.2.3.4",
                    "destination_ip": "5.6.7.8",
                    "source_port": 1111,
                    "destination_port": 443,
                    "confidence": 0.6,
                    "details": {"type": "anomaly", "confidence": 0.6, "score": -0.6},
                }
            )
            assert sent is False
            mock_open.assert_not_called()
    finally:
        notifier.close(timeout=1.0)


def test_telegram_notifier_failure_does_not_crash_or_leak_token(tmp_path: Path) -> None:
    secret_token = "SUPER_SECRET_TOKEN_XYZ"
    notifier = TelegramNotifier(
        bot_token=secret_token,
        chat_id="123",
        min_confidence=0.5,
        cooldown_seconds=0.0,
    )
    log_file = tmp_path / "error_alerts.log"

    with (
        patch(
            "realtime_ids.alerts.urllib_request.urlopen",
            side_effect=urllib_error.URLError(
                f"connection refused to https://api.telegram.org/bot{secret_token}/sendMessage"
            ),
        ),
        AlertSystem(log_file=log_file, notifiers=[notifier]) as alerts,
    ):
        alerts.generate_alert(
            Threat(type="signature", rule="port_scan", confidence=1.0),
            _sample_packet_info(),
        )

    content = log_file.read_text(encoding="utf-8")
    assert "ERROR" in content
    assert "connection refused" in content
    assert "[REDACTED]" in content
    assert secret_token not in content


def test_telegram_notifier_formats_ipv6_endpoints() -> None:
    notifier = TelegramNotifier(bot_token="tok", chat_id="123")
    msg = notifier.format_message(
        _sample_alert(source_ip="2001:db8::1", destination_ip="2001:db8::2")
    )
    assert "[2001:db8::1]:54321" in msg
    assert "[2001:db8::2]:80" in msg


def test_telegram_from_config_reads_env_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
    monkeypatch.delenv("TELEGRAM_CHAT_ID", raising=False)

    env_file = tmp_path / ".env"
    env_file.write_text(
        'TELEGRAM_BOT_TOKEN="env_token_123"\nTELEGRAM_CHAT_ID=445566\n',
        encoding="utf-8",
    )

    notifier = TelegramNotifier.from_config(TelegramConfig(enabled=True), env_file=env_file)
    assert notifier.chat_id == "445566"

    with pytest.raises(ValueError, match="Faltan credenciales"):
        TelegramNotifier.from_config(
            TelegramConfig(enabled=True),
            env_file=tmp_path / "missing.env",
        )
