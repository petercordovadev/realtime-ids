from __future__ import annotations

import pytest

from realtime_ids.analyzer import TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_SYN, TCP_XMAS_MASK
from realtime_ids.detector import DetectionEngine
from realtime_ids.models import PacketFeatures


def _make_features(**overrides: float | int) -> PacketFeatures:
    base: PacketFeatures = {
        "packet_size": 400,
        "flow_duration": 1.0,
        "packet_rate": 5.0,
        "byte_rate": 2000.0,
        "tcp_flags": TCP_FLAG_ACK,
        "window_size": 8192,
        "syn_rate": 0.0,
        "syn_window_count": 0,
        "unique_dst_ports": 1,
    }
    base.update(overrides)  # type: ignore[typeddict-item]
    return base


def test_untrained_detector_skips_anomaly_without_not_fitted_error() -> None:
    engine = DetectionEngine()
    assert not engine.is_trained

    normal_threats = engine.detect_threats(_make_features())
    assert normal_threats == []

    syn_threats = engine.detect_threats(
        _make_features(tcp_flags=TCP_FLAG_SYN, packet_rate=150.0)
    )
    assert len(syn_threats) == 1
    assert syn_threats[0]["type"] == "signature"
    assert syn_threats[0].get("rule") == "syn_flood"


def test_signature_syn_flood_by_rate_and_window() -> None:
    engine = DetectionEngine(syn_flood_rate=100.0, syn_flood_window_count=20)

    # Paquete ACK con tasa alta NO dispara syn_flood
    ack_threats = engine.detect_threats(_make_features(tcp_flags=TCP_FLAG_ACK, packet_rate=250.0))
    assert not any(t.get("rule") == "syn_flood" for t in ack_threats)

    # Paquete SYN con syn_window_count >= 20 dispara syn_flood
    window_threats = engine.detect_threats(
        _make_features(tcp_flags=TCP_FLAG_SYN, packet_rate=0.0, syn_window_count=20)
    )
    assert any(t.get("rule") == "syn_flood" for t in window_threats)


def test_signature_port_scan_avoids_fast_ack_false_positives() -> None:
    engine = DetectionEngine(port_scan_rate=50.0, port_scan_unique_ports=10)

    # Flujo TCP ACK pequeño y rápido sobre 1 o pocos puertos NO debe disparar port_scan
    fast_ack_single = engine.detect_threats(
        _make_features(
            tcp_flags=TCP_FLAG_ACK,
            packet_size=60,
            packet_rate=250.0,
            unique_dst_ports=1,
        )
    )
    assert not any(t.get("rule") == "port_scan" for t in fast_ack_single)

    fast_ack_few_ports = engine.detect_threats(
        _make_features(
            tcp_flags=TCP_FLAG_ACK,
            packet_size=60,
            packet_rate=250.0,
            unique_dst_ports=3,
        )
    )
    assert not any(t.get("rule") == "port_scan" for t in fast_ack_few_ports)

    # Un SYN rápido a un único puerto tampoco es port_scan (corresponde a SYN flood / reintentos)
    single_port_syn = engine.detect_threats(
        _make_features(
            tcp_flags=TCP_FLAG_SYN,
            packet_size=60,
            packet_rate=80.0,
            unique_dst_ports=1,
        )
    )
    assert not any(t.get("rule") == "port_scan" for t in single_port_syn)

    # Sondas reales de escaneo (SYN, FIN, NULL, Xmas) a múltiples puertos rápidos SÍ disparan
    for probe_flags in (TCP_FLAG_SYN, TCP_FLAG_FIN, 0, TCP_XMAS_MASK):
        probe_threats = engine.detect_threats(
            _make_features(
                tcp_flags=probe_flags,
                packet_size=60,
                packet_rate=80.0,
                unique_dst_ports=2,
            )
        )
        assert any(t.get("rule") == "port_scan" for t in probe_threats)

    # Superar el umbral de puertos destino únicos dispara port_scan aunque la tasa sea baja
    port_threats = engine.detect_threats(
        _make_features(packet_size=60, packet_rate=2.0, unique_dst_ports=10)
    )
    assert any(t.get("rule") == "port_scan" for t in port_threats)


def test_trained_anomaly_detector_flags_outlier_and_allows_normal() -> None:
    engine = DetectionEngine(anomaly_threshold=-0.5)
    engine.train_default_baseline()
    assert engine.is_trained

    normal_threats = engine.detect_threats(
        _make_features(packet_size=450, packet_rate=8.0, byte_rate=3600.0)
    )
    assert not any(t["type"] == "anomaly" for t in normal_threats)

    outlier_threats = engine.detect_threats(
        _make_features(packet_size=1450, packet_rate=5000.0, byte_rate=7_250_000.0)
    )
    anomalies = [t for t in outlier_threats if t["type"] == "anomaly"]
    assert len(anomalies) == 1
    assert anomalies[0]["score"] < -0.5
    assert 0.5 < anomalies[0]["confidence"] <= 1.0


def test_train_anomaly_detector_validates_shape() -> None:
    engine = DetectionEngine()
    with pytest.raises(ValueError):
        engine.train_anomaly_detector([[100.0, 5.0]])  # solo 2 columnas
    with pytest.raises(ValueError):
        engine.train_anomaly_detector([[100.0, 5.0, 500.0]])  # solo 1 muestra


def test_detection_engine_validates_positive_thresholds() -> None:
    with pytest.raises(ValueError, match="syn_flood_rate"):
        DetectionEngine(syn_flood_rate=0.0)
    with pytest.raises(ValueError, match="syn_flood_window_count"):
        DetectionEngine(syn_flood_window_count=0)
    with pytest.raises(ValueError, match="port_scan_rate"):
        DetectionEngine(port_scan_rate=-10.0)
    with pytest.raises(ValueError, match="port_scan_unique_ports"):
        DetectionEngine(port_scan_unique_ports=0)
    with pytest.raises(ValueError, match="contamination"):
        DetectionEngine(contamination=0.0)
