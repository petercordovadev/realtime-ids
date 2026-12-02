from __future__ import annotations

import pytest
from scapy.all import IP, TCP, UDP, IPv6, Raw

from realtime_ids.analyzer import TCP_FLAG_SYN, TrafficAnalyzer, extract_ip_endpoints


def test_first_packet_does_not_raise_zero_division() -> None:
    analyzer = TrafficAnalyzer()
    packet = IP(src="192.168.1.1", dst="192.168.1.2") / TCP(sport=1234, dport=80, flags="A")
    packet.time = 1000.0

    features = analyzer.analyze_packet(packet)

    assert features is not None
    assert features["flow_duration"] == 0.0
    assert features["packet_rate"] == 0.0
    assert features["byte_rate"] == 0.0
    assert features["packet_size"] == len(packet)
    assert features["tcp_flags"] == int(packet[TCP].flags)


def test_flow_rates_computed_accurately() -> None:
    analyzer = TrafficAnalyzer()
    pkt1 = (
        IP(src="192.168.1.1", dst="192.168.1.2")
        / TCP(sport=1234, dport=80, flags="A")
        / Raw(b"hello")
    )
    pkt1.time = 1000.0
    pkt2 = (
        IP(src="192.168.1.1", dst="192.168.1.2")
        / TCP(sport=1234, dport=80, flags="A")
        / Raw(b"world")
    )
    pkt2.time = 1000.5

    analyzer.analyze_packet(pkt1)
    features = analyzer.analyze_packet(pkt2)

    assert features is not None
    assert features["flow_duration"] == pytest.approx(0.5)
    assert features["packet_rate"] == pytest.approx(4.0)
    expected_bytes = len(pkt1) + len(pkt2)
    assert features["byte_rate"] == pytest.approx(expected_bytes / 0.5)


def test_sliding_rate_window_prevents_back_to_back_spike() -> None:
    analyzer = TrafficAnalyzer(window_seconds=10.0, rate_window_seconds=5.0, min_rate_span=0.5)
    pkt1 = IP(src="192.168.1.1", dst="192.168.1.2") / TCP(sport=1234, dport=80, flags="A")
    pkt1.time = 1000.0
    pkt2 = IP(src="192.168.1.1", dst="192.168.1.2") / TCP(sport=1234, dport=80, flags="A")
    pkt2.time = 1000.0001  # 100 microsegundos después

    analyzer.analyze_packet(pkt1)
    features = analyzer.analyze_packet(pkt2)

    assert features is not None
    # Antes producía 2 / 0.0001 = 20_000 pkt/s; ahora queda acotado a 2 / 0.5 = 4.0 pkt/s
    assert features["packet_rate"] == pytest.approx(4.0)


def test_sliding_rate_window_detects_burst_on_long_lived_flow() -> None:
    analyzer = TrafficAnalyzer(window_seconds=10.0, rate_window_seconds=5.0, min_rate_span=0.5)

    # Flujo lento durante 1 hora (1 paquete cada 60 segundos)
    for minute in range(60):
        pkt = IP(src="192.168.1.10", dst="192.168.1.2") / TCP(sport=4444, dport=443, flags="A")
        pkt.time = 1000.0 + (minute * 60.0)
        analyzer.analyze_packet(pkt)

    # Ráfaga súbita de 60 paquetes en 0.5 segundos tras 10 segundos de silencio
    features = None
    burst_start = 1000.0 + 3610.0
    for idx in range(60):
        pkt = IP(src="192.168.1.10", dst="192.168.1.2") / TCP(sport=4444, dport=443, flags="PA")
        pkt.time = burst_start + (idx * (0.5 / 59.0))
        features = analyzer.analyze_packet(pkt)

    assert features is not None
    assert features["flow_duration"] > 3600.0
    # Con ventana deslizante corta refleja la ráfaga (~120 pkt/s), sin diluirse por la hora previa
    assert features["packet_rate"] == pytest.approx(120.0, rel=0.05)


def test_non_tcp_packet_returns_none() -> None:
    analyzer = TrafficAnalyzer()
    udp_packet = IP(src="192.168.1.1", dst="8.8.8.8") / UDP(sport=53000, dport=53)
    udp_packet.time = 1000.0

    assert analyzer.analyze_packet(udp_packet) is None


def test_syn_window_tracks_distributed_syn_flood_and_expires() -> None:
    analyzer = TrafficAnalyzer(window_seconds=5.0)
    features = None
    for i in range(5):
        pkt = IP(src=f"10.0.0.{i + 1}", dst="192.168.1.2") / TCP(
            sport=5000 + i,
            dport=80,
            flags="S",
        )
        pkt.time = 100.0 + (i * 0.1)
        features = analyzer.analyze_packet(pkt)

    assert features is not None
    assert features["tcp_flags"] == TCP_FLAG_SYN
    assert features["syn_window_count"] == 5
    assert analyzer.get_syn_window_sources("192.168.1.2", 80) == [
        "10.0.0.1",
        "10.0.0.2",
        "10.0.0.3",
        "10.0.0.4",
        "10.0.0.5",
    ]

    # Un paquete después de expirar la ventana limpia los eventos anteriores
    later_pkt = IP(src="10.0.0.99", dst="192.168.1.2") / TCP(sport=6000, dport=80, flags="S")
    later_pkt.time = 110.0
    later_features = analyzer.analyze_packet(later_pkt)

    assert later_features is not None
    assert later_features["syn_window_count"] == 1
    assert analyzer.get_syn_window_sources("192.168.1.2", 80) == ["10.0.0.99"]


def test_port_scan_window_tracks_unique_destination_ports() -> None:
    analyzer = TrafficAnalyzer(window_seconds=5.0)
    ports = [22, 23, 25, 22, 80]
    features = None
    for idx, dport in enumerate(ports):
        pkt = IP(src="192.168.1.100", dst="192.168.1.2") / TCP(sport=4321, dport=dport, flags="S")
        pkt.time = 200.0 + (idx * 0.1)
        features = analyzer.analyze_packet(pkt)

    assert features is not None
    assert features["unique_dst_ports"] == 4

    # Después de la ventana solo cuenta el nuevo puerto
    later_pkt = IP(src="192.168.1.100", dst="192.168.1.2") / TCP(sport=4321, dport=443, flags="S")
    later_pkt.time = 210.0
    later_features = analyzer.analyze_packet(later_pkt)

    assert later_features is not None
    assert later_features["unique_dst_ports"] == 1


def test_ipv6_packet_analysis_and_syn_window() -> None:
    analyzer = TrafficAnalyzer(window_seconds=5.0)
    pkt1 = IPv6(src="2001:db8::1", dst="2001:db8::2") / TCP(sport=5000, dport=443, flags="S")
    pkt1.time = 500.0
    pkt2 = IPv6(src="2001:db8::3", dst="2001:db8::2") / TCP(sport=5001, dport=443, flags="S")
    pkt2.time = 500.1

    assert extract_ip_endpoints(pkt1) == ("2001:db8::1", "2001:db8::2")

    f1 = analyzer.analyze_packet(pkt1)
    f2 = analyzer.analyze_packet(pkt2)

    assert f1 is not None
    assert f2 is not None
    assert f2["syn_window_count"] == 2
    assert analyzer.get_syn_window_sources("2001:db8::2", 443) == ["2001:db8::1", "2001:db8::3"]


def test_max_flows_evicts_oldest() -> None:
    analyzer = TrafficAnalyzer(max_flows=2)
    for idx in range(3):
        pkt = IP(src="192.168.1.1", dst="192.168.1.2") / TCP(sport=1000 + idx, dport=80, flags="A")
        pkt.time = 300.0 + idx
        analyzer.analyze_packet(pkt)

    assert len(analyzer.flow_stats) == 2
    assert ("192.168.1.1", "192.168.1.2", 1000, 80) not in analyzer.flow_stats
