from __future__ import annotations

import queue
import signal
import threading
from pathlib import Path
from types import FrameType
from typing import Any

from scapy.layers.inet import IP, TCP
from scapy.packet import Raw

from realtime_ids.alerts import AlertSystem, TelegramNotifier
from realtime_ids.analyzer import TrafficAnalyzer, extract_ip_endpoints
from realtime_ids.capture import PacketCapture, drop_privileges
from realtime_ids.detector import DetectionEngine
from realtime_ids.models import IDSConfig, PacketInfo, Threat


def build_mock_packets(base_time: float = 1_700_000_000.0) -> list[Any]:
    """Construye paquetes sintéticos para probar escenarios de ataque y tráfico normal."""
    packets: list[Any] = []

    # 1. Tráfico normal (ACK / PSH espaciados)
    normal_specs = [
        ("192.168.1.1", "192.168.1.2", 1234, 80, "A", b"GET / HTTP/1.1", 0.0),
        ("192.168.1.1", "192.168.1.2", 1234, 80, "A", b"Host: example.com", 0.6),
        ("192.168.1.3", "192.168.1.4", 1235, 443, "PA", b"TLS client hello payload", 1.2),
    ]
    for src, dst, sport, dport, flags, payload, offset in normal_specs:
        pkt = IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags) / Raw(load=payload)
        pkt.time = base_time + offset
        packets.append(pkt)

    # 2. Simulación de SYN flood distribuido (múltiples IPs origen hacia 192.168.1.2:80)
    for i in range(22):
        pkt = IP(src=f"10.0.0.{i + 1}", dst="192.168.1.2") / TCP(
            sport=5678 + i,
            dport=80,
            flags="S",
        )
        pkt.time = base_time + 2.0 + (i * 0.005)
        packets.append(pkt)

    # 3. Simulación de escaneo de puertos desde 192.168.1.100
    scan_ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 3306, 5432, 8080]
    for i, dport in enumerate(scan_ports):
        pkt = IP(src="192.168.1.100", dst="192.168.1.2") / TCP(
            sport=4321,
            dport=dport,
            flags="S",
        )
        pkt.time = base_time + 4.0 + (i * 0.02)
        packets.append(pkt)

    # 4. Simulación de tráfico anómalo (ráfaga de paquetes grandes con tasa extrema de bytes)
    large_payload = b"X" * 1400
    for i in range(3):
        pkt = (
            IP(src="192.168.1.200", dst="192.168.1.50")
            / TCP(sport=55555, dport=9000, flags="PA")
            / Raw(load=large_payload)
        )
        pkt.time = base_time + 6.0 + (i * 0.0005)
        packets.append(pkt)

    return packets


class IntrusionDetectionSystem:
    """Orquestador principal del IDS híbrido en tiempo real."""

    def __init__(
        self,
        interface: str = "eth0",
        config: IDSConfig | None = None,
        train_baseline: bool = True,
        env_file: str | Path | None = None,
    ) -> None:
        self.config = config if config is not None else IDSConfig(interface=interface)
        self.interface = self.config.interface

        self.packet_capture = PacketCapture(max_queue_size=self.config.max_queue_size)
        self.traffic_analyzer = TrafficAnalyzer(window_seconds=self.config.window_seconds)
        self.detection_engine = DetectionEngine(
            contamination=self.config.contamination,
            syn_flood_rate=self.config.syn_flood_rate,
            syn_flood_window_count=self.config.syn_flood_window_count,
            port_scan_rate=self.config.port_scan_rate,
            port_scan_unique_ports=self.config.port_scan_unique_ports,
            anomaly_threshold=self.config.anomaly_threshold,
        )
        self.alert_system = AlertSystem(
            log_file=self.config.log_file,
            max_bytes=self.config.log_max_bytes,
            backup_count=self.config.log_backup_count,
            console_output=self.config.console_alerts,
        )

        if self.config.telegram.enabled:
            telegram_notifier = TelegramNotifier.from_config(
                self.config.telegram,
                env_file=env_file,
            )
            self.alert_system.add_notifier(telegram_notifier)

        if train_baseline:
            self.detection_engine.train_default_baseline()

        self._stop_event = threading.Event()

    def process_packet(self, packet: Any) -> list[Threat]:
        """Analiza un paquete (IPv4/IPv6 + TCP), evalúa amenazas y genera alertas si corresponde."""
        features = self.traffic_analyzer.analyze_packet(packet)
        if features is None:
            return []

        endpoints = extract_ip_endpoints(packet)
        if endpoints is None or TCP not in packet:
            return []

        source_ip, destination_ip = endpoints
        source_port = int(packet[TCP].sport)
        destination_port = int(packet[TCP].dport)

        threats = self.detection_engine.detect_threats(features)
        if threats:
            base_packet_info = PacketInfo(
                source_ip=source_ip,
                destination_ip=destination_ip,
                source_port=source_port,
                destination_port=destination_port,
            )
            emitted_threats: list[Threat] = []
            for threat in threats:
                if threat["type"] == "signature" and threat.get("rule") == "syn_flood":
                    syn_sources = self.traffic_analyzer.get_syn_window_sources(
                        destination_ip,
                        destination_port,
                    )
                    if len(syn_sources) > 1:
                        enriched_threat: Threat = {
                            **threat,
                            "source_count": len(syn_sources),
                            "sample_sources": syn_sources[:10],
                        }
                        distributed_info: dict[str, Any] = {
                            "source_ip": f"distributed ({len(syn_sources)} sources)",
                            "destination_ip": destination_ip,
                            "source_port": None,
                            "destination_port": destination_port,
                        }
                        self.alert_system.generate_alert(enriched_threat, distributed_info)
                        emitted_threats.append(enriched_threat)
                        continue
                self.alert_system.generate_alert(threat, base_packet_info)
                emitted_threats.append(threat)
            return emitted_threats

        return threats

    def _handle_sigterm(self, _signum: int, _frame: FrameType | None) -> None:
        self._stop_event.set()

    def start(self, max_packets: int | None = None) -> int:
        """Inicia la captura en vivo y el bucle principal de detección."""
        print(f"Iniciando IDS en la interfaz '{self.interface}' (log: {self.config.log_file})")
        if self.config.telegram.enabled:
            print("Notificaciones por Telegram: ACTIVADAS")

        self.alert_system.ensure_open()
        self._stop_event.clear()
        processed = 0

        is_main_thread = threading.current_thread() is threading.main_thread()
        prev_sigterm: Any = None
        if is_main_thread:
            prev_sigterm = signal.getsignal(signal.SIGTERM)
            signal.signal(signal.SIGTERM, self._handle_sigterm)

        try:
            self.packet_capture.start_capture(self.interface)
            drop_privileges(self.config.drop_user, logger=self.alert_system.logger)
            while not self._stop_event.is_set():
                if max_packets is not None and processed >= max_packets:
                    break
                try:
                    packet = self.packet_capture.packet_queue.get(timeout=0.5)
                except queue.Empty:
                    continue
                try:
                    self.process_packet(packet)
                except Exception as exc:
                    self.alert_system.logger.error("Error procesando paquete: %s", exc)
                processed += 1
        except KeyboardInterrupt:
            print("\nDeteniendo IDS...")
        finally:
            if is_main_thread and prev_sigterm is not None:
                signal.signal(signal.SIGTERM, prev_sigterm)
            self.stop()

        return processed

    def stop(self) -> None:
        """Detiene la captura de paquetes y cierra el sistema de alertas."""
        self._stop_event.set()
        self.packet_capture.stop()
        self.alert_system.close()

    def run_mock_simulation(self, verbose: bool = True) -> dict[str, int]:
        """Ejecuta una simulación offline con tráfico normal, SYN flood, port scan y anomalías."""
        self.alert_system.ensure_open()
        test_packets = build_mock_packets()
        summary = {
            "packets_processed": 0,
            "threats_detected": 0,
            "signature_threats": 0,
            "anomaly_threats": 0,
        }

        if verbose:
            print("Iniciando simulación del IDS con paquetes de prueba...")

        try:
            for index, packet in enumerate(test_packets, start=1):
                threats = self.process_packet(packet)
                summary["packets_processed"] += 1

                if threats:
                    summary["threats_detected"] += len(threats)
                    for threat in threats:
                        if threat["type"] == "signature":
                            summary["signature_threats"] += 1
                        else:
                            summary["anomaly_threats"] += 1
                    if verbose:
                        print(f"[{index:02d}] {packet.summary()} -> AMENAZAS: {threats}")
                elif verbose:
                    print(f"[{index:02d}] {packet.summary()} -> Sin amenazas")
        finally:
            self.alert_system.close()

        if verbose:
            print(
                "\nSimulación completada: "
                f"{summary['packets_processed']} paquetes procesados, "
                f"{summary['threats_detected']} amenazas detectadas "
                f"({summary['signature_threats']} por firma, "
                f"{summary['anomaly_threats']} por anomalía). "
                f"Log guardado en: {self.config.log_file}"
            )

        return summary
