from __future__ import annotations

import math
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Any

from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6

from realtime_ids.models import PacketFeatures

FlowKey = tuple[str, str, int, int]
TargetKey = tuple[str, int]

TCP_FLAG_FIN = 0x01
TCP_FLAG_SYN = 0x02
TCP_FLAG_RST = 0x04
TCP_FLAG_PSH = 0x08
TCP_FLAG_ACK = 0x10
TCP_FLAG_URG = 0x20
TCP_XMAS_MASK = TCP_FLAG_FIN | TCP_FLAG_PSH | TCP_FLAG_URG
MAX_WINDOW_EVENTS_PER_KEY = 10_000


def extract_ip_endpoints(packet: Any) -> tuple[str, str] | None:
    """Extrae (source_ip, destination_ip) desde la capa IP o IPv6 de un paquete Scapy."""
    if IP in packet:
        return str(packet[IP].src), str(packet[IP].dst)
    if IPv6 in packet:
        return str(packet[IPv6].src), str(packet[IPv6].dst)
    return None


def is_syn_only(tcp_flags: int) -> bool:
    """Devuelve True si el paquete tiene SYN activo y ACK inactivo (cubre SYN+ECE/CWR)."""
    return bool(tcp_flags & TCP_FLAG_SYN) and not bool(tcp_flags & TCP_FLAG_ACK)


_is_syn_only = is_syn_only


def is_scan_probe(tcp_flags: int) -> bool:
    """Devuelve True si las banderas TCP corresponden a una sonda de escaneo sin ACK.

    Cubre escaneos SYN, NULL (0), FIN y Xmas (FIN+PSH+URG), excluyendo tráfico ACK normal.
    """
    if tcp_flags & TCP_FLAG_ACK:
        return False
    if tcp_flags == 0:
        return True
    if tcp_flags & TCP_FLAG_SYN:
        return True
    if tcp_flags == TCP_FLAG_FIN:
        return True
    return (tcp_flags & TCP_XMAS_MASK) == TCP_XMAS_MASK


@dataclass
class FlowStats:
    """Estadísticas acumuladas y ventana reciente para un flujo TCP unidireccional."""

    packet_count: int = 0
    byte_count: int = 0
    start_time: float | None = None
    last_time: float | None = None
    recent_packets: deque[tuple[float, int]] = field(
        default_factory=lambda: deque(maxlen=MAX_WINDOW_EVENTS_PER_KEY)
    )
    window_bytes: int = 0


class TrafficAnalyzer:
    """Analiza paquetes TCP/IP (IPv4/IPv6) y extrae características por flujo y ventana."""

    def __init__(
        self,
        window_seconds: float = 10.0,
        max_flows: int = 50_000,
        rate_window_seconds: float | None = None,
        min_rate_span: float = 0.5,
    ) -> None:
        if not math.isfinite(window_seconds) or window_seconds <= 0:
            raise ValueError("window_seconds debe ser mayor que 0")
        if max_flows <= 0:
            raise ValueError("max_flows debe ser mayor que 0")

        effective_rate_window = (
            min(window_seconds, 5.0) if rate_window_seconds is None else rate_window_seconds
        )
        if not math.isfinite(effective_rate_window) or effective_rate_window <= 0:
            raise ValueError("rate_window_seconds debe ser mayor que 0")
        if not math.isfinite(min_rate_span) or min_rate_span <= 0:
            raise ValueError("min_rate_span debe ser mayor que 0")

        self.window_seconds = window_seconds
        self.max_flows = max_flows
        self.rate_window_seconds = effective_rate_window
        self.min_rate_span = min(min_rate_span, effective_rate_window)
        self.flow_stats: OrderedDict[FlowKey, FlowStats] = OrderedDict()
        self._syn_events_by_target: OrderedDict[TargetKey, deque[tuple[float, str]]] = OrderedDict()
        self._ports_by_source: OrderedDict[str, deque[tuple[float, TargetKey]]] = OrderedDict()

    def _get_or_create_flow(self, flow_key: FlowKey) -> FlowStats:
        stats = self.flow_stats.get(flow_key)
        if stats is not None:
            self.flow_stats.move_to_end(flow_key)
            return stats

        if len(self.flow_stats) >= self.max_flows:
            self.flow_stats.popitem(last=False)

        stats = FlowStats()
        self.flow_stats[flow_key] = stats
        return stats

    def _update_flow_rate_window(
        self,
        stats: FlowStats,
        current_time: float,
        packet_size: int,
    ) -> None:
        cutoff = current_time - self.rate_window_seconds
        recent = stats.recent_packets
        while recent and recent[0][0] < cutoff:
            _, expired_size = recent.popleft()
            stats.window_bytes -= expired_size

        if recent.maxlen is not None and len(recent) >= recent.maxlen:
            _, evicted_size = recent.popleft()
            stats.window_bytes -= evicted_size

        recent.append((current_time, packet_size))
        stats.window_bytes += packet_size

    def _update_syn_window(
        self,
        target: TargetKey,
        ip_src: str,
        current_time: float,
        tcp_flags: int,
    ) -> tuple[int, float]:
        cutoff = current_time - self.window_seconds
        is_syn = is_syn_only(tcp_flags)
        events = self._syn_events_by_target.get(target)

        if events is None:
            if not is_syn:
                return 0, 0.0
            if len(self._syn_events_by_target) >= self.max_flows:
                self._syn_events_by_target.popitem(last=False)
            events = deque(maxlen=MAX_WINDOW_EVENTS_PER_KEY)
            self._syn_events_by_target[target] = events
        else:
            self._syn_events_by_target.move_to_end(target)
            while events and events[0][0] < cutoff:
                events.popleft()

        if is_syn:
            events.append((current_time, ip_src))

        syn_count = len(events)
        if syn_count == 0:
            self._syn_events_by_target.pop(target, None)
            return 0, 0.0
        if syn_count < 2:
            return syn_count, 0.0

        span = max(current_time - events[0][0], 1.0)
        return syn_count, syn_count / span

    def get_syn_window_sources(self, dst_ip: str, dst_port: int) -> list[str]:
        """Devuelve las IPs origen únicas activas en la ventana SYN para un destino."""
        events = self._syn_events_by_target.get((dst_ip, dst_port))
        if not events:
            return []
        return list(dict.fromkeys(src for _, src in events))

    def _update_port_scan_window(self, ip_src: str, target: TargetKey, current_time: float) -> int:
        cutoff = current_time - self.window_seconds
        events = self._ports_by_source.get(ip_src)
        if events is None:
            if len(self._ports_by_source) >= self.max_flows:
                self._ports_by_source.popitem(last=False)
            events = deque(maxlen=MAX_WINDOW_EVENTS_PER_KEY)
            self._ports_by_source[ip_src] = events
        else:
            self._ports_by_source.move_to_end(ip_src)
            while events and events[0][0] < cutoff:
                events.popleft()

        events.append((current_time, target))
        return len({entry_target for _, entry_target in events})

    def analyze_packet(self, packet: Any) -> PacketFeatures | None:
        """Procesa un paquete Scapy y devuelve sus características si contiene IP/IPv6 y TCP."""
        endpoints = extract_ip_endpoints(packet)
        if endpoints is None or TCP not in packet:
            return None

        ip_src, ip_dst = endpoints
        port_src = int(packet[TCP].sport)
        port_dst = int(packet[TCP].dport)

        flow_key: FlowKey = (ip_src, ip_dst, port_src, port_dst)
        target_key: TargetKey = (ip_dst, port_dst)

        stats = self._get_or_create_flow(flow_key)
        current_time = float(packet.time)
        packet_size = int(len(packet))
        tcp_flags = int(packet[TCP].flags)

        stats.packet_count += 1
        stats.byte_count += packet_size
        if stats.start_time is None:
            stats.start_time = current_time
        stats.last_time = max(current_time, stats.last_time or current_time)
        self._update_flow_rate_window(stats, current_time, packet_size)

        syn_window_count, syn_rate = self._update_syn_window(
            target_key,
            ip_src,
            current_time,
            tcp_flags,
        )
        unique_dst_ports = self._update_port_scan_window(ip_src, target_key, current_time)

        return self.extract_features(
            packet=packet,
            stats=stats,
            syn_window_count=syn_window_count,
            syn_rate=syn_rate,
            unique_dst_ports=unique_dst_ports,
        )

    def extract_features(
        self,
        packet: Any,
        stats: FlowStats,
        syn_window_count: int = 0,
        syn_rate: float = 0.0,
        unique_dst_ports: int = 1,
    ) -> PacketFeatures:
        """Calcula métricas del paquete y tasas sobre la ventana deslizante corta del flujo."""
        start_time = stats.start_time if stats.start_time is not None else 0.0
        last_time = stats.last_time if stats.last_time is not None else start_time
        flow_duration = max(last_time - start_time, 0.0)

        recent = stats.recent_packets
        if recent:
            if len(recent) <= 1:
                packet_rate = 0.0
                byte_rate = 0.0
            else:
                window_span = max(recent[-1][0] - recent[0][0], self.min_rate_span)
                packet_rate = len(recent) / window_span
                byte_rate = stats.window_bytes / window_span
        elif stats.packet_count <= 1 or flow_duration <= 0.0:
            packet_rate = 0.0
            byte_rate = 0.0
        else:
            span = max(flow_duration, self.min_rate_span)
            packet_rate = stats.packet_count / span
            byte_rate = stats.byte_count / span

        return PacketFeatures(
            packet_size=int(len(packet)),
            flow_duration=flow_duration,
            packet_rate=packet_rate,
            byte_rate=byte_rate,
            tcp_flags=int(packet[TCP].flags),
            window_size=int(packet[TCP].window),
            syn_rate=syn_rate,
            syn_window_count=syn_window_count,
            unique_dst_ports=unique_dst_ports,
        )
