from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Literal, TypedDict

ThreatType = Literal["signature", "anomaly"]


class PacketFeatures(TypedDict):
    """Características extraídas de un paquete TCP/IP y su contexto de flujo."""

    packet_size: int
    flow_duration: float
    packet_rate: float
    byte_rate: float
    tcp_flags: int
    window_size: int
    syn_rate: float
    syn_window_count: int
    unique_dst_ports: int


class PacketInfo(TypedDict):
    """Metadatos de red de un paquete TCP/IP."""

    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int


class _ThreatRequired(TypedDict):
    type: ThreatType
    confidence: float


class Threat(_ThreatRequired, total=False):
    """Representa una amenaza detectada por firma o por anomalía."""

    rule: str
    score: float
    description: str
    source_count: int
    sample_sources: list[str]


class AlertRecord(TypedDict):
    """Registro estructurado de una alerta generada por el IDS."""

    timestamp: str
    threat_type: ThreatType
    source_ip: str | None
    destination_ip: str | None
    source_port: int | None
    destination_port: int | None
    confidence: float
    details: Threat


def _require_positive_float(name: str, value: float) -> None:
    if not math.isfinite(value) or value <= 0.0:
        raise ValueError(f"{name} debe ser un número finito mayor que 0")


def _require_non_negative_float(name: str, value: float) -> None:
    if not math.isfinite(value) or value < 0.0:
        raise ValueError(f"{name} debe ser un número finito mayor o igual que 0")


def _require_positive_int(name: str, value: int) -> None:
    if value <= 0:
        raise ValueError(f"{name} debe ser un entero mayor que 0")


@dataclass
class TelegramConfig:
    """Configuración del notificador de alertas por Telegram."""

    enabled: bool = False
    bot_token: str | None = None
    chat_id: str | None = None
    min_confidence: float = 0.8
    cooldown_seconds: float = 60.0
    timeout_seconds: float = 5.0
    max_queue_size: int = 256
    backoff_base_seconds: float = 1.0
    backoff_max_seconds: float = 60.0
    failure_threshold: int = 3
    circuit_open_seconds: float = 60.0

    def __post_init__(self) -> None:
        if not math.isfinite(self.min_confidence) or not (0.0 <= self.min_confidence <= 1.0):
            raise ValueError("min_confidence debe estar entre 0.0 y 1.0")
        _require_non_negative_float("cooldown_seconds", self.cooldown_seconds)
        _require_positive_float("timeout_seconds", self.timeout_seconds)
        _require_positive_int("max_queue_size", self.max_queue_size)
        _require_positive_float("backoff_base_seconds", self.backoff_base_seconds)
        _require_positive_float("backoff_max_seconds", self.backoff_max_seconds)
        if self.backoff_max_seconds < self.backoff_base_seconds:
            raise ValueError("backoff_max_seconds debe ser mayor o igual que backoff_base_seconds")
        _require_positive_int("failure_threshold", self.failure_threshold)
        _require_positive_float("circuit_open_seconds", self.circuit_open_seconds)


@dataclass
class IDSConfig:
    """Configuración general del sistema de detección de intrusiones."""

    interface: str = "eth0"
    log_file: str = "ids_alerts.log"
    max_queue_size: int = 10_000
    window_seconds: float = 10.0
    syn_flood_rate: float = 100.0
    syn_flood_window_count: int = 20
    port_scan_rate: float = 50.0
    port_scan_unique_ports: int = 10
    anomaly_threshold: float = -0.5
    contamination: float = 0.1
    log_max_bytes: int = 5 * 1024 * 1024
    log_backup_count: int = 3
    console_alerts: bool = False
    drop_user: str | None = None
    telegram: TelegramConfig = field(default_factory=TelegramConfig)

    def __post_init__(self) -> None:
        _require_positive_int("max_queue_size", self.max_queue_size)
        _require_positive_float("window_seconds", self.window_seconds)
        _require_positive_float("syn_flood_rate", self.syn_flood_rate)
        _require_positive_int("syn_flood_window_count", self.syn_flood_window_count)
        _require_positive_float("port_scan_rate", self.port_scan_rate)
        _require_positive_int("port_scan_unique_ports", self.port_scan_unique_ports)
        if not math.isfinite(self.anomaly_threshold):
            raise ValueError("anomaly_threshold debe ser un número finito")
        if not math.isfinite(self.contamination) or not (0.0 < self.contamination <= 0.5):
            raise ValueError("contamination debe estar en el rango (0.0, 0.5]")
        _require_positive_int("log_max_bytes", self.log_max_bytes)
        if self.log_backup_count < 0:
            raise ValueError("log_backup_count no puede ser negativo")
        if self.drop_user is not None:
            stripped = self.drop_user.strip()
            if not stripped:
                raise ValueError("drop_user no puede ser una cadena vacía")
            self.drop_user = stripped
