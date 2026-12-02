from __future__ import annotations

import math
from collections.abc import Callable, Sequence
from typing import TypedDict

import numpy as np
from numpy.typing import NDArray
from sklearn.ensemble import IsolationForest

from realtime_ids.analyzer import is_scan_probe, is_syn_only
from realtime_ids.models import PacketFeatures, Threat


class SignatureRule(TypedDict):
    """Definición de una regla de detección basada en firmas."""

    condition: Callable[[PacketFeatures], bool]
    description: str


class DetectionEngine:
    """Motor de detección híbrido: combina reglas de firma con IsolationForest."""

    def __init__(
        self,
        contamination: float = 0.1,
        random_state: int = 42,
        syn_flood_rate: float = 100.0,
        syn_flood_window_count: int = 20,
        port_scan_rate: float = 50.0,
        port_scan_unique_ports: int = 10,
        anomaly_threshold: float = -0.5,
    ) -> None:
        if not math.isfinite(contamination) or not (0.0 < contamination <= 0.5):
            raise ValueError("contamination debe estar en el rango (0.0, 0.5]")
        if not math.isfinite(syn_flood_rate) or syn_flood_rate <= 0.0:
            raise ValueError("syn_flood_rate debe ser mayor que 0")
        if syn_flood_window_count <= 0:
            raise ValueError("syn_flood_window_count debe ser mayor que 0")
        if not math.isfinite(port_scan_rate) or port_scan_rate <= 0.0:
            raise ValueError("port_scan_rate debe ser mayor que 0")
        if port_scan_unique_ports <= 0:
            raise ValueError("port_scan_unique_ports debe ser mayor que 0")
        if not math.isfinite(anomaly_threshold):
            raise ValueError("anomaly_threshold debe ser un número finito")

        self.random_state = random_state
        self.syn_flood_rate = syn_flood_rate
        self.syn_flood_window_count = syn_flood_window_count
        self.port_scan_rate = port_scan_rate
        self.port_scan_unique_ports = port_scan_unique_ports
        self.anomaly_threshold = anomaly_threshold

        self.anomaly_detector = IsolationForest(
            contamination=contamination,
            random_state=random_state,
        )
        self.is_trained: bool = False
        self.signature_rules: dict[str, SignatureRule] = self.load_signature_rules()

    def load_signature_rules(self) -> dict[str, SignatureRule]:
        """Carga las reglas de firma para ataques conocidos (SYN flood y port scan)."""
        return {
            "syn_flood": {
                "condition": lambda features: (
                    is_syn_only(features["tcp_flags"])
                    and (
                        features["packet_rate"] > self.syn_flood_rate
                        or features["syn_rate"] > self.syn_flood_rate
                        or features["syn_window_count"] >= self.syn_flood_window_count
                    )
                ),
                "description": "Posible ataque SYN flood detectado",
            },
            "port_scan": {
                "condition": lambda features: (
                    features["unique_dst_ports"] >= self.port_scan_unique_ports
                    or (
                        is_scan_probe(features["tcp_flags"])
                        and features["unique_dst_ports"] > 1
                        and features["packet_size"] < 100
                        and features["packet_rate"] > self.port_scan_rate
                    )
                ),
                "description": "Posible escaneo de puertos detectado",
            },
        }

    def train_anomaly_detector(
        self,
        normal_traffic_data: NDArray[np.float64] | Sequence[Sequence[float]],
    ) -> None:
        """Entrena el modelo IsolationForest con vectores [packet_size, packet_rate, byte_rate]."""
        data = np.asarray(normal_traffic_data, dtype=np.float64)
        if data.ndim != 2 or data.shape[1] != 3:
            raise ValueError(
                "normal_traffic_data debe tener forma (n_samples, 3): "
                "[packet_size, packet_rate, byte_rate]"
            )
        if data.shape[0] < 2:
            raise ValueError("Se necesitan al menos 2 muestras para entrenar IsolationForest")

        self.anomaly_detector.fit(data)
        self.is_trained = True

    def train_default_baseline(self, n_samples: int = 450) -> None:
        """Entrena el detector de anomalías con un baseline sintético determinista."""
        rng = np.random.default_rng(self.random_state)

        # 1/3 tráfico de control / primer paquete de flujo (tasa 0)
        n_initial = n_samples // 3
        initial_sizes = rng.uniform(40.0, 200.0, size=n_initial)
        initial_rates = np.zeros(n_initial, dtype=np.float64)
        initial_byte_rates = np.zeros(n_initial, dtype=np.float64)
        initial_block = np.column_stack((initial_sizes, initial_rates, initial_byte_rates))

        # 1/3 tráfico interactivo pequeño (ACKs, headers HTTP, SSH)
        n_small = n_samples // 3
        small_sizes = rng.uniform(40.0, 250.0, size=n_small)
        small_rates = rng.uniform(0.5, 15.0, size=n_small)
        small_byte_rates = small_sizes * small_rates
        small_block = np.column_stack((small_sizes, small_rates, small_byte_rates))

        # 1/3 flujos TCP activos medianos/grandes
        n_active = n_samples - n_initial - n_small
        active_sizes = np.clip(rng.normal(loc=550.0, scale=280.0, size=n_active), 120.0, 1400.0)
        active_rates = np.clip(rng.normal(loc=8.0, scale=5.0, size=n_active), 0.5, 25.0)
        active_byte_rates = active_sizes * active_rates
        active_block = np.column_stack((active_sizes, active_rates, active_byte_rates))

        baseline = np.vstack((initial_block, small_block, active_block))
        self.train_anomaly_detector(baseline)

    def detect_threats(self, features: PacketFeatures) -> list[Threat]:
        """Evalúa firmas conocidas y anomalías estadísticas sobre las características extraídas."""
        threats: list[Threat] = []

        # 1. Detección basada en firmas
        for rule_name, rule in self.signature_rules.items():
            if rule["condition"](features):
                threats.append(
                    Threat(
                        type="signature",
                        rule=rule_name,
                        confidence=1.0,
                        description=rule["description"],
                    )
                )

        # 2. Detección basada en anomalías (solo si el modelo ya fue entrenado)
        if self.is_trained:
            feature_vector = np.array(
                [[features["packet_size"], features["packet_rate"], features["byte_rate"]]],
                dtype=np.float64,
            )
            anomaly_score = float(self.anomaly_detector.score_samples(feature_vector)[0])
            if anomaly_score < self.anomaly_threshold:
                threats.append(
                    Threat(
                        type="anomaly",
                        score=anomaly_score,
                        confidence=float(min(1.0, abs(anomaly_score))),
                        description=(
                            "Comportamiento de tráfico anómalo detectado por IsolationForest"
                        ),
                    )
                )

        return threats
