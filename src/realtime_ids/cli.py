from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from realtime_ids.capture import list_interfaces
from realtime_ids.ids import IntrusionDetectionSystem
from realtime_ids.models import IDSConfig, TelegramConfig


def _add_common_alert_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--log-file",
        default="ids_alerts.log",
        help="Ruta del archivo de registro de alertas (por defecto: ids_alerts.log)",
    )
    parser.add_argument(
        "--console-alerts",
        action="store_true",
        help="Muestra también las alertas JSON en la salida estándar",
    )
    parser.add_argument(
        "--telegram",
        action="store_true",
        help="Activa el envío de alertas mediante bot de Telegram",
    )
    parser.add_argument(
        "--telegram-min-confidence",
        type=float,
        default=0.8,
        help="Confianza mínima para enviar una alerta por Telegram (por defecto: 0.8)",
    )
    parser.add_argument(
        "--telegram-cooldown",
        type=float,
        default=60.0,
        help="Segundos de cooldown anti-spam por amenaza e IP origen (por defecto: 60)",
    )
    parser.add_argument(
        "--env-file",
        default=".env",
        help="Archivo .env opcional para leer TELEGRAM_BOT_TOKEN y TELEGRAM_CHAT_ID",
    )


def build_parser() -> argparse.ArgumentParser:
    """Construye el parser de argumentos de línea de comandos."""
    parser = argparse.ArgumentParser(
        prog="realtime-ids",
        description="Sistema híbrido de detección de intrusiones (IDS) en tiempo real.",
    )
    parser.add_argument(
        "--list-interfaces",
        action="store_true",
        help="Lista las interfaces de red disponibles y termina",
    )

    subparsers = parser.add_subparsers(dest="command")

    mock_parser = subparsers.add_parser(
        "mock",
        help="Ejecuta el IDS con paquetes simulados (no requiere permisos root)",
    )
    _add_common_alert_args(mock_parser)
    mock_parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suprime el detalle paquete por paquete durante la simulación",
    )

    live_parser = subparsers.add_parser(
        "live",
        help="Captura y analiza tráfico real en una interfaz de red (requiere sudo/cap_net_raw)",
    )
    live_parser.add_argument(
        "-i",
        "--interface",
        default="eth0",
        help="Nombre de la interfaz de red a monitorear (por defecto: eth0)",
    )
    live_parser.add_argument(
        "--drop-user",
        default=None,
        help=(
            "Usuario sin privilegios al que cambiar tras abrir la captura cuando se ejecuta "
            "como root (por defecto: usa SUDO_UID/SUDO_GID si está disponible)"
        ),
    )
    live_parser.add_argument(
        "--window-seconds",
        type=float,
        default=10.0,
        help="Ventana deslizante en segundos para métricas agregadas (por defecto: 10)",
    )
    live_parser.add_argument(
        "--syn-threshold",
        type=float,
        default=100.0,
        help="Umbral de tasa de paquetes SYN/s para detectar SYN flood (por defecto: 100)",
    )
    live_parser.add_argument(
        "--syn-window-count",
        type=int,
        default=20,
        help="Número de paquetes SYN en ventana hacia un destino para SYN flood (por defecto: 20)",
    )
    live_parser.add_argument(
        "--port-scan-rate",
        type=float,
        default=50.0,
        help="Umbral de tasa de paquetes pequeños para escaneo de puertos (por defecto: 50)",
    )
    live_parser.add_argument(
        "--port-scan-ports",
        type=int,
        default=10,
        help=(
            "Número de puertos destino únicos en ventana para detectar port scan "
            "(por defecto: 10)"
        ),
    )
    live_parser.add_argument(
        "--anomaly-threshold",
        type=float,
        default=-0.5,
        help="Umbral de score de IsolationForest para anomalías (por defecto: -0.5)",
    )
    _add_common_alert_args(live_parser)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Punto de entrada principal de la CLI."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_interfaces:
        interfaces = list_interfaces()
        if not interfaces:
            print("No se detectaron interfaces de red.")
        else:
            print("Interfaces de red disponibles:")
            for iface in interfaces:
                print(f"  - {iface}")
        return 0

    if args.command is None:
        parser.print_help()
        return 0

    env_path = Path(args.env_file) if args.env_file else None

    try:
        telegram_cfg = TelegramConfig(
            enabled=bool(args.telegram),
            min_confidence=float(args.telegram_min_confidence),
            cooldown_seconds=float(args.telegram_cooldown),
        )

        if args.command == "mock":
            config = IDSConfig(
                log_file=args.log_file,
                console_alerts=bool(args.console_alerts),
                telegram=telegram_cfg,
            )
            ids = IntrusionDetectionSystem(config=config, env_file=env_path)
            ids.run_mock_simulation(verbose=not bool(args.quiet))
            return 0

        if args.command == "live":
            config = IDSConfig(
                interface=args.interface,
                log_file=args.log_file,
                window_seconds=float(args.window_seconds),
                syn_flood_rate=float(args.syn_threshold),
                syn_flood_window_count=int(args.syn_window_count),
                port_scan_rate=float(args.port_scan_rate),
                port_scan_unique_ports=int(args.port_scan_ports),
                anomaly_threshold=float(args.anomaly_threshold),
                console_alerts=bool(args.console_alerts),
                drop_user=args.drop_user,
                telegram=telegram_cfg,
            )
            ids = IntrusionDetectionSystem(config=config, env_file=env_path)
            ids.start()
            return 0
    except (ValueError, PermissionError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
