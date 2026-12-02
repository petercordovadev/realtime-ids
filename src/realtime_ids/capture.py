from __future__ import annotations

import logging
import os
import pwd
import queue
import threading
from typing import Any

from scapy.all import AsyncSniffer, get_if_list
from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6

_logger = logging.getLogger(__name__)


def list_interfaces() -> list[str]:
    """Devuelve la lista de interfaces de red detectadas por Scapy."""
    return [str(iface) for iface in get_if_list()]


def drop_privileges(
    username: str | None = None,
    logger: logging.Logger | None = None,
) -> bool:
    """Reduce privilegios cuando el proceso corre como root (UID 0).

    Usa el usuario explícito (`username`) o, en su defecto, `SUDO_UID`/`SUDO_GID`.
    Si el proceso sigue como root sin un usuario destino válido, registra una advertencia.
    Devuelve `True` si se redujeron los privilegios y `False` en caso contrario.
    """
    log = logger if logger is not None else _logger

    if os.geteuid() != 0:
        return False

    target_uid: int | None = None
    target_gid: int | None = None
    target_label: str = ""

    if username is not None:
        cleaned = username.strip()
        if not cleaned:
            raise ValueError("username no puede estar vacío")
        try:
            pw_entry = pwd.getpwnam(cleaned)
        except KeyError as exc:
            raise ValueError(
                f"Usuario '{cleaned}' no encontrado para reducir privilegios"
            ) from exc
        if pw_entry.pw_uid == 0:
            raise ValueError("No se pueden reducir privilegios hacia el usuario root (UID 0)")
        target_uid = pw_entry.pw_uid
        target_gid = pw_entry.pw_gid
        target_label = cleaned
    else:
        sudo_uid_raw = os.environ.get("SUDO_UID")
        sudo_gid_raw = os.environ.get("SUDO_GID")
        if sudo_uid_raw:
            try:
                parsed_uid = int(sudo_uid_raw)
            except ValueError:
                log.warning(
                    "SUDO_UID='%s' inválido; el proceso continúa ejecutándose como root (UID 0).",
                    sudo_uid_raw,
                )
                return False
            if parsed_uid <= 0:
                log.warning(
                    "SUDO_UID=%d apunta a root; especifica --drop-user para reducir privilegios.",
                    parsed_uid,
                )
                return False

            parsed_gid: int | None = None
            if sudo_gid_raw:
                try:
                    parsed_gid = int(sudo_gid_raw)
                except ValueError:
                    log.warning(
                        "SUDO_GID='%s' inválido; el proceso continúa ejecutándose como root.",
                        sudo_gid_raw,
                    )
                    return False
                if parsed_gid < 0:
                    log.warning(
                        "SUDO_GID=%d inválido; el proceso continúa ejecutándose como root.",
                        parsed_gid,
                    )
                    return False
            else:
                try:
                    parsed_gid = pwd.getpwuid(parsed_uid).pw_gid
                except KeyError:
                    log.warning(
                        "No se encontró GID para SUDO_UID=%d; el proceso continúa como root.",
                        parsed_uid,
                    )
                    return False

            target_uid = parsed_uid
            target_gid = parsed_gid
            target_label = f"SUDO_UID={target_uid}"

    if target_uid is None or target_gid is None:
        log.warning(
            "El proceso continúa ejecutándose como root (UID 0): especifica --drop-user "
            "o ejecuta mediante sudo para reducir privilegios tras abrir la captura."
        )
        return False

    os.setgroups([])
    os.setgid(target_gid)
    os.setuid(target_uid)
    log.info(
        "Privilegios reducidos tras abrir la captura (%s, UID=%d, GID=%d).",
        target_label,
        target_uid,
        target_gid,
    )
    return True


class PacketCapture:
    """Motor de captura de paquetes TCP/IP (IPv4 e IPv6) usando Scapy AsyncSniffer."""

    def __init__(self, max_queue_size: int = 10_000) -> None:
        if max_queue_size <= 0:
            raise ValueError("max_queue_size debe ser mayor que 0")
        self.packet_queue: queue.Queue[Any] = queue.Queue(maxsize=max_queue_size)
        self.stop_capture = threading.Event()
        self.dropped_packets: int = 0
        self._sniffer: Any = None
        self._lock = threading.Lock()

    @property
    def is_running(self) -> bool:
        """Indica si el sniffer está capturando paquetes actualmente."""
        with self._lock:
            return bool(self._sniffer is not None and getattr(self._sniffer, "running", False))

    def packet_callback(self, packet: Any) -> None:
        """Filtra paquetes IP/IPv6 + TCP y los agrega a la cola sin bloquear el hilo de captura."""
        if (IP in packet or IPv6 in packet) and TCP in packet:
            try:
                self.packet_queue.put_nowait(packet)
            except queue.Full:
                self.dropped_packets += 1

    def _stop_sniffer_locked(self) -> None:
        if self._sniffer is not None:
            sniffer = self._sniffer
            self._sniffer = None
            if getattr(sniffer, "running", False):
                sniffer.stop()

    def start_capture(self, interface: str = "eth0", bpf_filter: str = "tcp") -> None:
        """Inicia la captura asíncrona de paquetes en la interfaz indicada."""
        available = list_interfaces()
        if available and interface not in available:
            interfaces_str = ", ".join(available)
            raise ValueError(
                f"Interfaz de red '{interface}' no encontrada. "
                f"Interfaces disponibles: {interfaces_str}"
            )

        with self._lock:
            # Evita fuga de hilos si se vuelve a llamar start_capture() sin stop() previo.
            if self._sniffer is not None:
                self._stop_sniffer_locked()

            self.stop_capture.clear()
            sniffer = AsyncSniffer(
                iface=interface,
                filter=bpf_filter,
                prn=self.packet_callback,
                store=False,
            )
            try:
                sniffer.start()
            except PermissionError as exc:
                raise PermissionError(
                    f"Permisos insuficientes para capturar en '{interface}'. "
                    "Ejecuta con sudo o otorga las capacidades cap_net_raw,cap_net_admin."
                ) from exc
            self._sniffer = sniffer

    def stop(self) -> None:
        """Detiene la captura de paquetes de forma inmediata y limpia."""
        self.stop_capture.set()
        with self._lock:
            self._stop_sniffer_locked()
