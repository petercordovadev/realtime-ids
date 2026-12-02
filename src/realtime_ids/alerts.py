from __future__ import annotations

import json
import logging
import math
import os
import queue
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any
from urllib import error as urllib_error
from urllib import request as urllib_request

from realtime_ids.models import AlertRecord, PacketInfo, TelegramConfig, Threat

AlertNotifier = Callable[[AlertRecord], Any]
_CooldownKey = tuple[str, str, str]
_QueueItem = tuple[AlertRecord, _CooldownKey, float]

_module_logger = logging.getLogger(__name__)


def _format_host_port(host: str | None, port: int | None) -> str:
    label = host or "desconocida"
    if port is None:
        return label
    if ":" in label and not label.startswith("["):
        return f"[{label}]:{port}"
    return f"{label}:{port}"


def load_env_file(env_path: str | Path) -> dict[str, str]:
    """Lee pares CLAVE=VALOR simples desde un archivo .env sin sobrescribir os.environ."""
    path = Path(env_path)
    loaded: dict[str, str] = {}
    if not path.is_file():
        return loaded

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key:
            loaded[key] = value
    return loaded


class _TelegramDeliveryError(RuntimeError):
    """Error interno de entrega a Telegram con información opcional de Retry-After."""

    def __init__(self, message: str, retry_after: float | None = None) -> None:
        super().__init__(message)
        self.retry_after = retry_after


class TelegramNotifier:
    """Envía alertas del IDS a Telegram de forma asíncrona mediante una cola acotada.

    Incluye hilo worker daemon dedicado, cooldown por destino/origen, backoff exponencial,
    circuit breaker temporal ante fallos o HTTP 429 y sanitización del token en errores.
    """

    API_BASE_URL = "https://api.telegram.org"

    def __init__(
        self,
        bot_token: str,
        chat_id: str,
        min_confidence: float = 0.8,
        cooldown_seconds: float = 60.0,
        timeout_seconds: float = 5.0,
        max_queue_size: int = 256,
        backoff_base_seconds: float = 1.0,
        backoff_max_seconds: float = 60.0,
        failure_threshold: int = 3,
        circuit_open_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
        error_logger: logging.Logger | None = None,
    ) -> None:
        token = bot_token.strip()
        target_chat = chat_id.strip()
        if not token:
            raise ValueError("TELEGRAM_BOT_TOKEN no puede estar vacío")
        if any(ch.isspace() or ch in "/?#" for ch in token):
            raise ValueError("TELEGRAM_BOT_TOKEN contiene caracteres inválidos")
        if not target_chat:
            raise ValueError("TELEGRAM_CHAT_ID no puede estar vacío")
        if not math.isfinite(min_confidence) or not (0.0 <= min_confidence <= 1.0):
            raise ValueError("min_confidence debe estar entre 0.0 y 1.0")
        if not math.isfinite(cooldown_seconds) or cooldown_seconds < 0:
            raise ValueError("cooldown_seconds no puede ser negativo")
        if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds debe ser mayor que 0")
        if max_queue_size <= 0:
            raise ValueError("max_queue_size debe ser mayor que 0")
        if not math.isfinite(backoff_base_seconds) or backoff_base_seconds <= 0:
            raise ValueError("backoff_base_seconds debe ser mayor que 0")
        if not math.isfinite(backoff_max_seconds) or backoff_max_seconds < backoff_base_seconds:
            raise ValueError("backoff_max_seconds debe ser mayor o igual que backoff_base_seconds")
        if failure_threshold <= 0:
            raise ValueError("failure_threshold debe ser mayor que 0")
        if not math.isfinite(circuit_open_seconds) or circuit_open_seconds <= 0:
            raise ValueError("circuit_open_seconds debe ser mayor que 0")

        self._bot_token = token
        self.chat_id = target_chat
        self.min_confidence = min_confidence
        self.cooldown_seconds = cooldown_seconds
        self.timeout_seconds = timeout_seconds
        self.max_queue_size = max_queue_size
        self.backoff_base_seconds = backoff_base_seconds
        self.backoff_max_seconds = backoff_max_seconds
        self.failure_threshold = failure_threshold
        self.circuit_open_seconds = circuit_open_seconds
        self._clock = clock
        self._error_logger = error_logger

        self._queue: queue.Queue[_QueueItem | None] = queue.Queue(maxsize=max_queue_size)
        self._lock = threading.Lock()
        self._idle_cond = threading.Condition(self._lock)
        self._worker: threading.Thread | None = None
        self._closed: bool = False
        self._pending: int = 0

        self._last_sent: dict[_CooldownKey, float] = {}
        self._consecutive_failures: int = 0
        self._backoff_until: float = 0.0
        self._circuit_open_until: float = 0.0

        self.sent_count: int = 0
        self.failed_count: int = 0
        self.dropped_count: int = 0

    @classmethod
    def from_config(
        cls,
        config: TelegramConfig,
        env_file: str | Path | None = None,
    ) -> TelegramNotifier:
        """Crea un notificador resolviendo credenciales desde config, os.environ o un .env."""
        file_vars = load_env_file(env_file) if env_file is not None else {}
        bot_token = (
            config.bot_token
            or os.environ.get("TELEGRAM_BOT_TOKEN")
            or file_vars.get("TELEGRAM_BOT_TOKEN")
            or ""
        )
        chat_id = (
            config.chat_id
            or os.environ.get("TELEGRAM_CHAT_ID")
            or file_vars.get("TELEGRAM_CHAT_ID")
            or ""
        )
        if not bot_token or not chat_id:
            raise ValueError(
                "Faltan credenciales de Telegram. Define TELEGRAM_BOT_TOKEN y "
                "TELEGRAM_CHAT_ID en el entorno o en un archivo .env."
            )
        return cls(
            bot_token=bot_token,
            chat_id=chat_id,
            min_confidence=config.min_confidence,
            cooldown_seconds=config.cooldown_seconds,
            timeout_seconds=config.timeout_seconds,
            max_queue_size=config.max_queue_size,
            backoff_base_seconds=config.backoff_base_seconds,
            backoff_max_seconds=config.backoff_max_seconds,
            failure_threshold=config.failure_threshold,
            circuit_open_seconds=config.circuit_open_seconds,
        )

    @property
    def consecutive_failures(self) -> int:
        with self._lock:
            return self._consecutive_failures

    @property
    def is_circuit_open(self) -> bool:
        with self._lock:
            return self._clock() < self._circuit_open_until

    @property
    def backoff_until(self) -> float:
        with self._lock:
            return self._backoff_until

    def set_error_logger(self, logger: logging.Logger) -> None:
        """Asocia un logger para registrar errores asíncronos de entrega."""
        with self._lock:
            self._error_logger = logger

    def _scrub_secret(self, message: str) -> str:
        return message.replace(self._bot_token, "[REDACTED]")

    def _log_error(self, fmt: str, *args: object) -> None:
        logger = self._error_logger if self._error_logger is not None else _module_logger
        logger.error(fmt, *args)

    def format_message(self, alert: AlertRecord) -> str:
        """Formatea el registro de alerta como mensaje legible para Telegram."""
        severity = "CRÍTICA" if alert["confidence"] > 0.8 else "MEDIA"
        icon = "🚨" if alert["confidence"] > 0.8 else "⚠️"
        details = alert["details"]

        source = _format_host_port(alert["source_ip"], alert["source_port"])
        destination = _format_host_port(alert["destination_ip"], alert["destination_port"])

        lines = [
            f"{icon} [{severity}] Alerta IDS ({alert['threat_type'].upper()})",
        ]
        if "rule" in details:
            lines.append(f"Regla: {details['rule']}")
        if "score" in details:
            lines.append(f"Score de anomalía: {details['score']:.4f}")
        lines.extend(
            [
                f"Confianza: {alert['confidence']:.2f}",
                f"Origen: {source}",
                f"Destino: {destination}",
            ]
        )
        if "sample_sources" in details and details["sample_sources"]:
            sample_str = ", ".join(details["sample_sources"][:5])
            lines.append(f"Fuentes (muestra): {sample_str}")
        if "description" in details:
            lines.append(f"Detalle: {details['description']}")
        lines.append(f"Fecha (UTC): {alert['timestamp']}")
        return "\n".join(lines)

    def _cooldown_key(self, alert: AlertRecord) -> _CooldownKey:
        rule_or_kind = str(alert["details"].get("rule", alert["threat_type"]))
        if rule_or_kind == "syn_flood":
            dst_ip = alert["destination_ip"] or "unknown"
            dst_port = alert["destination_port"]
            scope = _format_host_port(dst_ip, dst_port) if dst_port is not None else dst_ip
        else:
            scope = alert["source_ip"] or "unknown"
        return (alert["threat_type"], rule_or_kind, scope)

    def _prune_cooldowns(self, now: float, max_entries: int = 10_000) -> None:
        if len(self._last_sent) < max_entries:
            return
        expired = [k for k, ts in self._last_sent.items() if (now - ts) >= self.cooldown_seconds]
        for k in expired:
            self._last_sent.pop(k, None)
        while len(self._last_sent) >= max_entries:
            oldest_key = next(iter(self._last_sent))
            self._last_sent.pop(oldest_key, None)

    def _ensure_worker_locked(self) -> None:
        if self._worker is None or not self._worker.is_alive():
            self._worker = threading.Thread(
                target=self._worker_loop,
                name="telegram-notifier",
                daemon=True,
            )
            self._worker.start()

    def _parse_retry_after(self, exc: urllib_error.HTTPError) -> float | None:
        headers = getattr(exc, "headers", None)
        if headers is None:
            return None
        raw = headers.get("Retry-After")
        if raw is None:
            return None
        try:
            parsed = float(str(raw).strip())
        except ValueError:
            return None
        if not math.isfinite(parsed) or parsed <= 0:
            return None
        return min(parsed, self.backoff_max_seconds)

    def _deliver(self, alert: AlertRecord) -> None:
        payload = json.dumps(
            {
                "chat_id": self.chat_id,
                "text": self.format_message(alert),
            }
        ).encode("utf-8")

        url = f"{self.API_BASE_URL}/bot{self._bot_token}/sendMessage"
        req = urllib_request.Request(
            url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib_request.urlopen(req, timeout=self.timeout_seconds) as response:
                status_code = int(getattr(response, "status", 200))
                if status_code >= 400:
                    raise _TelegramDeliveryError(f"Telegram API devolvió HTTP {status_code}")
        except _TelegramDeliveryError:
            raise
        except urllib_error.HTTPError as exc:
            retry_after = self._parse_retry_after(exc) if exc.code == 429 else None
            raise _TelegramDeliveryError(
                f"Telegram API respondió con HTTP {exc.code}",
                retry_after=retry_after,
            ) from None
        except urllib_error.URLError as exc:
            sanitized_reason = self._scrub_secret(str(exc.reason))
            raise _TelegramDeliveryError(
                f"Error de red al conectar con Telegram: {sanitized_reason}"
            ) from None
        except Exception as exc:
            sanitized_msg = self._scrub_secret(str(exc))
            raise _TelegramDeliveryError(
                f"Error inesperado al enviar alerta a Telegram: {sanitized_msg}"
            ) from None

    def _worker_loop(self) -> None:
        while True:
            item = self._queue.get()
            if item is None:
                self._queue.task_done()
                break

            alert, key, enqueued_at = item
            try:
                skip_delivery = False
                with self._lock:
                    now = self._clock()
                    if now < self._circuit_open_until or now < self._backoff_until:
                        self.dropped_count += 1
                        if self._last_sent.get(key) == enqueued_at:
                            self._last_sent.pop(key, None)
                        skip_delivery = True

                if skip_delivery:
                    continue

                try:
                    self._deliver(alert)
                except _TelegramDeliveryError as exc:
                    sanitized = self._scrub_secret(str(exc))
                    self._log_error("Error enviando alerta mediante notificador: %s", sanitized)
                    with self._lock:
                        now = self._clock()
                        self.failed_count += 1
                        self._consecutive_failures += 1
                        exp_delay = min(
                            self.backoff_base_seconds * (2 ** (self._consecutive_failures - 1)),
                            self.backoff_max_seconds,
                        )
                        delay = (
                            max(exp_delay, exc.retry_after)
                            if exc.retry_after is not None
                            else exp_delay
                        )
                        self._backoff_until = max(self._backoff_until, now + delay)
                        if self._consecutive_failures >= self.failure_threshold:
                            self._circuit_open_until = max(
                                self._circuit_open_until,
                                now + self.circuit_open_seconds,
                            )
                        if self._last_sent.get(key) == enqueued_at:
                            self._last_sent.pop(key, None)
                else:
                    with self._lock:
                        self.sent_count += 1
                        self._consecutive_failures = 0
                        self._backoff_until = 0.0
                        self._circuit_open_until = 0.0
            finally:
                with self._idle_cond:
                    self._pending = max(0, self._pending - 1)
                    if self._pending == 0:
                        self._idle_cond.notify_all()
                self._queue.task_done()

    def enqueue(self, alert: AlertRecord) -> bool:
        """Encola la alerta sin bloquear el hilo llamante respetando confianza, cooldown y CB."""
        if alert["confidence"] < self.min_confidence:
            return False

        with self._lock:
            if self._closed:
                return False

            now = self._clock()
            if now < self._circuit_open_until or now < self._backoff_until:
                self.dropped_count += 1
                return False

            self._prune_cooldowns(now)
            key = self._cooldown_key(alert)
            last_sent = self._last_sent.get(key)
            if last_sent is not None and (now - last_sent) < self.cooldown_seconds:
                return False

            self._ensure_worker_locked()
            try:
                self._queue.put_nowait((alert, key, now))
            except queue.Full:
                self.dropped_count += 1
                self._log_error(
                    "Cola de notificaciones Telegram llena (maxsize=%d); alerta descartada.",
                    self.max_queue_size,
                )
                return False

            self._last_sent[key] = now
            self._pending += 1
            return True

    def send(self, alert: AlertRecord) -> bool:
        """Encola la alerta de forma no bloqueante para envío asíncrono por el hilo worker."""
        return self.enqueue(alert)

    def flush(self, timeout: float = 5.0) -> bool:
        """Espera hasta que todas las alertas encoladas hayan sido procesadas por el worker."""
        deadline = time.monotonic() + max(timeout, 0.0)
        with self._idle_cond:
            while self._pending > 0:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._idle_cond.wait(timeout=remaining)
            return True

    def close(self, timeout: float = 5.0) -> None:
        """Detiene limpiamente el hilo worker drenando la cola hasta `timeout` segundos."""
        worker: threading.Thread | None = None
        with self._lock:
            if self._closed and (self._worker is None or not self._worker.is_alive()):
                return
            self._closed = True
            worker = self._worker
            if worker is not None and worker.is_alive():
                while True:
                    try:
                        self._queue.put_nowait(None)
                        break
                    except queue.Full:
                        try:
                            evicted = self._queue.get_nowait()
                        except queue.Empty:
                            continue
                        if evicted is not None:
                            self._pending = max(0, self._pending - 1)
                            self.dropped_count += 1
                            self._queue.task_done()
                if self._pending == 0:
                    self._idle_cond.notify_all()

        if worker is not None and worker.is_alive():
            worker.join(timeout=max(timeout, 0.0))
            with self._lock:
                if not worker.is_alive():
                    self._worker = None

    def reopen(self) -> None:
        """Permite reutilizar el notificador después de haber llamado a `close()`."""
        with self._lock:
            if self._worker is None or not self._worker.is_alive():
                self._worker = None
                self._closed = False

    def __call__(self, alert: AlertRecord) -> bool:
        return self.enqueue(alert)


class AlertSystem:
    """Registra alertas estructuradas en JSON con rotación de archivos y notificadores externos."""

    def __init__(
        self,
        log_file: str | Path = "ids_alerts.log",
        max_bytes: int = 5 * 1024 * 1024,
        backup_count: int = 3,
        console_output: bool = False,
        notifiers: Sequence[AlertNotifier] | None = None,
    ) -> None:
        if max_bytes <= 0:
            raise ValueError("max_bytes debe ser mayor que 0")
        if backup_count < 0:
            raise ValueError("backup_count no puede ser negativo")

        self.log_file = Path(log_file)
        self._max_bytes = max_bytes
        self._backup_count = backup_count
        self._console_output = console_output

        self.logger = logging.getLogger(f"IDS_Alerts.{id(self)}")
        self.logger.setLevel(logging.INFO)
        self.logger.propagate = False
        self._clear_handlers()
        self._setup_handlers()

        self.notifiers: list[AlertNotifier] = []
        if notifiers is not None:
            for notifier in notifiers:
                self.add_notifier(notifier)
        self.alert_count: int = 0

    def _setup_handlers(self) -> None:
        if self.log_file.parent and str(self.log_file.parent) != ".":
            self.log_file.parent.mkdir(parents=True, exist_ok=True)

        formatter = logging.Formatter("%(asctime)s - %(levelname)s - %(message)s")

        file_handler = RotatingFileHandler(
            filename=str(self.log_file),
            maxBytes=self._max_bytes,
            backupCount=self._backup_count,
            encoding="utf-8",
        )
        file_handler.setFormatter(formatter)
        self.logger.addHandler(file_handler)

        if self._console_output:
            stream_handler = logging.StreamHandler()
            stream_handler.setFormatter(formatter)
            self.logger.addHandler(stream_handler)

    def _clear_handlers(self) -> None:
        for handler in list(self.logger.handlers):
            handler.flush()
            handler.close()
            self.logger.removeHandler(handler)

    def ensure_open(self) -> None:
        """Re-inicializa handlers de logging y notificadores cerrados al reutilizar el IDS."""
        if not self.logger.handlers:
            self._setup_handlers()
        for notifier in self.notifiers:
            reopen_fn = getattr(notifier, "reopen", None)
            if callable(reopen_fn):
                reopen_fn()

    def add_notifier(self, notifier: AlertNotifier) -> None:
        """Agrega un notificador adicional (por ejemplo Telegram, Slack o SIEM)."""
        set_logger_fn = getattr(notifier, "set_error_logger", None)
        if callable(set_logger_fn):
            set_logger_fn(self.logger)
        self.notifiers.append(notifier)

    def generate_alert(
        self,
        threat: Threat,
        packet_info: PacketInfo | Mapping[str, Any],
    ) -> AlertRecord:
        """Crea, registra (en un único nivel) y despacha una alerta estructurada en JSON."""
        self.ensure_open()

        confidence = float(threat.get("confidence", 0.0))
        source_ip = packet_info.get("source_ip")
        destination_ip = packet_info.get("destination_ip")
        source_port = packet_info.get("source_port")
        destination_port = packet_info.get("destination_port")

        alert = AlertRecord(
            timestamp=datetime.now(timezone.utc).isoformat(),
            threat_type=threat["type"],
            source_ip=str(source_ip) if source_ip is not None else None,
            destination_ip=str(destination_ip) if destination_ip is not None else None,
            source_port=int(source_port) if source_port is not None else None,
            destination_port=int(destination_port) if destination_port is not None else None,
            confidence=confidence,
            details=threat,
        )

        serialized = json.dumps(alert, ensure_ascii=False)
        if confidence > 0.8:
            self.logger.critical(serialized)
        else:
            self.logger.warning(serialized)

        self.alert_count += 1

        for notifier in self.notifiers:
            try:
                notifier(alert)
            except Exception as exc:
                self.logger.error("Error enviando alerta mediante notificador: %s", exc)

        return alert

    def close(self, timeout: float = 5.0) -> None:
        """Cierra los notificadores asíncronos y luego vacía y cierra los handlers de logging."""
        for notifier in self.notifiers:
            close_fn = getattr(notifier, "close", None)
            if callable(close_fn):
                try:
                    close_fn(timeout=timeout)
                except TypeError:
                    close_fn()
                except Exception as exc:
                    self.logger.error("Error cerrando notificador: %s", exc)
        self._clear_handlers()

    def __enter__(self) -> AlertSystem:
        self.ensure_open()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
