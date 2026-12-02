# Real-Time Intrusion Detection System (`realtime-ids`)

Sistema de Detección de Intrusiones (IDS) híbrido en tiempo real escrito en Python con **Scapy**, **NumPy** y **scikit-learn**, basado en la arquitectura de la guía de freeCodeCamp (*How to Build a Real-Time Intrusion Detection System with Python and Open-Source Libraries*), con mejoras de estabilidad, detección por ventana deslizante, rotación de logs y notificaciones opcionales por **Telegram**.

## Arquitectura

El sistema consta de cuatro componentes principales coordinados por `IntrusionDetectionSystem`:

1. **`PacketCapture` (`capture.py`)**: Captura paquetes IP/TCP de forma asíncrona con `scapy.all.AsyncSniffer`, usando una cola acotada (`queue.Queue`) para evitar crecimiento descontrolado de memoria y cierre limpio ante `Ctrl+C`.
2. **`TrafficAnalyzer` (`analyzer.py`)**: Extrae métricas por flujo 4-tupla `(src_ip, dst_ip, src_port, dst_port)` (protegidas contra división por cero en el primer paquete) y mantiene ventanas deslizantes para detectar patrones agregados como *SYN floods* distribuidos y escaneos de múltiples puertos.
3. **`DetectionEngine` (`detector.py`)**: Motor híbrido que combina:
   - **Detección basada en firmas**: reglas para `syn_flood` y `port_scan`.
   - **Detección basada en anomalías**: modelo `IsolationForest` de `scikit-learn` con entrenamiento reproducible (`train_default_baseline` o `train_anomaly_detector`).
4. **`AlertSystem` (`alerts.py`)**: Registra alertas estructuradas en JSON con rotación de archivos (`RotatingFileHandler`), escalado automático `WARNING` → `CRITICAL` (cuando `confidence > 0.8`) y notificadores extensibles, incluyendo **`TelegramNotifier`** con *cooldown* anti-spam.

## Instalación

Se recomienda usar Python 3.12 (o >= 3.10):

```bash
cd /home/peterjcm/Proyectos/realtime-ids
python3.12 -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -e ".[dev]"
```

## Uso

### 1. Modo simulado (sin permisos `root`)

Ejecuta una simulación con paquetes sintéticos (tráfico normal, ráfaga *SYN flood*, escaneo de puertos y paquete anómalo):

```bash
.venv/bin/realtime-ids mock
```

Puedes indicar un archivo de log distinto:

```bash
.venv/bin/realtime-ids mock --log-file /tmp/ids_alerts.log
```

### 2. Listar interfaces de red

```bash
.venv/bin/realtime-ids --list-interfaces
```

### 3. Monitoreo en tiempo real (`live`)

La captura de paquetes en Linux requiere privilegios (`sudo` o capacidades `cap_net_raw,cap_net_admin`):

```bash
sudo .venv/bin/realtime-ids live --interface eth0
```

Opciones útiles:

```bash
sudo .venv/bin/realtime-ids live \
  --interface enp3s0 \
  --log-file ids_alerts.log \
  --syn-threshold 100 \
  --syn-window-count 20 \
  --port-scan-ports 10 \
  --anomaly-threshold -0.5
```

### 4. Alertas por Telegram

1. Crea un bot con [@BotFather](https://t.me/BotFather) y copia el token.
2. Obtén tu `chat_id` (por ejemplo enviando un mensaje al bot y consultando `getUpdates`, o con un bot de ID).
3. Exporta las variables de entorno (o guárdalas en un archivo `.env` local; consulta `.env.example`):

```bash
export TELEGRAM_BOT_TOKEN="123456789:tu_token_aqui"
export TELEGRAM_CHAT_ID="987654321"
```

4. Activa el envío por Telegram con `--telegram` (compatible tanto con `live` como con `mock`):

```bash
.venv/bin/realtime-ids mock --telegram --telegram-min-confidence 0.8 --telegram-cooldown 30
```

También puedes pasar un archivo `.env` explícito con `--env-file .env`.
El notificador incluye:
- **Filtro por confianza mínima** (`--telegram-min-confidence`, por defecto `0.8`, es decir, alertas críticas/altas).
- **Cooldown anti-spam** (`--telegram-cooldown`, por defecto `60` segundos por combinación de tipo de amenaza, regla e IP origen) para evitar inundar tu chat durante un ataque.
- **Tolerancia a fallos**: si Telegram no responde o no hay red, registra el error en el log sin detener el IDS.

## Pruebas y Calidad de Código

```bash
.venv/bin/pytest -v
.venv/bin/ruff check .
.venv/bin/mypy src
```

## Consideraciones de Seguridad

- Este proyecto es un prototipo educativo/práctico y no sustituye a soluciones empresariales como **Snort** o **Suricata** en producción.
- Ejecuta la captura en vivo con los privilegios mínimos necesarios y protege los archivos de log y el archivo `.env` (`chmod 600 .env`).
- Nunca subas tu `TELEGRAM_BOT_TOKEN` ni el archivo `.env` al repositorio (`.env` está incluido en `.gitignore`).
