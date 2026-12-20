"""
config/settings.py
Configuración global de OwisamTFM.
Adapta los paths y timeouts a tu entorno si es necesario.

Adaptador recomendado: AWUS036AXML (Realtek RTL8812BU)
  - Compatible con Kali Linux (driver rtl88x2bu-dkms)
  - Soporta modo monitor e inyección en 2.4 GHz y 5 GHz (802.11ac)
  - En Windows 11: el modo monitor no está disponible de forma nativa;
    usar Kali en WSL2 con USB passthrough (usbipd-win) o máquina virtual.
  - Instalación en Kali: sudo apt install rtl88x2bu-dkms
  - NOTA: no confundir con RTL8812AU (chip del modelo AWUS036ACH).
"""

import os

# ── Adaptador ──────────────────────────────────────────────────────────────
# Chipset Realtek RTL8812BU  (AWUS036AXML)
# En Kali: sudo apt install rtl88x2bu-dkms
# Comprobación: iw dev | grep -A1 "Interface wlan1"
ADAPTER_CHIPSET = "RTL8812BU"
ADAPTER_MODEL   = "AWUS036AXML"
ADAPTER_BANDS   = ["2.4GHz", "5GHz"]

# ── Timeouts (segundos) ────────────────────────────────────────────────────
TIMEOUT_SCAN        = 45   # tiempo de escaneo en modo monitor (airodump-ng)
TIMEOUT_HANDSHAKE   = 90   # espera máxima para captura de handshake WPA2
TIMEOUT_PMKID       = 120  # espera máxima para captura de PMKID
TIMEOUT_NMAP        = 30   # timeout de Nmap para detección de admin web
DEAUTH_COUNT        = 5    # tramas de desautenticación a enviar por salva
DEAUTH_RETRIES      = 3    # reintentos si no se captura handshake

# ── Paths de herramientas (Kali Linux) ────────────────────────────────────
AIRMON_NG       = "airmon-ng"
AIRODUMP_NG     = "airodump-ng"
AIREPLAY_NG     = "aireplay-ng"
AIRCRACK_NG     = "aircrack-ng"
HCXDUMPTOOL    = "hcxdumptool"
HCXPCAPNGTOOL  = "hcxpcapngtool"
KISMET          = "kismet"
NMAP            = "nmap"

# ── Base de datos de fabricantes (OUI) ────────────────────────────────────
# Se usa la primera que exista. En Kali: sudo apt install ieee-data
OUI_DB_PATHS = [
    "/usr/share/ieee-data/oui.txt",
    "/var/lib/ieee-data/oui.txt",
    "/usr/share/nmap/nmap-mac-prefixes",
    "/usr/share/aircrack-ng/airodump-ng-oui.txt",
    "/usr/share/wireshark/manuf",
]

# ── Directorios ────────────────────────────────────────────────────────────
BASE_DIR    = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUTPUT_DIR  = os.path.join(BASE_DIR, "output")
INPUT_DIR   = os.path.join(BASE_DIR, "input")

# ── Informe ────────────────────────────────────────────────────────────────
REPORT_JSON = "results.json"
REPORT_TXT  = "results.txt"

# ── Controles OWISAM implementados ────────────────────────────────────────
# Denominador para el cálculo de cobertura. Actualizar si se añaden módulos.
# DI-001, DI-002, TS-001, TS-002, TS-002b, TS-003, TS-004, TS-005, AP-001
TOTAL_CONTROLS = 9

# ── Umbrales de riesgo ─────────────────────────────────────────────────────
RISK_LEVELS = {
    "CRITICO": 4,
    "ALTO":    3,
    "MEDIO":   2,
    "BAJO":    1,
    "INFO":    0,
}
