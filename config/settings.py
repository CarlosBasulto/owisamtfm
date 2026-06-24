"""
config/settings.py
Configuración global de OwisamTFM.
Adapta los paths y timeouts a tu entorno si es necesario.

Adaptador recomendado: AWUS036AXML (Realtek RTL8812AU)
  - Compatible con Kali Linux y Windows 11 (con driver externo)
  - Soporta modo monitor e inyección en 2.4 GHz y 5 GHz (802.11ac)
  - En Windows 11: instalar driver v1030.6.1030.2021 de Alfa Network
    y usar wlanapi o Acrylic Wi-Fi; la captura activa requiere Kali.
"""

import os

# ── Adaptador ──────────────────────────────────────────────────────────────
# Chipset Realtek RTL8812AU  (AWUS036AXML)
# En Kali: sudo apt install realtek-rtl88xxau-dkms
# Comprobación: iw dev | grep -A1 "Interface wlan1"
ADAPTER_CHIPSET = "RTL8812AU"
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

# ── Directorios ────────────────────────────────────────────────────────────
BASE_DIR    = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUTPUT_DIR  = os.path.join(BASE_DIR, "output")
INPUT_DIR   = os.path.join(BASE_DIR, "input")

# ── Informe ────────────────────────────────────────────────────────────────
REPORT_JSON = "results.json"
REPORT_TXT  = "results.txt"

# ── Umbrales de riesgo ─────────────────────────────────────────────────────
RISK_LEVELS = {
    "CRITICO": 4,
    "ALTO":    3,
    "MEDIO":   2,
    "BAJO":    1,
    "INFO":    0,
}
