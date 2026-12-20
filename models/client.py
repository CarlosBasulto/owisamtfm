"""models/client.py — Modelo de cliente Wi-Fi asociado."""
from dataclasses import dataclass


@dataclass
class WiFiClient:
    mac:              str
    associated_bssid: str
    signal:           int = -100
    probes:           list = None
    vendor:           str = ""   # fabricante según el OUI (o "MAC aleatoria")

    def __post_init__(self):
        if self.probes is None:
            self.probes = []
