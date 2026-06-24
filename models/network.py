"""models/network.py — Modelo de red Wi-Fi auditada."""
from dataclasses import dataclass, field


@dataclass
class WiFiNetwork:
    bssid:    str
    essid:    str
    channel:  int
    security: str
    signal:   int = -100
    band:     str = ""

    def __post_init__(self):
        # Inferir banda por canal
        if not self.band:
            self.band = "5GHz" if self.channel > 14 else "2.4GHz"
