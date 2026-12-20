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
    # Fingerprinting del dispositivo (DI-001)
    vendor:   str = ""                          # fabricante según el OUI del BSSID
    model:    str = ""                          # modelo anunciado en el WPS IE
    wps:      dict = field(default_factory=dict)  # atributos WPS (vacío = sin WPS)

    def __post_init__(self):
        # Inferir banda por canal
        if not self.band:
            self.band = "5GHz" if self.channel > 14 else "2.4GHz"

    @property
    def device_label(self) -> str:
        """Texto legible del dispositivo: 'Fabricante Modelo' o lo que se conozca."""
        maker = self.wps.get("manufacturer") or self.vendor
        return " ".join(p for p in (maker, self.model) if p)
