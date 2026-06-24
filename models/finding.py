"""models/finding.py — Modelo de hallazgo de auditoría."""
from dataclasses import dataclass, field
import datetime


@dataclass
class Finding:
    control:     str
    severity:    str          # CRITICO | ALTO | MEDIO | BAJO | INFO
    title:       str
    description: str
    network:     str  = None  # BSSID o IP afectada
    timestamp:   str  = field(default_factory=lambda: datetime.datetime.now().isoformat(timespec="seconds"))

    @property
    def severity_score(self) -> int:
        return {"CRITICO": 4, "ALTO": 3, "MEDIO": 2, "BAJO": 1, "INFO": 0}.get(self.severity, 0)

    def to_dict(self) -> dict:
        return {
            "control":     self.control,
            "severity":    self.severity,
            "title":       self.title,
            "description": self.description,
            "network":     self.network,
            "timestamp":   self.timestamp,
        }
