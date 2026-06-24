"""
core/base_module.py
Clase base abstracta para todos los módulos de auditoría.
Define la interfaz común y los métodos de ayuda.
"""

import abc
from utils.logger import get_logger
from utils.subprocess_runner import run_cmd


class BaseModule(abc.ABC):
    """Clase base para módulos OWISAM."""

    control_id: str = "OWISAM-XX-000"
    name:        str = "Módulo base"

    def __init__(self, interface, bssid, channel,
                 timeout, output_dir, no_deauth, report):
        self.interface  = interface
        self.bssid      = bssid
        self.channel    = channel
        self.timeout    = timeout
        self.output_dir = output_dir
        self.no_deauth  = no_deauth
        self.report     = report
        self.logger     = get_logger(self.__class__.__name__)

    @abc.abstractmethod
    def run(self):
        """Ejecuta el módulo y añade hallazgos al informe."""
        ...

    # ── helpers ──────────────────────────────────────────────────────────
    def cmd(self, args: list, timeout=None):
        """Ejecuta un comando externo y devuelve (stdout, stderr, returncode)."""
        return run_cmd(args, timeout=timeout or self.timeout)

    def add_finding(self, severity, title, description, network=None):
        """Registra un hallazgo en el informe."""
        self.report.add_finding(
            control=self.control_id,
            severity=severity,
            title=title,
            description=description,
            network=network,
        )
        icon = {"CRITICO": "🔴", "ALTO": "🔴", "MEDIO": "🟡",
                "BAJO": "🟢", "INFO": "ℹ️"}.get(severity, "?")
        self.logger.info(f"  {icon} [{severity}] {title}")
