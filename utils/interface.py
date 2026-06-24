"""
utils/interface.py
Gestión del adaptador Wi-Fi y modo monitor.

Compatible con AWUS036AXML (RTL8812AU):
  - Kali Linux: usa airmon-ng (requiere driver rtl8812au-dkms).
  - Windows 11: modo monitor no disponible nativamente; requiere
    Kali en WSL2 con USB passthrough o máquina virtual dedicada.
"""

import os
import subprocess
import shutil
from utils.logger import get_logger
from config.settings import AIRMON_NG

logger = get_logger("interface")


def check_root() -> bool:
    return os.geteuid() == 0


def check_interface_exists(iface: str) -> bool:
    try:
        out = subprocess.check_output(["iw", "dev"], stderr=subprocess.DEVNULL)
        return iface.encode() in out
    except (subprocess.CalledProcessError, FileNotFoundError):
        return os.path.exists(f"/sys/class/net/{iface}")


class InterfaceManager:
    """Activa y desactiva el modo monitor en la interfaz indicada."""

    def __init__(self, interface: str):
        self.interface = interface
        self._mon_iface = None

    def enable_monitor(self) -> str | None:
        """
        Activa el modo monitor.
        Intenta airmon-ng primero; si falla, usa iw directamente.
        Devuelve el nombre de la interfaz en modo monitor o None si falla.
        """
        # Matar procesos que puedan interferir
        if shutil.which(AIRMON_NG):
            subprocess.run(
                [AIRMON_NG, "check", "kill"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            result = subprocess.run(
                [AIRMON_NG, "start", self.interface],
                capture_output=True, text=True,
            )
            # airmon-ng devuelve el nombre de la interfaz mon (ej. wlan1mon)
            for line in result.stdout.splitlines():
                if "monitor mode" in line.lower() and "enabled on" in line.lower():
                    parts = line.split()
                    self._mon_iface = parts[-1].strip("])")
                    return self._mon_iface
            # Fallback: nombre convencional
            self._mon_iface = f"{self.interface}mon"
            return self._mon_iface

        # Método alternativo con iw
        try:
            subprocess.run(
                ["ip", "link", "set", self.interface, "down"],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            subprocess.run(
                ["iw", self.interface, "set", "monitor", "none"],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            subprocess.run(
                ["ip", "link", "set", self.interface, "up"],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            self._mon_iface = self.interface
            return self._mon_iface
        except subprocess.CalledProcessError as e:
            logger.error(f"Error activando modo monitor: {e}")
            return None

    def disable_monitor(self, mon_iface: str):
        """Restaura la interfaz a modo managed."""
        if shutil.which(AIRMON_NG):
            subprocess.run(
                [AIRMON_NG, "stop", mon_iface],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
        else:
            subprocess.run(
                ["ip", "link", "set", mon_iface, "down"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            subprocess.run(
                ["iw", mon_iface, "set", "type", "managed"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            subprocess.run(
                ["ip", "link", "set", mon_iface, "up"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
        logger.info(f"[+] Interfaz {mon_iface} restaurada a modo managed.")
