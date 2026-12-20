"""
modules/discovery/network_scan.py
OWISAM-DI-001 — Descubrimiento de redes Wi-Fi (2.4 GHz y 5 GHz).

Usa airodump-ng para escanear el entorno y clasifica las redes
según su protocolo de seguridad (OPN, WEP, WPA2, WPA3-SAE).
El AWUS036AXML (RTL8812BU) soporta ambas bandas simultáneamente (2.4 GHz y 5 GHz, 802.11ac).
"""

import csv
import os
import time
import subprocess
import tempfile
from core.base_module import BaseModule
from models.network import WiFiNetwork
from config.settings import AIRODUMP_NG, TIMEOUT_SCAN


class NetworkScanModule(BaseModule):
    control_id = "OWISAM-DI-001"
    name       = "Descubrimiento de redes Wi-Fi"

    def run(self):
        self.logger.info(f"[*] Escaneando redes durante {TIMEOUT_SCAN}s …")

        with tempfile.TemporaryDirectory() as tmpdir:
            prefix = os.path.join(tmpdir, "scan")
            cmd = [
                AIRODUMP_NG,
                "--output-format", "csv",
                "--write", prefix,
                "--band", "abg",   # 2.4 GHz + 5 GHz
            ]
            if self.bssid:
                cmd += ["--bssid", self.bssid]
            if self.channel:
                cmd += ["--channel", str(self.channel)]
            cmd.append(self.interface)

            # Ejecutar durante TIMEOUT_SCAN segundos
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            time.sleep(TIMEOUT_SCAN)
            proc.terminate()
            proc.wait()

            csv_path = f"{prefix}-01.csv"
            if not os.path.exists(csv_path):
                self.logger.warning(
                    "[!] No se generó el CSV de airodump-ng. "
                    "Verificar que el adaptador está en modo monitor y soporta --band abg. "
                    "Para RTL8812BU: sudo airmon-ng start wlan1"
                )
                return

            networks = self._parse_csv(csv_path)

        self.logger.info(f"[+] {len(networks)} redes detectadas.")
        for net in networks:
            self.logger.info(
                f"    {net.bssid}  ch:{net.channel:<3}  "
                f"{net.security:<12}  {net.essid}"
            )
            self.report.add_network(net)
            # Clasificar hallazgo según cifrado
            if net.security in ("OPN", ""):
                self.add_finding(
                    "ALTO",
                    f"Red abierta detectada: {net.essid}",
                    f"La red '{net.essid}' ({net.bssid}) no usa cifrado. "
                    "Cualquier cliente en rango puede capturar el tráfico.",
                    network=net.bssid,
                )
            elif "WEP" in net.security:
                self.add_finding(
                    "CRITICO",
                    f"Cifrado WEP obsoleto: {net.essid}",
                    f"La red '{net.essid}' usa WEP, roto desde 2001. "
                    "La clave puede recuperarse en minutos.",
                    network=net.bssid,
                )
            else:
                self.add_finding(
                    "INFO",
                    f"Red {net.security}: {net.essid}",
                    f"Red detectada con cifrado {net.security}.",
                    network=net.bssid,
                )

    # ──────────────────────────────────────────────────────────────────────
    def _parse_csv(self, csv_path: str):
        """
        Parsea el CSV de airodump-ng.
        El formato tiene dos secciones: APs y Clients, separadas por línea vacía.
        """
        networks = []
        with open(csv_path, encoding="utf-8", errors="replace") as f:
            reader = csv.reader(f)
            in_ap_section = True
            for row in reader:
                if not row or row[0].strip() == "":
                    in_ap_section = False
                    continue
                if row[0].strip().startswith("BSSID"):
                    continue  # cabecera
                if not in_ap_section:
                    break
                if len(row) < 14:
                    continue
                try:
                    bssid    = row[0].strip()
                    channel  = int(row[3].strip()) if row[3].strip().lstrip("-").isdigit() else 0
                    security = row[5].strip()
                    essid    = row[13].strip() if len(row) > 13 else ""
                    power    = int(row[8].strip()) if row[8].strip().lstrip("-").isdigit() else -100
                    if bssid and len(bssid) == 17:
                        networks.append(WiFiNetwork(
                            bssid=bssid,
                            essid=essid,
                            channel=channel,
                            security=security,
                            signal=power,
                        ))
                except (ValueError, IndexError):
                    continue
        return networks
