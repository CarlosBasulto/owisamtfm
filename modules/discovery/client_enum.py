"""
modules/discovery/client_enum.py
OWISAM-DI-002 — Enumeración de clientes asociados a puntos de acceso.

Reutiliza la captura CSV de airodump-ng (sección Clients) para
identificar dispositivos activos en cada red detectada.

Fingerprinting: el fabricante de cada cliente se obtiene del OUI de su MAC
(utils/oui.py). Las MACs administradas localmente se marcan como aleatorias,
ya que la aleatorización por privacidad impide conocer el fabricante.
"""

import csv
import os
import time
import subprocess
import tempfile
from collections import Counter
from core.base_module import BaseModule
from models.client import WiFiClient
from config.settings import AIRODUMP_NG, TIMEOUT_SCAN
from utils.oui import lookup_vendor, RANDOM_MAC_LABEL


class ClientEnumModule(BaseModule):
    control_id = "OWISAM-DI-002"
    name       = "Enumeración de clientes asociados"

    def run(self):
        self.logger.info("[*] Enumerando clientes asociados …")

        # Si el módulo de descubrimiento ya ejecutó una captura,
        # reutilizamos las redes del informe.
        networks = self.report.networks
        if not networks:
            self.logger.warning("[!] No hay redes en el informe. Ejecuta DI-001 primero.")
            return

        with tempfile.TemporaryDirectory() as tmpdir:
            prefix = os.path.join(tmpdir, "clients")
            cmd = [
                AIRODUMP_NG,
                "--output-format", "csv",
                "--write", prefix,
                "--band", "abg",
            ]
            if self.bssid:
                cmd += ["--bssid", self.bssid]
            cmd.append(self.interface)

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
                self.logger.warning("[!] No se generó CSV de clientes.")
                return

            clients = self._parse_clients(csv_path)

        # Asociar clientes a sus redes
        net_by_bssid = {n.bssid.upper(): n for n in networks}
        for client in clients:
            client.vendor = lookup_vendor(client.mac)
            net = net_by_bssid.get(client.associated_bssid.upper())
            label = net.essid if net else client.associated_bssid
            self.logger.info(
                f"    Cliente {client.mac}  →  {label:<24}  {client.vendor or 'fabricante desconocido'}"
            )
            self.report.add_client(client)

        self.logger.info(f"[+] {len(clients)} clientes detectados.")
        if clients:
            vendors = Counter(c.vendor or "Desconocido" for c in clients)
            breakdown = ", ".join(f"{v} ({n})" for v, n in vendors.most_common())
            randomized = vendors.get(RANDOM_MAC_LABEL, 0)
            self.add_finding(
                "INFO",
                f"{len(clients)} cliente(s) activo(s) identificados",
                "Se han detectado dispositivos asociados a puntos de acceso "
                "en el entorno. Esta información es útil para ataques dirigidos "
                f"de captura de handshake. Fabricantes: {breakdown}. "
                f"{randomized} cliente(s) usan MAC aleatoria, lo que impide "
                "identificar su fabricante.",
            )

    # ──────────────────────────────────────────────────────────────────────
    def _parse_clients(self, csv_path: str):
        clients = []
        in_client_section = False
        with open(csv_path, encoding="utf-8", errors="replace") as f:
            reader = csv.reader(f)
            for row in reader:
                if not row:
                    continue
                if row[0].strip() == "Station MAC":
                    in_client_section = True
                    continue
                if not in_client_section:
                    continue
                if len(row) < 6:
                    continue
                try:
                    mac   = row[0].strip()
                    assoc = row[5].strip()
                    if mac and len(mac) == 17 and assoc and assoc != "(not associated)":
                        clients.append(WiFiClient(mac=mac, associated_bssid=assoc))
                except IndexError:
                    continue
        return clients
