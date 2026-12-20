"""
modules/discovery/network_scan.py
OWISAM-DI-001 — Descubrimiento de redes Wi-Fi (2.4 GHz y 5 GHz).

Usa airodump-ng para escanear el entorno y clasifica las redes
según su protocolo de seguridad (OPN, WEP, WPA2, WPA3-SAE).
El AWUS036AXML (RTL8812BU) soporta ambas bandas simultáneamente (2.4 GHz y 5 GHz, 802.11ac).

Fingerprinting pasivo del dispositivo (sin asociarse a la red):
  - Fabricante: OUI del BSSID contra la base de datos IEEE (utils/oui.py).
  - Modelo: atributos del WPS IE en beacons y probe responses (utils/wps.py).
  - Si el AP anuncia WPS, se registra también como hallazgo.
"""

import csv
import os
import time
import subprocess
import tempfile
from core.base_module import BaseModule
from models.network import WiFiNetwork
from config.settings import AIRODUMP_NG, TIMEOUT_SCAN
from utils.oui import lookup_ap_vendor, is_identified
from utils.wps import extract_wps_from_pcap, SCAPY_OK


class NetworkScanModule(BaseModule):
    control_id = "OWISAM-DI-001"
    name       = "Descubrimiento de redes Wi-Fi"

    def run(self):
        self.logger.info(f"[*] Escaneando redes durante {TIMEOUT_SCAN}s …")

        with tempfile.TemporaryDirectory() as tmpdir:
            prefix = os.path.join(tmpdir, "scan")
            cmd = [
                AIRODUMP_NG,
                "--output-format", "csv,pcap",   # pcap: WPS IE para fingerprinting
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
            if not networks:
                with open(csv_path, encoding="utf-8", errors="replace") as fh:
                    lines = sum(1 for line in fh if line.strip())
                self.logger.warning(
                    f"[!] El CSV de airodump-ng tiene {lines} líneas pero no contiene redes. "
                    "Si es 2 (solo cabeceras), el adaptador no recibió beacons: "
                    "comprobar modo monitor, canal y banda (--band abg)."
                )
            self._fingerprint(networks, f"{prefix}-01.cap")

        self.logger.info(f"[+] {len(networks)} redes detectadas.")
        for net in networks:
            name = net.essid or "(ESSID oculto)"
            self.logger.info(
                f"    {net.bssid}  ch:{net.channel:<3}  "
                f"{net.security or '¿?':<12}  {name:<24}  {net.device_label}"
            )
            self.report.add_network(net)
            self._device_findings(net)
            # Clasificar hallazgo según cifrado.
            # airodump-ng escribe "OPN" para las redes abiertas; un campo vacío
            # significa que no se capturó ningún beacon con la información de
            # seguridad (p. ej. AP visto solo por tráfico de datos), no que esté abierta.
            if net.security == "OPN":
                self.add_finding(
                    "ALTO",
                    f"Red abierta detectada: {name}",
                    f"La red '{name}' ({net.bssid}) no usa cifrado. "
                    "Cualquier cliente en rango puede capturar el tráfico.",
                    network=net.bssid,
                )
            elif not net.security:
                self.add_finding(
                    "INFO",
                    f"Seguridad no determinada: {name}",
                    f"No se capturó ningún beacon de {net.bssid} durante el escaneo, "
                    "por lo que se desconoce su cifrado. Repetir con más tiempo o "
                    "fijando su canal.",
                    network=net.bssid,
                )
            elif "WEP" in net.security:
                self.add_finding(
                    "CRITICO",
                    f"Cifrado WEP obsoleto: {name}",
                    f"La red '{name}' usa WEP, roto desde 2001. "
                    "La clave puede recuperarse en minutos.",
                    network=net.bssid,
                )
            else:
                self.add_finding(
                    "INFO",
                    f"Red {net.security}: {name}",
                    f"Red detectada con cifrado {net.security}.",
                    network=net.bssid,
                )

    # ──────────────────────────────────────────────────────────────────────
    def _fingerprint(self, networks, pcap_path: str):
        """Añade fabricante (OUI) y modelo/atributos WPS a cada red."""
        wps_by_bssid = {}
        if not SCAPY_OK:
            self.logger.warning("[!] Scapy no disponible: solo se identificará el fabricante (OUI).")
        elif os.path.exists(pcap_path):
            wps_by_bssid = extract_wps_from_pcap(pcap_path)
        else:
            self.logger.warning("[!] No se generó el pcap: solo se identificará el fabricante (OUI).")

        scan_bssids = [n.bssid for n in networks]
        for net in networks:
            net.vendor = lookup_ap_vendor(net.bssid, scan_bssids)
            wps = wps_by_bssid.get(net.bssid.upper(), {})
            if wps:
                net.wps = wps
                name, number = wps.get("model_name", ""), wps.get("model_number", "")
                # Evitar repeticiones del tipo "ZXHN Fxxxx Fxxxx"
                net.model = name if number and number in name else " ".join(p for p in (name, number) if p)

        identified = sum(1 for n in networks if is_identified(n.vendor) or n.wps.get("manufacturer"))
        self.logger.info(
            f"[*] Fingerprinting: {identified}/{len(networks)} dispositivos identificados, "
            f"{sum(1 for n in networks if n.model)} con modelo, "
            f"{sum(1 for n in networks if n.wps)} con WPS."
        )

    def _device_findings(self, net: WiFiNetwork):
        """Hallazgos derivados de la identificación del dispositivo."""
        if net.model or net.wps.get("serial_number"):
            exposed = [f"{label}: {net.wps[key]}" for key, label in (
                ("manufacturer",  "fabricante"),
                ("model_name",    "modelo"),
                ("model_number",  "nº de modelo"),
                ("device_name",   "nombre"),
                ("serial_number", "nº de serie"),
            ) if net.wps.get(key)]
            self.add_finding(
                "BAJO",
                f"Modelo del AP expuesto: {net.essid or '(ESSID oculto)'} → {net.device_label}",
                f"El AP {net.bssid} difunde en claro su identidad en el WPS IE "
                f"({'; '.join(exposed)}). Permite buscar vulnerabilidades y "
                "credenciales por defecto conocidas para ese modelo exacto.",
                network=net.bssid,
            )

        if net.wps:
            locked = net.wps.get("ap_setup_locked")
            state  = net.wps.get("wps_state", "estado desconocido")
            self.add_finding(
                "BAJO" if locked else "MEDIO",
                f"WPS habilitado: {net.essid or '(ESSID oculto)'}",
                f"El AP {net.bssid} anuncia WPS ({state}"
                f"{', PIN bloqueado' if locked else ''}). WPS por PIN es vulnerable a "
                "fuerza bruta y a Pixie Dust en muchas implementaciones. "
                "Recomendación: desactivar WPS.",
                network=net.bssid,
            )

    # ──────────────────────────────────────────────────────────────────────
    def _parse_csv(self, csv_path: str):
        """
        Parsea el CSV de airodump-ng.
        El formato tiene dos secciones, cada una con su cabecera:
          - APs:      empieza en la fila "BSSID, First time seen, …"
          - Clientes: empieza en la fila "Station MAC, First time seen, …"
        El fichero comienza con una línea vacía y hay líneas vacías entre
        secciones, por lo que las secciones se delimitan por sus cabeceras
        (no por las líneas vacías).
        """
        networks = []
        with open(csv_path, encoding="utf-8", errors="replace") as f:
            reader = csv.reader(f)
            in_ap_section = False
            for row in reader:
                if not row or row[0].strip() == "":
                    continue
                first = row[0].strip()
                if first == "BSSID":
                    in_ap_section = True     # cabecera de la sección de APs
                    continue
                if first == "Station MAC":
                    break                    # empieza la sección de clientes
                if not in_ap_section or len(row) < 14:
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
