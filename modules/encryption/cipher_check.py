"""
modules/encryption/cipher_check.py
OWISAM-TS-001 (Adaptado) — Evaluación del tipo de cifrado.

Analiza los beacons capturados para determinar el protocolo de cada red:
OPN, WEP, WPA2-PSK, WPA2-Enterprise, WPA3-SAE, modo transición WPA2/WPA3.
Usa Scapy para inspección directa de los campos RSN IE y SSID.
Adaptador: AWUS036AXML (RTL8812BU) con driver rtl88x2bu-dkms.
"""

import os
import time
import subprocess
import tempfile
from core.base_module import BaseModule
from config.settings import AIRODUMP_NG, TIMEOUT_SCAN

try:
    from scapy.all import rdpcap, Dot11Beacon, Dot11Elt, Dot11
    SCAPY_OK = True
except ImportError:
    SCAPY_OK = False


class CipherCheckModule(BaseModule):
    control_id = "OWISAM-TS-001"
    name       = "Evaluación del tipo de cifrado"

    # Mapa de Group Cipher Suite OUI+tipo → nombre legible
    CIPHER_SUITE = {
        b"\x00\x0f\xac\x01": "WEP-40",
        b"\x00\x0f\xac\x02": "TKIP",
        b"\x00\x0f\xac\x04": "CCMP",
        b"\x00\x0f\xac\x05": "WEP-104",
        b"\x00\x0f\xac\x08": "GCMP-128",
        b"\x00\x0f\xac\x09": "GCMP-256",
    }
    # AKM Suite selector → protocolo
    AKM_SUITE = {
        b"\x00\x0f\xac\x01": "802.1X (Enterprise)",
        b"\x00\x0f\xac\x02": "PSK (Personal)",
        b"\x00\x0f\xac\x08": "SAE (WPA3)",
        b"\x00\x0f\xac\x18": "OWE",
    }

    def run(self):
        if not SCAPY_OK:
            self.logger.warning("[!] Scapy no disponible. Usando datos del informe.")
            self._check_from_report()
            return

        self.logger.info("[*] Capturando beacons para análisis de cifrado …")
        cap_file = self._capture_beacons()
        if not cap_file:
            self._check_from_report()
            return

        self._analyze_pcap(cap_file)

    # ──────────────────────────────────────────────────────────────────────
    def _capture_beacons(self):
        """Captura beacons con airodump-ng en formato pcap."""
        tmpdir = tempfile.mkdtemp()
        prefix = os.path.join(tmpdir, "beacons")
        cmd = [
            AIRODUMP_NG,
            "--output-format", "pcap",
            "--write", prefix,
            "--band", "abg",
        ]
        if self.bssid:
            cmd += ["--bssid", self.bssid]
        if self.channel:
            cmd += ["--channel", str(self.channel)]
        cmd.append(self.interface)

        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(min(TIMEOUT_SCAN, 30))
        proc.terminate()
        proc.wait()

        cap_path = f"{prefix}-01.cap"
        return cap_path if os.path.exists(cap_path) else None

    # ──────────────────────────────────────────────────────────────────────
    def _analyze_pcap(self, cap_file: str):
        """Analiza los beacons del pcap con Scapy."""
        packets = rdpcap(cap_file)
        seen = {}
        for pkt in packets:
            if not pkt.haslayer(Dot11Beacon):
                continue
            bssid = pkt[Dot11].addr2
            if bssid in seen:
                continue
            elt   = pkt[Dot11Elt]
            essid = ""
            rsn   = None
            cap_info = pkt[Dot11Beacon].cap

            while elt:
                if elt.ID == 0:
                    essid = elt.info.decode(errors="replace")
                elif elt.ID == 48:   # RSN IE
                    rsn = elt.info
                elt = elt.payload if isinstance(elt.payload, Dot11Elt) else None

            security, detail = self._classify(cap_info, rsn)
            seen[bssid] = True
            # Añadir red al informe si no está ya (puede que DI-001 no la haya añadido)
            from models.network import WiFiNetwork
            net = WiFiNetwork(bssid=bssid, essid=essid, channel=0, security=security)
            self.report.add_network(net)
            self._report_finding(bssid, essid, security, detail)

    # ──────────────────────────────────────────────────────────────────────
    def _classify(self, cap_info, rsn_ie):
        """
        Devuelve (protocolo, detalle) a partir del campo Capability
        y el RSN Information Element del beacon.
        """
        # Privacy bit = 0 → red abierta
        if not (cap_info & 0x0010):
            return "OPN", "Sin cifrado"

        if rsn_ie is None:
            return "WEP", "Sin RSN IE (legacy WEP o WPA-TKIP)"

        # Parsear RSN IE (IEEE 802.11-2020, sec. 9.4.2.24)
        offset  = 2   # omitir versión (2 bytes)
        # Group Cipher Suite (4 bytes)
        gcs     = rsn_ie[offset:offset+4]
        offset += 4
        # Pairwise Cipher Suite Count (2 bytes)
        pcs_cnt = int.from_bytes(rsn_ie[offset:offset+2], "little")
        offset += 2 + pcs_cnt * 4
        # AKM Suite Count (2 bytes)
        akm_cnt = int.from_bytes(rsn_ie[offset:offset+2], "little")
        offset += 2
        akm_suites = []
        for _ in range(akm_cnt):
            akm_suites.append(rsn_ie[offset:offset+4])
            offset += 4

        # Determinar protocolo
        has_sae   = b"\x00\x0f\xac\x08" in akm_suites
        has_psk   = b"\x00\x0f\xac\x02" in akm_suites
        has_8021x = b"\x00\x0f\xac\x01" in akm_suites
        has_owe   = b"\x00\x0f\xac\x12" in akm_suites  # OWE (RFC 8110)

        if has_sae and has_psk:
            proto  = "WPA3-Transición"
            detail = "Modo mixto WPA2+WPA3. Vulnerable a downgrade si PMF no es obligatoria."
        elif has_sae:
            proto  = "WPA3-SAE"
            detail = "WPA3 Personal con SAE. Resistente a ataques de diccionario offline."
        elif has_8021x:
            proto  = "WPA2-Enterprise"
            detail = "Autenticación 802.1X. Verificar configuración EAP y certificados."
        elif has_owe:
            proto  = "OWE"
            detail = "Opportunistic Wireless Encryption. Red abierta con cifrado por cliente, sin autenticación."
        elif has_psk:
            proto  = "WPA2-PSK"
            detail = "WPA2 Personal. Vulnerable a captura de handshake y PMKID."
        else:
            proto  = "WPA2-Desconocido"
            detail = f"AKM no reconocido: {akm_suites}"

        return proto, detail

    # ──────────────────────────────────────────────────────────────────────
    def _report_finding(self, bssid, essid, security, detail):
        severity_map = {
            "OPN":              "ALTO",
            "WEP":              "CRITICO",
            "WPA2-PSK":         "MEDIO",
            "WPA2-Enterprise":  "BAJO",
            "WPA3-SAE":         "INFO",
            "WPA3-Transición":  "MEDIO",
            "OWE":              "BAJO",   # cifrado sin autenticación
        }
        severity = severity_map.get(security, "INFO")
        self.add_finding(
            severity,
            f"{security}: {essid} ({bssid})",
            detail,
            network=bssid,
        )

    # ──────────────────────────────────────────────────────────────────────
    def _check_from_report(self):
        """Fallback: clasificar según datos ya presentes en el informe."""
        for net in self.report.networks:
            sec = net.security
            if "WPA3" in sec and "WPA2" in sec:
                security, detail = "WPA3-Transición", "Modo mixto detectado."
            elif "WPA3" in sec:
                security, detail = "WPA3-SAE", "Protocolo WPA3 SAE."
            elif "WPA2" in sec and "MGT" in sec:
                security, detail = "WPA2-Enterprise", "Autenticación 802.1X."
            elif "WPA2" in sec:
                security, detail = "WPA2-PSK", "Clave pre-compartida."
            elif "WEP" in sec:
                security, detail = "WEP", "Cifrado WEP obsoleto y roto."
            else:
                security, detail = "OPN", "Sin cifrado."
            self._report_finding(net.bssid, net.essid, security, detail)
