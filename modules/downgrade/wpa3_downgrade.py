"""
modules/downgrade/wpa3_downgrade.py
OWISAM-TS-005 (NUEVO) — Detección de ataque de degradación WPA3 → WPA2.

Las redes en modo de transición WPA2/WPA3 anuncian simultáneamente
ambos protocolos en el beacon. Un atacante puede suplantar el AP
usando solo WPA2, forzando a clientes compatibles con WPA3 a conectarse
con el protocolo más débil (downgrade attack).

Detección:
  1. Analizar el RSN IE de los beacons para identificar redes con
     AKM suites SAE (WPA3) Y PSK (WPA2) simultáneamente.
  2. Verificar si PMF es opcional (MFP=Capable pero no Required).
  3. Detectar si existe un AP gemelo con el mismo ESSID pero solo WPA2.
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


class WPA3DowngradeModule(BaseModule):
    control_id = "OWISAM-TS-005"
    name       = "Detección de downgrade WPA3 → WPA2"

    def run(self):
        # Trabajar con datos ya capturados si están disponibles
        transition_nets = [
            n for n in self.report.networks
            if "WPA3" in n.security or "WPA2" in n.security
        ]
        if self.bssid:
            transition_nets = [
                n for n in transition_nets
                if n.bssid.upper() == self.bssid.upper()
            ]

        if SCAPY_OK:
            self._analyze_with_scapy(transition_nets)
        else:
            self._analyze_from_report(transition_nets)

    # ──────────────────────────────────────────────────────────────────────
    def _analyze_with_scapy(self, networks):
        """Captura beacons frescos y analiza RSN IE para detectar modo transición."""
        cap_file = self._capture_beacons()
        if not cap_file:
            self._analyze_from_report(networks)
            return

        packets = rdpcap(cap_file)
        seen = {}
        # Recopilar todos los BSSIDs con su AKM list
        ap_data = {}
        for pkt in packets:
            if not pkt.haslayer(Dot11Beacon):
                continue
            bssid = pkt[Dot11].addr2
            if bssid in seen:
                continue
            seen[bssid] = True

            essid = ""
            rsn   = None
            elt   = pkt[Dot11Elt]
            while elt:
                if elt.ID == 0:
                    essid = elt.info.decode(errors="replace")
                elif elt.ID == 48:
                    rsn = elt.info
                elt = elt.payload if isinstance(elt.payload, Dot11Elt) else None

            if rsn:
                akm_suites, rsn_caps = self._parse_rsn(rsn)
                ap_data[bssid] = {
                    "essid":     essid,
                    "akm":       akm_suites,
                    "rsn_caps":  rsn_caps,
                }

        # Detectar downgrade por red
        by_essid = {}
        for bssid, data in ap_data.items():
            essid = data["essid"]
            by_essid.setdefault(essid, []).append((bssid, data))

        for essid, aps in by_essid.items():
            self._evaluate_downgrade(essid, aps)

    # ──────────────────────────────────────────────────────────────────────
    def _parse_rsn(self, rsn_ie: bytes):
        """Devuelve (lista_akm_bytes, rsn_caps_int)."""
        try:
            offset  = 2   # versión
            offset += 4   # Group Cipher Suite
            pcs_cnt = int.from_bytes(rsn_ie[offset:offset+2], "little")
            offset += 2 + pcs_cnt * 4
            akm_cnt = int.from_bytes(rsn_ie[offset:offset+2], "little")
            offset += 2
            akms = []
            for _ in range(akm_cnt):
                akms.append(rsn_ie[offset:offset+4])
                offset += 4
            rsn_caps = int.from_bytes(rsn_ie[offset:offset+2], "little")
            return akms, rsn_caps
        except Exception:
            return [], 0

    # ──────────────────────────────────────────────────────────────────────
    def _evaluate_downgrade(self, essid: str, aps: list):
        """
        Evalúa si la red es vulnerable a downgrade.
        Criterios:
          - Un AP anuncia SAE+PSK (modo transición) con PMF opcional → vulnerable.
          - Existen dos APs con el mismo ESSID: uno WPA3, otro WPA2 → evil twin probable.
        """
        AKM_SAE = b"\x00\x0f\xac\x08"
        AKM_PSK = b"\x00\x0f\xac\x02"
        PMF_REQ = 0x0040

        wpa3_aps  = []
        wpa2_only = []

        for bssid, data in aps:
            has_sae = AKM_SAE in data["akm"]
            has_psk = AKM_PSK in data["akm"]
            pmf_req = bool(data["rsn_caps"] & PMF_REQ)
            if has_sae and has_psk and not pmf_req:
                wpa3_aps.append((bssid, "transición-sin-pmf"))
            elif has_sae and pmf_req:
                wpa3_aps.append((bssid, "wpa3-pmf-req"))
            elif has_psk and not has_sae:
                wpa2_only.append(bssid)

        # Caso 1: red en transición con PMF opcional
        for bssid, mode in wpa3_aps:
            if mode == "transición-sin-pmf":
                self.add_finding(
                    "ALTO",
                    f"Red WPA3 vulnerable a downgrade: {essid}",
                    f"'{essid}' ({bssid}) anuncia SAE+PSK con PMF opcional (RSN IE). "
                    "Un atacante puede suplantar el AP con solo WPA2, forzando a "
                    "clientes a conectarse con protocolo débil. "
                    "Solución: configurar MFP=Required en el AP.",
                    network=bssid,
                )

        # Caso 2: AP gemelo — mismo ESSID, un AP WPA3 y otro WPA2
        if wpa3_aps and wpa2_only:
            self.add_finding(
                "CRITICO",
                f"Posible AP gemelo WPA2 detectado: {essid}",
                f"Se detectaron {len(wpa2_only)} AP(s) con ESSID '{essid}' que "
                "solo anuncian WPA2 junto a AP(s) WPA3 legítimos. "
                "Posible ataque de degradación activo (evil twin WPA2). "
                f"BSSIDs WPA2-only: {', '.join(wpa2_only)}",
                network=wpa2_only[0],
            )

    # ──────────────────────────────────────────────────────────────────────
    def _analyze_from_report(self, networks):
        """Fallback: analizar a partir del campo security del informe."""
        for net in networks:
            if "WPA3" in net.security and "WPA2" in net.security:
                self.add_finding(
                    "MEDIO",
                    f"Red WPA3 en modo transición: {net.essid}",
                    f"'{net.essid}' ({net.bssid}) anuncia WPA2 y WPA3 simultáneamente. "
                    "Sin análisis de RSN IE no es posible confirmar si PMF es obligatoria.",
                    network=net.bssid,
                )

    # ──────────────────────────────────────────────────────────────────────
    def _capture_beacons(self):
        tmpdir = tempfile.mkdtemp()
        prefix = os.path.join(tmpdir, "downgrade")
        cmd    = [AIRODUMP_NG, "--output-format", "pcap",
                  "--write", prefix, "--band", "abg"]
        if self.bssid:
            cmd += ["--bssid", self.bssid]
        cmd.append(self.interface)
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(min(TIMEOUT_SCAN, 30))
        proc.terminate()
        proc.wait()
        cap_path = f"{prefix}-01.cap"
        return cap_path if os.path.exists(cap_path) else None
