"""
modules/mgmt_frames/pmf_check.py
OWISAM-TS-003 (NUEVO) — Verificación de PMF / 802.11w.

Protected Management Frames (PMF, IEEE 802.11w) protege las tramas
de gestión (deautenticación, desasociación) de ataques de inyección.
WPA3 exige PMF obligatoria; en modo transición WPA2/WPA3 puede ser
opcional, lo que permite ataques de downgrade y deauth.

Implementación: Scapy para analizar el RSN Capabilities field
del beacon (bit 6 = PMF capable, bit 7 = PMF required).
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


class PMFCheckModule(BaseModule):
    control_id = "OWISAM-TS-003"
    name       = "Verificación de PMF (802.11w)"

    # Bits RSN Capabilities (IEEE 802.11-2020, Table 9-151)
    # RSN Capabilities es un campo de 2 bytes; los bits se numeran desde 0 (LSB).
    # bit 6 = Management Frame Protection Required (MFPR)
    # bit 7 = Management Frame Protection Capable (MFPC)
    PMF_CAPABLE  = 0x0080   # bit 7: AP anuncia soporte de PMF
    PMF_REQUIRED = 0x0040   # bit 6: AP exige PMF a todos los clientes

    def run(self):
        if not SCAPY_OK:
            self.logger.warning("[!] Scapy no disponible. No se puede verificar PMF.")
            return

        self.logger.info("[*] Capturando beacons para análisis de PMF …")
        cap_file = self._capture_beacons()
        if not cap_file:
            self.logger.warning("[!] No se capturaron beacons.")
            return

        self._analyze_pmf(cap_file)

    # ──────────────────────────────────────────────────────────────────────
    def _capture_beacons(self):
        tmpdir = tempfile.mkdtemp()
        prefix = os.path.join(tmpdir, "pmf")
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
    def _analyze_pmf(self, cap_file: str):
        packets = rdpcap(cap_file)
        seen    = {}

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

            if rsn is None:
                continue   # Red OPN o WEP, sin RSN IE

            self._evaluate_pmf(bssid, essid, rsn)

    # ──────────────────────────────────────────────────────────────────────
    def _evaluate_pmf(self, bssid: str, essid: str, rsn_ie: bytes):
        """
        Parsea el campo RSN Capabilities (2 bytes tras los AKM suites)
        y determina si PMF es capable / required / absent.
        """
        try:
            offset  = 2  # versión
            offset += 4  # Group Cipher Suite
            pcs_cnt = int.from_bytes(rsn_ie[offset:offset+2], "little")
            offset += 2 + pcs_cnt * 4
            akm_cnt = int.from_bytes(rsn_ie[offset:offset+2], "little")
            offset += 2

            # Detectar WPA3/SAE para contexto
            has_sae = False
            for _ in range(akm_cnt):
                akm = rsn_ie[offset:offset+4]
                if akm == b"\x00\x0f\xac\x08":
                    has_sae = True
                offset += 4

            rsn_caps = int.from_bytes(rsn_ie[offset:offset+2], "little")
        except Exception:
            return

        pmf_capable  = bool(rsn_caps & self.PMF_CAPABLE)
        pmf_required = bool(rsn_caps & self.PMF_REQUIRED)

        if pmf_required:
            self.add_finding(
                "INFO",
                f"PMF obligatoria (MFP Required): {essid}",
                f"La red '{essid}' ({bssid}) tiene PMF obligatoria. "
                "Las tramas de gestión están protegidas contra inyección.",
                network=bssid,
            )
        elif pmf_capable and has_sae:
            self.add_finding(
                "MEDIO",
                f"PMF opcional en red WPA3 transición: {essid}",
                f"La red '{essid}' ({bssid}) es WPA3 en modo transición con PMF opcional. "
                "Un atacante puede forzar a clientes WPA2 que no usen PMF, "
                "permitiendo ataques de desautenticación (OWISAM-TS-005).",
                network=bssid,
            )
        elif pmf_capable:
            self.add_finding(
                "BAJO",
                f"PMF habilitada pero no obligatoria: {essid}",
                f"La red '{essid}' ({bssid}) anuncia PMF como opcional. "
                "Se recomienda configurar MFP=Required para máxima protección.",
                network=bssid,
            )
        else:
            self.add_finding(
                "ALTO",
                f"PMF ausente: {essid}",
                f"La red '{essid}' ({bssid}) no implementa PMF (802.11w). "
                "Vulnerable a ataques de desautenticación para captura de handshake.",
                network=bssid,
            )
