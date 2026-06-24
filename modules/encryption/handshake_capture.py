"""
modules/encryption/handshake_capture.py
OWISAM-TS-002 (Adaptado) — Captura de handshake WPA2 4-way.

Para cada red WPA2-PSK con clientes activos:
  1. Lanza airodump-ng focusado en el BSSID y canal objetivo.
  2. Envía tramas de desautenticación con aireplay-ng (si --no-deauth no está activo).
  3. Verifica la captura del handshake con aircrack-ng --test.
  4. Guarda el archivo .cap en output/.

Nota AWUS036AXML: la inyección de paquetes requiere modo monitor
y driver con soporte nl80211 (rtl8812au-dkms en Kali).
"""

import os
import time
import subprocess
import tempfile
from core.base_module import BaseModule
from config.settings import (
    AIRODUMP_NG, AIREPLAY_NG, AIRCRACK_NG,
    TIMEOUT_HANDSHAKE, DEAUTH_COUNT, DEAUTH_RETRIES,
)


class HandshakeCaptureModule(BaseModule):
    control_id = "OWISAM-TS-002"
    name       = "Captura de handshake WPA2"

    def run(self):
        # Filtrar redes WPA2-PSK del informe
        targets = [
            n for n in self.report.networks
            if "WPA2" in n.security and "MGT" not in n.security
        ]
        if self.bssid:
            targets = [n for n in targets if n.bssid.upper() == self.bssid.upper()]

        if not targets:
            self.logger.info("[*] No hay redes WPA2-PSK que auditar.")
            return

        for net in targets:
            self.logger.info(f"[*] Intentando captura de handshake: {net.essid} ({net.bssid})")
            self._capture_for_network(net)

    # ──────────────────────────────────────────────────────────────────────
    def _capture_for_network(self, net):
        cap_path = os.path.join(self.output_dir, f"{net.essid}_handshake")
        cmd_dump = [
            AIRODUMP_NG,
            "--bssid", net.bssid,
            "--channel", str(net.channel),
            "--output-format", "cap",
            "--write", cap_path,
            self.interface,
        ]
        proc = subprocess.Popen(cmd_dump, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        captured = False
        for attempt in range(1, DEAUTH_RETRIES + 1):
            time.sleep(5)  # espera inicial

            if not self.no_deauth:
                # Obtener clientes asociados a este AP
                clients = [c for c in self.report.clients
                           if c.associated_bssid.upper() == net.bssid.upper()]
                if clients:
                    for client in clients:
                        self.logger.info(
                            f"  → Deauth a cliente {client.mac} (intento {attempt})"
                        )
                        self.cmd([
                            AIREPLAY_NG,
                            "--deauth", str(DEAUTH_COUNT),
                            "-a", net.bssid,
                            "-c", client.mac,
                            self.interface,
                        ], timeout=10)
                else:
                    # Broadcast deauth
                    self.logger.info(f"  → Deauth broadcast (intento {attempt})")
                    self.cmd([
                        AIREPLAY_NG,
                        "--deauth", str(DEAUTH_COUNT),
                        "-a", net.bssid,
                        self.interface,
                    ], timeout=10)

            time.sleep(10)

            # Verificar si se capturó el handshake
            actual_cap = f"{cap_path}-01.cap"
            if os.path.exists(actual_cap):
                out, _, rc = self.cmd(
                    [AIRCRACK_NG, "--test", actual_cap], timeout=15
                )
                if rc == 0 or "handshake" in (out or "").lower():
                    captured = True
                    break

        proc.terminate()
        proc.wait()

        actual_cap = f"{cap_path}-01.cap"
        if captured and os.path.exists(actual_cap):
            self.add_finding(
                "MEDIO",
                f"Handshake WPA2 capturado: {net.essid}",
                f"Se ha capturado el 4-way handshake de '{net.essid}' ({net.bssid}). "
                f"El archivo {actual_cap} puede usarse con Hashcat o John the Ripper "
                "para un ataque de diccionario offline.",
                network=net.bssid,
            )
        else:
            self.add_finding(
                "INFO",
                f"Handshake no capturado: {net.essid}",
                "No se pudo capturar el handshake en el tiempo disponible. "
                "Es posible que no haya clientes activos o que PMF esté habilitada.",
                network=net.bssid,
            )
