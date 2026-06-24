"""
modules/open_networks/open_ap_detect.py
OWISAM-TS-004 — Detección de redes abiertas (sin cifrado).

Una red abierta permite la captura de todo el tráfico por cualquier
dispositivo en rango. Se analizan los datos del módulo DI-001.
Adicionalmente se intenta detectar portales cautivos activos
mediante una solicitud HTTP a un recurso de comprobación estándar.
"""

import socket
import urllib.request
from core.base_module import BaseModule


# URLs de comprobación de conectividad (portales cautivos)
CAPTIVE_CHECK_URLS = [
    "http://connectivitycheck.gstatic.com/generate_204",
    "http://captive.apple.com",
    "http://www.msftconnecttest.com/connecttest.txt",
]


class OpenAPDetectModule(BaseModule):
    control_id = "OWISAM-TS-004"
    name       = "Detección de redes abiertas"

    def run(self):
        open_nets = [
            n for n in self.report.networks
            if n.security in ("OPN", "", "OPEN")
        ]
        if self.bssid:
            open_nets = [n for n in open_nets if n.bssid.upper() == self.bssid.upper()]

        if not open_nets:
            self.logger.info("[*] No se detectaron redes abiertas.")
            return

        self.logger.info(f"[+] {len(open_nets)} red(es) abierta(s) detectada(s).")

        for net in open_nets:
            captive = self._check_captive_portal(net)
            if captive:
                self.add_finding(
                    "MEDIO",
                    f"Red abierta con portal cautivo: {net.essid}",
                    f"La red '{net.essid}' ({net.bssid}) no usa cifrado pero presenta "
                    "un portal cautivo. El tráfico previo a la autenticación "
                    "en el portal es visible en claro.",
                    network=net.bssid,
                )
            else:
                self.add_finding(
                    "ALTO",
                    f"Red abierta sin restricciones: {net.essid}",
                    f"La red '{net.essid}' ({net.bssid}) no usa cifrado ni portal cautivo. "
                    "Todo el tráfico de los clientes es capturable por cualquier "
                    "dispositivo en rango. Riesgo de ataques MitM.",
                    network=net.bssid,
                )

    # ──────────────────────────────────────────────────────────────────────
    def _check_captive_portal(self, net) -> bool:
        """
        Intenta detectar un portal cautivo probando URLs de comprobación.
        Devuelve True si se detecta redirección (código != 204/200 esperado).
        Nota: Requiere estar asociado a la red objetivo.
        """
        for url in CAPTIVE_CHECK_URLS:
            try:
                req = urllib.request.Request(url, method="GET")
                resp = urllib.request.urlopen(req, timeout=5)
                # Si obtenemos 204 en la URL de Google → sin portal
                if "generate_204" in url and resp.status == 204:
                    return False
                # Si obtenemos respuesta con contenido → portal probable
                content = resp.read(256)
                if content:
                    return True
            except (urllib.error.URLError, socket.timeout, OSError):
                continue
        return False
