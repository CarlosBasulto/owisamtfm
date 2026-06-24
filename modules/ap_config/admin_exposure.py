"""
modules/ap_config/admin_exposure.py
OWISAM-AP-001 (Adaptado) — Detección de interfaz de administración expuesta.

Verifica si el AP tiene acceso al panel de administración web
(HTTP/HTTPS) accesible desde la red auditada.
Usa Nmap para escanear los puertos típicos de gestión y,
si los detecta, intenta identificar el producto mediante
fingerprinting del banner HTTP.
"""

import socket
import shutil
import urllib.request
import urllib.error
from core.base_module import BaseModule
from config.settings import NMAP, TIMEOUT_NMAP


# Puertos típicos de administración web de APs
ADMIN_PORTS = [80, 443, 8080, 8443, 8888]
# Cabeceras que delatan paneles de APs conocidos
AP_SIGNATURES = {
    "luci":          "OpenWrt (LuCI)",
    "openwrt":       "OpenWrt",
    "dd-wrt":        "DD-WRT",
    "tomato":        "Tomato Firmware",
    "tp-link":       "TP-Link",
    "netgear":       "Netgear",
    "asus":          "ASUS",
    "linksys":       "Linksys",
    "alfa":          "Alfa Network",
    "administration":"Panel de administración genérico",
}


class AdminExposureModule(BaseModule):
    control_id = "OWISAM-AP-001"
    name       = "Exposición de interfaz de administración"

    def run(self):
        # Recopilar IPs de gateway de las redes detectadas
        # Como no tenemos DHCP, intentamos IPs de gateway comunes
        gateways = self._find_gateways()
        if not gateways:
            self.logger.info("[*] No se detectaron gateways. Usando IPs por defecto.")
            gateways = ["192.168.1.1", "192.168.0.1", "10.0.0.1", "192.168.2.1"]

        for gw in gateways:
            self.logger.info(f"[*] Escaneando puertos de administración en {gw} …")
            self._scan_gateway(gw)

    # ──────────────────────────────────────────────────────────────────────
    def _find_gateways(self):
        """Detecta la puerta de enlace activa leyendo /proc/net/route."""
        gateways = []
        try:
            with open("/proc/net/route") as f:
                for line in f.readlines()[1:]:
                    fields = line.strip().split()
                    if len(fields) < 3:
                        continue
                    if fields[1] == "00000000" and fields[7] != "00000000":
                        # Convertir hex little-endian a IP
                        gw_hex = fields[2]
                        gw_ip  = ".".join(str(int(gw_hex[i:i+2], 16))
                                         for i in (6, 4, 2, 0))
                        if gw_ip not in gateways:
                            gateways.append(gw_ip)
        except OSError:
            pass
        return gateways

    # ──────────────────────────────────────────────────────────────────────
    def _scan_gateway(self, ip: str):
        open_ports = []

        if shutil.which(NMAP):
            # Escaneo con Nmap (más fiable)
            port_str = ",".join(str(p) for p in ADMIN_PORTS)
            out, _, rc = self.cmd(
                [NMAP, "-p", port_str, "--open", "-T4",
                 f"--host-timeout={TIMEOUT_NMAP}s", ip],
                timeout=TIMEOUT_NMAP + 5,
            )
            if out:
                for line in out.splitlines():
                    for port in ADMIN_PORTS:
                        if f"{port}/tcp" in line and "open" in line:
                            open_ports.append(port)
        else:
            # Fallback: socket connect
            for port in ADMIN_PORTS:
                try:
                    sock = socket.create_connection((ip, port), timeout=3)
                    sock.close()
                    open_ports.append(port)
                except (socket.timeout, ConnectionRefusedError, OSError):
                    continue

        if not open_ports:
            self.add_finding(
                "INFO",
                f"Sin interfaz de admin expuesta: {ip}",
                f"No se detectaron puertos de administración web abiertos en {ip}.",
            )
            return

        # Intentar identificar el producto
        for port in open_ports:
            scheme  = "https" if port in (443, 8443) else "http"
            url     = f"{scheme}://{ip}:{port}/"
            product = self._fingerprint_admin(url)
            scheme_label = "HTTPS" if scheme == "https" else "HTTP"
            severity = "BAJO" if scheme == "https" else "MEDIO"
            self.add_finding(
                severity,
                f"Interfaz de admin expuesta en {ip}:{port} ({scheme_label})",
                f"Panel de administración accesible: {url}. "
                f"Producto detectado: {product}. "
                "Verificar credenciales por defecto y acceso solo desde red de gestión.",
                network=ip,
            )

    # ──────────────────────────────────────────────────────────────────────
    def _fingerprint_admin(self, url: str) -> str:
        """Intenta identificar el panel de admin por el contenido HTML."""
        try:
            req = urllib.request.Request(url, method="GET")
            req.add_header("User-Agent", "OwisamTFM/1.0")
            ctx = __import__("ssl").create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode    = __import__("ssl").CERT_NONE
            resp    = urllib.request.urlopen(req, timeout=5, context=ctx)
            content = resp.read(4096).decode(errors="replace").lower()
            for sig, name in AP_SIGNATURES.items():
                if sig in content:
                    return name
            return "Desconocido"
        except Exception:
            return "No accesible"
