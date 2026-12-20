"""
utils/wps.py
Extracción pasiva de la identidad del dispositivo desde el WPS IE.

Los puntos de acceso con WPS (Wi-Fi Protected Setup) incluyen en sus
beacons y probe responses un Information Element de fabricante
(ID 221, OUI Microsoft 00:50:F2, tipo 0x04). Ese IE contiene atributos
TLV en claro, entre ellos:

  0x1021  Manufacturer        (p. ej. "TP-LINK")
  0x1023  Model Name          (p. ej. "Archer C6")
  0x1024  Model Number        (p. ej. "2.0")
  0x1011  Device Name
  0x1042  Serial Number
  0x1044  Wi-Fi Protected Setup State (1 = no configurado, 2 = configurado)
  0x1057  AP Setup Locked     (1 = PIN bloqueado)

Se obtienen en modo monitor, sin asociarse a la red. Los beacons suelen
llevar solo una parte; las probe responses (respuestas a clientes que
buscan redes) suelen incluir fabricante y modelo completos.
"""

import struct

try:
    from scapy.all import PcapReader, Dot11, Dot11Beacon, Dot11ProbeResp, Dot11Elt
    SCAPY_OK = True
except ImportError:
    SCAPY_OK = False

WPS_OUI_TYPE = b"\x00\x50\xf2\x04"

_TEXT_ATTRS = {
    0x1021: "manufacturer",
    0x1023: "model_name",
    0x1024: "model_number",
    0x1011: "device_name",
    0x1042: "serial_number",
}
ATTR_WPS_STATE  = 0x1044
ATTR_AP_LOCKED  = 0x1057


def _iter_elements(pkt):
    """Devuelve (id, cuerpo) de cada Information Element de la trama.
    Se trabaja sobre bytes crudos para no depender de cómo cada versión
    de Scapy disecciona los IE de fabricante (Dot11EltVendorSpecific)."""
    elt = pkt.getlayer(Dot11Elt)
    while elt is not None:
        raw = bytes(elt)
        if len(raw) < 2:
            break
        yield raw[0], raw[2:2 + raw[1]]
        elt = elt.payload.getlayer(Dot11Elt) if elt.payload else None


def parse_wps_ie(data: bytes) -> dict:
    """Parsea los atributos TLV de un WPS IE (sin el prefijo OUI+tipo)."""
    info = {}
    i = 0
    while i + 4 <= len(data):
        attr, length = struct.unpack(">HH", data[i:i + 4])
        if i + 4 + length > len(data):
            break  # atributo truncado o trama malformada
        value = data[i + 4:i + 4 + length]
        i += 4 + length
        if attr in _TEXT_ATTRS:
            text = value.decode("utf-8", errors="replace").strip("\x00 ").strip()
            if text:
                info[_TEXT_ATTRS[attr]] = text
        elif attr == ATTR_WPS_STATE and value:
            info["wps_state"] = "configurado" if value[0] == 2 else "no configurado"
        elif attr == ATTR_AP_LOCKED and value:
            info["ap_setup_locked"] = value[0] == 1
    return info


def extract_wps_from_pcap(pcap_path: str) -> dict:
    """
    Recorre una captura y devuelve {BSSID (mayúsculas): info WPS}.
    Si un AP aparece en varias tramas se combinan los atributos
    (las probe responses completan lo que falta en los beacons).
    """
    results = {}
    if not SCAPY_OK:
        return results
    try:
        reader = PcapReader(pcap_path)
    except (OSError, Exception):
        return results

    with reader:
        for pkt in reader:
            if not (pkt.haslayer(Dot11Beacon) or pkt.haslayer(Dot11ProbeResp)):
                continue
            bssid = (pkt[Dot11].addr3 or "").upper()
            if not bssid:
                continue
            # Un WPS IE puede venir fragmentado en varios IE consecutivos
            payload = b"".join(
                body[4:] for eid, body in _iter_elements(pkt)
                if eid == 221 and body.startswith(WPS_OUI_TYPE)
            )
            if not payload:
                continue
            info = parse_wps_ie(payload)
            entry = results.setdefault(bssid, {})
            for key, value in info.items():
                entry.setdefault(key, value)
    return results
