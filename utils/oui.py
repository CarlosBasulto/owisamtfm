"""
utils/oui.py
Identificación del fabricante de un dispositivo a partir de su dirección MAC.

Los 3 primeros bytes de una MAC (OUI, Organizationally Unique Identifier)
los asigna el IEEE a cada fabricante. Este módulo carga la base de datos de
OUIs disponible en Kali Linux y resuelve BSSIDs y MACs de clientes.

Bases de datos soportadas (se usa la primera que exista, ver OUI_DB_PATHS):
  - IEEE oui.txt           (paquete ieee-data)   "00-03-93   (hex)   Apple, Inc."
  - nmap-mac-prefixes      (paquete nmap)        "000393 Apple"
  - airodump-ng-oui.txt    (paquete aircrack-ng) "00-03-93   (hex)   Apple, Inc."
  - manuf                  (Wireshark)           "00:03:93\tApple\tApple, Inc."

Además detecta MACs administradas localmente (bit U/L del primer octeto),
que en clientes suelen indicar aleatorización de MAC por privacidad
(iOS 14+, Android 10+, Windows 10+). En ese caso el OUI no identifica
al fabricante.
"""

import os
import re
from config.settings import OUI_DB_PATHS
from utils.logger import get_logger

logger = get_logger("oui")

RANDOM_MAC_LABEL = "MAC aleatoria (privacidad)"

# Prefijo de 6 dígitos hex al inicio de línea, con o sin separadores (- o :)
_LINE_RE = re.compile(
    r"^\s*([0-9A-Fa-f]{2})[-:]?([0-9A-Fa-f]{2})[-:]?([0-9A-Fa-f]{2})(\S*)\s+(.+)$"
)
# Marcadores del formato IEEE que no forman parte del nombre
_IEEE_MARKERS = re.compile(r"^\((hex|base 16)\)\s*", re.IGNORECASE)

_db = None          # dict OUI (6 hex en mayúsculas) → fabricante
_db_source = None   # ruta del fichero cargado


def _load():
    """Carga perezosa de la primera base de datos OUI disponible."""
    global _db, _db_source
    if _db is not None:
        return _db

    _db = {}
    for path in OUI_DB_PATHS:
        if not os.path.isfile(path):
            continue
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if line.startswith("#"):
                        continue
                    m = _LINE_RE.match(line)
                    if not m:
                        continue
                    suffix = m.group(4)
                    # Wireshark incluye rangos /28 y /36 (MA-M, MA-S) que no
                    # se pueden resolver con un OUI de 24 bits: se ignoran.
                    if suffix.startswith("/") or suffix.startswith(":"):
                        continue
                    vendor = _IEEE_MARKERS.sub("", m.group(5).strip())
                    # Wireshark: "Apple\tApple, Inc." → nombre largo si existe
                    if "\t" in vendor:
                        vendor = vendor.split("\t")[-1].strip()
                    if vendor:
                        oui = (m.group(1) + m.group(2) + m.group(3)).upper()
                        _db.setdefault(oui, vendor)
        except OSError as exc:
            logger.warning(f"[!] No se pudo leer la base OUI {path}: {exc}")
            continue
        if _db:
            _db_source = path
            logger.info(f"[*] Base OUI cargada: {path} ({len(_db)} fabricantes)")
            break

    if not _db:
        logger.warning(
            "[!] No se encontró ninguna base de datos OUI. "
            "Instalar con: sudo apt install ieee-data"
        )
    return _db


def is_locally_administered(mac: str) -> bool:
    """True si la MAC tiene activo el bit U/L (administrada localmente)."""
    try:
        first_octet = int(mac.replace("-", ":").split(":")[0], 16)
    except (ValueError, IndexError):
        return False
    return bool(first_octet & 0x02)


def lookup_vendor(mac: str) -> str:
    """
    Devuelve el fabricante asociado a una MAC.
      - RANDOM_MAC_LABEL si la MAC es administrada localmente.
      - "" si no hay base de datos o el OUI no está registrado.
    """
    if not mac:
        return ""
    if is_locally_administered(mac):
        return RANDOM_MAC_LABEL
    oui = re.sub(r"[^0-9A-Fa-f]", "", mac)[:6].upper()
    if len(oui) != 6:
        return ""
    return _load().get(oui, "")


def db_source() -> str:
    """Ruta de la base OUI cargada ("" si ninguna)."""
    _load()
    return _db_source or ""
