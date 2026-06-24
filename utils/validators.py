"""utils/validators.py — Validación de parámetros de entrada."""
import re


MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")


def is_valid_mac(mac: str) -> bool:
    return bool(MAC_RE.match(mac))


def is_valid_channel(ch: int) -> bool:
    valid_24  = list(range(1, 15))
    valid_5   = [36, 40, 44, 48, 52, 56, 60, 64,
                 100, 104, 108, 112, 116, 120, 124, 128,
                 132, 136, 140, 149, 153, 157, 161, 165]
    return ch in valid_24 + valid_5


def is_valid_interface(name: str) -> bool:
    return bool(re.match(r"^[a-zA-Z0-9_\-]{1,15}$", name))
