"""
core/menu.py
Menú interactivo de OwisamTFM.

Permite elegir qué auditar sin recordar los parámetros de la CLI:
  1. Auditoría global (los 9 controles)
  2. Por grupo (DI, TS, AP)
  3. Por control específico (incluido FP-001: fabricante y modelo)

Después pide la interfaz, el objetivo opcional (BSSID/canal) y las opciones
de ejecución, muestra un resumen con las dependencias que se añadirán
automáticamente y lanza la auditoría con el mismo motor que la CLI.

Uso:  sudo python3 main.py            (sin argumentos)
      sudo python3 main.py --menu
"""

import os
from core.pipeline import SELECTIONS, resolve_modules, added_dependencies
from utils.validators import is_valid_mac as _is_valid_mac, is_valid_channel

BANNER = r"""
 ╔══════════════════════════════════════════════════════╗
 ║   OwisamTFM v1.0 — Auditoría Wi-Fi basada en OWISAM  ║
 ╚══════════════════════════════════════════════════════╝
"""

LEGAL = (
    " ⚠  Usa esta herramienta solo sobre redes propias o con autorización\n"
    "    expresa y por escrito de su titular (art. 197 bis Código Penal)."
)


class MenuExit(Exception):
    """El usuario ha elegido salir del menú."""


# ── Entrada de datos ─────────────────────────────────────────────────────────
def _ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    try:
        value = input(f"{prompt}{suffix}: ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        raise MenuExit
    return value or default


def _ask_yes_no(prompt: str, default: bool = False) -> bool:
    hint = "S/n" if default else "s/N"
    while True:
        value = _ask(f"{prompt} ({hint})").lower()
        if not value:
            return default
        if value in ("s", "si", "sí", "y", "yes"):
            return True
        if value in ("n", "no"):
            return False
        print("   Responde 's' o 'n'.")


def _choose(title: str, options: list, allow_back: bool = True):
    """
    Muestra una lista numerada y devuelve el valor elegido.
    options: lista de (valor, etiqueta, descripción).
    Devuelve None si el usuario vuelve atrás.
    """
    print(f"\n {title}")
    print(" " + "─" * 54)
    for i, (_, label, desc) in enumerate(options, 1):
        print(f"  {i:>2}) {label}")
        if desc:
            print(f"      {desc}")
    print(f"   0) {'Volver' if allow_back else 'Salir'}")
    while True:
        value = _ask("\n Opción")
        if value == "0":
            if allow_back:
                return None
            raise MenuExit
        if value.isdigit() and 1 <= int(value) <= len(options):
            return options[int(value) - 1][0]
        print(f"   Opción no válida. Elige un número entre 0 y {len(options)}.")


def _options_of(kind: str) -> list:
    return [(key, label, desc) for key, (k, label, desc, _) in SELECTIONS.items() if k == kind]


# ── Pasos del menú ───────────────────────────────────────────────────────────
def choose_selection() -> str:
    """Primer nivel: global, por grupo o por control. Devuelve la clave."""
    while True:
        mode = _choose("¿Qué quieres auditar?", [
            ("global",  "Auditoría global",       "Ejecuta los 9 controles OWISAM"),
            ("grupo",   "Por grupo",              "DI (descubrimiento), TS (seguridad) o AP (punto de acceso)"),
            ("control", "Por control específico", "Un único control, p. ej. FP-001 fabricante y modelo"),
        ], allow_back=False)
        if mode == "global":
            return "full"
        key = _choose(
            "Elige un grupo" if mode == "grupo" else "Elige un control",
            _options_of(mode),
        )
        if key:
            return key


def list_wireless_interfaces() -> list:
    """Interfaces inalámbricas del sistema (Linux: /sys/class/net/*/wireless)."""
    base = "/sys/class/net"
    try:
        return sorted(n for n in os.listdir(base)
                      if os.path.isdir(os.path.join(base, n, "wireless")))
    except OSError:
        return []


def choose_interface(default: str = "") -> str:
    ifaces = list_wireless_interfaces()
    if ifaces:
        print(f"\n Interfaces inalámbricas detectadas: {', '.join(ifaces)}")
    default = default or (ifaces[-1] if ifaces else "wlan1")
    while True:
        iface = _ask(" Interfaz Wi-Fi", default)
        if iface:
            return iface


def choose_target() -> tuple:
    """BSSID y canal opcionales. Devuelve (bssid | None, canal | None)."""
    if not _ask_yes_no("\n ¿Limitar la auditoría a un AP concreto?", default=False):
        return None, None
    while True:
        bssid = _ask(" BSSID del AP (AA:BB:CC:DD:EE:FF)").upper()
        if _is_valid_mac(bssid):
            break
        print("   Formato de BSSID no válido.")
    while True:
        channel = _ask(" Canal del AP")
        if channel.isdigit() and is_valid_channel(int(channel)):
            return bssid, int(channel)
        print("   Canal no válido (2,4 GHz: 1-14; 5 GHz: 36, 40, … 165).")


def choose_options(selection: str, defaults: dict) -> dict:
    classes = resolve_modules(selection)
    sends_deauth = any(c.__name__ == "HandshakeCaptureModule" for c in classes)
    no_deauth = defaults.get("no_deauth", False)
    if sends_deauth:
        no_deauth = not _ask_yes_no(
            "\n TS-002 envía tramas de desautenticación. ¿Permitirlas?",
            default=not no_deauth,
        )
    while True:
        timeout = _ask(" Timeout de capturas activas (s)", str(defaults.get("timeout", 60)))
        if timeout.isdigit() and int(timeout) > 0:
            break
        print("   Introduce un número de segundos.")
    output_dir = _ask(" Carpeta de salida", defaults.get("output_dir", "output"))
    return {"no_deauth": no_deauth, "timeout": int(timeout), "output_dir": output_dir}


def show_summary(cfg: dict):
    classes = resolve_modules(cfg["module"])
    deps = set(added_dependencies(cfg["module"]))
    label = SELECTIONS[cfg["module"]][1]
    print("\n " + "═" * 54)
    print(" RESUMEN DE LA AUDITORÍA")
    print(" " + "═" * 54)
    print(f"  Selección : {label}")
    print(f"  Interfaz  : {cfg['interface']}")
    print(f"  Objetivo  : {cfg['bssid'] or 'Todas las redes'}"
          f"{' (canal ' + str(cfg['channel']) + ')' if cfg['channel'] else ''}")
    if not any(c.__name__ == "HandshakeCaptureModule" for c in classes):
        deauth = "no aplica (ningún módulo elegido envía desautenticaciones)"
    else:
        deauth = "no (modo pasivo)" if cfg["no_deauth"] else "sí (TS-002)"
    print(f"  Deauth    : {deauth}")
    print(f"  Timeout   : {cfg['timeout']} s")
    print(f"  Salida    : {cfg['output_dir']}/  (sobrescribe el informe anterior)")
    print("  Módulos   :")
    for cls in classes:
        extra = "   ← añadido por dependencia" if cls in deps else ""
        print(f"     · {cls.control_id:<15} {cls.name}{extra}")
    print(" " + "═" * 54)


def run_menu(defaults: dict = None) -> dict:
    """
    Recorre el menú y devuelve la configuración de la auditoría:
    {module, interface, bssid, channel, timeout, output_dir, no_deauth}.
    Lanza MenuExit si el usuario sale.
    """
    defaults = defaults or {}
    print(BANNER)
    print(LEGAL)
    while True:
        selection = choose_selection()
        cfg = {"module": selection,
               "interface": choose_interface(defaults.get("interface", ""))}
        cfg["bssid"], cfg["channel"] = choose_target()
        cfg.update(choose_options(selection, defaults))
        show_summary(cfg)
        if _ask_yes_no(" ¿Lanzar la auditoría?", default=True):
            return cfg
        print("\n Auditoría cancelada. Volviendo al menú principal…")
