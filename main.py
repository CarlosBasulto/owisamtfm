#!/usr/bin/env python3
"""
OwisamTFM - main.py
Punto de entrada principal. Parsea argumentos (o lanza el menú interactivo)
y arranca el motor de auditoría.

Uso:
    sudo python3 main.py                       # menú interactivo
    sudo python3 main.py --menu                # menú interactivo
    sudo python3 main.py --interface wlan1     # auditoría completa
    sudo python3 main.py -i wlan1 --module ts  # grupo de pruebas de seguridad
    sudo python3 main.py -i wlan1 --module fp001
    sudo python3 main.py -i wlan1 --bssid AA:BB:CC:DD:EE:FF --channel 6
    sudo python3 main.py --list                # lista de módulos seleccionables
"""

import argparse
import sys
import os
from core.engine import AuditEngine
from core.pipeline import SELECTIONS, ALIASES, selection_keys, resolve_modules
from utils.logger import get_logger
from utils.interface import check_root, check_interface_exists

logger = get_logger(__name__)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="OwisamTFM - Herramienta de auditoría Wi-Fi basada en OWISAM",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Sin argumentos se abre el menú interactivo. "
               "Usa --list para ver todos los módulos.",
    )
    parser.add_argument(
        "--menu", action="store_true",
        help="Abrir el menú interactivo (por defecto si no se pasan argumentos)"
    )
    parser.add_argument(
        "--list", action="store_true",
        help="Mostrar los módulos seleccionables (global, grupos y controles) y salir"
    )
    parser.add_argument(
        "--interface", "-i", default=None,
        help="Interfaz Wi-Fi a usar (ej. wlan1). Debe soportar modo monitor."
    )
    parser.add_argument(
        "--module", "-m",
        choices=selection_keys(),
        default="full",
        metavar="MÓDULO",
        help="Global (full), grupo (di, ts, ap) o control "
             "(di001, di002, fp001, ts001, ts002, ts002b, ts003, ts004, ts005, ap001). "
             "Default: full"
    )
    parser.add_argument(
        "--bssid", "-b", default=None,
        help="BSSID objetivo (MAC del AP). Opcional: filtra a una red concreta."
    )
    parser.add_argument(
        "--channel", "-c", type=int, default=None,
        help="Canal del AP objetivo. Necesario si se especifica --bssid."
    )
    parser.add_argument(
        "--timeout", "-t", type=int, default=60,
        help="Timeout en segundos para capturas activas (default: 60)"
    )
    parser.add_argument(
        "--output-dir", "-o", default="output",
        help="Directorio de salida para capturas e informes (default: output/)"
    )
    parser.add_argument(
        "--no-deauth", action="store_true",
        help="Deshabilitar envío de tramas de desautenticación (modo pasivo)"
    )
    argv = sys.argv[1:] if argv is None else argv
    args = parser.parse_args(argv)
    if not argv:
        args.menu = True
    if not (args.menu or args.list) and not args.interface:
        parser.error("se requiere --interface (o usa --menu para el menú interactivo)")
    return args


def print_module_list():
    """Imprime las selecciones disponibles para --module."""
    titles = {"global": "GLOBAL", "grupo": "POR GRUPO", "control": "POR CONTROL"}
    for kind, title in titles.items():
        print(f"\n{title}")
        for key, (k, label, desc, _) in SELECTIONS.items():
            if k == kind:
                print(f"  {key:<8} {label}")
                print(f"           {desc}")
    print("\nALIAS (compatibilidad): " +
          ", ".join(f"{a}→{k}" for a, k in ALIASES.items()))


def main():
    args = parse_args()

    if args.list:
        print_module_list()
        return

    if not check_root():
        logger.error("Este script debe ejecutarse como root (sudo).")
        sys.exit(1)

    if args.menu:
        from core.menu import run_menu, MenuExit
        try:
            cfg = run_menu(defaults={
                "interface":  args.interface or "",
                "timeout":    args.timeout,
                "output_dir": args.output_dir,
                "no_deauth":  args.no_deauth,
            })
        except MenuExit:
            print("\n Saliendo de OwisamTFM.")
            return
        for key, value in cfg.items():
            setattr(args, key.replace("-", "_"), value)

    if not check_interface_exists(args.interface):
        logger.error(f"Interfaz '{args.interface}' no encontrada.")
        sys.exit(1)

    os.makedirs(args.output_dir, exist_ok=True)

    modules = ", ".join(c.control_id.replace("OWISAM-", "")
                        for c in resolve_modules(args.module))
    logger.info("=" * 56)
    logger.info(" OwisamTFM v1.0 - Auditoría Wi-Fi OWISAM")
    logger.info("=" * 56)
    logger.info(f" Interfaz  : {args.interface}")
    logger.info(f" Selección : {args.module}  ({modules})")
    logger.info(f" BSSID     : {args.bssid or 'Todos'}")
    logger.info(f" Canal     : {args.channel or 'Auto'}")
    logger.info(f" Salida    : {args.output_dir}/")
    logger.info("=" * 56)

    engine = AuditEngine(
        interface=args.interface,
        module=args.module,
        bssid=args.bssid,
        channel=args.channel,
        timeout=args.timeout,
        output_dir=args.output_dir,
        no_deauth=args.no_deauth,
    )
    engine.run()


if __name__ == "__main__":
    main()
