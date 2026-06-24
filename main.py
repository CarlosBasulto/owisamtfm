#!/usr/bin/env python3
"""
OwisamTFM - main.py
Punto de entrada principal. Parsea argumentos y lanza el motor de auditoría.

Uso:
    sudo python main.py --interface wlan1
    sudo python main.py --interface wlan1 --module discovery
    sudo python main.py --interface wlan1 --bssid AA:BB:CC:DD:EE:FF --channel 6
"""

import argparse
import sys
import os
from core.engine import AuditEngine
from utils.logger import get_logger
from utils.interface import check_root, check_interface_exists

logger = get_logger(__name__)


def parse_args():
    parser = argparse.ArgumentParser(
        description="OwisamTFM - Herramienta de auditoría Wi-Fi basada en OWISAM",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--interface", "-i", required=True,
        help="Interfaz Wi-Fi a usar (ej. wlan1). Debe soportar modo monitor."
    )
    parser.add_argument(
        "--module", "-m",
        choices=["discovery", "encryption", "handshake", "pmkid",
                 "pmf", "open", "downgrade", "ap_config", "full"],
        default="full",
        help="Módulo concreto a ejecutar (default: full)"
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
    return parser.parse_args()


def main():
    args = parse_args()

    if not check_root():
        logger.error("Este script debe ejecutarse como root (sudo).")
        sys.exit(1)

    if not check_interface_exists(args.interface):
        logger.error(f"Interfaz '{args.interface}' no encontrada.")
        sys.exit(1)

    os.makedirs(args.output_dir, exist_ok=True)

    logger.info("=" * 56)
    logger.info(" OwisamTFM v1.0 - Auditoría Wi-Fi OWISAM")
    logger.info("=" * 56)
    logger.info(f" Interfaz  : {args.interface}")
    logger.info(f" Módulo    : {args.module}")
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
