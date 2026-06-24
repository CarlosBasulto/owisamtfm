"""
core/engine.py
Orquestador principal de OwisamTFM.
Gestiona el ciclo de vida de la auditoría: inicialización del adaptador,
selección de módulos OWISAM, ejecución secuencial y generación del informe.
"""

import datetime
import time
from core.pipeline import build_pipeline
from models.report import AuditReport
from utils.interface import InterfaceManager
from utils.logger import get_logger

logger = get_logger(__name__)


class AuditEngine:
    """Motor central de auditoría. Coordina módulos y produce el informe."""

    def __init__(self, interface: str, module: str, bssid, channel,
                 timeout: int, output_dir: str, no_deauth: bool):
        self.interface   = interface
        self.module      = module
        self.bssid       = bssid
        self.channel     = channel
        self.timeout     = timeout
        self.output_dir  = output_dir
        self.no_deauth   = no_deauth
        self.iface_mgr   = InterfaceManager(interface)
        self.report      = AuditReport()

    # ──────────────────────────────────────────────────────────────────────
    def run(self):
        start = datetime.datetime.now()
        self.report.start_time = start.isoformat(timespec="seconds")

        # 1. Poner interfaz en modo monitor
        logger.info("[*] Activando modo monitor …")
        mon_iface = self.iface_mgr.enable_monitor()
        if not mon_iface:
            logger.error("[!] No se pudo activar el modo monitor. Abortando.")
            return
        logger.info(f"[+] Interfaz en modo monitor: {mon_iface}")

        try:
            # 2. Construir pipeline de módulos según selección
            pipeline = build_pipeline(
                module=self.module,
                interface=mon_iface,
                bssid=self.bssid,
                channel=self.channel,
                timeout=self.timeout,
                output_dir=self.output_dir,
                no_deauth=self.no_deauth,
                report=self.report,
            )

            # 3. Ejecutar cada módulo en orden
            for mod in pipeline:
                logger.info(f"\n[>] Ejecutando: {mod.control_id} — {mod.name}")
                try:
                    mod.run()
                except Exception as exc:
                    logger.warning(f"[!] Error en módulo {mod.control_id}: {exc}")
                    self.report.add_error(mod.control_id, str(exc))

        finally:
            # 4. Restaurar interfaz (siempre, aunque falle un módulo)
            logger.info("\n[*] Restaurando interfaz a modo managed …")
            self.iface_mgr.disable_monitor(mon_iface)

        # 5. Calcular tiempo total y generar informes
        end = datetime.datetime.now()
        self.report.end_time    = end.isoformat(timespec="seconds")
        self.report.elapsed_sec = int((end - start).total_seconds())
        self._print_summary()
        self.report.save(self.output_dir)
        logger.info("\n[✓] Auditoría finalizada.")

    # ──────────────────────────────────────────────────────────────────────
    def _print_summary(self):
        r = self.report
        elapsed = f"{r.elapsed_sec // 3600:02d}:{(r.elapsed_sec % 3600) // 60:02d}:{r.elapsed_sec % 60:02d}"
        counts  = r.finding_counts()
        logger.info("\n" + "=" * 56)
        logger.info(" RESUMEN DE HALLAZGOS")
        logger.info("=" * 56)
        for level in ["CRITICO", "ALTO", "MEDIO", "BAJO"]:
            logger.info(f"  {level:<12}: {counts.get(level, 0)} hallazgos")
        logger.info(f"\n  Controles ejecutados : {r.controls_run}")
        logger.info(f"  Cobertura OWISAM     : {r.coverage_pct():.0f} %")
        logger.info(f"  Falsos positivos     : {r.false_positives}")
        logger.info(f"  Tiempo total         : {elapsed}")
        logger.info("=" * 56)
