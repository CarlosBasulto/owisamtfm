"""
models/report.py
Modelo del informe de auditoría.
Acumula hallazgos, redes y clientes, y serializa a JSON + TXT.

Notas sobre métricas:
  - controls_run: número de control_ids únicos que han generado al menos un hallazgo.
    Se calcula como len({f.control for f in findings}) y se actualiza en cada add_finding().
  - coverage_pct: controls_run / TOTAL_CONTROLS * 100. TOTAL_CONTROLS = 9 (definido en settings.py).
  - false_positives: contador manual. El código no puede calcularlo automáticamente;
    requiere comparación con el ground truth del entorno (configuración conocida de los APs).
    Se incrementa externamente si el auditor detecta una detección errónea.
  - false_negatives: no calculable automáticamente. Requiere conocimiento exhaustivo
    previo de todas las vulnerabilidades del entorno. Se incluye en el informe como
    campo informativo con valor None para hacer explícita esta limitación.
"""

import json
import os
import datetime
from models.finding import Finding
from models.network import WiFiNetwork
from models.client  import WiFiClient
from config.settings import REPORT_JSON, REPORT_TXT, RISK_LEVELS, TOTAL_CONTROLS


class AuditReport:
    def __init__(self):
        self.start_time:      str  = ""
        self.end_time:        str  = ""
        self.elapsed_sec:     int  = 0
        self.networks:        list = []   # List[WiFiNetwork]
        self.clients:         list = []   # List[WiFiClient]
        self.findings:        list = []   # List[Finding]
        self.errors:          list = []
        self.controls_run:    int  = 0
        # false_positives: incrementar manualmente cuando el auditor verifica
        # que un hallazgo no corresponde a una vulnerabilidad real.
        self.false_positives: int  = 0
        # false_negatives: None indica que no es calculable automáticamente.
        # El auditor puede asignarlo manualmente tras comparar con el ground truth.
        self.false_negatives: None = None

    # ── Agregar datos ──────────────────────────────────────────────────────
    def add_network(self, net: WiFiNetwork):
        if not any(n.bssid == net.bssid for n in self.networks):
            self.networks.append(net)

    def add_client(self, client: WiFiClient):
        if not any(c.mac == client.mac for c in self.clients):
            self.clients.append(client)

    def add_finding(self, control: str, severity: str,
                    title: str, description: str, network=None):
        self.findings.append(Finding(
            control=control,
            severity=severity,
            title=title,
            description=description,
            network=network,
        ))
        # controls_run = número de control_ids únicos con al menos un hallazgo
        self.controls_run = len({f.control for f in self.findings})

    def add_error(self, control: str, message: str):
        self.errors.append({"control": control, "error": message})

    # ── Métricas ──────────────────────────────────────────────────────────
    def finding_counts(self) -> dict:
        counts = {}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def coverage_pct(self) -> float:
        """
        Porcentaje de controles OWISAM ejecutados sobre el total implementado.
        Un control se considera ejecutado si ha generado al menos un hallazgo
        (de cualquier severidad, incluyendo INFO).
        Denominador: TOTAL_CONTROLS = 9 (DI-001, DI-002, TS-001, TS-002,
        TS-002b, TS-003, TS-004, TS-005, AP-001).
        LIMITACIÓN: si un módulo se ejecuta pero no detecta nada en el entorno
        (red sin panel de admin, sin clientes activos), no genera hallazgos
        y no computa en controls_run aunque el módulo sí haya corrido.
        """
        return (self.controls_run / TOTAL_CONTROLS) * 100 if TOTAL_CONTROLS else 0

    def global_risk(self) -> str:
        if not self.findings:
            return "SIN DATOS"
        max_score = max(f.severity_score for f in self.findings)
        return {4: "CRÍTICO", 3: "ALTO", 2: "MEDIO-ALTO", 1: "BAJO", 0: "INFO"}.get(max_score, "INFO")

    # ── Serialización ──────────────────────────────────────────────────────
    def save(self, output_dir: str):
        os.makedirs(output_dir, exist_ok=True)
        self._save_json(output_dir)
        self._save_txt(output_dir)

    def _save_json(self, output_dir: str):
        data = {
            "meta": {
                "tool":        "OwisamTFM v1.0",
                "start":       self.start_time,
                "end":         self.end_time,
                "elapsed_sec": self.elapsed_sec,
            },
            "summary": {
                "networks":        len(self.networks),
                "clients":         len(self.clients),
                "findings":        len(self.findings),
                "counts":          self.finding_counts(),
                "controls_run":    self.controls_run,
                "total_controls":  TOTAL_CONTROLS,
                "coverage_pct":    round(self.coverage_pct(), 1),
                "global_risk":     self.global_risk(),
                # false_positives: validación manual requerida (comparar con ground truth).
                "false_positives": self.false_positives,
                # false_negatives: null = no calculable automáticamente.
                # Requiere conocimiento previo de todas las vulnerabilidades del entorno.
                "false_negatives": self.false_negatives,
            },
            "networks":  [vars(n) for n in self.networks],
            "clients":   [vars(c) for c in self.clients],
            "findings":  [f.to_dict() for f in sorted(
                             self.findings, key=lambda x: x.severity_score, reverse=True)],
            "errors":    self.errors,
        }
        path = os.path.join(output_dir, REPORT_JSON)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
        print(f"\n[✓] Informe JSON guardado: {path}")

    def _save_txt(self, output_dir: str):
        elapsed = (f"{self.elapsed_sec // 3600:02d}:"
                   f"{(self.elapsed_sec % 3600) // 60:02d}:"
                   f"{self.elapsed_sec % 60:02d}")
        counts = self.finding_counts()
        lines  = [
            "=" * 56,
            " OwisamTFM v1.0 — Informe de Auditoría Wi-Fi",
            f" Fecha   : {self.start_time[:10]}   Inicio: {self.start_time[11:]}",
            "=" * 56,
            "",
            "[REDES DETECTADAS]",
        ]
        for net in self.networks:
            device = f"  [{net.device_label}]" if net.device_label else ""
            wps    = "  WPS" if net.wps else ""
            lines.append(f"  {net.bssid}  ch:{net.channel:<3}  {net.security:<18}  "
                         f"{net.essid}{device}{wps}")

        lines += ["", "[CLIENTES]"]
        for cli in self.clients:
            vendor = f"  [{cli.vendor}]" if cli.vendor else ""
            lines.append(f"  {cli.mac}  →  {cli.associated_bssid}{vendor}")

        lines += ["", "[HALLAZGOS]"]
        for f in sorted(self.findings, key=lambda x: x.severity_score, reverse=True):
            lines.append(f"  {f.control:<18}  {f.severity:<8}  {f.title}")
            lines.append(f"      {f.description}")
            lines.append("")

        fn_label = (str(self.false_negatives)
                    if self.false_negatives is not None
                    else "N/A (requiere validación manual con ground truth)")

        lines += [
            "=" * 56,
            " RESUMEN",
            "=" * 56,
        ]
        for level in ["CRITICO", "ALTO", "MEDIO", "BAJO", "INFO"]:
            lines.append(f"  {level:<12}: {counts.get(level, 0)} hallazgos")
        lines += [
            "",
            f"  Controles ejecutados : {self.controls_run} / {TOTAL_CONTROLS}",
            f"  Cobertura OWISAM     : {self.coverage_pct():.0f} %",
            f"  Falsos positivos     : {self.false_positives} (validación manual)",
            f"  Falsos negativos     : {fn_label}",
            f"  Valoración global    : {self.global_risk()}",
            f"  Tiempo total         : {elapsed}",
            "=" * 56,
        ]

        path = os.path.join(output_dir, REPORT_TXT)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
        print(f"[✓] Informe TXT guardado: {path}")
