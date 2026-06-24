"""
models/report.py
Modelo del informe de auditoría.
Acumula hallazgos, redes y clientes, y serializa a JSON + TXT.
"""

import json
import os
import datetime
from models.finding import Finding
from models.network import WiFiNetwork
from models.client  import WiFiClient
from config.settings import REPORT_JSON, REPORT_TXT, RISK_LEVELS


class AuditReport:
    def __init__(self):
        self.start_time:   str   = ""
        self.end_time:     str   = ""
        self.elapsed_sec:  int   = 0
        self.networks:     list  = []   # List[WiFiNetwork]
        self.clients:      list  = []   # List[WiFiClient]
        self.findings:     list  = []   # List[Finding]
        self.errors:       list  = []
        self.controls_run: int   = 0
        self.false_positives: int = 0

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
        total_controls = 8   # controles OWISAM implementados
        return (self.controls_run / total_controls) * 100 if total_controls else 0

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
                "networks":       len(self.networks),
                "clients":        len(self.clients),
                "findings":       len(self.findings),
                "counts":         self.finding_counts(),
                "controls_run":   self.controls_run,
                "coverage_pct":   self.coverage_pct(),
                "global_risk":    self.global_risk(),
                "false_positives":self.false_positives,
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
        elapsed = f"{self.elapsed_sec // 3600:02d}:{(self.elapsed_sec % 3600) // 60:02d}:{self.elapsed_sec % 60:02d}"
        counts  = self.finding_counts()
        lines   = [
            "=" * 56,
            " OwisamTFM v1.0 — Informe de Auditoría Wi-Fi",
            f" Fecha   : {self.start_time[:10]}   Inicio: {self.start_time[11:]}",
            "=" * 56,
            "",
            "[REDES DETECTADAS]",
        ]
        for net in self.networks:
            lines.append(f"  {net.bssid}  ch:{net.channel:<3}  {net.security:<18}  {net.essid}")

        lines += ["", "[CLIENTES]"]
        for cli in self.clients:
            lines.append(f"  {cli.mac}  →  {cli.associated_bssid}")

        lines += ["", "[HALLAZGOS]"]
        sorted_findings = sorted(self.findings, key=lambda x: x.severity_score, reverse=True)
        for f in sorted_findings:
            lines.append(f"  {f.control:<18}  {f.severity:<8}  {f.title}")
            lines.append(f"      {f.description}")
            lines.append("")

        lines += [
            "=" * 56,
            " RESUMEN",
            "=" * 56,
        ]
        for level in ["CRITICO", "ALTO", "MEDIO", "BAJO", "INFO"]:
            lines.append(f"  {level:<12}: {counts.get(level, 0)} hallazgos")
        lines += [
            "",
            f"  Controles ejecutados : {self.controls_run} / 8",
            f"  Cobertura OWISAM     : {self.coverage_pct():.0f} %",
            f"  Falsos positivos     : {self.false_positives}",
            f"  Valoración global    : {self.global_risk()}",
            f"  Tiempo total         : {elapsed}",
            "=" * 56,
        ]

        path = os.path.join(output_dir, REPORT_TXT)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
        print(f"[✓] Informe TXT guardado: {path}")
