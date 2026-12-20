"""
core/pipeline.py
Construye la lista ordenada de módulos OWISAM a ejecutar
en función de la selección del usuario (CLI o menú interactivo).

Controles implementados (TOTAL_CONTROLS = 9):
  DI-001  NetworkScanModule       — Descubrimiento de redes (+ fabricante/modelo/WPS)
  DI-002  ClientEnumModule        — Enumeración de clientes (+ fabricante)
  TS-001  CipherCheckModule       — Evaluación del tipo de cifrado
  TS-002  HandshakeCaptureModule  — Captura de handshake WPA2
  TS-002b PMKIDCaptureModule      — Captura de PMKID (sin cliente)
  TS-003  PMFCheckModule          — Verificación de PMF/802.11w
  TS-004  OpenAPDetectModule      — Detección de redes abiertas
  TS-005  WPA3DowngradeModule     — Detección de downgrade WPA3→WPA2
  AP-001  AdminExposureModule     — Panel de administración expuesto

Selecciones disponibles (ver SELECTIONS):
  - Global:     full
  - Por grupo:  di, ts, ap
  - Por control: di001, di002, fp001, ts001, ts002, ts002b, ts003, ts004, ts005, ap001
  - Alias heredados de versiones anteriores: discovery, encryption, handshake,
    pmkid, pmf, open, downgrade, ap_config

Dependencias: algunos módulos trabajan sobre las redes y clientes que
descubren DI-001 y DI-002. resolve_modules() las añade automáticamente.
"""

from modules.discovery.network_scan        import NetworkScanModule
from modules.discovery.client_enum         import ClientEnumModule
from modules.encryption.cipher_check       import CipherCheckModule
from modules.encryption.handshake_capture  import HandshakeCaptureModule
from modules.encryption.pmkid_capture      import PMKIDCaptureModule
from modules.mgmt_frames.pmf_check         import PMFCheckModule
from modules.open_networks.open_ap_detect  import OpenAPDetectModule
from modules.downgrade.wpa3_downgrade      import WPA3DowngradeModule
from modules.ap_config.admin_exposure      import AdminExposureModule


# Orden canónico de ejecución (auditoría completa)
FULL_ORDER = [
    NetworkScanModule,      # OWISAM-DI-001
    ClientEnumModule,       # OWISAM-DI-002
    CipherCheckModule,      # OWISAM-TS-001
    HandshakeCaptureModule, # OWISAM-TS-002
    PMKIDCaptureModule,     # OWISAM-TS-002b
    PMFCheckModule,         # OWISAM-TS-003
    OpenAPDetectModule,     # OWISAM-TS-004
    WPA3DowngradeModule,    # OWISAM-TS-005
    AdminExposureModule,    # OWISAM-AP-001
]

# Módulos que necesitan datos de otros (redes en report.networks,
# clientes en report.clients) para poder trabajar.
DEPENDENCIES = {
    ClientEnumModule:       [NetworkScanModule],
    HandshakeCaptureModule: [NetworkScanModule, ClientEnumModule],
    PMKIDCaptureModule:     [NetworkScanModule],
    OpenAPDetectModule:     [NetworkScanModule],
    WPA3DowngradeModule:    [NetworkScanModule],
}

# ── Catálogo de selecciones ──────────────────────────────────────────────────
# clave → (tipo, etiqueta, descripción, clases)
# tipo: "global" | "grupo" | "control"
SELECTIONS = {
    "full": ("global", "Auditoría completa",
             "Los 9 controles en orden", FULL_ORDER),

    # Grupos (fases de auditoría de OwisamTFM)
    "di": ("grupo", "DI — Descubrimiento",
           "DI-001 y DI-002: redes, clientes, fabricante y modelo",
           [NetworkScanModule, ClientEnumModule]),
    "ts": ("grupo", "TS — Pruebas de seguridad",
           "TS-001 a TS-005: cifrado, handshake, PMKID, PMF, redes abiertas, downgrade",
           [CipherCheckModule, HandshakeCaptureModule, PMKIDCaptureModule,
            PMFCheckModule, OpenAPDetectModule, WPA3DowngradeModule]),
    "ap": ("grupo", "AP — Punto de acceso",
           "AP-001: interfaz de administración expuesta",
           [AdminExposureModule]),

    # Controles específicos
    "di001":  ("control", "DI-001  Descubrimiento de redes",
               "Redes en 2,4/5 GHz, cifrado, fabricante, modelo y WPS",
               [NetworkScanModule]),
    "di002":  ("control", "DI-002  Enumeración de clientes",
               "Clientes asociados a cada AP y su fabricante",
               [ClientEnumModule]),
    "fp001":  ("control", "FP-001  Fabricante y modelo de dispositivos",
               "Fabricante (OUI) de AP y clientes, modelo por WPS IE, MAC aleatorias "
               "(lo calculan DI-001 y DI-002)",
               [NetworkScanModule, ClientEnumModule]),
    "ts001":  ("control", "TS-001  Tipo de cifrado",
               "OPN / WEP / WPA2 / WPA3 / OWE a partir del RSN IE",
               [CipherCheckModule]),
    "ts002":  ("control", "TS-002  Captura de handshake WPA2",
               "Handshake 4-way (envía desautenticaciones salvo --no-deauth)",
               [HandshakeCaptureModule]),
    "ts002b": ("control", "TS-002b Captura de PMKID   [nuevo]",
               "PMKID sin cliente conectado (hcxdumptool)",
               [PMKIDCaptureModule]),
    "ts003":  ("control", "TS-003  Verificación de PMF   [nuevo]",
               "802.11w: required / capable / ausente",
               [PMFCheckModule]),
    "ts004":  ("control", "TS-004  Redes abiertas y portal cautivo",
               "Redes sin cifrado y detección de portal cautivo",
               [OpenAPDetectModule]),
    "ts005":  ("control", "TS-005  Downgrade WPA3→WPA2 y evil twin   [nuevo]",
               "Modo transición con PMF opcional y AP gemelos",
               [WPA3DowngradeModule]),
    "ap001":  ("control", "AP-001  Panel de administración expuesto",
               "Puertos de administración y fingerprint HTTP del AP",
               [AdminExposureModule]),
}

# Alias heredados (compatibilidad con la CLI anterior)
ALIASES = {
    "discovery":  "di",
    "encryption": "ts001",
    "handshake":  "ts002",
    "pmkid":      "ts002b",
    "pmf":        "ts003",
    "open":       "ts004",
    "downgrade":  "ts005",
    "ap_config":  "ap001",
}


def selection_keys() -> list:
    """Todas las claves válidas para --module (selecciones + alias)."""
    return list(SELECTIONS) + list(ALIASES)


def resolve_modules(selection: str) -> list:
    """
    Devuelve las clases a ejecutar para una selección, con sus
    dependencias añadidas y en el orden canónico de FULL_ORDER.
    """
    key = ALIASES.get(selection, selection)
    classes = SELECTIONS.get(key, SELECTIONS["full"])[3]

    needed = set()
    def add(cls):
        if cls in needed:
            return
        needed.add(cls)
        for dep in DEPENDENCIES.get(cls, []):
            add(dep)
    for cls in classes:
        add(cls)
    return [cls for cls in FULL_ORDER if cls in needed]


def added_dependencies(selection: str) -> list:
    """Clases añadidas por dependencia (no elegidas directamente)."""
    key = ALIASES.get(selection, selection)
    chosen = set(SELECTIONS.get(key, SELECTIONS["full"])[3])
    return [cls for cls in resolve_modules(selection) if cls not in chosen]


def build_pipeline(module, interface, bssid, channel,
                   timeout, output_dir, no_deauth, report):
    """
    Devuelve una lista de instancias de módulo listas para ejecutar.
    Los módulos comparten la referencia al objeto `report` para
    registrar hallazgos sin acoplamiento adicional.
    """
    pipeline = []
    for cls in resolve_modules(module):
        instance = cls(
            interface=interface,
            bssid=bssid,
            channel=channel,
            timeout=timeout,
            output_dir=output_dir,
            no_deauth=no_deauth,
            report=report,
        )
        pipeline.append(instance)
    return pipeline
