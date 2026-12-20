"""
core/pipeline.py
Construye la lista ordenada de módulos OWISAM a ejecutar
en función del modo seleccionado por el usuario.

Controles implementados (TOTAL_CONTROLS = 9):
  DI-001  NetworkScanModule       — Descubrimiento de redes
  DI-002  ClientEnumModule        — Enumeración de clientes
  TS-001  CipherCheckModule       — Evaluación del tipo de cifrado
  TS-002  HandshakeCaptureModule  — Captura de handshake WPA2
  TS-002b PMKIDCaptureModule      — Captura de PMKID (sin cliente)
  TS-003  PMFCheckModule          — Verificación de PMF/802.11w
  TS-004  OpenAPDetectModule      — Detección de redes abiertas
  TS-005  WPA3DowngradeModule     — Detección de downgrade WPA3→WPA2
  AP-001  AdminExposureModule     — Panel de administración expuesto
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


# Mapa: nombre de módulo → clases a instanciar
MODULE_MAP = {
    "discovery":  [NetworkScanModule, ClientEnumModule],
    "encryption": [CipherCheckModule],
    "handshake":  [HandshakeCaptureModule],
    "pmkid":      [PMKIDCaptureModule],
    "pmf":        [PMFCheckModule],
    "open":       [OpenAPDetectModule],
    "downgrade":  [WPA3DowngradeModule],
    "ap_config":  [AdminExposureModule],
    "full": [
        NetworkScanModule,      # OWISAM-DI-001
        ClientEnumModule,       # OWISAM-DI-002
        CipherCheckModule,      # OWISAM-TS-001
        HandshakeCaptureModule, # OWISAM-TS-002
        PMKIDCaptureModule,     # OWISAM-TS-002b
        PMFCheckModule,         # OWISAM-TS-003
        OpenAPDetectModule,     # OWISAM-TS-004
        WPA3DowngradeModule,    # OWISAM-TS-005
        AdminExposureModule,    # OWISAM-AP-001
    ],
}


def build_pipeline(module, interface, bssid, channel,
                   timeout, output_dir, no_deauth, report):
    """
    Devuelve una lista de instancias de módulo listas para ejecutar.
    Los módulos comparten la referencia al objeto `report` para
    registrar hallazgos sin acoplamiento adicional.
    """
    classes = MODULE_MAP.get(module, MODULE_MAP["full"])
    pipeline = []
    for cls in classes:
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
