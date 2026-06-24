"""
core/pipeline.py
Construye la lista ordenada de módulos OWISAM a ejecutar
en función del modo seleccionado por el usuario.
"""

from modules.discovery.network_scan   import NetworkScanModule
from modules.discovery.client_enum    import ClientEnumModule
from modules.encryption.cipher_check  import CipherCheckModule
from modules.encryption.handshake_capture import HandshakeCaptureModule
from modules.encryption.pmkid_capture import PMKIDCaptureModule
from modules.mgmt_frames.pmf_check    import PMFCheckModule
from modules.open_networks.open_ap_detect import OpenAPDetectModule
from modules.downgrade.wpa3_downgrade import WPA3DowngradeModule
from modules.ap_config.admin_exposure import AdminExposureModule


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
        NetworkScanModule,
        ClientEnumModule,
        CipherCheckModule,
        HandshakeCaptureModule,
        PMKIDCaptureModule,
        PMFCheckModule,
        OpenAPDetectModule,
        WPA3DowngradeModule,
        AdminExposureModule,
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
