"""
core/exceptions.py
Excepciones personalizadas de OwisamTFM.
"""


class OwisamError(Exception):
    """Error base de la herramienta."""


class InterfaceError(OwisamError):
    """Error relacionado con la interfaz de red."""


class CaptureError(OwisamError):
    """Error durante la captura de tráfico."""


class ToolNotFoundError(OwisamError):
    """Herramienta externa no encontrada en el sistema."""
