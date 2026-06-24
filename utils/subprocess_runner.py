"""
utils/subprocess_runner.py
Ejecución segura de comandos externos con timeout y logging.
"""

import subprocess
import shutil
from utils.logger import get_logger
from core.exceptions import ToolNotFoundError

logger = get_logger("subprocess_runner")


def run_cmd(args: list, timeout: int = 30):
    """
    Ejecuta un comando externo.
    Devuelve (stdout, stderr, returncode).
    Lanza ToolNotFoundError si el binario no está en PATH.
    """
    binary = args[0]
    if not shutil.which(binary):
        raise ToolNotFoundError(
            f"'{binary}' no encontrado en PATH. "
            f"Instala el paquete correspondiente en Kali Linux."
        )

    logger.debug(f"$ {' '.join(str(a) for a in args)}")
    try:
        result = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return result.stdout, result.stderr, result.returncode
    except subprocess.TimeoutExpired:
        logger.warning(f"Timeout ({timeout}s) al ejecutar: {' '.join(str(a) for a in args)}")
        return None, None, -1
    except Exception as exc:
        logger.error(f"Error ejecutando {binary}: {exc}")
        return None, str(exc), -2
