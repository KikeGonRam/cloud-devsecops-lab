"""Única puerta de salida hacia Docker Compose."""

import os
import secrets
import subprocess
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
INFORMES = RAIZ / "informes"


def _entorno() -> dict[str, str]:
    """La clave de sesión es efímera si el usuario no definió una."""
    entorno = os.environ.copy()
    if not entorno.get("CLAVE_SESION"):
        entorno["CLAVE_SESION"] = secrets.token_hex(32)
    entorno["LAB_ACEPTO_RIESGO"] = "si"
    return entorno


def compose(*argumentos: str, silencioso: bool = False) -> int:
    orden = ["docker", "compose", "-f", "compose.yml", "-f", "compose.escaneres.yml", *argumentos]
    salida = subprocess.DEVNULL if silencioso else None
    return subprocess.run(orden, cwd=RAIZ, env=_entorno(), stdout=salida, check=False).returncode  # noqa: S603


def ejecutar(servicio: str, argumentos: list[str], silencioso: bool = False) -> int:
    # --no-deps y sin TTY: el mismo comportamiento en terminal y en CI.
    return compose("run", "--rm", "--no-deps", "-T", servicio, *argumentos, silencioso=silencioso)


def ejecutar_capturando(servicio: str, argumentos: list[str]) -> str:
    """Ejecuta un escáner y devuelve su salida estándar."""
    return _capturar("run", "--rm", "--no-deps", "-T", servicio, *argumentos)


def _capturar(*argumentos: str) -> str:
    orden = ["docker", "compose", "-f", "compose.yml", "-f", "compose.escaneres.yml", *argumentos]
    resultado = subprocess.run(  # noqa: S603
        orden, cwd=RAIZ, env=_entorno(), capture_output=True, encoding="utf-8", errors="replace", check=False
    )
    exigir(resultado.returncode, f"docker compose {argumentos[0]}: {resultado.stderr.strip()}")
    return resultado.stdout


def registro(servicio: str) -> str:
    return _capturar("logs", "--no-color", "--no-log-prefix", servicio)


def identificador(servicio: str) -> str:
    return _capturar("ps", "--quiet", "--no-trunc", servicio).strip()


def exigir(codigo: int, accion: str) -> None:
    if codigo != 0:
        raise SystemExit(f"Falló: {accion}")


def construir(version: str) -> None:
    exigir(compose("--profile", "vulnerable", "build", version), f"construir {version}")


def levantar(version: str) -> None:
    exigir(
        compose("--profile", "vulnerable", "up", "--build", "--detach", "--wait", version),
        f"levantar {version}",
    )


def detener() -> None:
    compose("--profile", "vulnerable", "--profile", "escaneres", "down", "--remove-orphans")


def exportar_imagen(version: str, archivo: str) -> None:
    construir(version)
    orden = ["docker", "save", f"cloud-devsecops-lab/{version}:local", "--output", str(INFORMES / archivo)]
    exigir(subprocess.run(orden, cwd=RAIZ, check=False).returncode, f"exportar {version}")  # noqa: S603
    # docker save crea el archivo con permisos 0600 y el escáner usa otro usuario.
    (INFORMES / archivo).chmod(0o644)
