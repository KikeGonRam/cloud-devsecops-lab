"""Configuración leída del entorno. Ningún secreto vive en el código."""

import os
from collections.abc import Mapping

LONGITUD_MINIMA_CLAVE = 32


class ConfiguracionInvalida(RuntimeError):
    """La aplicación no debe arrancar con esta configuración."""


def cargar_configuracion(ajustes: Mapping | None = None) -> dict:
    """Combina el entorno con ``ajustes`` y falla pronto si falta la clave."""
    valores = {
        "SECRET_KEY": os.environ.get("CLAVE_SESION", ""),
        "RUTA_BD": os.environ.get("RUTA_BD", ":memory:"),
        "MAX_CONTENT_LENGTH": 16 * 1024,
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SECURE": True,
        "SESSION_COOKIE_SAMESITE": "Strict",
    }
    valores.update(ajustes or {})

    if len(valores["SECRET_KEY"]) < LONGITUD_MINIMA_CLAVE:
        raise ConfiguracionInvalida(f"CLAVE_SESION debe tener al menos {LONGITUD_MINIMA_CLAVE} caracteres")
    return valores
