"""Diagnóstico DNS sin shell.

Tres controles en serie: formato válido, activo registrado (lista de permitidos)
y resolución con la biblioteca estándar. La lista de permitidos también evita que
el servicio se use para explorar la red interna.
"""

import re
import socket
import sqlite3

from segura.datos import repositorio
from segura.servicios.errores import ActivoNoAutorizado, EntradaInvalida, ResolucionFallida

_ETIQUETA = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_PATRON_HOST = re.compile(rf"{_ETIQUETA}(?:\.{_ETIQUETA})*")


def validar_host(host: str) -> str:
    """Devuelve el host normalizado o lanza ``EntradaInvalida``."""
    host = host.strip().lower()
    if not host or len(host) > 253 or not _PATRON_HOST.fullmatch(host):
        raise EntradaInvalida("El host no tiene un formato válido")
    return host


def resolver(conexion: sqlite3.Connection, host: str) -> dict:
    host = validar_host(host)
    if not repositorio.existe_activo(conexion, host):
        raise ActivoNoAutorizado("El host no está en el inventario")
    try:
        respuestas = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as error:
        raise ResolucionFallida("No se pudo resolver el host") from error
    return {"host": host, "direcciones": sorted({r[4][0] for r in respuestas})}
