"""Búsqueda de activos."""

import sqlite3

from segura.datos import repositorio
from segura.servicios.errores import EntradaInvalida

LONGITUD_MAXIMA_BUSQUEDA = 60


def buscar(conexion: sqlite3.Connection, texto: str) -> list[dict]:
    texto = texto.strip()
    if len(texto) > LONGITUD_MAXIMA_BUSQUEDA:
        raise EntradaInvalida("La búsqueda es demasiado larga")
    return repositorio.buscar_activos(conexion, texto)
