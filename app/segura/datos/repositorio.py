"""Repositorio de activos en SQLite con consultas parametrizadas."""

import sqlite3
from pathlib import Path

from flask import Flask, current_app, g

_ESQUEMA = Path(__file__).with_name("esquema.sql").read_text(encoding="utf-8")


def abrir(ruta: str) -> sqlite3.Connection:
    conexion = sqlite3.connect(ruta)
    conexion.row_factory = sqlite3.Row
    conexion.executescript(_ESQUEMA)
    return conexion


def obtener_conexion() -> sqlite3.Connection:
    """Una conexión por petición."""
    if "conexion" not in g:
        g.conexion = abrir(current_app.config["RUTA_BD"])
    return g.conexion


def registrar(app: Flask) -> None:
    @app.teardown_appcontext
    def cerrar(_error):
        conexion = g.pop("conexion", None)
        if conexion is not None:
            conexion.close()


def buscar_activos(conexion: sqlite3.Connection, texto: str) -> list[dict]:
    # instr() busca texto literal: % y _ no actúan como comodines.
    filas = conexion.execute(
        "SELECT host, descripcion, criticidad FROM activos "
        "WHERE interno = 0 AND (instr(lower(host), lower(:t)) OR instr(lower(descripcion), lower(:t))) "
        "ORDER BY host",
        {"t": texto},
    )
    return [dict(fila) for fila in filas]


def existe_activo(conexion: sqlite3.Connection, host: str) -> bool:
    fila = conexion.execute("SELECT 1 FROM activos WHERE interno = 0 AND host = ?", (host,)).fetchone()
    return fila is not None
