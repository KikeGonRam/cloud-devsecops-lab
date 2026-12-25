"""Versión VULNERABLE a propósito. No desplegar ni copiar.

Cada fallo lleva un identificador VULN-xx que se explica, con su remediación,
en docs/referencia/VULNERABILIDADES.md.
"""

import os
import sqlite3
import sys
from pathlib import Path

from flask import Flask, jsonify, request

app = Flask(__name__)

# VULN-01: secreto escrito en el código. Es un valor inventado, sin uso real.
LLAVE_INTERNA = "labkey_7f3a9c1e5b2d8046af91c3e7d5b80a24"
app.secret_key = LLAVE_INTERNA

BASE = sqlite3.connect(":memory:", check_same_thread=False)
BASE.executescript(Path(__file__).with_name("esquema.sql").read_text(encoding="utf-8"))


@app.get("/salud")
def salud():
    return jsonify(estado="ok")


@app.get("/")
def inicio():
    # VULN-02: XSS reflejado, la entrada se inserta en el HTML sin escapar.
    # VULN-03: la respuesta no lleva cabeceras de seguridad.
    texto = request.args.get("buscar", "")
    return f"""<!doctype html><html lang="es"><title>Inventario (vulnerable)</title>
    <h1>Inventario de activos: versión vulnerable</h1>
    <form><input name="buscar" value="{texto}"><button>Buscar</button></form>
    <p>Resultados para: {texto}</p></html>"""


@app.get("/api/activos")
def activos():
    # VULN-04: inyección SQL por concatenación.
    texto = request.args.get("buscar", "")
    consulta = (
        "SELECT host, descripcion, criticidad FROM activos "
        "WHERE interno = 0 AND host LIKE '%" + texto + "%'"
    )
    filas = BASE.execute(consulta).fetchall()
    return jsonify(activos=[{"host": f[0], "descripcion": f[1], "criticidad": f[2]} for f in filas])


@app.get("/api/diagnostico")
def diagnostico():
    # VULN-05: inyección de comandos, el host llega intacto a la shell.
    host = request.args.get("host", "")
    salida = os.popen("getent hosts " + host).read()
    return jsonify(host=host, salida=salida)


if __name__ == "__main__":
    if os.environ.get("LAB_ACEPTO_RIESGO") != "si":
        sys.exit("App vulnerable: define LAB_ACEPTO_RIESGO=si para usarla solo en local.")
    # VULN-06: modo depuración activo y escucha en todas las interfaces.
    app.run(host="0.0.0.0", port=5050, debug=True)
