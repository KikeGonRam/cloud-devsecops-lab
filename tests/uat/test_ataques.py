"""Aceptación: el mismo ataque contra las dos versiones en ejecución.

Cada prueba exige que el ataque funcione en la vulnerable y falle en la segura.
Requiere los contenedores: ``python -m laboratorio ataques``.
"""

import json
import os
import urllib.error
import urllib.parse
import urllib.request

import pytest

SEGURA = os.environ.get("URL_SEGURA", "http://127.0.0.1:5050")
VULNERABLE = os.environ.get("URL_VULNERABLE", "http://127.0.0.1:5051")


def pedir(base: str, ruta: str, **parametros):
    url = f"{base}{ruta}?{urllib.parse.urlencode(parametros)}"
    try:
        with urllib.request.urlopen(url, timeout=10) as r:  # noqa: S310 - URL local fija
            return r.status, r.headers, r.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, error.headers, error.read().decode()


def test_inyeccion_de_comandos():
    ataque = "localhost; id"
    _, _, vulnerable = pedir(VULNERABLE, "/api/diagnostico", host=ataque)
    assert "uid=0(root)" in json.loads(vulnerable)["salida"]

    codigo, _, segura = pedir(SEGURA, "/api/diagnostico", host=ataque)
    assert codigo == 400
    assert "uid=" not in segura


def test_inyeccion_sql():
    ataque = "%' OR interno = 1 --"
    _, _, vulnerable = pedir(VULNERABLE, "/api/activos", buscar=ataque)
    assert "boveda.ejemplo.test" in vulnerable

    codigo, _, segura = pedir(SEGURA, "/api/activos", buscar=ataque)
    assert codigo == 200
    assert json.loads(segura)["total"] == 0


def test_xss_reflejado():
    ataque = "<script>alert(1)</script>"
    assert ataque in pedir(VULNERABLE, "/", buscar=ataque)[2]
    assert ataque not in pedir(SEGURA, "/", buscar=ataque)[2]


@pytest.mark.parametrize("cabecera", ["Content-Security-Policy", "X-Content-Type-Options"])
def test_cabeceras(cabecera):
    assert cabecera not in pedir(VULNERABLE, "/")[1]
    assert cabecera in pedir(SEGURA, "/")[1]
