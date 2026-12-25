"""Integración: petición HTTP completa contra la app segura."""

import os
import subprocess

import pytest
from segura.seguridad.cabeceras import CABECERAS


@pytest.mark.parametrize("ruta", ["/", "/salud", "/api/activos", "/no-existe", "/static/estilos.css"])
def test_todas_las_respuestas_llevan_cabeceras(cliente, ruta):
    respuesta = cliente.get(ruta)
    for nombre, valor in CABECERAS.items():
        assert respuesta.headers[nombre] == valor


def test_salud(cliente):
    assert cliente.get("/salud").json == {"estado": "ok"}


def test_busca_activos(cliente):
    datos = cliente.get("/api/activos?buscar=portal").json
    assert datos["total"] == 1
    assert datos["activos"][0]["host"] == "web.ejemplo.test"


def test_la_pagina_escapa_la_entrada(cliente):
    html = cliente.get("/", query_string={"buscar": "<script>x</script>"}).text
    assert "<script>" not in html
    assert "&lt;script&gt;" in html


@pytest.mark.parametrize(
    ("host", "codigo"), [("localhost", 200), ("localhost;id", 400), ("ejemplo.com", 403), ("", 400)]
)
def test_diagnostico(cliente, host, codigo):
    assert cliente.get("/api/diagnostico", query_string={"host": host}).status_code == codigo


def test_diagnostico_no_usa_la_shell(cliente, monkeypatch):
    def prohibido(*_args, **_kwargs):
        raise AssertionError("la ruta no debe lanzar procesos")

    for nombre in ("popen", "system"):
        monkeypatch.setattr(os, nombre, prohibido)
    monkeypatch.setattr(subprocess, "Popen", prohibido)

    assert cliente.get("/api/diagnostico", query_string={"host": "localhost"}).status_code == 200


def test_ruta_inexistente(cliente):
    respuesta = cliente.get("/no-existe")
    assert respuesta.status_code == 404
    assert respuesta.json == {"error": "Recurso no encontrado"}


def test_un_error_interno_no_filtra_detalles(cliente, monkeypatch):
    def romper(*_args):
        raise RuntimeError("detalle privado")

    monkeypatch.setattr("segura.servicios.inventario.buscar", romper)
    cliente.application.config["PROPAGATE_EXCEPTIONS"] = False
    respuesta = cliente.get("/api/activos")
    assert respuesta.status_code == 500
    assert "privado" not in respuesta.text
