"""Pruebas de la detección con Falco, sin Docker ni red."""

import json

import pytest

from laboratorio import cli, deteccion, docker, expectativas

REGLAS = list(expectativas.cargar(cli.CONFIG / "detecciones-esperadas.yml", "falco"))
IDS = {"segura": "a" * 64, "vulnerable": "b" * 64}


@pytest.fixture
def falco(monkeypatch, tmp_path):
    """Falco simulado: cada ataque añade los avisos configurados por versión."""
    estado = {"avisos": {"segura": [], "vulnerable": REGLAS}, "arranca_tras": 0, "ataques": [], "apagado": 0}
    lineas = ["Falco version: 0.45.2"]

    def atacar(version):
        estado["ataques"].append(version)
        if len(estado["ataques"]) > estado["arranca_tras"]:
            for regla in estado["avisos"][version]:
                campos = {"container.id": IDS[version][:12]}
                lineas.append(json.dumps({"rule": regla, "output_fields": campos}))

    monkeypatch.setattr(deteccion, "_atacar", atacar)
    monkeypatch.setattr(deteccion, "_ESPERA_POR_RONDA", 0.01)
    monkeypatch.setattr(deteccion, "_ESPERA_MAXIMA", 0.3)
    monkeypatch.setattr(deteccion.time, "sleep", lambda _: None)
    monkeypatch.setattr(docker, "INFORMES", tmp_path)
    monkeypatch.setattr(docker, "levantar", lambda _: None)
    monkeypatch.setattr(docker, "compose", lambda *_, **__: 0)
    monkeypatch.setattr(docker, "identificador", IDS.get)
    monkeypatch.setattr(docker, "registro", lambda _: "\n".join(lineas))
    monkeypatch.setattr(docker, "detener", lambda: estado.update(apagado=estado["apagado"] + 1))
    return estado


def test_detecta_en_la_vulnerable_y_calla_en_la_segura(falco, tmp_path, capsys):
    assert cli.main(["falco"]) == 0
    assert falco["ataques"] == ["segura", "vulnerable"] * 2
    assert falco["apagado"] == 1
    assert len((tmp_path / "falco.jsonl").read_text(encoding="utf-8").splitlines()) == 2 * len(REGLAS)
    assert "[APROBADO] falco, versión segura" in capsys.readouterr().out


def test_repite_hasta_que_falco_arranca(falco):
    falco["arranca_tras"] = 4
    assert cli.main(["falco"]) == 0
    assert falco["ataques"] == ["segura", "vulnerable"] * 4


def test_un_aviso_en_la_segura_bloquea(falco, capsys):
    falco["avisos"]["segura"] = REGLAS[:1]
    assert cli.main(["falco"]) == 1
    salida = capsys.readouterr().out
    assert "[CONTROL OK]" in salida
    assert f"AVISO      {REGLAS[0]}" in salida


def test_una_deteccion_perdida_es_un_error(falco, capsys):
    falco["avisos"]["vulnerable"] = REGLAS[1:]
    assert cli.main(["falco"]) == 1
    assert f"NO VISTO   {REGLAS[0]}" in capsys.readouterr().out


def test_si_falco_no_funciona_la_segura_no_se_aprueba(falco, capsys):
    falco["avisos"]["vulnerable"] = []
    assert cli.main(["falco"]) == 1
    salida = capsys.readouterr().out
    assert "Falco version" in salida
    assert "[BLOQUEADO] falco, versión segura" in salida


def test_el_ataque_llega_completo_y_acepta_el_rechazo(monkeypatch):
    pedidas = []

    def abrir(url, timeout):
        pedidas.append(url)
        raise deteccion.urllib.error.HTTPError(url, 400, "no", {}, None)

    monkeypatch.setattr(deteccion.urllib.request, "urlopen", abrir)
    deteccion._atacar("segura")
    assert len(pedidas) == len(deteccion.PETICIONES)
    assert pedidas[1].endswith("host=web.ejemplo.test%3B+cat+%2Fetc%2Fshadow")
