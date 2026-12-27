"""Pruebas del orquestador sin Docker."""

import json

import pytest

from laboratorio import cli, docker, escaneres, expectativas, informes

EJEMPLOS = {
    "gitleaks": [{"RuleID": "A"}],
    "semgrep": {"results": [{"check_id": "config.A"}]},
    "trivy": {"Results": [{"Vulnerabilities": [{"VulnerabilityID": "A"}]}, {"Vulnerabilities": None}, {}]},
    "checkov": [{"results": {"failed_checks": [{"check_id": "A"}]}}],
    "zap": {"site": [{"alerts": [{"pluginid": "A"}]}]},
}


@pytest.fixture
def ordenes(monkeypatch, tmp_path):
    """Sustituye Docker: registra las órdenes y simula el informe de cada demo."""
    registro = []
    estado = {"codigo": 0, "informe": None}

    def ejecutar(servicio, argumentos, silencioso=False):
        registro.append((servicio, argumentos))
        if estado["informe"] is not None:
            ruta = tmp_path / escaneres.INFORME_DEMO[servicio]
            ruta.parent.mkdir(exist_ok=True)
            ruta.write_text(json.dumps(estado["informe"]), encoding="utf-8")
        return estado["codigo"]

    monkeypatch.setattr(docker, "INFORMES", tmp_path)
    monkeypatch.setattr(docker, "ejecutar", ejecutar)
    monkeypatch.setattr(docker, "levantar", lambda version: registro.append(("levantar", version)))
    monkeypatch.setattr(docker, "exportar_imagen", lambda v, _a: registro.append(("exportar", v)))
    return registro, estado


@pytest.mark.parametrize("herramienta", EJEMPLOS)
def test_lee_cada_formato(herramienta, tmp_path):
    ruta = tmp_path / "informe.json"
    ruta.write_text(json.dumps(EJEMPLOS[herramienta]), encoding="utf-8")
    assert informes.leer_hallazgos(herramienta, ruta) == {"A"}


def test_hay_expectativas_para_cada_demo():
    for herramienta in escaneres.DEMO:
        assert expectativas.cargar(cli.CONFIG / "detecciones-esperadas.yml", herramienta)


def test_sin_expectativas_es_un_error(tmp_path):
    ruta = tmp_path / "e.yml"
    ruta.write_text("zap: {}", encoding="utf-8")
    with pytest.raises(ValueError, match="zap"):
        expectativas.cargar(ruta, "zap")


def test_puerta_aprueba_y_bloquea(ordenes):
    _, estado = ordenes
    assert cli.main(["puerta", "gitleaks"]) == 0
    estado["codigo"] = 1
    assert cli.main(["puerta", "gitleaks"]) == 1


def test_linea_base_solo_llega_a_semgrep(ordenes):
    registro, _ = ordenes
    cli.main(["puerta", "semgrep", "--linea-base", "abc"])
    cli.main(["puerta", "gitleaks", "--linea-base", "abc"])
    assert "--baseline-commit=abc" in registro[0][1]
    assert "--baseline-commit=abc" not in registro[1][1]


def test_prepara_imagen_y_servicio(ordenes):
    registro, estado = ordenes
    estado["codigo"] = 1  # el escáner falla: no hay informe de riesgo que leer
    cli.main(["puerta", "trivy"])
    cli.main(["puerta", "zap"])
    assert ("exportar", "segura") in registro
    assert ("levantar", "segura") in registro


def test_demo_exige_todas_las_detecciones(ordenes):
    _, estado = ordenes
    estado["informe"] = [{"RuleID": "llave-interna-laboratorio"}]
    assert cli.main(["demo", "gitleaks"]) == 0
    estado["informe"] = []
    assert cli.main(["demo", "gitleaks"]) == 1


def test_demo_no_reutiliza_un_informe_viejo(ordenes, tmp_path):
    (tmp_path / "demo-gitleaks.json").write_text(json.dumps([{"RuleID": "llave-interna-laboratorio"}]))
    with pytest.raises(FileNotFoundError):
        cli.main(["demo", "gitleaks"])


def test_demo_falla_si_el_escaner_falla(ordenes):
    _, estado = ordenes
    estado["codigo"] = 2
    assert cli.main(["demo", "gitleaks"]) == 1


def test_la_clave_efimera_es_larga(monkeypatch):
    monkeypatch.delenv("CLAVE_SESION", raising=False)
    assert len(docker._entorno()["CLAVE_SESION"]) == 64


def test_el_sarif_no_publica_omisiones_justificadas(tmp_path):
    ruta = tmp_path / "checkov.sarif"
    omitido = {"ruleId": "CKV_AWS_18", "suppressions": [{"kind": "inSource"}]}
    hallazgo = {"ruleId": "CKV_AWS_24"}
    ruta.write_text(json.dumps({"runs": [{"results": [omitido, hallazgo]}]}), encoding="utf-8")

    informes.quitar_suprimidos(ruta)

    assert json.loads(ruta.read_text(encoding="utf-8"))["runs"][0]["results"] == [hallazgo]


def test_vulncore_valida_puertos_y_paquetes(monkeypatch, tmp_path):
    salidas = {
        "vulncore": json.dumps({"ports": [{"port": 5050, "state": "open"}]}),
        "vulncore-paquetes": json.dumps({"summary": {"total_packages": 25, "total_vulnerabilities": 3}}),
    }
    monkeypatch.setattr(docker, "INFORMES", tmp_path)
    monkeypatch.setattr(docker, "construir", lambda *_: None)
    monkeypatch.setattr(docker, "levantar", lambda *_: None)
    monkeypatch.setattr(docker, "detener", lambda: None)
    monkeypatch.setattr(docker, "compose", lambda *_, **__: 0)
    monkeypatch.setattr(
        docker, "ejecutar_capturando", lambda servicio, *_: "\x1b[32mlog\x1b[0m\n" + salidas[servicio]
    )

    assert cli.main(["vulncore"]) == 0
    assert (tmp_path / "vulncore-segura-puertos.json").exists()
    assert (tmp_path / "vulncore-vulnerable-paquetes.json").exists()

    salidas["vulncore-paquetes"] = json.dumps({"summary": {"total_packages": 25, "total_vulnerabilities": 0}})
    assert cli.main(["vulncore"]) == 1
