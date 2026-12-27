"""Pruebas de la decisión por riesgo, sin red."""

import io
import json

import pytest

from laboratorio import cli, docker, escaneres, riesgo


@pytest.fixture
def fuentes(monkeypatch):
    """EPSS y KEV simulados. Registra las direcciones consultadas."""
    consultas = []
    datos = {"epss": {"CVE-1-BAJO": 0.73, "CVE-1-JUSTO": riesgo.UMBRAL_EPSS}, "kev": ["CVE-1-KEV"]}

    def abrir(url, timeout):
        consultas.append(url)
        if url == riesgo.KEV:
            cuerpo = {"vulnerabilities": [{"cveID": c} for c in datos["kev"]]}
        else:
            pedidos = url.split("cve=")[1].split(",")
            cuerpo = {"data": [{"cve": c, "epss": str(p)} for c, p in datos["epss"].items() if c in pedidos]}
        return io.StringIO(json.dumps(cuerpo))

    monkeypatch.setattr(riesgo.urllib.request, "urlopen", abrir)
    return consultas


@pytest.fixture
def escribir(tmp_path):
    def _escribir(nombre="informe.json", **gravedades):
        ruta = tmp_path / nombre
        fallos = [{"VulnerabilityID": c.replace("_", "-"), "Severity": g} for c, g in gravedades.items()]
        ruta.write_text(json.dumps({"Results": [{"Vulnerabilities": fallos}, {}]}), encoding="utf-8")
        return ruta

    return _escribir


def test_bloquea_por_gravedad_epss_o_kev(fuentes, escribir):
    informe = escribir(
        CVE_1_BAJO="LOW",
        CVE_1_JUSTO="MEDIUM",
        CVE_1_KEV="LOW",
        CVE_1_GRAVE="HIGH",
        CVE_1_NADA="MEDIUM",
        TEMP_1="LOW",
    )
    fallos = riesgo.evaluar(informe)
    # Primero lo ya explotado y después por probabilidad.
    assert [f.cve for f in fallos] == ["CVE-1-KEV", "CVE-1-BAJO", "CVE-1-JUSTO", "CVE-1-GRAVE"]
    assert str(fallos[0]) == "CVE-1-KEV: gravedad LOW, EPSS 0.0%, explotado (KEV)"


def test_sin_cve_no_consulta_nada(fuentes, escribir):
    assert riesgo.evaluar(escribir(DLA_1="MEDIUM")) == []
    assert fuentes == []


def test_epss_se_consulta_por_lotes(fuentes, escribir):
    riesgo.evaluar(escribir(**{f"CVE_2_{i}": "LOW" for i in range(150)}))
    assert len([u for u in fuentes if u != riesgo.KEV]) == 2


@pytest.fixture
def trivy(monkeypatch, tmp_path, escribir):
    """Simula Trivy: escribe el informe que pide cada orden."""
    estado = {}

    def ejecutar(_servicio, argumentos, silencioso=False):
        for salida in (a for a in argumentos if a.startswith("--output=")):
            escribir(salida.rsplit("/", 1)[-1], **estado)
        return 0

    monkeypatch.setattr(docker, "INFORMES", tmp_path)
    monkeypatch.setattr(docker, "ejecutar", ejecutar)
    monkeypatch.setattr(docker, "exportar_imagen", lambda *_: None)
    return estado


def test_la_puerta_bloquea_un_fallo_leve_pero_probable(fuentes, trivy, capsys):
    trivy["CVE_1_NADA"] = "LOW"
    assert cli.main(["puerta", "trivy"]) == 0
    trivy["CVE_1_BAJO"] = "LOW"
    assert cli.main(["puerta", "trivy"]) == 1
    assert "CVE-1-BAJO: gravedad LOW, EPSS 73.0%" in capsys.readouterr().out


def test_sin_fuentes_no_se_aprueba(monkeypatch, trivy, capsys):
    def sin_red(*_, **__):
        raise OSError("sin red")

    monkeypatch.setattr(riesgo.urllib.request, "urlopen", sin_red)
    monkeypatch.setattr(riesgo.time, "sleep", lambda _: None)
    trivy["CVE_1_NADA"] = "LOW"
    assert cli.main(["puerta", "trivy"]) == 1
    assert cli.main(["demo", "trivy"]) == 1
    assert "sin red" in capsys.readouterr().out


def test_la_demo_exige_el_caso_que_la_gravedad_no_ve(monkeypatch, fuentes, trivy):
    trivy.update(CVE_2023_30861="HIGH", CVE_2023_25577="HIGH", CVE_2011_3389="LOW")
    assert cli.main(["demo", "trivy"]) == 1
    monkeypatch.setattr(riesgo, "_epss", lambda _: {"CVE-2011-3389": 0.7})
    assert cli.main(["demo", "trivy"]) == 0


def test_el_informe_de_riesgo_incluye_todas_las_gravedades():
    orden = next(o for o in escaneres.PUERTA["trivy"] if f"/{escaneres.INFORME_RIESGO}" in " ".join(o))
    assert not any(a.startswith("--severity") for a in orden)


def test_las_demas_puertas_conservan_el_informe(fuentes, trivy, tmp_path):
    trivy["CVE_1_NADA"] = "LOW"
    cli.main(["puerta", "trivy"])
    cli.main(["puerta", "actionlint"])
    assert (tmp_path / escaneres.INFORME_RIESGO).exists()


def test_conserva_la_gravedad_maxima_por_cve(fuentes, tmp_path):
    ruta = tmp_path / "duplicado.json"
    datos = {
        "Results": [
            {"Vulnerabilities": [{"VulnerabilityID": "CVE-9-DUP", "Severity": "HIGH"}]},
            {"Vulnerabilities": [{"VulnerabilityID": "CVE-9-DUP", "Severity": "MEDIUM"}]},
        ]
    }
    ruta.write_text(json.dumps(datos), encoding="utf-8")
    fallos = riesgo.evaluar(ruta)
    assert [f.cve for f in fallos] == ["CVE-9-DUP"]
    assert fallos[0].gravedad == "HIGH"


def test_bloquea_secretos_y_configuracion_graves(fuentes, monkeypatch, tmp_path, capsys):
    def ejecutar(_servicio, argumentos, silencioso=False):
        salida = tmp_path / escaneres.INFORME_RIESGO
        datos = {
            "Results": [
                {"Secrets": [{"RuleID": "llave-prueba", "Severity": "CRITICAL"}]},
                {"Misconfigurations": [{"ID": "DS002", "Severity": "HIGH"}]},
            ]
        }
        salida.write_text(json.dumps(datos), encoding="utf-8")
        return 0

    monkeypatch.setattr(docker, "INFORMES", tmp_path)
    monkeypatch.setattr(docker, "ejecutar", ejecutar)
    monkeypatch.setattr(docker, "exportar_imagen", lambda *_: None)
    assert cli.main(["puerta", "trivy"]) == 1
    salida = capsys.readouterr().out
    assert "secreto llave-prueba: gravedad CRITICAL" in salida
    assert "configuración DS002: gravedad HIGH" in salida
    assert (tmp_path / "trivy.json").exists()
