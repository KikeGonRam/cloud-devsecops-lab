"""Órdenes que se envían a Docker y limpieza de contenedores."""

import subprocess
from types import SimpleNamespace

import pytest

from laboratorio import cli, docker


@pytest.fixture
def procesos(monkeypatch, tmp_path):
    """Registra cada proceso. ``fallar`` contiene la palabra que lo hace fallar."""
    registro = []
    control = SimpleNamespace(ordenes=registro, fallar=None)

    def run(orden, **_opciones):
        registro.append(orden)
        if "save" in orden:
            tmp_path.joinpath(orden[-1]).touch()
        stdout = ""
        if "vulncore-paquetes" in orden and "run" in orden:
            stdout = '{"summary": {"total_packages": 10, "total_vulnerabilities": 2}}'
        elif "vulncore" in orden and "run" in orden:
            stdout = '{"ports": [{"port": 5050, "state": "open"}]}'
        return SimpleNamespace(returncode=1 if control.fallar in orden else 0, stdout=stdout, stderr="")

    monkeypatch.setattr(docker, "INFORMES", tmp_path)
    monkeypatch.setattr(subprocess, "run", run)
    return control


def se_apago(ordenes) -> bool:
    return "down" in ordenes[-1]


def test_el_escaner_corre_aislado_y_se_elimina(procesos):
    assert docker.ejecutar("semgrep", ["--version"]) == 0
    orden = procesos.ordenes[0]
    assert orden[-6:] == ["run", "--rm", "--no-deps", "-T", "semgrep", "--version"]


def test_exportar_falla_si_no_construye(procesos):
    procesos.fallar = "build"
    with pytest.raises(SystemExit, match="construir segura"):
        docker.exportar_imagen("segura", "imagen.tar")


def test_sbom_exporta_la_imagen_segura(procesos):
    assert cli.main(["sbom"]) == 0
    assert "cloud-devsecops-lab/segura:local" in procesos.ordenes[1]
    assert "syft" in procesos.ordenes[2]


@pytest.mark.parametrize("orden", ["ataques", "vulncore"])
def test_apaga_los_contenedores_al_terminar(procesos, orden):
    assert cli.main([orden]) == 0
    assert se_apago(procesos.ordenes)


@pytest.mark.parametrize("orden", ["ataques", "vulncore"])
def test_apaga_los_contenedores_aunque_falle(procesos, orden):
    procesos.fallar = "up"
    with pytest.raises(SystemExit):
        cli.main([orden])
    assert se_apago(procesos.ordenes)


def test_reglas_y_detener(procesos):
    assert cli.main(["reglas"]) == 0
    assert cli.main(["detener"]) == 0
    assert "--test" in procesos.ordenes[0]
    assert se_apago(procesos.ordenes)
