from datetime import date

import pytest

from laboratorio.cli import CONFIG
from laboratorio.excepciones import revisar

HOY = date(2026, 12, 25)
MOTIVO = "No alcanzable: la app no usa la función afectada."


def escribir(tmp_path, statement=MOTIVO, expired_at="2027-01-31"):
    ruta = tmp_path / "ignore.yaml"
    ruta.write_text(
        f'vulnerabilities:\n  - id: CVE-1\n    statement: "{statement}"\n    expired_at: {expired_at}\n',
        encoding="utf-8",
    )
    return ruta


def test_el_archivo_del_repositorio_es_valido():
    assert revisar(CONFIG / "trivy-ignore.yaml", date.today()) == []


def test_acepta_una_excepcion_completa(tmp_path):
    assert revisar(escribir(tmp_path), HOY) == []


@pytest.mark.parametrize(
    ("campos", "problema"),
    [
        ({"statement": "porque sí"}, "motivo"),
        ({"expired_at": ""}, "caducidad"),
        ({"expired_at": "2026-12-24"}, "venció"),
        ({"expired_at": "2027-12-24"}, "más de 90"),
    ],
)
def test_rechaza_excepciones_flojas(tmp_path, campos, problema):
    assert problema in revisar(escribir(tmp_path, **campos), HOY)[0]
