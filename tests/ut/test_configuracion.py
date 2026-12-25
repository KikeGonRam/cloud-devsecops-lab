import secrets

import pytest
from segura.configuracion import ConfiguracionInvalida, cargar_configuracion


def test_no_arranca_sin_clave(monkeypatch):
    monkeypatch.delenv("CLAVE_SESION", raising=False)
    with pytest.raises(ConfiguracionInvalida):
        cargar_configuracion()


def test_rechaza_una_clave_corta(monkeypatch):
    monkeypatch.setenv("CLAVE_SESION", "corta")
    with pytest.raises(ConfiguracionInvalida):
        cargar_configuracion()


def test_lee_la_clave_del_entorno(monkeypatch):
    clave = secrets.token_hex(32)
    monkeypatch.setenv("CLAVE_SESION", clave)
    assert cargar_configuracion()["SECRET_KEY"] == clave
