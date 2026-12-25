import socket

import pytest
from segura.datos.repositorio import abrir
from segura.servicios import diagnostico, inventario
from segura.servicios.errores import ActivoNoAutorizado, EntradaInvalida, ResolucionFallida


@pytest.fixture
def conexion():
    base = abrir(":memory:")
    yield base
    base.close()


@pytest.mark.parametrize("host", ["localhost", "web.ejemplo.test", " LOCALHOST ", "a-b.c1"])
def test_acepta_hosts_validos(host):
    assert diagnostico.validar_host(host) == host.strip().lower()


@pytest.mark.parametrize(
    "host",
    [
        "",
        "localhost; id",
        "$(id)",
        "`id`",
        "a|b",
        "a\nb",
        "-rf",
        "a..b",
        "../etc",
        "x" * 64,
        "a." * 130 + "a",
    ],
)
def test_rechaza_hosts_peligrosos(host):
    with pytest.raises(EntradaInvalida):
        diagnostico.validar_host(host)


def test_resuelve_un_activo_registrado(conexion):
    assert "127.0.0.1" in diagnostico.resolver(conexion, "localhost")["direcciones"]


@pytest.mark.parametrize("host", ["ejemplo.com", "boveda.ejemplo.test", "169.254.169.254"])
def test_no_consulta_hosts_fuera_del_inventario(conexion, host, monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: pytest.fail("no debe consultar DNS"))
    with pytest.raises(ActivoNoAutorizado):
        diagnostico.resolver(conexion, host)


def test_informa_fallo_de_dns(conexion, monkeypatch):
    def fallar(*_args, **_kwargs):
        raise socket.gaierror

    monkeypatch.setattr(socket, "getaddrinfo", fallar)
    with pytest.raises(ResolucionFallida):
        diagnostico.resolver(conexion, "web.ejemplo.test")


def test_busqueda_no_expone_activos_internos(conexion):
    hosts = [a["host"] for a in inventario.buscar(conexion, "")]
    assert len(hosts) == 3
    assert "boveda.ejemplo.test" not in hosts


@pytest.mark.parametrize("texto", ["%' OR 1=1 --", "' UNION SELECT 1,2,3 --", "%", "_"])
def test_busqueda_trata_la_entrada_como_texto(conexion, texto):
    assert inventario.buscar(conexion, texto) == []


def test_busqueda_limita_longitud(conexion):
    with pytest.raises(EntradaInvalida):
        inventario.buscar(conexion, "a" * 61)
