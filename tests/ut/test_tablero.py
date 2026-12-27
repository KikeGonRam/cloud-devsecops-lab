"""Pruebas del tablero contra un DefectDojo simulado, sin Docker."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from laboratorio import cli, docker, tablero


@pytest.fixture
def dojo(monkeypatch, tmp_path):
    """Servidor que responde como la API y guarda lo que recibe."""
    estado = {"recibido": [], "total": 3, "codigo": 201, "compose": []}

    class Api(BaseHTTPRequestHandler):
        def _responder(self, codigo, datos):
            self.send_response(codigo)
            self.end_headers()
            self.wfile.write(json.dumps(datos).encode())

        def do_GET(self):
            self._responder(200, {})

        def do_POST(self):
            cuerpo = self.rfile.read(int(self.headers["Content-Length"])).decode()
            if self.path.endswith("token-auth/"):
                self._responder(200, {"token": "abc"})
                return
            estado["recibido"].append((self.headers["Authorization"], cuerpo))
            self._responder(
                estado["codigo"], {"statistics": {"after": {"total": {"total": estado["total"]}}}}
            )

        def log_message(self, *_):
            pass

    servidor = HTTPServer(("127.0.0.1", 0), Api)
    threading.Thread(target=servidor.serve_forever, daemon=True).start()
    monkeypatch.setattr(tablero, "URL", f"http://127.0.0.1:{servidor.server_port}")
    monkeypatch.setattr(docker, "INFORMES", tmp_path)

    def compose(*argumentos, claves=None):
        estado["compose"].append((argumentos[0], claves))
        return 0

    monkeypatch.setattr(tablero, "_compose", compose)
    yield estado
    servidor.shutdown()
    servidor.server_close()


def test_importa_los_informes_que_existen(dojo, tmp_path, capsys):
    (tmp_path / "demo-trivy.json").write_text('{"Results": "ñ"}', encoding="utf-8")
    assert cli.main(["tablero"]) == 0

    [(autorizacion, cuerpo)] = dojo["recibido"]
    assert autorizacion == "Token abc"
    assert 'name="scan_type"\r\n\r\nTrivy Scan\r\n' in cuerpo
    assert 'name="product_name"\r\n\r\nVersión vulnerable\r\n' in cuerpo
    assert '{"Results": "ñ"}' in cuerpo
    salida = capsys.readouterr().out
    assert "demo-trivy.json: 3 hallazgos" in salida
    assert "no existe  segura     checkov.sarif" in salida


def test_empieza_de_cero_con_claves_nuevas(dojo, tmp_path):
    (tmp_path / "checkov.sarif").write_text("{}")
    cli.main(["tablero"])
    cli.main(["tablero"])
    assert [orden for orden, _ in dojo["compose"]] == ["down", "up", "down", "up"]
    primeras, segundas = (claves for orden, claves in dojo["compose"] if orden == "up")
    assert not set(primeras.values()) & set(segundas.values())


@pytest.mark.parametrize(("archivo", "codigo"), [("demo-zap.xml", 1), ("zap-segura.xml", 0)])
def test_cero_hallazgos_solo_vale_en_la_version_segura(dojo, tmp_path, archivo, codigo):
    (tmp_path / archivo).write_text("<x/>")
    dojo["total"] = 0
    assert cli.main(["tablero"]) == codigo


def test_un_informe_rechazado_es_un_error(dojo, tmp_path, capsys):
    (tmp_path / "gitleaks.sarif").write_text("{}")
    dojo["codigo"] = 400
    assert cli.main(["tablero"]) == 1
    assert "ERROR      segura     gitleaks.sarif: 400" in capsys.readouterr().out


def test_sin_informes_no_levanta_nada(dojo):
    assert cli.main(["tablero"]) == 1
    assert dojo["compose"] == []


def test_cerrar_borra_los_datos(dojo):
    assert cli.main(["tablero", "--cerrar"]) == 0
    assert dojo["compose"] == [("down", None)]


def test_si_no_arranca_lo_dice(monkeypatch):
    monkeypatch.setattr(tablero, "URL", "http://127.0.0.1:1")
    monkeypatch.setattr(tablero, "_ESPERA_MAXIMA", -1)
    with pytest.raises(SystemExit, match="no respondió"):
        tablero._esperar()


def test_completo_falla_si_falta_un_informe(dojo, tmp_path):
    for informe in tablero.INFORMES:
        ruta = tmp_path / informe.archivo
        ruta.parent.mkdir(exist_ok=True)
        ruta.write_text("{}")
    assert cli.main(["tablero", "--completo"]) == 0
    ruta.unlink()
    assert cli.main(["tablero"]) == 0
    assert cli.main(["tablero", "--completo"]) == 1


def test_oculta_la_clave_en_ci(dojo, tmp_path, monkeypatch, capsys):
    (tmp_path / "checkov.sarif").write_text("{}")
    monkeypatch.setenv("CI", "true")
    assert cli.main(["tablero"]) == 0
    salida = capsys.readouterr().out
    clave = dojo["compose"][1][1]["ADMIN"]
    assert clave not in salida
    assert "oculta en CI" in salida
