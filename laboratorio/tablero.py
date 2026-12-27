"""Reúne los informes de los escáneres en un DefectDojo local."""

import json
import os
import secrets
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from laboratorio import docker

URL = "http://127.0.0.1:5052"
_ESPERA_MAXIMA = 300


@dataclass(frozen=True)
class Informe:
    version: str
    archivo: str
    formato: str


# El formato es el nombre que DefectDojo da a cada lector.
INFORMES = [
    Informe("vulnerable", "demo-gitleaks.json", "Gitleaks Scan"),
    Informe("vulnerable", "demo-semgrep.json", "Semgrep JSON Report"),
    Informe("vulnerable", "demo-trivy.json", "Trivy Scan"),
    Informe("vulnerable", "demo-checkov/results_json.json", "Checkov Scan"),
    Informe("vulnerable", "demo-zap.xml", "ZAP Scan"),
    Informe("segura", "gitleaks.sarif", "SARIF"),
    Informe("segura", "semgrep.sarif", "SARIF"),
    Informe("segura", "trivy-riesgo.json", "Trivy Scan"),
    Informe("segura", "checkov.sarif", "SARIF"),
    Informe("segura", "zap-segura.xml", "ZAP Scan"),
]


def _compose(*argumentos: str, claves: dict[str, str] | None = None) -> int:
    # Para apagar no hacen falta las claves reales, pero Compose exige algún valor.
    nombres = ("BD", "DJANGO", "AES", "ADMIN")
    entorno = os.environ | {f"TABLERO_CLAVE_{n}": (claves or {}).get(n, "sin-uso") for n in nombres}
    orden = ["docker", "compose", "-f", "compose.tablero.yml", *argumentos]
    return subprocess.run(orden, cwd=docker.RAIZ, env=entorno, check=False).returncode  # noqa: S603


def _pedir(ruta: str, cuerpo: bytes | None = None, cabeceras: dict[str, str] | None = None) -> bytes:
    peticion = urllib.request.Request(URL + ruta, data=cuerpo, headers=cabeceras or {})  # noqa: S310
    with urllib.request.urlopen(peticion, timeout=120) as respuesta:  # noqa: S310
        return respuesta.read()


def _esperar() -> None:
    limite = time.monotonic() + _ESPERA_MAXIMA
    while True:
        try:
            _pedir("/login")
            return
        except OSError as error:
            if time.monotonic() > limite:
                raise SystemExit(f"DefectDojo no respondió: {error}") from error
            time.sleep(3)


def _formulario(campos: dict[str, str], archivo: Path) -> tuple[bytes, str]:
    separador = secrets.token_hex(16)
    partes = [
        f'--{separador}\r\nContent-Disposition: form-data; name="{nombre}"\r\n\r\n{valor}\r\n'.encode()
        for nombre, valor in campos.items()
    ]
    partes.append(
        f'--{separador}\r\nContent-Disposition: form-data; name="file"; filename="{archivo.name}"\r\n'
        "Content-Type: application/octet-stream\r\n\r\n".encode()
    )
    cuerpo = b"".join(partes) + archivo.read_bytes() + f"\r\n--{separador}--\r\n".encode()
    return cuerpo, f"multipart/form-data; boundary={separador}"


def _importar(informe: Informe, ruta: Path, token: str) -> int:
    """Devuelve cuántos hallazgos creó DefectDojo."""
    campos = {
        "scan_type": informe.formato,
        "product_type_name": "Laboratorio",
        "product_name": f"Versión {informe.version}",
        "engagement_name": "Escáneres",
        "test_title": informe.archivo,
        "scan_date": f"{datetime.fromtimestamp(ruta.stat().st_mtime):%Y-%m-%d}",
        "auto_create_context": "true",
        "active": "true",
        "verified": "false",
    }
    cuerpo, tipo = _formulario(campos, ruta)
    cabeceras = {"Authorization": f"Token {token}", "Content-Type": tipo}
    respuesta = json.loads(_pedir("/api/v2/import-scan/", cuerpo, cabeceras))
    return respuesta["statistics"]["after"]["total"]["total"]


def abrir(completo: bool = False) -> int:
    """Levanta un tablero nuevo e importa los informes que existan."""
    presentes = [i for i in INFORMES if (docker.INFORMES / i.archivo).exists()]
    if not presentes:
        print('No hay informes. Ejecuta antes "demo todas" y "puerta todas".')
        return 1

    claves = {nombre: secrets.token_urlsafe(24) for nombre in ("BD", "DJANGO", "AES", "ADMIN")}
    cerrar()
    docker.exigir(_compose("up", "--detach", claves=claves), "levantar DefectDojo")
    _esperar()
    credenciales = json.dumps({"username": "admin", "password": claves["ADMIN"]}).encode()
    acceso = _pedir("/api/v2/api-token-auth/", credenciales, {"Content-Type": "application/json"})
    token = json.loads(acceso)["token"]

    fallos = 0
    for informe in INFORMES:
        nombre = f"{informe.version:<10} {informe.archivo}"
        if informe not in presentes:
            fallos += completo
            print(f"  no existe  {nombre}")
            continue
        try:
            total = _importar(informe, docker.INFORMES / informe.archivo, token)
            # La demo siempre tiene fallos: un cero significa que no se leyó el informe.
            vacio = informe.version == "vulnerable" and total == 0
            fallos += vacio
            print(f"  {'VACÍO    ' if vacio else 'importado'}  {nombre}: {total} hallazgos")
        except urllib.error.HTTPError as error:
            fallos += 1
            print(f"  ERROR      {nombre}: {error.code} {error.read()[:300].decode(errors='replace')}")
    if os.environ.get("CI") or os.environ.get("GITHUB_ACTIONS"):
        print(f"Tablero: {URL}  usuario: admin  contraseña: (oculta en CI)")
    else:
        print(f"Tablero: {URL}  usuario: admin  contraseña: {claves['ADMIN']}")
    return 1 if fallos else 0


def cerrar() -> int:
    """Apaga el tablero y borra sus datos."""
    return _compose("down", "--volumes", "--remove-orphans")
