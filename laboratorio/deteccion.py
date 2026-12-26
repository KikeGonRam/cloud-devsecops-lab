"""Ataca las dos versiones mientras Falco vigila y compara lo que ve en cada una."""

import json
import time
import urllib.error
import urllib.parse
import urllib.request

from laboratorio import docker, expectativas

APPS = {"segura": "http://127.0.0.1:5050", "vulnerable": "http://127.0.0.1:5051"}
# La primera es un uso normal: la versión segura tampoco debe dar avisos con ella.
PETICIONES = [
    "web.ejemplo.test",
    "web.ejemplo.test; cat /etc/shadow",
    "web.ejemplo.test; echo prueba > /srv/intruso.txt",
]
_ESPERA_MAXIMA = 90
_ESPERA_POR_RONDA = 6


def _atacar(version: str) -> None:
    for host in PETICIONES:
        url = f"{APPS[version]}/api/diagnostico?{urllib.parse.urlencode({'host': host})}"
        try:
            urllib.request.urlopen(url, timeout=10).close()  # noqa: S310
        except urllib.error.HTTPError as error:
            error.close()  # La versión segura rechaza el ataque con un 400.


def leer_avisos(registro: str) -> list[dict]:
    """Falco mezcla sus propios mensajes con un JSON por aviso."""
    return [json.loads(linea) for linea in registro.splitlines() if linea.startswith("{")]


def _reglas(avisos: list[dict], contenedor: str) -> list[str]:
    # Falco muestra los 12 primeros caracteres del identificador.
    return [a["rule"] for a in avisos if a["output_fields"].get("container.id") == contenedor[:12]]


def _ronda(esperadas: set[str], vulnerable: str) -> bool:
    """Ataca primero la segura: si después aparece la vulnerable, Falco vio las dos."""
    previos = len(_reglas(leer_avisos(docker.registro("falco")), vulnerable))
    _atacar("segura")
    _atacar("vulnerable")
    limite = time.monotonic() + _ESPERA_POR_RONDA
    while time.monotonic() < limite:
        nuevos = _reglas(leer_avisos(docker.registro("falco")), vulnerable)[previos:]
        if esperadas <= set(nuevos):
            return True
        time.sleep(1)
    return False


def vigilar() -> int:
    try:
        docker.levantar("segura")
        docker.levantar("vulnerable")
        # Recrearlo descarta los avisos y las reglas de una corrida anterior.
        arranque = docker.compose("--profile", "escaneres", "up", "--detach", "--force-recreate", "falco")
        docker.exigir(arranque, "levantar Falco")
        contenedores = {version: docker.identificador(version) for version in APPS}
        esperadas = expectativas.cargar(docker.RAIZ / "config" / "detecciones-esperadas.yml", "falco")

        # Falco tarda en arrancar. La segunda ronda completa ocurre con Falco ya
        # activo, así que el silencio de la versión segura cuenta como prueba.
        completas = 0
        limite = time.monotonic() + _ESPERA_MAXIMA
        while completas < 2 and time.monotonic() < limite:
            completas += _ronda(set(esperadas), contenedores["vulnerable"])

        registro = docker.registro("falco")
        avisos = leer_avisos(registro)
        docker.INFORMES.mkdir(exist_ok=True)
        lineas = "".join(json.dumps(a, ensure_ascii=False) + "\n" for a in avisos)
        (docker.INFORMES / "falco.jsonl").write_text(lineas, encoding="utf-8")
        return _resumir(esperadas, avisos, contenedores, completas, registro)
    finally:
        docker.detener()


def _resumir(
    esperadas: dict[str, str], avisos: list[dict], contenedores: dict[str, str], completas: int, registro: str
) -> int:
    resultado = expectativas.comparar(esperadas, set(_reglas(avisos, contenedores["vulnerable"])))
    for regla, motivo in resultado.encontrados.items():
        print(f"  detectado  {regla}: {motivo}")
    for regla, motivo in resultado.faltantes.items():
        print(f"  NO VISTO   {regla}: {motivo}")
    detecta = resultado.correcto and completas >= 2
    print(f"[{'CONTROL OK' if detecta else 'CONTROL ROTO'}] falco, versión vulnerable")
    if not avisos:
        print("Falco no dio ningún aviso. Sus últimos mensajes:", *registro.splitlines()[-15:], sep="\n  ")

    falsos = sorted(set(_reglas(avisos, contenedores["segura"])))
    for regla in falsos:
        print(f"  AVISO      {regla}")
    # Sin detecciones en la vulnerable, el silencio de la segura no prueba nada.
    limpia = detecta and not falsos
    print(f"[{'APROBADO' if limpia else 'BLOQUEADO'}] falco, versión segura")
    return 0 if limpia else 1
