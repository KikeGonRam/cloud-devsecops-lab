"""Órdenes: python -m laboratorio {puerta,demo,reglas,sbom,ataques,vulncore,falco,tablero} ..."""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Sequence
from datetime import date
from pathlib import Path

from laboratorio import deteccion, docker, escaneres, excepciones, expectativas, informes, riesgo, tablero

CONFIG = docker.RAIZ / "config"
_ANSI = re.compile(r"\x1b\[[0-9;]*[ -/]*[@-~]")


def _preparar(herramienta: str, version: str) -> None:
    docker.INFORMES.mkdir(exist_ok=True)
    if herramienta in escaneres.NECESITA_IMAGEN:
        docker.exportar_imagen(version, escaneres.IMAGENES[version])
    if herramienta in escaneres.NECESITA_SERVICIO:
        docker.levantar(version)


def _sin_riesgo(informe: Path) -> bool:
    otros = riesgo.otros_hallazgos_graves(informe)
    for hallazgo in otros:
        print(f"  bloquea    {hallazgo}")
    try:
        fallos = riesgo.evaluar(informe)
    except riesgo.FuenteNoDisponible as error:
        print(f"No se pudo consultar EPSS o KEV, así que no se aprueba: {error}")
        return False
    for fallo in fallos:
        print(f"  bloquea    {fallo}")
    return not fallos and not otros


def puerta(herramienta: str, linea_base: str | None = None) -> int:
    """Escanea la versión segura. Distinto de cero significa hallazgos."""
    if herramienta == "trivy":
        problemas = excepciones.revisar(CONFIG / "trivy-ignore.yaml", date.today())
        if problemas:
            print("Excepciones inválidas:", *problemas, sep="\n  ")
            return 1
    _preparar(herramienta, "segura")
    if herramienta == "trivy":
        # Un informe de una corrida anterior no debe decidir esta.
        (docker.INFORMES / escaneres.INFORME_RIESGO).unlink(missing_ok=True)
        (docker.INFORMES / "trivy.json").unlink(missing_ok=True)
    codigos = []
    for argumentos in escaneres.PUERTA[herramienta]:
        extra = [f"--baseline-commit={linea_base}"] if linea_base and herramienta == "semgrep" else []
        codigos.append(docker.ejecutar(herramienta, [*argumentos, *extra]))
    sarif = docker.INFORMES / "checkov.sarif"
    if herramienta == "checkov" and sarif.exists():
        informes.quitar_suprimidos(sarif)
    aprobado = not any(codigos)
    if herramienta == "trivy" and codigos[-1] == 0:
        informe_riesgo = docker.INFORMES / escaneres.INFORME_RIESGO
        if informe_riesgo.exists():
            shutil.copyfile(informe_riesgo, docker.INFORMES / "trivy.json")
        aprobado = _sin_riesgo(informe_riesgo) and aprobado
    print(f"[{'APROBADO' if aprobado else 'BLOQUEADO'}] puerta {herramienta}")
    return 0 if aprobado else 1


def _demo_riesgo(informe: Path) -> bool:
    """El caso que la gravedad sola dejaría pasar."""
    try:
        fallos = riesgo.evaluar(informe)
    except riesgo.FuenteNoDisponible as error:
        print(f"[ERROR] no se pudo consultar EPSS o KEV: {error}")
        return False
    solo_riesgo = [f for f in fallos if f.gravedad not in riesgo.GRAVES]
    for fallo in solo_riesgo:
        print(f"  por riesgo {fallo}")
    print(f"  bloquean {len(fallos)}: {len(solo_riesgo)} solo por EPSS o KEV")
    esperadas = expectativas.cargar(CONFIG / "detecciones-esperadas.yml", "riesgo")
    faltantes = expectativas.comparar(esperadas, {f.cve for f in solo_riesgo}).faltantes
    for cve, motivo in faltantes.items():
        print(f"  NO VISTO   {cve}: {motivo}")
    return not faltantes


def demo(herramienta: str) -> int:
    """Escanea el material inseguro y exige las detecciones esperadas."""
    informe = docker.INFORMES / escaneres.INFORME_DEMO[herramienta]
    # Un informe de una corrida anterior no debe dar un falso "detectado".
    informe.unlink(missing_ok=True)
    _preparar(herramienta, "vulnerable")
    for argumentos in escaneres.DEMO[herramienta]:
        if docker.ejecutar(herramienta, argumentos, silencioso=True) != 0:
            print(f"[ERROR] {herramienta} no terminó bien")
            return 1

    hallazgos = informes.leer_hallazgos(herramienta, informe)
    esperadas = expectativas.cargar(CONFIG / "detecciones-esperadas.yml", herramienta)
    if herramienta == "trivy" and not _demo_riesgo(informe):
        return 1
    resultado = expectativas.comparar(esperadas, hallazgos)
    for regla, motivo in resultado.encontrados.items():
        print(f"  detectado  {regla}: {motivo}")
    for regla, motivo in resultado.faltantes.items():
        print(f"  NO VISTO   {regla}: {motivo}")
    print(
        f"[{'CONTROL OK' if resultado.correcto else 'CONTROL ROTO'}] demo {herramienta}: "
        f"{len(hallazgos)} reglas o CVE distintos"
    )
    return 0 if resultado.correcto else 1


def ataques() -> int:
    """Lanza los ataques contra las dos versiones en ejecución."""
    try:
        docker.levantar("segura")
        docker.levantar("vulnerable")
        orden = [sys.executable, "-m", "pytest", "tests/uat", "-v"]
        return subprocess.run(orden, cwd=docker.RAIZ, env=os.environ.copy(), check=False).returncode  # noqa: S603
    finally:
        docker.detener()


def _parsear_json_vulncore(salida: str) -> dict:
    limpio = _ANSI.sub("", salida)
    inicio = limpio.find("{")
    if inicio < 0:
        raise ValueError("vulncore no devolvió JSON")
    return json.loads(limpio[inicio:])


def vulncore() -> int:
    """Puertos de las dos versiones y paquetes de la imagen vulnerable."""
    try:
        docker.INFORMES.mkdir(exist_ok=True)
        docker.construir("vulnerable")
        docker.exigir(
            docker.compose("--profile", "escaneres", "build", "vulncore", "vulncore-paquetes"),
            "construir vulncore",
        )
        docker.levantar("segura")
        docker.levantar("vulnerable")

        fallos = 0
        for version in ("segura", "vulnerable"):
            datos = _parsear_json_vulncore(
                docker.ejecutar_capturando(
                    "vulncore", ["ports", "--target", version, "--range", "1-10000", "--format", "json"]
                )
            )
            (docker.INFORMES / f"vulncore-{version}-puertos.json").write_text(
                json.dumps(datos, indent=2), encoding="utf-8"
            )
            abiertos = sorted(p["port"] for p in datos.get("ports") or [] if p.get("state") == "open")
            esperado = 5050 in abiertos
            fallos += not esperado
            print(f"  {'detectado' if esperado else 'NO VISTO '}  vulncore {version}: puertos {abiertos}")

        paquetes = _parsear_json_vulncore(
            docker.ejecutar_capturando("vulncore-paquetes", ["packages", "--format", "json"])
        )
        (docker.INFORMES / "vulncore-vulnerable-paquetes.json").write_text(
            json.dumps(paquetes, indent=2), encoding="utf-8"
        )
        resumen = paquetes.get("summary") or {}
        total_paquetes = resumen.get("total_packages", len(paquetes.get("packages") or []))
        total_vulns = resumen.get("total_vulnerabilities", len(paquetes.get("vulnerabilities") or []))
        ok_paquetes = total_paquetes > 0 and total_vulns > 0
        fallos += not ok_paquetes
        estado = "CONTROL OK" if ok_paquetes else "CONTROL ROTO"
        print(f"[{estado}] vulncore paquetes: {total_paquetes} paquetes, {total_vulns} vulnerabilidades")
        return 1 if fallos else 0
    except (ValueError, json.JSONDecodeError) as error:
        print(f"[ERROR] vulncore devolvió una salida inválida: {error}")
        return 1
    finally:
        docker.detener()


def sbom() -> int:
    docker.exportar_imagen("segura", escaneres.IMAGENES["segura"])
    return docker.ejecutar("syft", escaneres.SBOM)


def _analizador() -> argparse.ArgumentParser:
    analizador = argparse.ArgumentParser(prog="python -m laboratorio", description=__doc__)
    ordenes = analizador.add_subparsers(dest="orden", required=True)

    p = ordenes.add_parser("puerta", help="bloquea si hay hallazgos en la versión segura")
    p.add_argument("herramienta", choices=[*escaneres.PUERTA, "todas"])
    p.add_argument("--linea-base", help="commit base: Semgrep solo informa lo nuevo")

    d = ordenes.add_parser("demo", help="comprueba que los controles detectan los fallos")
    d.add_argument("herramienta", choices=[*escaneres.DEMO, "todas"])

    ordenes.add_parser("reglas", help="prueba las reglas propias de Semgrep")
    ordenes.add_parser("sbom", help="genera el SBOM CycloneDX")
    ordenes.add_parser("ataques", help="ataca las dos versiones en ejecución")
    ordenes.add_parser("vulncore", help="escanea puertos y paquetes con vulncore")
    ordenes.add_parser("falco", help="detecta los ataques mientras la app corre")
    t = ordenes.add_parser("tablero", help="reúne los informes en un DefectDojo local")
    t.add_argument("--cerrar", action="store_true", help="apaga el tablero y borra sus datos")
    t.add_argument("--completo", action="store_true", help="error si falta algún informe")
    ordenes.add_parser("detener", help="apaga los contenedores del laboratorio")
    return analizador


def main(argumentos: Sequence[str] | None = None) -> int:
    # Windows redirige con la página de códigos local; los acentos exigen UTF-8.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", line_buffering=True)
    opciones = _analizador().parse_args(argumentos)
    match opciones.orden:
        case "puerta":
            lista = escaneres.PUERTA if opciones.herramienta == "todas" else [opciones.herramienta]
            return max([puerta(h, opciones.linea_base) for h in lista])
        case "demo":
            lista = escaneres.DEMO if opciones.herramienta == "todas" else [opciones.herramienta]
            return max([demo(h) for h in lista])
        case "reglas":
            return docker.ejecutar("semgrep", escaneres.REGLAS_SEMGREP)
        case "sbom":
            return sbom()
        case "ataques":
            return ataques()
        case "vulncore":
            return vulncore()
        case "falco":
            return deteccion.vigilar()
        case "tablero":
            return tablero.cerrar() if opciones.cerrar else tablero.abrir(opciones.completo)
        case _:
            docker.detener()
            return 0
