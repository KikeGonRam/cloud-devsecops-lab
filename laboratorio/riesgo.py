"""Decide qué vulnerabilidades bloquean: por gravedad, por KEV o por EPSS."""

import json
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path

# EPSS estima la probabilidad de explotación en los próximos 30 días.
EPSS = "https://api.first.org/data/v1/epss?limit={limite}&cve={cves}"
# Copia oficial en GitHub del catálogo KEV de CISA: fallos ya explotados en ataques reales.
KEV = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"

UMBRAL_EPSS = 0.10
GRAVES = {"HIGH", "CRITICAL"}
_ORDEN_GRAVEDAD = {"UNKNOWN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_POR_CONSULTA = 100
_INTENTOS = 3


class FuenteNoDisponible(Exception):
    """Sin EPSS o KEV no se puede decidir: no equivale a "sin riesgo"."""


@dataclass(frozen=True)
class Fallo:
    cve: str
    gravedad: str
    epss: float = 0.0
    explotado: bool = False

    @property
    def por_riesgo(self) -> bool:
        return self.explotado or self.epss >= UMBRAL_EPSS

    @property
    def bloquea(self) -> bool:
        return self.gravedad in GRAVES or self.por_riesgo

    def __str__(self) -> str:
        kev = ", explotado (KEV)" if self.explotado else ""
        return f"{self.cve}: gravedad {self.gravedad}, EPSS {self.epss:.1%}{kev}"


def _descargar(url: str) -> dict:
    for intento in range(1, _INTENTOS + 1):
        try:
            with urllib.request.urlopen(url, timeout=60) as respuesta:  # noqa: S310
                return json.load(respuesta)
        except (OSError, ValueError) as error:
            if intento == _INTENTOS:
                raise FuenteNoDisponible(f"{url.split('?')[0]}: {error}") from error
            time.sleep(5 * intento)
    raise AssertionError("inalcanzable")


def _epss(cves: list[str]) -> dict[str, float]:
    puntajes = {}
    for i in range(0, len(cves), _POR_CONSULTA):
        url = EPSS.format(limite=_POR_CONSULTA, cves=",".join(cves[i : i + _POR_CONSULTA]))
        puntajes |= {fila["cve"]: float(fila["epss"]) for fila in _descargar(url)["data"]}
    return puntajes


def _gravedad_maxima(actual: str | None, nueva: str) -> str:
    if actual is None:
        return nueva
    return nueva if _ORDEN_GRAVEDAD.get(nueva, 0) > _ORDEN_GRAVEDAD.get(actual, 0) else actual


def otros_hallazgos_graves(informe: Path) -> list[str]:
    """Secretos o fallos de configuración altos o críticos en un informe JSON de Trivy."""
    datos = json.loads(informe.read_text(encoding="utf-8"))
    hallazgos = []
    for resultado in datos.get("Results") or []:
        for secreto in resultado.get("Secrets") or []:
            gravedad = secreto.get("Severity", "UNKNOWN")
            if gravedad in GRAVES:
                hallazgos.append(f"secreto {secreto.get('RuleID', '?')}: gravedad {gravedad}")
        for fallo in resultado.get("Misconfigurations") or []:
            gravedad = fallo.get("Severity", "UNKNOWN")
            if gravedad in GRAVES:
                hallazgos.append(f"configuración {fallo.get('ID', '?')}: gravedad {gravedad}")
    return hallazgos


def evaluar(informe: Path) -> list[Fallo]:
    """Fallos que bloquean, primero los más urgentes de corregir."""
    datos = json.loads(informe.read_text(encoding="utf-8"))
    gravedades: dict[str, str] = {}
    for resultado in datos.get("Results") or []:
        for v in resultado.get("Vulnerabilities") or []:
            cve = v["VulnerabilityID"]
            gravedades[cve] = _gravedad_maxima(gravedades.get(cve), v["Severity"])
    # Los avisos sin CVE no figuran en EPSS ni en KEV: cuentan solo por gravedad.
    cves = sorted(c for c in gravedades if c.startswith("CVE-"))
    epss = _epss(cves)
    explotados = {v["cveID"] for v in _descargar(KEV)["vulnerabilities"]} if cves else set()
    fallos = [Fallo(c, g, epss.get(c, 0.0), c in explotados) for c, g in gravedades.items()]
    return sorted((f for f in fallos if f.bloquea), key=lambda f: (not f.explotado, -f.epss, f.cve))
