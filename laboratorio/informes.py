"""Extrae los identificadores de hallazgos del JSON de cada escáner."""

import json
from pathlib import Path


def _gitleaks(datos) -> set[str]:
    return {h["RuleID"] for h in datos}


def _semgrep(datos) -> set[str]:
    # Semgrep antepone la ruta del archivo de reglas: config.mi-regla.
    return {h["check_id"].rsplit(".", 1)[-1] for h in datos["results"]}


def _trivy(datos) -> set[str]:
    return {
        v["VulnerabilityID"]
        for resultado in datos.get("Results") or []
        for v in resultado.get("Vulnerabilities") or []
    }


def _checkov(datos) -> set[str]:
    bloques = datos if isinstance(datos, list) else [datos]
    return {h["check_id"] for b in bloques for h in b.get("results", {}).get("failed_checks", [])}


def _zap(datos) -> set[str]:
    return {a["pluginid"] for sitio in datos["site"] for a in sitio["alerts"]}


_LECTORES = {
    "gitleaks": _gitleaks,
    "semgrep": _semgrep,
    "trivy": _trivy,
    "checkov": _checkov,
    "zap": _zap,
}


def quitar_suprimidos(ruta: Path) -> None:
    """Quita del SARIF las omisiones justificadas: GitHub las mostraría como alertas abiertas."""
    datos = json.loads(ruta.read_text(encoding="utf-8"))
    for corrida in datos["runs"]:
        corrida["results"] = [r for r in corrida["results"] if not r.get("suppressions")]
    # El escáner corre con otro usuario: el informe se reemplaza, no se sobrescribe.
    ruta.unlink()
    ruta.write_text(json.dumps(datos, ensure_ascii=False), encoding="utf-8")


def leer_hallazgos(herramienta: str, ruta: Path) -> set[str]:
    datos = json.loads(ruta.read_text(encoding="utf-8"))
    return _LECTORES[herramienta](datos)
