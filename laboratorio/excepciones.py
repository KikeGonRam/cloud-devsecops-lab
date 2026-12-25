"""Valida las supresiones de Trivy: con motivo, con caducidad y de corta duración."""

from datetime import date, timedelta
from pathlib import Path

import yaml

DURACION_MAXIMA = timedelta(days=90)
LONGITUD_MINIMA_MOTIVO = 30


def revisar(ruta: Path, hoy: date) -> list[str]:
    """Devuelve la lista de problemas; vacía si todo está en regla."""
    problemas = []
    secciones = yaml.safe_load(ruta.read_text(encoding="utf-8")) or {}
    for entradas in secciones.values():
        for entrada in entradas or []:
            nombre = entrada.get("id", "(sin id)")
            if len(entrada.get("statement") or "") < LONGITUD_MINIMA_MOTIVO:
                problemas.append(f"{nombre}: falta un motivo claro en statement")
            vence = entrada.get("expired_at")
            if not isinstance(vence, date):
                problemas.append(f"{nombre}: falta la caducidad expired_at")
            elif vence < hoy:
                problemas.append(f"{nombre}: venció el {vence}")
            elif vence - hoy > DURACION_MAXIMA:
                problemas.append(f"{nombre}: dura más de {DURACION_MAXIMA.days} días")
    return problemas
