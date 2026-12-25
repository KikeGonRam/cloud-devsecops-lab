"""Compara lo detectado en la demo con lo que se esperaba detectar."""

from dataclasses import dataclass
from pathlib import Path

import yaml


@dataclass(frozen=True)
class Resultado:
    encontrados: dict[str, str]
    faltantes: dict[str, str]

    @property
    def correcto(self) -> bool:
        return bool(self.encontrados) and not self.faltantes


def cargar(ruta: Path, herramienta: str) -> dict[str, str]:
    esperadas = yaml.safe_load(ruta.read_text(encoding="utf-8")).get(herramienta)
    if not esperadas:
        raise ValueError(f"No hay detecciones esperadas para {herramienta}")
    return esperadas


def comparar(esperadas: dict[str, str], hallazgos: set[str]) -> Resultado:
    return Resultado(
        encontrados={k: v for k, v in esperadas.items() if k in hallazgos},
        faltantes={k: v for k, v in esperadas.items() if k not in hallazgos},
    )
