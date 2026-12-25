# Contribuir

1. Crea una rama desde `main`.
2. Instala el entorno con la [guía local](docs/manual/GUIA_LOCAL.md) y activa `pre-commit`.
3. Ejecuta `ruff check .`, `ruff format .` y `pytest`.
4. Ejecuta la puerta de las capas que tocaste.
5. Abre un pull request con la plantilla completa.

## Agregar una vulnerabilidad de demostración

Debe incluir las cuatro partes en el mismo PR:

- el fallo en `app/vulnerable` o `terraform-insecure-demo`, con su identificador;
- la detección en `config/detecciones-esperadas.yml`;
- la versión corregida con una prueba;
- la fila en [VULNERABILIDADES.md](docs/referencia/VULNERABILIDADES.md).

No uses secretos reales ni con formato de un proveedor real.

## Actualizar dependencias

Edita el archivo `.in` y regenera el bloqueo con la orden que aparece en su cabecera.
