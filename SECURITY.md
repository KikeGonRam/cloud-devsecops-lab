# Seguridad

## Qué es intencional

Los fallos de `app/vulnerable` y `terraform-insecure-demo` están documentados en [VULNERABILIDADES.md](docs/referencia/VULNERABILIDADES.md) y no necesitan reporte. Las alertas de Dependabot sobre `app/vulnerable/requirements.txt` son esperadas.

La app vulnerable exige `LAB_ACEPTO_RIESGO=si` y su puerto solo se publica en `127.0.0.1`. No cambies eso en una red compartida.

## Reportar un fallo real

Si encuentras un problema en `app/segura`, `terraform-secure`, `laboratorio` o los workflows, usa el reporte privado: pestaña **Security**, **Report a vulnerability**. No abras un issue público con los detalles.
