# Hoja de ruta

| Fase | Tema | Estado |
| --- | --- | --- |
| 1 | Contenedores, CI/CD e identidad Zero Trust | Hecho; sin desplegar en una nube real |
| 2 | Secretos, SAST, SCA, IaC, DAST y STRIDE | Hecho |
| 2 | Tablero único con DefectDojo | Hecho en local; se prueba cada noche |
| 3 | SBOM CycloneDX y auditoría del pipeline | Hecho |
| 3 | Firma de la imagen y del SBOM con Cosign | Hecho |
| 3 | Verificar la firma al desplegar | Pendiente: no hay despliegue |
| 4 | Detección en ejecución con Falco | Hecho; avisa, pero no detiene el ataque |
| 5 | Priorización con EPSS y KEV | Hecho en la puerta de Trivy; vulncore solo los muestra |
