# Pruebas y evidencia

Resultados del 25 de diciembre de 2026 en Windows 11 con Docker Desktop.

## Niveles

| Nivel | Carpeta | Qué cubre | Resultado |
| --- | --- | --- | --- |
| Unitarias | `tests/ut` | Validación, servicios, orquestador y excepciones | 95 pruebas entre los dos niveles, 98 % de cobertura |
| Integración | `tests/sit` | Peticiones HTTP completas a la app segura | Incluidas arriba |
| Aceptación | `tests/uat` | El mismo ataque contra los dos contenedores | 5 de 5 |
| Terraform | `terraform-secure/pruebas` | Confianza OIDC, buckets, red y validaciones | 5 de 5, con proveedor simulado |

## Escáneres

| Herramienta | Puerta, versión segura | Demo, versión vulnerable |
| --- | --- | --- |
| Gitleaks 8.30.1 | Sin fugas en el historial | Detecta la llave de VULN-01 |
| Semgrep 1.189.0 | Sin hallazgos; 4 de 4 reglas propias probadas | 9 reglas distintas |
| Checkov 3.4.17 | 141 aprobadas, 0 fallos, 11 omisiones justificadas | 27 fallos |
| OWASP ZAP 2.17.1 | 61 aprobadas, 0 avisos, 1 regla afinada | 5 tipos de alerta |
| zizmor 1.33.1 | Sin hallazgos | No aplica |
| actionlint | Sin hallazgos | No aplica |
| Trivy 0.77.0 | 0 altas o críticas, tras una corrección real | 363 avisos distintos: 86 altos o críticos y 2 leves que bloquean por EPSS |
| Falco 0.45.2 | Sin avisos ante los mismos ataques | 3 de 3 reglas |
| Vulncore (commit bfaf689) | Solo el puerto 5050 abierto | Puerto 5050 y 94 avisos de paquetes (55 CVE distintos), 46 altos |

## Un hallazgo real

La primera corrida de Trivy bloqueó la versión *segura*. La base Alpine, aunque reciente, traía dos CVE altos con parche: CVE-2026-124747 en busybox y CVE-2026-119586 en sqlite. Se corrigió con `apk upgrade` al construir la imagen y la puerta pasó sin excepciones.

## Lo que la gravedad no ve

En la imagen vulnerable, CVE-2011-3389 tiene gravedad baja, pero EPSS le daba un 73 % el 25 de diciembre de 2026. Antes pasaba la puerta; ahora bloquea. La demo exige que se detecte.

Ninguno de los avisos figuraba en KEV, así que ese caso solo está cubierto por las pruebas unitarias.

## El tablero

La primera corrida en GitHub importó en DefectDojo los cinco informes de la versión vulnerable: 1 hallazgo de Gitleaks, 9 de Semgrep, 694 de Trivy, 27 de Checkov y 5 de ZAP. Trivy suma más que sus avisos distintos porque DefectDojo cuenta cada paquete afectado.

También descubrió un error: las demás puertas borraban el informe de Trivy de la versión segura. Se corrigió, y la corrida nocturna ahora falla si falta algún informe.

## La puerta bloquea

En una copia se introdujeron a la vez los fallos de la [demostración con PR](../manual/DEMO_PR.md) y una llave olvidada:

| Fallo introducido | Resultado |
| --- | --- |
| Shell con entrada del usuario | Semgrep bloquea: `comando-con-entrada-http`; además fallan 3 pruebas |
| SSH abierto a internet | Checkov bloquea: `CKV_AWS_24` |
| Llave en el código | Gitleaks bloquea |

## La firma publicada

La primera publicación firmó la imagen y su SBOM desde GitHub. Verificada desde otro equipo y sin credenciales, Cosign acepta la identidad del workflow y rechaza una falsa.

Esa comprobación encontró un error: la etiqueta `main` apuntaba a un envoltorio sin firmar. Ahora el workflow también verifica `main` antes de terminar.

## Límites

- Terraform no se ha aplicado en una cuenta real. El flujo OIDC está probado solo como configuración.
- Falco avisa, pero no detiene el ataque ni envía el aviso a nadie. Tres reglas no cubren todo lo que haría un atacante.
- ZAP ejecuta el análisis pasivo (*baseline*); no lanza ataques activos. Esos ataques los cubre `tests/uat`.
- Trivy se probó con una base de vulnerabilidades del 23 de diciembre de 2026, sin conexión. En CI descarga la del día y puede encontrar avisos nuevos.
- Vulncore informa, pero no bloquea por hallazgos. Los CVE sin parche de Debian 11 pueden faltar, porque OSV ya no incluye esa versión en los registros revisados. Si no puede consultar OSV, termina con error y la corrida nocturna falla.
- Los workflows ya corren en GitHub. La primera ejecución falló porque el ejecutor no trae Terraform y el archivo de bloqueo solo tenía el hash de Windows; se corrigió en el PR 7.
