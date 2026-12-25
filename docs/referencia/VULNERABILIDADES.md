# Vulnerabilidades

Los identificadores aparecen como comentarios en el código. Los ataques se prueban de forma automática en `tests/uat/test_ataques.py`.

## Aplicación

| Id | Fallo | Cómo se explota | Quién lo detecta | Remediación |
| --- | --- | --- | --- | --- |
| VULN-01 | Secreto en el código | Leer el repositorio o su historial | Gitleaks, regla `llave-interna-laboratorio` | Clave en `CLAVE_SESION`; la app no arranca sin ella |
| VULN-02 | XSS reflejado | `/?buscar=<script>alert(1)</script>` | Semgrep y prueba de ataque | Plantilla Jinja con escape automático y CSP |
| VULN-03 | Sin cabeceras de seguridad | Facilita XSS, *clickjacking* y *sniffing* | ZAP 10038, 10021 y 10020 | `seguridad/cabeceras.py` en toda respuesta |
| VULN-04 | Inyección SQL | `/api/activos?buscar=%' OR interno = 1 --` | Semgrep, `sql-construido-con-texto` | Consultas con parámetros |
| VULN-05 | Inyección de comandos | `/api/diagnostico?host=localhost; id` | Semgrep, `comando-con-entrada-http` | Formato validado, lista de permitidos y DNS sin shell |
| VULN-06 | Modo depuración | Consola de Werkzeug accesible | Semgrep, `flask-modo-depuracion` | gunicorn |
| VULN-07 | Dependencias con CVE | Depende del CVE | Trivy: CVE-2023-30861, CVE-2023-25577 | Versiones actuales fijadas con hash |
| VULN-08 | Imagen sin soporte y como root | Un fallo en la app da root en el contenedor | Trivy; el ataque muestra `uid=0(root)` | Alpine por digest, usuario 10001, solo lectura |

## Infraestructura

| Id | Fallo | Quién lo detecta | Remediación |
| --- | --- | --- | --- |
| IAC-01 | Bucket S3 público y sin cifrado propio | `CKV_AWS_20`, `CKV_AWS_53` | `almacenamiento.tf`: bloqueo público, KMS, versiones, solo HTTPS |
| IAC-02 | SSH abierto a internet y salida libre | `CKV_AWS_24`, `CKV_AWS_382` | `red.tf`: sin SSH y origen por grupo de seguridad |
| IAC-03 | Llave estática con permisos de administrador | `CKV_AWS_286` | `identidad.tf`: OIDC y permisos sobre un solo bucket |

La lista exacta que se exige en cada ejecución está en [`config/detecciones-esperadas.yml`](../../config/detecciones-esperadas.yml).
