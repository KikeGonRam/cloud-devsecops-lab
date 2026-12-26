# Mapa de controles

| Control | OWASP Top 10 (2021) | OWASP CI/CD Top 10 | NIST CSF | Equivalente en Google Cloud |
| --- | --- | --- | --- | --- |
| Gitleaks | A07 | CICD-SEC-6 | Proteger, Detectar | Secret Manager para guardar el secreto |
| Semgrep | A03, A05 | | Detectar | Paso de Cloud Build |
| Trivy y SBOM | A06 | CICD-SEC-3 | Identificar, Detectar | Artifact Analysis |
| EPSS y KEV | A06 | | Identificar | Security Command Center |
| Checkov | A05, A01 | | Proteger | Políticas de la organización |
| OIDC | A07 | CICD-SEC-2 | Proteger | Workload Identity Federation |
| Red privada y grupos | A01 | | Proteger | VPC y reglas de firewall |
| Registros de flujo y S3 | A09 | CICD-SEC-10 | Detectar | VPC Flow Logs y Cloud Audit Logs |
| actionlint y zizmor | A08 | CICD-SEC-4, CICD-SEC-5 | Proteger | |
| Cosign | A08 | CICD-SEC-9 | Proteger | Binary Authorization |
| OWASP ZAP | A05, A03 | | Detectar | Web Security Scanner |
| Falco | A03, A09 | CICD-SEC-10 | Detectar | Container Threat Detection |
| Vulncore | A06 | | Identificar, Detectar | VM Manager |

Las funciones Responder y Recuperar del NIST CSF no están cubiertas: el laboratorio no opera un servicio real.
