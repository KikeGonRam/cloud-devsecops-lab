# Arquitectura

## Piezas

| Ruta | Responsabilidad |
| --- | --- |
| `app/segura` | Aplicación Flask corregida |
| `app/vulnerable` | La misma función con fallos intencionales |
| `terraform-secure`, `terraform-insecure-demo` | Infraestructura AWS corregida y antipatrones |
| `laboratorio` | Orquestador: ejecuta escáneres y evalúa sus informes |
| `laboratorio/riesgo.py` | Decide qué vulnerabilidades bloquean por gravedad, EPSS o KEV |
| `laboratorio/tablero.py`, `compose.tablero.yml` | DefectDojo local con los informes de los escáneres |
| `laboratorio/deteccion.py` | Ataca las dos versiones y compara lo que Falco ve en cada una |
| `config` | Reglas de Gitleaks, Semgrep y Falco, excepciones y detecciones esperadas |
| `vulncore` | Submódulo con el escáner propio en Rust y Go |
| `compose.escaneres.yml` | Versión y digest de cada escáner |

## Aplicación segura

Las dependencias van en un solo sentido. Los servicios no conocen Flask y solo `datos` contiene SQL.

```mermaid
flowchart LR
  U[Navegador o cliente] --> R[rutas<br/>HTTP]
  R --> S[servicios<br/>reglas y validación]
  S --> D[datos<br/>SQL con parámetros]
  D --> B[(SQLite)]
  R -.-> H[seguridad<br/>cabeceras en toda respuesta]
  classDef capa fill:#1f5a46,stroke:#5fc79d,color:#fff
  classDef externo fill:#33434c,stroke:#8fa5b1,color:#fff
  class R,S,D,H capa
  class U,B externo
```

El contenedor corre como usuario 10001, con sistema de archivos de solo lectura, sin capacidades de Linux y sin `pip`.

## Los dos modos

```mermaid
flowchart TB
  subgraph Puerta
    A[Material seguro] --> E1[Escáner] --> P{Hallazgos}
    P -- ninguno --> OK1[Aprobado]
    P -- alguno --> X1[PR bloqueado]
  end
  subgraph Demo
    I[Material inseguro] --> E2[Escáner] --> Q{Aparece todo lo<br/>de detecciones-esperadas.yml}
    Q -- sí --> OK2[Control funciona]
    Q -- no --> X2[Control roto]
  end
  classDef bien fill:#1f5a46,stroke:#5fc79d,color:#fff
  classDef mal fill:#7a2e25,stroke:#e08a7d,color:#fff
  class OK1,OK2 bien
  class X1,X2 mal
```

## Workflows

| Workflow | Cuándo | Trabajos |
| --- | --- | --- |
| `devsecops-pr.yml` | Pull request y `main` | Pruebas, Gitleaks, Semgrep, Trivy y SBOM, Checkov y Terraform, actionlint y zizmor |
| `dast-nightly.yml` | Cada noche o a mano | Ataques, OWASP ZAP, Vulncore, Falco, tablero de DefectDojo |
| `publicar.yml` | A mano, solo desde `main` | Trivy, SBOM, publicación en GHCR, firma y verificación |

Los trabajos no comparten permisos. Las acciones están fijadas por SHA y las imágenes por digest. Gitleaks, Semgrep y Checkov publican SARIF en la pestaña Security.

## Identidad en la nube

`terraform-secure` sustituye las llaves de acceso por OIDC. AWS solo entrega credenciales si el token viene de este repositorio y del entorno `produccion`; duran una hora como máximo.

```mermaid
sequenceDiagram
  participant A as GitHub Actions
  participant O as Emisor OIDC de GitHub
  participant S as AWS STS
  A->>O: Pide un token para este trabajo
  O-->>A: JWT firmado con repositorio y entorno
  A->>S: AssumeRoleWithWebIdentity
  S->>S: Comprueba firma, aud y sub exactos
  S-->>A: Credenciales temporales
```

Este flujo está definido y probado con un proveedor simulado; no se ha desplegado en una cuenta real.
