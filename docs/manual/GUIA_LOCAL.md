# Guía local

## Preparar

```bash
git clone --recurse-submodules https://github.com/KikeGonRam/cloud-devsecops-lab
cd cloud-devsecops-lab
python -m venv .venv
```

Activa el entorno con `source .venv/bin/activate` en Linux y macOS, o `.venv\Scripts\Activate.ps1` en PowerShell. Después:

```bash
pip install --require-hashes -r requirements-dev.txt
```

La primera ejecución descarga las imágenes de los escáneres, varios GB en total. La de ZAP es la más pesada.

## Órdenes

| Orden | Qué hace |
| --- | --- |
| `pytest` | Pruebas unitarias y de integración |
| `python -m laboratorio puerta <herramienta>` | Escanea lo seguro; error si hay hallazgos |
| `python -m laboratorio demo <herramienta>` | Escanea lo vulnerable; error si falta una detección |
| `python -m laboratorio reglas` | Prueba las reglas propias de Semgrep |
| `python -m laboratorio ataques` | Lanza los ataques contra las dos versiones |
| `python -m laboratorio sbom` | Genera `informes/sbom.cdx.json` |
| `python -m laboratorio vulncore` | Escanea puertos y paquetes con vulncore |
| `python -m laboratorio falco` | Ataca las dos versiones mientras Falco vigila; avisos en `informes/falco.jsonl` |
| `python -m laboratorio tablero` | Reúne los informes en un DefectDojo local |
| `python -m laboratorio detener` | Apaga los contenedores |

Herramientas: `gitleaks`, `semgrep`, `trivy`, `checkov`, `zap` y, solo en puerta, `actionlint` y `zizmor`. También se acepta `todas`. Los informes quedan en `informes/`, que no se versiona.

## Ver todo en un tablero

DefectDojo muestra juntos los hallazgos de Gitleaks, Semgrep, Trivy, Checkov y ZAP. Primero genera los informes y después ábrelo:

```bash
python -m laboratorio demo todas
python -m laboratorio puerta todas
python -m laboratorio tablero
```

Al terminar muestra la contraseña del usuario `admin`. El tablero queda en <http://127.0.0.1:5052>, con un producto para la versión vulnerable y otro para la segura. Cada arranque empieza de cero y crea una contraseña nueva.

Para apagarlo y borrar sus datos:

```bash
python -m laboratorio tablero --cerrar
```

## Abrir las aplicaciones

Copia `.env.example` como `.env`, completa los dos valores y ejecuta:

```bash
docker compose --profile vulnerable up --build
```

La segura queda en <http://127.0.0.1:5050> y la vulnerable en <http://127.0.0.1:5051>. Los puertos solo se publican en tu equipo.

## Verificar la imagen publicada

Con [Cosign](https://docs.sigstore.dev/cosign/system_config/installation/) instalado:

```bash
cosign verify ghcr.io/kikegonram/cloud-devsecops-lab:main --certificate-identity https://github.com/KikeGonRam/cloud-devsecops-lab/.github/workflows/publicar.yml@refs/heads/main --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Termina con error si la imagen no salió de ese workflow en `main`.

## Terraform

```bash
cd terraform-secure
terraform init -backend=false
terraform test -test-directory=pruebas
```

Las pruebas usan un proveedor simulado y no piden credenciales. `terraform-insecure-demo` bloquea cualquier `plan`.

## Revisar antes del commit

```bash
pip install pre-commit
pre-commit install
```
