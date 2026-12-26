# cloud-devsecops-lab

Laboratorio de DevSecOps que enseña cada fallo tres veces: cómo se explota, qué control lo detecta y cómo queda corregido.

[![Controles de seguridad](https://github.com/KikeGonRam/cloud-devsecops-lab/actions/workflows/devsecops-pr.yml/badge.svg)](https://github.com/KikeGonRam/cloud-devsecops-lab/actions/workflows/devsecops-pr.yml)
[![Pruebas dinámicas](https://github.com/KikeGonRam/cloud-devsecops-lab/actions/workflows/dast-nightly.yml/badge.svg)](https://github.com/KikeGonRam/cloud-devsecops-lab/actions/workflows/dast-nightly.yml)

[Documentación](docs/README.md) · [Arquitectura](docs/ARQUITECTURA.md) · [Vulnerabilidades](docs/referencia/VULNERABILIDADES.md) · [Contribuir](CONTRIBUTING.md) · [Seguridad](SECURITY.md)

```mermaid
flowchart LR
  C[Commit] --> G[Gitleaks<br/>secretos]
  G --> S[Semgrep<br/>código]
  S --> T[Trivy<br/>dependencias e imagen]
  T --> K[Checkov<br/>infraestructura]
  K --> Z[OWASP ZAP<br/>app en ejecución]
  Z --> V[Vulncore<br/>puertos y paquetes]
  V --> F[Falco<br/>ataques en ejecución]
  classDef rapido fill:#1d4e63,stroke:#5bb4d4,color:#fff
  classDef noche fill:#4b3a6b,stroke:#a78bd6,color:#fff
  class C,G,S,T,K rapido
  class Z,V,F noche
```

Azul: en cada pull request. Morado: cada noche. En CI los controles de cada grupo corren en paralelo.

![El mismo ataque contra las dos versiones](docs/assets/capturas/comparacion.png)

## Verlo en acción

| Pull request | Qué muestra |
| --- | --- |
| [PR 10: bloqueado](https://github.com/KikeGonRam/cloud-devsecops-lab/pull/10) | Una inyección de comandos que Semgrep y las pruebas detectan. GitHub impide fusionarla |
| [PR 11: corregido](https://github.com/KikeGonRam/cloud-devsecops-lab/pull/11) | El mismo fallo y su corrección en un segundo commit, con todos los controles en verde |

## Qué lo hace distinto

Cada escáner corre en dos modos. La **puerta** revisa la versión segura y bloquea si hay hallazgos. La **demo** revisa la versión vulnerable y falla si el escáner *deja* de encontrar lo que debe. Así un control roto no pasa por "todo limpio".

| Capa | Material vulnerable | Material corregido |
| --- | --- | --- |
| Aplicación | [`app/vulnerable`](app/vulnerable) | [`app/segura`](app/segura) |
| Infraestructura | [`terraform-insecure-demo`](terraform-insecure-demo) | [`terraform-secure`](terraform-secure) |

## Un tablero para todo

![DefectDojo con 717 hallazgos en la versión vulnerable y 1 en la segura](docs/assets/capturas/tablero.png)

DefectDojo reúne en local los hallazgos de Gitleaks, Semgrep, Trivy, Checkov y ZAP. El único de la versión segura es un aviso de ZAP [revisado y aceptado](config/zap-reglas.conf). La [guía local](docs/manual/GUIA_LOCAL.md#ver-todo-en-un-tablero) explica cómo abrirlo.

## Imagen firmada

La versión segura se publica en [GitHub Packages](https://github.com/KikeGonRam/cloud-devsecops-lab/pkgs/container/cloud-devsecops-lab), firmada con Cosign junto con su lista de componentes (SBOM). No hay llaves guardadas: firma la identidad del [workflow](.github/workflows/publicar.yml). Para comprobarlo:

```bash
cosign verify ghcr.io/kikegonram/cloud-devsecops-lab:main \
  --certificate-identity https://github.com/KikeGonRam/cloud-devsecops-lab/.github/workflows/publicar.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Falla si la imagen no salió de ese workflow en `main`. Las [decisiones técnicas](docs/referencia/DECISIONES.md#firma-sin-llaves-guardadas) explican el porqué.

## Probarlo en local

Requiere Git, Docker con Compose y Python 3.14.

```bash
git clone --recurse-submodules https://github.com/KikeGonRam/cloud-devsecops-lab
cd cloud-devsecops-lab
pip install --require-hashes -r requirements-dev.txt
python -m laboratorio ataques
```

La [guía local](docs/manual/GUIA_LOCAL.md) explica el resto de órdenes. Nada de este repositorio crea recursos en la nube.

> `app/vulnerable` y `terraform-insecure-demo` son inseguros a propósito. Úsalos solo en tu equipo.

## Licencia

[MIT](LICENSE).
