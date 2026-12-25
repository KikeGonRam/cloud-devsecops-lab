# Modelo de amenazas (STRIDE)

Alcance: la aplicación segura, su contenedor y el pipeline que la construye.

```mermaid
flowchart LR
  subgraph Internet
    A[Cliente no confiable]
    F[Autor de un fork]
  end
  subgraph Contenedor
    W[App Flask] --> D[(Inventario)]
  end
  subgraph GitHub
    P[Workflows] --> I[Imagen y SBOM]
  end
  A -- HTTP --> W
  W -- consulta --> N[DNS]
  F -- pull request --> P
  I --> W
  classDef riesgo fill:#7a2e25,stroke:#e08a7d,color:#fff
  classDef propio fill:#1f5a46,stroke:#5fc79d,color:#fff
  class A,F,N riesgo
  class W,D,P,I propio
```

| Amenaza | Escenario | Control | Riesgo restante |
| --- | --- | --- | --- |
| **S** Suplantación | Un repositorio ajeno intenta asumir el rol de AWS | `sub` y `aud` exactos en la confianza OIDC | Quien apruebe el entorno `produccion` puede desplegar |
| **T** Alteración | Un paquete o acción cambia de contenido | Hashes, SHA y digest | Un paquete ya malicioso cuando se fijó |
| **T** Alteración | SQL o comandos en los parámetros | Validación, parámetros, sin shell | Bajo |
| **R** Repudio | No se sabe quién pidió qué | Registro de acceso de gunicorn, registros de flujo y de S3 | La app no tiene usuarios: solo queda la IP |
| **I** Divulgación | La búsqueda revela activos internos | Filtro fijo en el repositorio, con prueba | Bajo |
| **I** Divulgación | El diagnóstico se usa para explorar la red | Lista de permitidos por inventario | Se conoce la IP de los activos públicos |
| **D** Denegación | Peticiones masivas o entradas enormes | Límites de longitud, memoria y procesos | **No hay límite de peticiones** |
| **E** Elevación | Escapar del contenedor | Sin root, sin capacidades, solo lectura | Fallos del kernel |
| **E** Elevación | Un PR de un fork roba permisos | `pull_request`, permisos por trabajo, sin secretos | Bajo |

## Tareas derivadas

1. Limitar peticiones por IP en el balanceador o la app (D).
2. Firmar la imagen y verificar la firma al desplegar (T).
3. Agregar autenticación antes de guardar datos reales (S, R).
