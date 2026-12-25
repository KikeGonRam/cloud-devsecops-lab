# Demostración con pull requests

Sirve para enseñar un PR bloqueado y el mismo PR aprobado tras corregirlo.

## 1. Introducir el fallo

En una rama nueva, cambia `app/segura/rutas/api.py` para que el diagnóstico use la shell:

```python
import os


@api.get("/diagnostico")
def diagnosticar():
    host = request.args.get("host", "")
    return jsonify(salida=os.popen("getent hosts " + host).read())
```

Abre el PR. Deben fallar **Código (Semgrep)**, por la regla `comando-con-entrada-http`, y **Pruebas y estilo**.

## 2. Corregirlo

Devuelve la llamada a `diagnostico.resolver(...)` en un segundo commit de la misma rama. Los dos controles pasan.

## 3. Variante de infraestructura

En `terraform-secure/red.tf`, agrega una regla de entrada con `cidr_ipv4 = "0.0.0.0/0"` y puerto 22. Falla **Infraestructura**, por `CKV_AWS_24`.

## Evitar la fusión

Un control en rojo solo impide fusionar si es obligatorio. En GitHub: *Settings, Rules, New branch ruleset*, rama `main`, *Require status checks to pass*, y selecciona los seis trabajos de `devsecops-pr.yml`.
