# Decisiones técnicas

## Versiones separadas en lugar de una rama vulnerable

Las dos versiones conviven en `main`. Así cualquiera compara los archivos lado a lado y el pipeline ataca y escanea ambas en la misma ejecución. El costo es excluir el material vulnerable de la puerta. Esas exclusiones son rutas exactas.

## Comprobar que los controles detectan

Un escáner mal configurado termina en verde. Por eso la demo exige detecciones concretas y borra el informe anterior antes de empezar.

## Rápido en el PR, dinámico de noche

Los análisis estáticos tardan minutos y señalan la línea. ZAP y vulncore necesitan contenedores en marcha y son más lentos, así que corren cada noche. Un fallo que solo se ve en ejecución puede tardar un día en avisar.

## Reglas propias de Semgrep

Las reglas propias siguen el dato desde `flask.request` hasta la shell o el SQL. No avisan por cada `os.system`, solo cuando llega entrada del usuario. Cada una tiene casos positivos y negativos. Se complementan con los paquetes públicos `p/python` y `p/flask`, que se descargan en cada ejecución y pueden cambiar.

En un PR, Semgrep solo informa hallazgos nuevos. En `main` revisa todo.

## Excepciones con caducidad

Una supresión de Trivy necesita motivo y fecha, con un máximo de 90 días. Al vencer, el hallazgo vuelve a bloquear. Las omisiones de Checkov van junto al recurso y las de ZAP en `config/zap-reglas.conf`, todas con su motivo.

Trivy bloquea también vulnerabilidades altas o críticas sin parche. Obliga a decidir: cambiar de imagen base o registrar una excepción.

## Mismas órdenes en local y en CI

Los workflows solo llaman a `python -m laboratorio`. Un fallo de CI se reproduce con la misma orden y la misma imagen.

## AWS para la infraestructura

Se usa AWS porque sus antipatrones están muy cubiertos por Checkov. El [mapa de controles](MAPA_CONTROLES.md) incluye los equivalentes de Google Cloud.
