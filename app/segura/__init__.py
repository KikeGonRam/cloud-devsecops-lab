"""Versión remediada: panel de inventario y diagnóstico DNS.

Capas, de fuera hacia dentro:
    rutas -> servicios -> datos
``seguridad`` se aplica de forma transversal a todas las respuestas.
"""

from flask import Flask, jsonify
from segura.configuracion import cargar_configuracion
from segura.datos import repositorio
from segura.rutas.api import api
from segura.rutas.paginas import paginas
from segura.rutas.salud import salud
from segura.seguridad.cabeceras import registrar_cabeceras
from segura.servicios.errores import ErrorDeDominio


def crear_app(ajustes: dict | None = None) -> Flask:
    """Construye la aplicación. ``ajustes`` permite sustituir valores en pruebas."""
    app = Flask(__name__, template_folder="plantillas", static_folder="static")
    app.config.from_mapping(cargar_configuracion(ajustes))

    registrar_cabeceras(app)
    repositorio.registrar(app)
    app.register_blueprint(salud)
    app.register_blueprint(paginas)
    app.register_blueprint(api, url_prefix="/api")

    @app.errorhandler(ErrorDeDominio)
    def error_de_dominio(error: ErrorDeDominio):
        return jsonify(error=str(error)), error.codigo_http

    @app.errorhandler(404)
    def no_encontrado(_error):
        return jsonify(error="Recurso no encontrado"), 404

    @app.errorhandler(500)
    def error_interno(_error):
        # El detalle queda en el registro del servidor, nunca en la respuesta.
        return jsonify(error="Error interno"), 500

    return app
