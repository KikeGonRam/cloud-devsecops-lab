"""API JSON del inventario y del diagnóstico."""

from flask import Blueprint, jsonify, request
from segura.datos.repositorio import obtener_conexion
from segura.servicios import diagnostico, inventario

api = Blueprint("api", __name__)


@api.get("/activos")
def listar_activos():
    activos = inventario.buscar(obtener_conexion(), request.args.get("buscar", ""))
    return jsonify(activos=activos, total=len(activos))


@api.get("/diagnostico")
def diagnosticar():
    host = request.args.get("host", "")
    return jsonify(diagnostico.resolver(obtener_conexion(), host))
