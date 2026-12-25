"""Páginas HTML. Jinja escapa toda variable por defecto."""

from flask import Blueprint, render_template, request
from segura.datos.repositorio import obtener_conexion
from segura.servicios import inventario

paginas = Blueprint("paginas", __name__)


@paginas.get("/")
def inicio():
    texto = request.args.get("buscar", "")
    activos = inventario.buscar(obtener_conexion(), texto)
    return render_template("inicio.html", activos=activos, texto=texto)
