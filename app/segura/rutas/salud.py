"""Sonda de vida para Docker y el pipeline."""

from flask import Blueprint, jsonify

salud = Blueprint("salud", __name__)


@salud.get("/salud")
def estado():
    return jsonify(estado="ok")
