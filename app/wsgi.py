"""Punto de entrada para gunicorn: ``gunicorn wsgi:app``."""

from segura import crear_app

app = crear_app()
