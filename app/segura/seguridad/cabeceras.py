"""Cabeceras HTTP de seguridad en todas las respuestas, incluidos los errores."""

from flask import Flask, Response

CABECERAS = {
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; "
        "base-uri 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), geolocation=(), microphone=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}


def registrar_cabeceras(app: Flask) -> None:
    @app.after_request
    def agregar(respuesta: Response) -> Response:
        for nombre, valor in CABECERAS.items():
            respuesta.headers[nombre] = valor
        return respuesta
