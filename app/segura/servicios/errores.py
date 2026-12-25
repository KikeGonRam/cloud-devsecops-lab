"""Errores de negocio con el código HTTP que les corresponde."""


class ErrorDeDominio(Exception):
    codigo_http = 400


class EntradaInvalida(ErrorDeDominio):
    codigo_http = 400


class ActivoNoAutorizado(ErrorDeDominio):
    codigo_http = 403


class ResolucionFallida(ErrorDeDominio):
    codigo_http = 502
