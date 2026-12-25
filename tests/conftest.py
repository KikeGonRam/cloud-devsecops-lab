"""Accesorios compartidos."""

import secrets

import pytest
from segura import crear_app


@pytest.fixture
def cliente():
    app = crear_app({"SECRET_KEY": secrets.token_hex(32), "TESTING": True})
    return app.test_client()
