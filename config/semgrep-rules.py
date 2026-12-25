# Casos de prueba de las reglas propias. "ruleid" debe detectarse; "ok" no.
import os
import subprocess

from flask import Flask, request

app = Flask(__name__)
# ruleid: clave-de-sesion-en-codigo
app.secret_key = "valor-fijo"
# ruleid: clave-de-sesion-en-codigo
app.config["SECRET_KEY"] = "valor-fijo"
# ok: clave-de-sesion-en-codigo
app.secret_key = os.environ["CLAVE_SESION"]


def comandos():
    host = request.args.get("host", "")
    # ruleid: comando-con-entrada-http
    os.system("ping " + host)
    # ruleid: comando-con-entrada-http
    os.popen(f"getent hosts {host}")
    # ruleid: comando-con-entrada-http
    subprocess.run("ping " + host, shell=True)
    # ok: comando-con-entrada-http
    subprocess.run(["getent", "hosts", host])
    # ok: comando-con-entrada-http
    os.system("uptime")


def consultas(conexion):
    texto = request.args.get("buscar", "")
    # ruleid: sql-construido-con-texto
    conexion.execute("SELECT * FROM activos WHERE host = '" + texto + "'")
    # ruleid: sql-construido-con-texto
    conexion.execute(f"SELECT * FROM activos WHERE host = '{texto}'")
    # ok: sql-construido-con-texto
    conexion.execute("SELECT * FROM activos WHERE host = ?", (texto,))


# ruleid: flask-modo-depuracion
app.run(host="127.0.0.1", debug=True)
# ok: flask-modo-depuracion
app.run(host="127.0.0.1")
