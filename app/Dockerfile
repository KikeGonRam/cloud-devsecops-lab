# Imagen endurecida: dos etapas, base mínima fijada por digest y usuario sin privilegios.
# El contexto de construcción es la raíz del repositorio.
FROM python:3.14-alpine@sha256:9d944bbbe74e157fd2489f44c5217fdf29c5edde90a11f1a99626570ae0ce193 AS dependencias
COPY app/requirements.txt /tmp/requirements.txt
# --require-hashes rechaza cualquier paquete alterado respecto al bloqueado.
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: --prefix=/dependencias -r /tmp/requirements.txt

FROM python:3.14-alpine@sha256:9d944bbbe74e157fd2489f44c5217fdf29c5edde90a11f1a99626570ae0ce193
# La base fijada por digest puede ir detrás de los parches de Alpine: se aplican aquí.
# pip no hace falta en ejecución: quitarlo reduce superficie de ataque.
RUN apk upgrade --no-cache && pip uninstall --yes pip && adduser -D -H -u 10001 -s /sbin/nologin lab
COPY --from=dependencias /dependencias /usr/local
WORKDIR /srv
COPY app/wsgi.py ./
COPY app/segura ./segura
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER 10001
EXPOSE 5050
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=5 \
  CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:5050/salud', timeout=2)"]
CMD ["gunicorn", "--bind=0.0.0.0:5050", "--workers=2", "--worker-tmp-dir=/dev/shm", "--access-logfile=-", "wsgi:app"]
