# Imagen endurecida: dos etapas, base mínima fijada por digest y usuario sin privilegios.
# El contexto de construcción es la raíz del repositorio.
FROM python:3.15-alpine@sha256:13776e2caf0d34b5e76aedb7cec8682d4912b694e2cfda15ec7391124c1d211b AS dependencias
COPY app/requirements.txt /tmp/requirements.txt
# --require-hashes rechaza cualquier paquete alterado respecto al bloqueado.
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: --prefix=/dependencias -r /tmp/requirements.txt

FROM python:3.15-alpine@sha256:13776e2caf0d34b5e76aedb7cec8682d4912b694e2cfda15ec7391124c1d211b
# La base fijada por digest puede ir detrás de los parches de Alpine: se aplican aquí.
# pip no hace falta en ejecución: quitarlo reduce superficie de ataque.
RUN apk upgrade --no-cache && pip uninstall --yes pip && adduser -D -H -u 10001 -s /sbin/nologin lab
# Enlaza la imagen publicada con este repositorio.
LABEL org.opencontainers.image.source=https://github.com/KikeGonRam/cloud-devsecops-lab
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
