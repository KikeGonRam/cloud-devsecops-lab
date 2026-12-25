# VULN-08: imagen insegura a propósito. Base sin soporte, etiqueta mutable,
# ejecución como root y sin comprobación de salud.
FROM python:3.9-slim-bullseye
WORKDIR /srv
COPY . .
RUN pip install -r requirements.txt
EXPOSE 5050
CMD ["python", "app.py"]
