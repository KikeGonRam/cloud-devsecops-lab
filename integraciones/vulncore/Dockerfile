# Compila solo el motor en Rust de vulncore (submódulo fijado por commit).
FROM rust:1-alpine@sha256:1906bb6dd3d6de828a5b0707f06fb35c1f1de4e79c3bceb0193df54e7caa6d32 AS motor
RUN apk add --no-cache musl-dev openssl-dev openssl-libs-static pkgconf
WORKDIR /motor
COPY vulncore/scanner/ ./
RUN cargo build --release

# Escáner de puertos: se ejecuta desde la red del laboratorio.
FROM python:3.15-alpine@sha256:13776e2caf0d34b5e76aedb7cec8682d4912b694e2cfda15ec7391124c1d211b AS puertos
COPY --from=motor /motor/target/release/vulncore-scanner /usr/local/bin/
USER 65534
ENTRYPOINT ["vulncore-scanner"]

# Inventario de paquetes: el motor corre dentro de la imagen vulnerable.
FROM cloud-devsecops-lab/vulnerable:local AS paquetes
COPY --from=motor /motor/target/release/vulncore-scanner /usr/local/bin/
ENTRYPOINT ["vulncore-scanner"]
