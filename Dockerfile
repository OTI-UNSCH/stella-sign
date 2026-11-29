# stella-sign-server: build estático en Rust y una imagen mínima sin shell.
FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p stella-sign-server \
 && mkdir -p /out/data/audit

FROM gcr.io/distroless/cc-debian12:nonroot
WORKDIR /app
COPY --from=build /src/target/release/stella-sign-server /usr/local/bin/stella-sign-server
COPY config/server.toml /app/config/server.toml
# Auditoría en /app/data (volumen); creada aquí para que el usuario nonroot pueda escribir.
COPY --from=build --chown=nonroot:nonroot /out/data /app/data
ENV STELLA_CONFIG_DIR=/app/config \
    STELLA_ENV=production
EXPOSE 8080
# Montar: /app/config/server.production.toml (o .local), los .pfx y sus contraseñas como secretos.
VOLUME ["/app/data"]
USER nonroot
ENTRYPOINT ["/usr/local/bin/stella-sign-server"]
CMD ["serve"]
