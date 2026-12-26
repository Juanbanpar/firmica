# Standalone multi-interface Spanish DNIe 3.0 / 4.0 simulator image
# Bundles pcscd + vsmartcard-vpcd + stock OpenSC + dnie-sim + libdnie_sim_pkcs11.so
#
# Build directly from tools/dnie-sim (no Firmica sources required):
#   docker build -f tools/dnie-sim/Dockerfile -t dnie-sim tools/dnie-sim
#
# Run virtual PC/SC + OpenSC + live control server (35999) + CRL/OCSP server (18080):
#   docker run --rm -p 127.0.0.1:35999:35999 -p 127.0.0.1:18080:18080 dnie-sim

FROM rust:1-bookworm AS builder
WORKDIR /src
COPY . .
RUN cargo build --release --locked --workspace

FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        libssl3 \
        opensc \
        pcscd \
        vsmartcard-vpcd \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /src/target/release/dnie-sim /usr/local/bin/dnie-sim
COPY --from=builder /src/target/release/libdnie_sim_pkcs11.so /usr/local/lib/libdnie_sim_pkcs11.so

ENV DNIE_SIM_PROFILE=dnie30-rsa2048
EXPOSE 35999 35965 18080

ENTRYPOINT ["/bin/sh", "-c", "pcscd --disable-polkit && sleep 0.5 && exec dnie-sim vpcd --profile \"$DNIE_SIM_PROFILE\" --control-port 35999 --ca-server-port 18080 --trace \"$@\"", "--"]
