# Standalone multi-interface Spanish DNIe 3.0 / 4.0 simulator image
# Bundles pcscd + vsmartcard-vpcd + stock OpenSC + dnie-sim + libdnie_sim_pkcs11.so
#
# Build from the repository root:
#   docker build -f tools/dnie-sim/Dockerfile -t dnie-sim .
#
# Run virtual PC/SC + OpenSC + live control server:
#   docker run --rm -p 127.0.0.1:35999:35999 -p 127.0.0.1:35965:35965 dnie-sim

FROM rust:1.90-bookworm AS builder
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p dnie-sim -p dnie-sim-pkcs11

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
EXPOSE 35999 35965

ENTRYPOINT ["/bin/sh", "-c", "pcscd --disable-polkit && sleep 0.5 && exec dnie-sim vpcd --profile \"$DNIE_SIM_PROFILE\" --control-port 35999 --trace \"$@\"", "--"]
