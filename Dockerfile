# ACE Chain public full-node image with self-contained build.
#
# This Dockerfile compiles the ACE Chain node from source and packages it
# into a minimal runtime image. The bundled config runs as a non-validator
# full node by default. Users can build with:
#
#   docker build -t acechain/ace-node:fullnode .
#   docker run -p 18545:18545 -p 31333:31333 acechain/ace-node:fullnode
#
# mev-ace-core (Cargo.toml) is a git dependency on the public MEV-ACE repository,
# which the build fetches.
#
# Multi-stage build: compile stage runs in a full Rust environment,
# then only the binary is copied to the minimal runtime image.

# Compilation stage.
# Pin the builder to bookworm so its glibc/libstdc++ match the bookworm-slim
# runtime below. `rust:latest` floats to newer Debian (trixie → glibc 2.39),
# producing a binary that fails on bookworm-slim with "GLIBC_2.39 not found".
FROM rust:bookworm@sha256:75d26c23c24cc6ea1cdabf0714a6bff8fd7bf3248716043fd7ae86dac7f41b94 AS builder

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
      clang libclang-dev pkg-config cmake \
    && rm -rf /var/lib/apt/lists/*

# Install the toolchain pinned in rust-toolchain.toml in its own layer so source
# changes do not re-download it. bindgen formats its output with rustfmt.
COPY rust-toolchain.toml rust-toolchain.toml
RUN rustup toolchain install && rustup component add rustfmt

COPY . .

# Build the ace-node binary for public full nodes with the feature list of deploy/mainnet/Dockerfile (stark only):
# the testnet is configured like mainnet, so no faucet, devnet or soft-timings.
RUN cargo build --release -p ace-node --bin ace-node --features stark
# ace-join: the validator application of the one-command join (deploy/join/join.sh).
RUN cargo build --release -p ace-identity --features join --bin ace-join

# Runtime stage
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates libssl3 curl \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /data /config /opt/ace-assets

ENV ACE_PUBLIC_NETWORK=1
COPY --from=builder /app/target/release/ace-node /usr/local/bin/ace-node
COPY --from=builder /app/target/release/ace-join /usr/local/bin/ace-join
COPY --from=builder /app/networks/testnet/genesis.json /config/genesis.json
COPY --from=builder /app/networks/testnet/node.example.json /config/node.json
COPY --from=builder /app/deploy/mainnet/rpc-docs/methods.json /config/methods.json
COPY --from=builder /app/ace-rpc/assets/zkace_hfipay_claim_vk.bin /opt/ace-assets/zkace_hfipay_claim_vk.bin
ENV ACE_HFIPAY_CLAIM_VK_PATH=/opt/ace-assets/zkace_hfipay_claim_vk.bin
RUN chmod +x /usr/local/bin/ace-node

VOLUME ["/data"]

EXPOSE 18545 31333

ENTRYPOINT ["ace-node"]
CMD ["--config", "/config/node.json", "--log-level", "info"]
