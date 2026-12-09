# Mainnet / production ace-node image — stark only.
# Build context: repo root.
#
#   docker build -f deploy/mainnet/Dockerfile -t ace-node:mainnet-candidate .
#
# mev-ace-core (Cargo.toml) is a git dependency on the public MEV-ACE repository,
# which the build fetches.
#
# Forbidden: faucet, devnet, soft-timings, mock-precompile-n-vm.

FROM rust:bookworm@sha256:75d26c23c24cc6ea1cdabf0714a6bff8fd7bf3248716043fd7ae86dac7f41b94 AS builder

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
      clang libclang-dev pkg-config cmake \
    && rm -rf /var/lib/apt/lists/*

COPY rust-toolchain.toml rust-toolchain.toml
RUN rustup toolchain install && rustup component add rustfmt

COPY . .

# Explicit feature list — do not pass ACE_NODE_FEATURES with faucet/devnet.
RUN cargo build --release -p ace-node --bin ace-node --features stark \
 && test -x target/release/ace-node

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates libssl3 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /app/target/release/ace-node /usr/local/bin/ace-node
# Groth16 verifying key for the HFI Pay claim operations that exist on chain from genesis; without it
# the node cannot verify those operations and logs that the key is not loaded on every block.
COPY --from=builder /app/ace-rpc/assets/zkace_hfipay_claim_vk.bin /opt/ace-assets/zkace_hfipay_claim_vk.bin
ENV ACE_HFIPAY_CLAIM_VK_PATH=/opt/ace-assets/zkace_hfipay_claim_vk.bin

# No faucet binary, no portal, no docker.sock.
USER nobody
ENTRYPOINT ["/usr/local/bin/ace-node"]
