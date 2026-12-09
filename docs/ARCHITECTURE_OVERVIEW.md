# Architecture Overview

ACE Chain is a Rust Layer-1 stack built around identity and authorization
separation, post-quantum-ready credentials, ZK authorization compression, and
native multi-VM execution.

## Main Components

| Path | Responsibility |
| --- | --- |
| `ace-node/` | Node orchestration, sync, validator admission, public node registry |
| `ace-p2p/` | P2P transport, gossip, block sync, peer management |
| `ace-rpc/` | JSON-RPC surface |
| `ace-mempool/` | Transaction admission, duplicate suppression, relay guards |
| `ace-consensus/` | Validator set, voting and block finality |
| `ace-runtime/` | Protocol types, authorization and proof interfaces |
| `ace-model/` | Accounts, blocks, state and persistence |
| `ace-n-vm/` | Native, EVM, SVM, BVM, TVM and Move dispatch |
| `ace-private-note/` | Private-note types and pool controls |
| `ace-hfi-pay/` | HFI Pay intents, recipient registry, claim verification |
| `ace-vadar/` | VA-DAR discovery / attribute registry |
| `ace-defi/` / `ace-liquid/` | Canonical oAssets, AMM, markets |
| `ace-btc-*` / `ace-bitvm-*` | Bitcoin UX planners, monitor, BitVM research |
| `vendor/zk-ace/` | In-tree STARK / proof crate used by the node |
| `vendor/acegf-wallet/` | In-tree ACE-GF derivation and ACE protocol wallet client |

## Multi-VM Product Boundary

N-VM faces (EVM, SVM, TVM, Move, BVM, Native) exist for **developer
portability** into ACE. They are not affiliation with Ethereum, Solana, Tron,
Aptos/Sui, or Bitcoin ecosystems. In-protocol value settles as **ACE / oAssets**
on one shared state tree.

Authoritative principle:
[N-VM portability](NVM_PORTABILITY_NOT_ECOSYSTEM_AFFILIATION.md)
（[中文](NVM_PORTABILITY_NOT_ECOSYSTEM_AFFILIATION_zh.md)）。

## Runtime Direction

The protocol is designed around an attest-execute-prove pipeline:

1. admit and attest transactions on the fast path
2. execute against the current state
3. relay compact transaction data where possible
4. verify finality proofs separately from per-transaction authorization checks

## Fail-Closed Surfaces (This Pre-Testnet)

These are implemented in-tree but **not** opened as production settlement on
the shared network:

| Surface | Public full-node default |
| --- | --- |
| Faucet / OTP code-echo | Omitted (`soft-timings,stark` only) |
| Private-note pool | Open for soak (`private_note_controls.enabled=true`); uninitialized controls fail-closed |
| BitVM / production BTC peg | Off |
| On-chain SA2 (sealed mnemonic in NFT history) | Refused outside private `devnet` builds |
| Unauthenticated HFI claims | Off — operator claim relay |

Call `ace_getRpcCapabilities` for the live advertisement.

## Public Full Node Layer

The public full node layer is intended to provide:

- broader P2P reachability
- public RPC capacity
- transaction relay
- block relay
- archive and indexer backends
- light client and proof-provider services

These services expand network utility without granting consensus power.
See [Full node operation](FULL_NODE_OPERATION.md) and
[Validator admission](VALIDATOR_ADMISSION.md).
