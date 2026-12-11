# ACE Chain Testnet Node

[![Pre-testnet](https://img.shields.io/badge/pre--testnet-live-2ea44f)](https://testnet.acechain.io)
[![License](https://img.shields.io/badge/license-see_LICENSE-blue)](LICENSE)
[![Security](https://img.shields.io/badge/security-policy-purple)](SECURITY.md)
[![Contributing](https://img.shields.io/badge/contributions-welcome-orange)](CONTRIBUTING.md)
[![Technical Community](https://img.shields.io/badge/join-technical_community-5865F2)](CONTRIBUTING.md)

[Website](https://acechain.io) · [Testnet](https://testnet.acechain.io) · [Discussions](https://github.com/acechain-io/ace-chain/discussions) · [Issues](https://github.com/acechain-io/ace-chain/issues) · [Email](mailto:contact@acechain.io)

ACE Chain is a post-quantum-ready Layer-1. This public repository is packaged so that an external operator can build and run a non-validator full node that joins the ACE testnet.

The bundled Docker image runs as a full node by default: it syncs blocks, serves local JSON-RPC, participates in P2P relay, and does not vote or produce blocks. The public image is built with the `stark` feature only, the same build as mainnet: it **omits** `faucet`, `devnet` and `soft-timings`.

A pre-testnet dashboard is available at [testnet.acechain.io](https://testnet.acechain.io). Click `Classic` or `PQC` to start a 10-minute load test and inspect the signatures included in every transaction in each block. Because this is a pre-testnet environment, if the dashboard or nodes become unstable, use the restart button in the chart's upper-right corner to restart the test nodes.

### Current network (honest)

This is a **shared pre-testnet**, still mainly used for soak testing and invited operators. Treat it as unstable: genesis, validator set, and RPC surface can reset.

| Surface | On this network |
| --- | --- |
| Public full nodes | Sync, relay, local JSON-RPC; no vote, no block production |
| Validator set | Permissioned (`founder-provided`) |
| Faucet / OTP code-echo | Not in the public image |
| Private-note pool | **Open** (`private_note_controls.enabled=true`; shield/transfer/unshield unpaused) |
| BitVM / production BTC peg | **Off** |
| Native NFT (Phase 1) | On-chain Unique721 + PQ-sealed envelopes; large-blob mint still limited |
| HFI Pay / VA-DAR | Protocol crates and papers are in-tree; claim relay is operator-side |

Wallets should call `ace_getRpcCapabilities` instead of inferring Ethereum/Solana/Move parity from a few method names.

## Start A Full Node and Join the Network

Requirements:

- Docker Desktop or Docker Engine
- Open outbound network access
- TCP port `31333` reachable from the internet if you want the node to be discoverable by other peers

Join with one command (it asks for a password, which seals the node identity):

```bash
./deploy/join/join.sh               # full node
./deploy/join/join.sh --validator   # also applies for a validator seat; the node becomes a validator after approval
./deploy/join/join.sh --public-rpc  # also serves public JSON-RPC (public method list only) on every interface
```

To become a validator, run `./deploy/join/join.sh --validator`, then open a
[validator application](https://github.com/acechain-io/ace-chain/issues/new?template=validator-application.yml)
issue with the `id_com` and `peer_id` from the `application` object the script prints when it finishes. Applications
are reviewed by hand; once the founder approves the seat, the waiting node restarts itself as a validator.

The node started by `join.sh` keeps seven days of block history and deletes older blocks and certificates; set
`ACE_HISTORY_RETENTION_SLOTS=0` before running it to keep every block. See
[History Retention](docs/FULL_NODE_OPERATION.md#history-retention).

See [Validator Admission](docs/VALIDATOR_ADMISSION.md) for what the script does. To run the image by hand instead,
build it from this repository. The `mev-ace-core` crate is a git dependency on the public MEV-ACE repository
(`https://github.com/acechain-io/mev-ace`), pinned to a commit in [`Cargo.toml`](Cargo.toml); `cargo` and the Docker
build fetch it, so the build needs outbound access to GitHub:

```bash
docker build -t acechain/ace-node:fullnode .
```

Start the node:

```bash
docker run -d --name ace-node \
  -p 127.0.0.1:18545:18545 \
  -p 31333:31333 \
  -v ace-node-data:/data \
  -e ACE_PUBLIC_NODE_REGISTRY_URL=https://testnet.acechain.io \
  -e ACE_PEER_DISCOVERY_RPC_URLS=https://testnet.acechain.io/rpc \
  acechain/ace-node:fullnode
```

The image includes:

- `/config/genesis.json` from `networks/testnet/genesis.json`
- `/config/node.json` from `networks/testnet/node.example.json`
- `validator: false`
- bootstrap peers: the three testnet validators by DNS name (`boot1`–`boot3.testnet.acechain.io`), pinned by peer ID (`networks/testnet/node.example.json`)

## Check Sync

A new node does not replay the chain from genesis. It starts from a state snapshot served by its peers, accepted only
with a commit certificate signed by more than two thirds of the validator stake, and reaches the chain tip within
about a minute; it then executes every new block and checks its state root.

Watch logs:

```bash
docker logs -f ace-node
```

Check local RPC:

```bash
curl -s -X POST http://127.0.0.1:18545 \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","method":"ace_getNetworkStatus","params":[],"id":1}'
```

Check connected public peers:

```bash
curl -s -X POST http://127.0.0.1:18545 \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","method":"ace_getPublicPeers","params":[],"id":1}'
```

## Restart Or Reset

Restart without deleting synced data:

```bash
docker restart ace-node
```

Reset local chain data and resync from testnet:

```bash
docker rm -f ace-node
docker volume rm ace-node-data
```

Then run the start command again.

## What This Node Contributes

A public full node can contribute RPC access, transaction relay, block relay, public peer discovery, and archive/indexing services depending on how it is configured and exposed.

It does not participate in consensus, does not vote, does not produce blocks, and does not increase validator quorum. Validator participation is permissioned during the current testnet phase.

## What's New Since Mid-2026

The sections below keep the long-standing thesis (PQC without a TPS penalty, MEV-ACE, N-VM, OmniLiquid, ZK-ACE). This table is what actually landed in this repository after June — with the shared pre-testnet status, not a roadmap.

| Area | What is in-tree | On the shared pre-testnet |
| --- | --- | --- |
| **HFI Pay** | Identifier-routed payment intents, on-chain recipient enroll, operator claim relay, [paper](docs/papers/15-2603.26970v2-hfi-pay.pdf) | Claims are relayed; unauthenticated public claim submission is off |
| **VA-DAR** | Discovery / attribute registry; email-wallet recovery path; [paper](docs/papers/07-2603.02690v1-VA-DAR.pdf) | On-chain sealed-mnemonic (SA2) writes are refused on the public image |
| **Private notes** | Dual-mode confidential notes, circuit **PNS11** (PNS08–PNS11 admitted), public RPC, STARK verify path | Pool **open** on the shared testnet (soak); wallets prove off-path; not mainnet TVL |
| **Native NFT** | Unique721 objects, contact-card / encrypted-message profiles | Phase 1, size-capped on-chain attachments |
| **KEM-encrypted NFT storage** | Hybrid **X25519 + ML-KEM-768** envelopes (`acegf-hybrid-kem-v3`) so on-chain ciphertext is not a classical harvest | Default for new confidential unlockables; X25519-only is not the mint path |
| **Verifiable credentials** | On-chain issuer registry, proof-of-possession applications, encrypted soulbound delivery ([docs](docs/VERIFIABLE_CREDENTIALS.md)) | Registry live; no issuer registered yet |
| **oBTC / Bitcoin UX** | One canonical oBTC mint + planner RPCs (deposit / ACE-side send / withdraw) | Production BitVM peg **off** |
| **N-VM portability** | SVM sBPF invoke/deploy, Move dialect, shared state tree | Portability into ACE — not an Ethereum L2 or Solana app-chain |
| **Operator surface** | `ace_getRpcCapabilities`, founder-provided validators, public image without `faucet` | What a full-node operator actually gets from this repo |

## Core Features And Advantages

### Post-Quantum Performance Without The Usual TPS Penalty

Post-quantum cryptography usually comes with an uncomfortable bargain: stronger long-term security, but larger signatures, heavier verification, and lower effective throughput.

ACE is built to avoid making that bargain the default. The chain separates identity from authorization, treats Ed25519 and ML-DSA-44 as interchangeable authorization algorithms, and keeps expensive cryptographic work away from the dominant execution path wherever the protocol can safely do so. In the May 2026 devnet measurements, Ed25519 reached about 581.8 sustained TPS with a 794.5 peak, while ML-DSA-44 reached about 574.5 sustained TPS with a 769 peak under the same chain configuration. On the shared testnet, the reference load run of 4 December 2026 committed 775,858 ML-DSA-44 transactions in 10 minutes at a fixed rate of 1,300 TPS, on three 4 vCPU / 8 GB servers.

That is the practical point: applications can begin using post-quantum authorization without turning the product into a slow "security mode." For long-lived assets, custody, RWA, treasury systems, and high-value DeFi accounts, PQC becomes something teams can deploy before the migration crisis arrives.

Read more: [Post-quantum performance](docs/POST_QUANTUM_PERFORMANCE.md)

### MEV-ACE Fair Ordering For User-Protective DeFi

MEV is best understood as execution quality leaking out of the application and into the ordering layer. Users see it as worse fills. Market makers see it as wider risk margins. Wallets and aggregators see it as a harder promise of best execution. Public research has measured hundreds of millions of dollars in extracted value from Ethereum CEX-DEX arbitrage alone, while sandwich research shows that even private routing is not a complete answer.

MEV-ACE focuses on the part a chain can actually control: insertion, reordering, and omission by the block-production path. It does not claim to remove every external arbitrage opportunity, but ACE-native DeFi routes can reduce the block-local manipulation surface that makes many sandwich and front/back-running patterns possible. The beneficiaries are not abstract: traders, market makers, wallets, aggregators, and protocols all get a fairer execution venue.

Read more: [MEV-ACE fair ordering](docs/MEV_ACE_FAIR_ORDERING.md)

### N-VM Shared State Tree: One Ledger For Many Execution Worlds

ACE is not trying to be only another EVM-compatible chain. Its N-VM design lets Native, EVM, SVM, BVM, TVM, and Move-style execution live above one L1 state model.

The important part is the shared state tree: VM domains are not separate islands joined later by bridges, but execution environments that can settle into the same ledger, identity layer, asset model, and finality path.

Developers can still use familiar programming models, but users should not have to manage five fragmented balance sheets. Solidity contracts, Solana-style programs, Bitcoin-like payment flows, Move-style assets, and ACE-native applications can all compose around one settlement base. That reduces duplicated liquidity, duplicated integrations, and duplicated user onboarding.

Since mid-2026 the SVM face includes Solana-light **sBPF** invoke/deploy over the same state tree, and Move runs as an ACE dialect. That is **developer portability**, not ecosystem affiliation: value still settles as ACE / oAssets. Port Solana **application logic** against the [solana-light dialect](docs/SVM_SOLANA_LIGHT_DIALECT.md) (see [`examples/svm-light/`](examples/svm-light/)) — not Agave / mainnet `.so` parity.

Read more: [N-VM shared state tree](docs/NVM_SHARED_STATE_TREE.md) · [Portability, not affiliation](docs/NVM_PORTABILITY_NOT_ECOSYSTEM_AFFILIATION.md) · [SVM sBPF](docs/SVM_SBPF_INTEGRATION.md) · [solana-light plan](docs/plans/SOLANA_LIGHT_PORTABILITY_PLAN.md)

### OMNILIQUID And oAssets: Unified Cross-Chain Liquidity

Cross-chain DeFi often fragments the same economic asset into many wrappers, many pools, and many bridge-specific risk buckets.

OMNILIQUID takes the opposite approach: deposits from supported external chains map into canonical oAssets on ACE, with reserve accounting tracking the backing and withdrawal obligations. A USDT deposit from one chain and a USDT deposit from another chain can feed the same canonical liquidity surface instead of competing as separate wrappers.

Users get simpler routing and better depth; protocols avoid bootstrapping the same pool repeatedly; market makers can deploy capital against aggregated demand. The valuable primitive is unified liquidity, not another isolated AMM.

ACE's goal is shared liquidity without unbounded shared risk: assets, external mappings, markets, routes, relayers, and oracle feeds should have explicit risk compartments so one failure domain does not silently become every application's failure domain.

Read more: [OMNILIQUID and oAssets](docs/OMNILIQUID_OASSET_LIQUIDITY.md)

### ZK-ACE: From O(n) Authorization Verification To O(1)

Most chains make every verifier repeat the same authorization work: one more transaction means one more signature, one more public key check, more bandwidth, and more CPU.

ZK-ACE changes the shape of that problem. Instead of asking validators, RPC nodes, indexers, and light clients to re-check every authorization forever, ACE moves toward compact proofs that attest to the validity of an entire batch or block. That is the strategic shift from O(n) authorization verification to O(1)-style verification.

The impact becomes larger in a post-quantum setting because ML-DSA-44 credentials are much larger than classical signatures. ZK-ACE makes stronger authorization compatible with cheaper independent verification, practical proof-provider services, and lighter clients.

Read more: [ZK-ACE authorization compression](docs/ZK_ACE_O1_AUTHORIZATION.md)

### Dual-Mode Confidential Assets For Enterprise Privacy

ACE is designed for a dual-mode asset model: applications can use transparent
public balances when speed, composability, and audit simplicity matter, or
opt into confidential private notes when amounts and recipient metadata need
stronger privacy.

**Status (honest):** the wire types, RPC, and Circle-STARK statement (circuit
id **PNS11**, Unshield `transparent_destination` bound since PNS02) are in this
tree. The **shared testnet pool is open** (all three pause domains unpaused, as
`ace_getPrivateNoteStatus` reports); genesis starts it closed and it was opened on chain. The public full-node image
compile-time refuses `ace_proveAndSendPrivateNoteTransfer` — wallets prove
client-side; the node only verifies and stores public commitments / nullifiers /
encrypted envelopes. Uninitialized controls remain fail-closed; mainnet TVL
still needs verifying-key ceremony and independent review.

When the pool is opened, wallets create encrypted notes, publish commitments
and nullifiers, and attach zero-knowledge proofs; validators verify proofs and
update commitment/nullifier state without decrypting notes. The reference wallet
seals note envelopes with hybrid X25519 + ML-KEM-768 key agreement and
ChaCha20-Poly1305, so reading a note requires breaking both key exchanges.

**Monthly viewing keys.** Private-note keys are derived per calendar month from the wallet's root secret, and the derivation is one-way, so the key for one month reveals nothing about any other. A holder can hand an auditor or tax adviser the viewing grant for a single month: it decrypts the notes received in that month and, when it includes the nullifier key, shows which of them were spent, but it cannot spend and cannot read any other month. Payers use a separate, publishable receive capability that contains no viewing key. Read more: [Monthly viewing keys](docs/PRIVATE_NOTES.md#monthly-viewing-keys-scoped-disclosure)

Read more: [Private notes](docs/PRIVATE_NOTES.md)

### Native NFT And KEM-Encrypted Storage (Harvest Now, Decrypt Later)

An NFT that stores a secret on a public chain is an archive. Anyone can copy
the ciphertext today and wait. That is the **harvest-now, decrypt-later**
attack: classical ECIES / X25519-only “encrypted URIs” look private now, then
fall to a cryptographically relevant quantum computer years later — with the
blob already in every indexer.

ACE treats the NFT as **KEM-encrypted storage**, not a JPEG pointer. Default
confidential unlockables use ACE-GF **acegf-hybrid-kem-v3**:

- **X25519** (classical ECDH) **and**
- **ML-KEM-768** (FIPS 203, post-quantum)
- wrapping an **AES-256-GCM** payload

A future break of elliptic-curve ECDH does not unwrap the envelope if the
ML-KEM share still holds. New confidential mints must not be X25519-only.

Native NFTs are per-item objects on the shared state tree (`NftProgram` /
Unique721), not `decimals = 0` fungible balances. EVM/SVM-shaped views are
developer portability, not “ERC-721 L2” or Metaplex affiliation.

Phase 1 on-chain envelopes are size-capped; large off-chain blobs are still an
open product question. On-chain sealed-mnemonic (SA2) payloads are refused on
the public / non-`devnet` node.

The same encrypted NFT serves as a storage and messaging layer. An account mints an item to itself to store a file, or to another account to deliver a message or a credential; the envelope is sealed to the recipient's X25519 and ML-KEM-768 keys, and the chain records ownership, content kind and a content commitment without reading the content. Items in non-transferable collections are soulbound, and a transferred item remains readable only by the recipient named at mint. Read more: [Encrypted storage and messaging](docs/NATIVE_NFT.md#encrypted-nfts-as-a-storage-and-messaging-layer)

Read more: [Native NFT](docs/NATIVE_NFT.md)

### Verifiable Credentials With An On-Chain Issuer Registry

ACE keeps an on-chain registry of trusted credential issuers and no personal data. An institution applies with a proof of possession of its Ed25519 issuer key and a public profile, demonstrates control of its domain with a `/.well-known/ace-vc-issuer.json` file, and is approved by the founder account. It then signs W3C-style credentials whose claims are salted commitments, and delivers each credential to the holder's account as an encrypted, soulbound NFT; the holder discloses only the claims a verifier requests, and verifiers check the issuer against the registry.

Read more: [Verifiable credentials](docs/VERIFIABLE_CREDENTIALS.md)

### oBTC And Bitcoin-Like UX

External Bitcoin value is meant to map into **one canonical oBTC mint** used
across Native, EVM, SVM, Move, BVM, and AMM surfaces — not a wrapper per VM.
Planner RPCs (`ace_planBitcoinDeposit`, `ace_planBitcoinAceTransfer`,
`ace_getBitcoinBalances`, …) describe a Base-like spend-on-ACE flow.

The production BitVM peg and trust-minimized exit remain **fail-closed** on
this pre-testnet. Treat oBTC docs as the product standard, not as a live
mainnet bridge.

Read more: [oBTC shared liquidity](docs/OBTC_SHARED_LIQUIDITY.md) · [Bitcoin-like UX](docs/BTC_BASE_LIKE_UX.md)

### HFI Pay And VA-DAR

Most chains force a human to become a hex address before anyone can pay them.
HFI Pay keeps the human identifier (email or similar) in an off-chain directory
and puts only a blinded binding and an intent on chain. The recipient enrolls
(`0x0B`); the sender quotes and parks value; claim authorization is a proof that
the claimant opens that binding — not a relay “please release” privilege.

VA-DAR is the companion discovery / attribute layer: wallets can publish and
look up verifiable receive material without turning the L1 into an email
database. Email-wallet recovery is a protocol path; **on-chain sealed mnemonics
(SA2) are refused on the public full-node image**.

On the shared pre-testnet, claims go through an operator claim relay.
Unauthenticated public claim submission stays off.

- [VA-DAR paper](docs/papers/07-2603.02690v1-VA-DAR.pdf)
- [HFI Pay paper](docs/papers/15-2603.26970v2-hfi-pay.pdf)

### Lightweight Nodes And Low Compute Cost

ACE is designed so useful nodes do not need to become expensive hardware projects.

The chain moves heavy repeated authorization verification away from every verifier, keeps BFT votes off-chain instead of consuming transaction capacity, and treats proof generation as a specialized pipeline rather than a requirement for every full node. Devnet runs already show the direction: a 3-node BFT network has run on commodity servers and laptop-class hardware, while the public full node image is intended to sync, relay, and serve RPC without validator-grade equipment.

The business consequence is important: lower node cost means more operators can participate, more regions can host infrastructure, and public RPC/archive/indexer services become economically easier to run. Decentralization is not only a governance claim; it depends on whether ordinary operators can afford to stay online.

Read more: [Lightweight hardware nodes](docs/LIGHTWEIGHT_HARDWARE_NODES.md)

## Join The Technical Community

ACE Chain is actively looking for serious technical contributors now: protocol engineers, cryptographers, security researchers, distributed-systems engineers, VM builders, DeFi developers, infrastructure operators, and protocol economists.

The project is still early enough for deep technical work to matter. Contributors can help shape architecture, implement core protocol components, operate and harden the testnet, maintain public infrastructure, improve documentation, and build the first ecosystem integrations.

If you can contribute to consensus, networking, RPC, N-VM execution, MEV-ACE, ZK-ACE, OMNILIQUID, public nodes, tooling, security, or long-term protocol maintenance, start with [CONTRIBUTING.md](CONTRIBUTING.md).

## Documentation

- [Full node operation](docs/FULL_NODE_OPERATION.md)
- [Public node registry and discovery](docs/PUBLIC_NODE_DISCOVERY.md)
- [RPC methods](docs/RPC_METHODS.md)
- [Validator admission](docs/VALIDATOR_ADMISSION.md)
- [Testnet status and gates](docs/TESTNET_READINESS.md)
- [Troubleshooting](docs/TROUBLESHOOTING.md)
- [Architecture overview](docs/ARCHITECTURE_OVERVIEW.md)
- [N-VM portability (not ecosystem affiliation)](docs/NVM_PORTABILITY_NOT_ECOSYSTEM_AFFILIATION.md)
- [SVM sBPF integration](docs/SVM_SBPF_INTEGRATION.md)
- [Private notes](docs/PRIVATE_NOTES.md)
- [Native NFT](docs/NATIVE_NFT.md)
- [oBTC shared liquidity](docs/OBTC_SHARED_LIQUIDITY.md)
- [Bitcoin-like UX](docs/BTC_BASE_LIKE_UX.md)
- [Whitepaper](docs/whitepaper/WHITEPAPER.pdf)
- [Research papers](docs/papers/)

## Repository Layout

| Path | Purpose |
| --- | --- |
| `ace-node/` | Node binary, orchestration, sync, registry and validator admission logic |
| `ace-p2p/` | P2P networking, gossip, request-response sync |
| `ace-rpc/` | JSON-RPC methods |
| `ace-runtime/` | Protocol types, authorization and proof interfaces |
| `ace-model/` | State, accounts, blocks and persistence |
| `ace-private-note/` | Private-note types and pool controls |
| `ace-hfi-pay/` | HFI Pay intents, registry, claim verification |
| `ace-vadar/` | VA-DAR discovery / attribute registry |
| `ace-n-vm/` | Native, EVM, SVM, BVM, TVM and Move dispatch |
| `ace-btc-*` / `ace-bitvm-*` | Bitcoin UX planners, monitor, BitVM research (peg fail-closed) |
| `vendor/zk-ace/` | In-tree STARK / proof crate (not a separate git dependency) |
| `vendor/acegf-wallet/` | In-tree ACE-GF wallet / HFI / private-note client (path dep) |
| `networks/testnet/` | Public testnet genesis and node template |
| `docs/` | Public documentation |

## License

This repository is licensed under the Apache License 2.0 (see [LICENSE](LICENSE)). `vendor/acegf-wallet/` is
licensed under the same Apache License 2.0; it depends on `vendor/zk-ace/`, so builds of it are also subject to the
ZK-ACE license below.

`vendor/zk-ace/` is licensed under the Business Source License 1.1 (see
[vendor/zk-ace/LICENSE](vendor/zk-ace/LICENSE)). Its Additional Use Grant permits non-production use, and production
use to operate nodes and validators of the ACE Chain network and clients that interact with it, so anyone may run an
ACE node or validator. Any other commercial production use of ZK-ACE requires a separate commercial license until the
Change Date, after which ZK-ACE is available under the Apache License 2.0.

`mev-ace-core`, fetched from `https://github.com/acechain-io/mev-ace`, is licensed under the Business Source
License 1.1 with the same node-operator grant.
