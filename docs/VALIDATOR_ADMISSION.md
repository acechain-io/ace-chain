# Validator Admission

ACE testnet separates full node participation from validator participation.

## Full Node

A full node can:

- sync and verify blocks
- serve local JSON-RPC
- relay transactions
- relay blocks
- register as a public node
- provide archive, indexing, proof, or light-client services when configured

A full node cannot:

- vote in consensus
- produce blocks
- change transaction final ordering
- increase validator quorum
- bypass validator admission

## Validator

A validator must be admitted by the network's validator admission policy. Setting `validator: true` in a local config is not enough.

Validator admission requires the network to recognize the validator identity, consensus key, P2P peer ID, voting power, and status. During the current testnet phase, this remains permissioned.

### Admission policies

| Policy | Behavior |
|--------|----------|
| `devnet-derived` | Candidate `signing_pubkey` must equal the deterministic ML-DSA-44 key derived from `candidate_id_com`. Used by the fixed three-validator genesis. |
| `founder-provided` | Founder supplies an explicit `signing_pubkey_hex` (Ed25519 32 bytes or ML-DSA-44 1312 bytes) in `ace_approveValidator`. Prefer this when admitting external operators. |

Only the genesis `founder_id_com` may submit `OP_APPROVE_VALIDATOR` / `ace_approveValidator`.
The founder may also exit another validator's seat (`OP_EXIT_VALIDATOR` with that seat as
target, or `OP_BOOTSTRAP_RECYCLE` of a Bootstrap seat whose term has not ended), at most once
per epoch (`MAX_FOUNDER_EXITS_PER_EPOCH`); self-exits and expired-term recycling
are not limited.
On testnet that identity is an ACE-GF wallet (`native_identity`), separate from the BTC bridge
and system Ed25519 seed.

## Candidate Preflight

Use `ace_checkValidatorCandidate` to verify whether local configuration is structurally ready for validator candidacy. This is an operator preflight, not a governance decision.

## One-Command Join (testnet, 2026-12-02)

An operator joins with `deploy/join/join.sh` and a password; nothing else is issued or copied by hand.

- **Full node:** `./join.sh` asks for a password, pulls the public image and starts the node. On first start the node creates a new ACE-GF identity sealed under that password and keeps it in the data volume (`/data/identity.words`); later starts need only the same password. The script shows the words once: they are the sealed identity, recoverable only together with the password. No approval is needed.
- **Validator:** `./join.sh --validator` does the same and, on first start, also generates the consensus signing seed and the encrypted-lane KEM root as independent random secrets, encrypted to the node's own identity in `/data/validator.secrets`; they cannot be recovered from the words, so back up the data volume. The node then syncs as a full node and waits for its seat. The script runs `ace-join apply`, which opens the identity's account through the Portal sponsor (a sponsored `CreateAccount` proven with the identity's ZK-ACE proof), signs the admission authorization with the account's ML-DSA-44 key, and submits the application (`POST /api/validator/join`) with the peer ID, signing public key, KEM registration, authorization and its expiry slot.
- **Approval:** the candidate opens a validator application issue on GitHub (`.github/ISSUE_TEMPLATE/validator-application.yml`) with the `id_com` and `peer_id` the script printed; the founder reviews it and runs `ace-join approve <id_com>`, which transfers the genesis `validator_bond` from the founder account to the candidate and submits `ace_approveValidator` with the application's material. Admission locks the bond as usual.
- **Seat activation:** the waiting node sees its seat become active on chain, exits with code 75, and the container restart policy starts it again; on that start the seat is active and the node runs as a validator. The operator does nothing.
- **RPC:** the node's JSON-RPC is published on the host loopback only, and the template declares only the `relay` public role. `./join.sh --public-rpc` serves public RPC instead (2026-12-02): it publishes the RPC port on every interface and adds the `rpc` role through `ACE_PUBLIC_NODE_ROLES`, which the node appends to the roles of its config file; with that role the node loads the public method list the image carries (`/config/methods.json`, the source of the RPC developer page) as `ACE_RPC_PUBLIC_METHODS_FILE` and answers every other method with "method not found". A validator does not serve public RPC: the script takes one of the two options.

## External Validator Onboarding

The operator issues no identity. The candidate brings three keys of their own:

| Key | Purpose | How the candidate makes it |
|-----|---------|----------------------------|
| `id_com` | The seat's identity and its ACE account | ACE-GF wallet; the account must exist on chain (sponsored `CreateAccount`) and hold the genesis `validator_bond`, which admission locks from it; an account that cannot pay the bond is not admitted |
| Consensus signing seed (32 bytes) | Proposals and votes | Generated offline; Ed25519 or ML-DSA-44. Only the public key is sent to the founder |
| P2P key | libp2p peer ID | Generated by the node under `/data` on first start |

Steps:

1. Run the public image as a full node (`docs/FULL_NODE_OPERATION.md`) and let it sync to the tip.
2. Send the founder the `id_com` (hex), the signing public key, the peer ID and the admission authorization. `ace_checkValidatorCandidate` checks them first. The authorization is the candidate's consent to having its bond locked: a signature by the `id_com` account's auth key over the admission message, valid up to a slot the candidate chooses. `validator_keys --admission <genesis.json>` with stdin `{"id_com", "auth_seed", "validator_signing_seed", "expires_at_slot"[, "validator_kem_root", "period"]}` prints `candidate_signature`, `signing_pubkey` and `kem_registration`, which the founder passes to `ace_approveValidator` with `expires_at_slot`. An admission without a valid, unexpired authorization fails with no state change.
3. The founder submits `OP_APPROVE_VALIDATOR` from the command line: the candidate's `validator_keys --admission` output goes into the RPC method `ace_approveValidator`, called with the founder's credentials. The seat is active from the block that includes it, and counts toward the quorum whether or not its node votes, so the candidate should be ready to restart as a validator right away.
4. Mount a node config with `validator: true`, `validator_key: <id_com hex>` and `validator_signing_seed: <seed hex>`, and restart. With the encrypted lane (`mev_ace_encrypted`) the config also needs `validator_kem_root: <root hex>`, the 32-byte ACE-GF identity root of the validator's ML-KEM keys, generated independently of the signing seed; without it, or with a root that does not derive the registered key, the validator refuses to start. At startup the node resolves its identity and key against the genesis validators plus those admitted on chain up to its local tip, so it must have synced past the approval block.
   To rotate the root, generate a new one, sign the next period's registration with it (`validator_keys` with `"validator_kem_root": <new root>` and `"period": <next period>`, then `RegisterKemKey`), and add `validator_kem_root_next: <new root hex>` with `validator_kem_root_next_period: <that period>` (or `--validator-kem-root-next`/`--validator-kem-root-next-period`, `ACE_VALIDATOR_KEM_ROOT_NEXT`/`ACE_VALIDATOR_KEM_ROOT_NEXT_PERIOD`) to the config. The committee entry's key period selects the root, so the switch at the period boundary needs no restart; the validator refuses to start when a configured root does not derive the key registered for a period it serves. After the switch, move the new root to `validator_kem_root` and remove the two `_next` settings.
5. The host limits of 4 physical cores and 8 GB of memory are not enforced for now (2026-12-02): a validator on a larger host logs a warning at startup and runs. They are to return when the validator set grows.

## Safe Boundary

The public full node network is designed to expand relay, RPC, archive, and discovery capacity without expanding consensus authority. Validator set changes are handled separately to preserve consensus safety.

### Exit

`OP_EXIT_VALIDATOR` (`0x63`) schedules seat removal:

- Payload: `0x63 || nonce(8 LE) || target_id_com(32)`
- Sender must be the **founder** or the **target** (self-exit)
- Immediately sets registry status `Exiting` (drops consensus eligibility)
- Final `Removed` after `EXIT_UNBONDING_EPOCHS` (default **7** epochs ≈ 7 days)
- Refuses to exit the last **active** validator
- Distinct from Ace*Vault `unbond` (source-chain vault lifecycle)
- Opcode `0x63` (not `0x0E`) — `0x0D`/`0x0E` are ACE DeFi bridge ops

Portal: `/dashboard/validator` → **Exit on-chain (0x63)**.

See also: [TESTNET_READINESS.md](TESTNET_READINESS.md).
