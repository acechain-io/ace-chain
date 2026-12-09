# N-VM Portability Boundary: Developer Convenience, Not Ecosystem Affiliation

**Status:** Product and engineering principle (authoritative for development, audit, and public messaging)

**Audience:** Core developers, auditors, partners, BD, and marketing

## One-Line Rule

ACE multi-VM support exists so developers can **almost port** contracts and programs written for other ecosystems. It does **not** mean ACE is part of those ecosystems, does **not** mean ACE inherits their asset ledgers, and does **not** mean ACE is bridging application liquidity into Ethereum, Solana, Tron, Aptos, Sui, or Bitcoin as peer settlement venues.

Inside ACE, economic value settles as **ACE** and **canonical oAssets** on the **shared state tree**.

## Intent

| We want | We do not want |
| --- | --- |
| Familiar programming models (Solidity, Solana-style programs, Tron-style flows, Move resources) | Claims of being "an Ethereum L2," "a Solana app-chain," "Tron-compatible chain," or "Aptos-compatible" |
| Low friction for developers to bring application logic | Per-VM wrapped balances that fragment liquidity |
| One canonical liquidity surface (`oUSDT`, `oBTC`, ACE, …) | Treating source-chain USDT/SOL/TRX/APT as the in-protocol unit of account |
| Shared settlement across Native / EVM / SVM / TVM / BVM / Move | Independent ledgers per VM that require users to bridge between ACE execution styles |

## What "Almost Port" Means

**Portable:** bytecode or programming model, tooling habits, and application logic patterns.

**Not portable by default:** foreign L1 gas tokens, foreign framework standard libraries as compatibility guarantees, foreign consensus/finality assumptions, or treating ACE as a member of another chain's DeFi graph.

| Source ecosystem | ACE execution face | Developers may reuse | Must not assume |
| --- | --- | --- | --- |
| Ethereum / Solidity | EVM | Contract logic, Solidity tooling patterns | Native ETH, mainnet ERC-20 identity, full Ethereum L1 semantics |
| Solana | SVM | Account/program-oriented patterns | Native SOL, full Solana runtime / SPL as ACE ledger |
| Tron | TVM | Tron-like call/flow patterns | Native TRX, TRC assets as independent ACE ledgers |
| Move (Aptos/Sui-style) | Move-style / MVM | Resource and module thinking | Official Aptos/Sui Framework compatibility |
| Bitcoin | BVM + bridge/oBTC paths | Payment/UTXO-inspired flows where offered | Direct control of Bitcoin Script / mainchain UTXOs from foreign VMs |

## Asset Rule (Non-Negotiable)

```text
External chain asset
  -> deposit / verified ingress
  -> canonical oAsset (or native ACE)
  -> shared state tree
  <- EVM / SVM / TVM / Move / Native / …
```

- **Ingress** may reference Ethereum, BSC, Bitcoin, and other external assets for reserve backing and mapping.
- **In-protocol use** is ACE / oAsset, available across N-VM engines without a new wrapper per VM.
- **Egress** burns or escrows oAsset and releases against external mappings — that is reserve exit, not "ACE becoming that ecosystem."

OMNILIQUID describes *how* external value becomes canonical ACE liquidity. This document defines *why* that must not be confused with ecosystem affiliation. See `docs/OMNILIQUID_OASSET_LIQUIDITY.md` and `docs/NVM_SHARED_STATE_TREE.md`.

## Forbidden Framing (Audit / Marketing / Partner Dec)

Do **not** ship or approve language that implies:

1. ACE is officially compatible with, endorsed by, or a subnet/L2/app-chain of Ethereum, Solana, Tron, Aptos, Sui, or Bitcoin.
2. Holding or using an ACE EVM/SVM/TVM/Move balance is the same as holding the source-chain asset on that source chain.
3. Multi-VM means multi-ledger (separate Ethereum-like, Solana-like, Tron-like money inside ACE).
4. Roadmap success equals "full ecosystem compatibility" rather than "useful portability + unified ACE/oAsset settlement."

Prefer:

- "Solidity / Solana-style / Tron-style / Move-style execution on ACE"
- "Developer portability into ACE"
- "Settles in ACE and oAssets on one shared state tree"
- "External assets map into canonical oAssets; they are not ACE's unit of account"

## Engineering Implications

When designing features, SDKs, RPCs, precompiles, natives, or docs:

1. Optimize for **porting developer effort**, not for **replicating another L1**.
2. Wire token and balance paths through **token runtime / oAsset / ACE**, not through per-ecosystem shadow ledgers.
3. Treat missing foreign Framework APIs as expected dialect gaps, not as "compatibility bugs," unless a product decision explicitly scopes a shim.
4. License and dependency choices (e.g. Move VM) must serve an **ACE dialect**, not an "official X-compatible" claim.
5. Audits should check for accidental product claims in comments, READMEs, RPC names, and error strings that overstate affiliation or asset identity.

## Related Docs

- `docs/NVM_SHARED_STATE_TREE.md` — one ledger, many execution models
- `docs/OMNILIQUID_OASSET_LIQUIDITY.md` — canonical oAssets and shared liquidity
- `docs/ARCHITECTURE_OVERVIEW.md` — stack map
- `docs/SVM_SOLANA_LIGHT_DIALECT.md` — Solana-style port dialect on ACE
- `docs/plans/SOLANA_LIGHT_PORTABILITY_PLAN.md` — solana-light expansion (app logic, not Agave)
- Chinese summary: `docs/NVM_PORTABILITY_NOT_ECOSYSTEM_AFFILIATION_zh.md`
