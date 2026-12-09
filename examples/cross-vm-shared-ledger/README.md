# Same ledger, multiple VMs: oBTC from Move to an EVM contract

One oBTC balance is lent out by a Move module and then seized by a Solidity contract. There is no bridge between
the two VMs and no wrapped copy of the asset: the Move module and the EVM contract read and write the same ACE
token ledger.

## What happens

| Step | VM | Transaction | oBTC (sats) after the step |
|---|---|---|---|
| 1 | — | The bridge credits Alice's Bitcoin deposit as oBTC | Alice 10,000,000 |
| 2 | Move (ACE-MBF) | Alice publishes the `loan` module and calls `lend(bob, oBTC, 4,000,000)`. The module pays Bob through the shared token ledger and records the loan in Alice's `Lent` resource | Alice 6,000,000, Bob 4,000,000 |
| 3 | EVM | Carol deploys `ObtcLiquidator`; Bob calls `approve(liquidator, 4,000,000)` on the oBTC ERC-20 address | unchanged |
| 4 | EVM | Carol calls `liquidate(bob, 4,000,000)`. The contract calls `transferFrom(bob, carol, 4,000,000)` on oBTC | Bob 0, Carol 4,000,000 |

The oBTC ERC-20 address is the runtime alias of the oBTC mint (`token_runtime::runtime_erc20_address_for_mint`).
It has no deployed code: the node answers `approve`, `transferFrom` and `balanceOf` from the token ledger, so the
4,000,000 sats that Move paid to Bob are the 4,000,000 sats the EVM contract moves. Total oBTC supply and the
Bitcoin reserve that backs it are unchanged at every step.

Each step is a separate transaction signed by its sender with ML-DSA-44. In an ACE wallet a passkey can unlock that
key on the user's device; the chain verifies the ML-DSA-44 signature.

## Run it

```bash
examples/cross-vm-shared-ledger/run.sh
```

The script runs `ace-defi/tests/obtc_same_ledger_demo.rs` and prints the balances after each step:

```text
1. bridge credits Alice's deposit            oBTC sats  alice  10000000  bob         0  carol         0
2. Move: alice lends to bob (loan::lend)     oBTC sats  alice   6000000  bob   4000000  carol         0
3. EVM: bob approves ObtcLiquidator on oBTC  oBTC sats  alice   6000000  bob   4000000  carol         0
4. EVM: carol liquidates bob (transferFrom)  oBTC sats  alice   6000000  bob         0  carol   4000000
```

A second test checks that the contract cannot take more than Bob approved.

If `solc` 0.8.28 is installed, the script first checks that `ObtcLiquidator.sol` still compiles to the committed
`ObtcLiquidator.bin` (`solc --evm-version cancun --optimize --bin`, run from this directory).

## Files

| File | Content |
|---|---|
| `ObtcLiquidator.sol` | The EVM contract: `liquidate(borrower, amount)` pulls the borrower's oBTC to the caller |
| `ObtcLiquidator.bin` | Its compiled creation code |
| `run.sh` | Checks the bytecode and runs the test |
| `../../ace-defi/tests/obtc_same_ledger_demo.rs` | The transactions, the Move module (`loan_module`) and the checks |

## Scope

- The steps are separate transactions executed one after another. This is not one atomic transaction across VMs:
  a transaction runs in one VM.
- The transactions run through the n-VM dispatcher in a test, against one in-memory state, with real ML-DSA-44
  signatures. They were not sent to a running network.
- Step 1 credits the deposit directly. On a network, oBTC is credited only after the relayers attest a confirmed
  Bitcoin deposit; the ledger entry is the same.
- `ObtcLiquidator` is for demonstration: it has no price feed or health check, and it can only take what the
  borrower approved.
- The Move module is ACE-MBF, ACE's Move bytecode subset (`docs/MOVE_ACE_MBF.md`), written as raw bytecode in the
  test. It is not Aptos or Sui Move bytecode.
- ZK-ACE proofs authorize native ACE transfers and account key operations, not Move or EVM calls, so the steps here
  are signed with ML-DSA-44.
