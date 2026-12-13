# @acechain/ace-deposit

Deposits into ACE from other chains. The SDK builds the lock transaction or payload byte for byte, so the deposit id the vault checks is the same one ACE sees.

- `/evm`: the `AceEvmVault` ABI, canonical asset ids, and lock arguments for Base, Ethereum and BSC.
- `/solana`: the `ace_sol_vault` deposit transaction, withdrawal payload and release-event parsing.
- `/aptos`: the `ace_aptos_vault` deposit payload, withdrawal payload and release rows.

```ts
import { aceEvmVaultAbi, idComBytes32, randomIntent } from "@acechain/ace-deposit/evm";

await wallet.writeContract({
  address: vault,
  abi: aceEvmVaultAbi,
  functionName: "depositErc20",
  args: [token, amount, randomIntent(), idComBytes32(idCom)],
});
```

Withdrawals are built separately and released against Phase B certificates.

Reference: https://testnet.acechain.io/rpc-docs/sdk.html#deposit
