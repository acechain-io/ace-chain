# @acechain/ace-account

ACE native accounts for TypeScript. An account is an identity: contracts see the EVM address derived from its `id_com`, and the address survives a signing-key change.

- **Node**: sign and send EVM calls from an ACE-GF identity (ML-DSA), and open accounts for others as a funded sponsor.
- **Browser**: open a user's account and bind its ACE-GF EVM address, plus a viem-style `writeContract` adapter and a wagmi connector for the in-page ACE wallet.

```ts
import { AceNativeAccount, loadAcegfIdentity } from "@acechain/ace-account/node";

const account = await AceNativeAccount.open({
  ...(await loadAcegfIdentity()),
  rpcUrl: "https://testnet.acechain.io/rpc",
  chainId: 122766,
});
```

The Node entry reads the mnemonic and passphrase from `ACEGF_ENV_FILE`; the ACE-GF wasm directory is `vendor/ace-gf` by default, or `ACE_GF_WASM_DIR`. The SDK never logs or returns the mnemonic, passphrase, REV or derived private keys.

Reference: https://testnet.acechain.io/rpc-docs/sdk.html#account
