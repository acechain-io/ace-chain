/**
 * Send an EVM contract call from an ACE-GF identity (Node).
 *
 * ACE has no secp256k1 accounts: the transaction comes from a native ACE account that signs with ML-DSA, and the contract
 * sees `msg.sender = SHA-256("evm:" || id_com)[12..32]`. This example prints that address and the account's fee balance,
 * then approves an ERC-20 spender.
 *
 *   ACEGF_ENV_FILE=./.acegf.env RPC_URL=https://testnet.acechain.io/rpc CHAIN_ID=122766 \
 *   TOKEN=0x… SPENDER=0x… AMOUNT=1000000 npx tsx examples/account-node-send.ts
 *
 * `.acegf.env` holds ACEGF_MNEMONIC and ACEGF_PASSPHRASE and must be chmod 600. The identity's account must exist and hold
 * ACE for the fee (see account-node-sponsor.ts for opening one).
 */
import { encodeFunctionData, erc20Abi, type Address } from "viem";
import { AceNativeAccount, AceTransactionFailed, loadAcegfIdentity, nativeWallet } from "../account/src/node/index.ts";

const rpcUrl = required("RPC_URL");
const chainId = Number(required("CHAIN_ID"));

const account = await AceNativeAccount.open({ ...(await loadAcegfIdentity()), rpcUrl, chainId });
console.log("EVM address seen by contracts:", account.address);
console.log("fee balance (ACE base units, 9 decimals):", (await account.balance()).toString());

// The viem-style adapter: services written against `walletClient.writeContract` keep their call sites.
const wallet = nativeWallet(account, encodeFunctionData as never);
try {
  const hash = await wallet.writeContract({
    address: required("TOKEN"),
    abi: erc20Abi,
    functionName: "approve",
    args: [required("SPENDER") as Address, BigInt(required("AMOUNT"))],
  });
  console.log("included; EVM transaction hash:", hash);
} catch (error) {
  // Included but not successful (a revert, or too little ACE for the fee): the chain's reason is in the message.
  if (error instanceof AceTransactionFailed) console.error(error.message);
  else throw error;
}

function required(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`set ${name}`);
  return value;
}
