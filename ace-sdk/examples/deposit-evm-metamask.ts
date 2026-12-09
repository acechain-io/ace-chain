/**
 * Browser: deposit USDC from an EVM chain (here Sepolia) into ACE with MetaMask.
 *
 * The wallet locks the tokens in `AceEvmVault` naming the identity's `id_com` as recipient; once the lock is pooled, ACE
 * mints the oAsset to that identity. Nothing else has to happen in the browser after the lock. If the bridge never pools
 * it, the depositor can take it back with `reclaim` after the vault's hatch window.
 */
import { createPublicClient, createWalletClient, custom, encodeFunctionData, erc20Abi, http, type Address, type EIP1193Provider } from "viem";
import { sepolia } from "viem/chains";
import { aceEvmVaultAbi, idComBytes32, randomIntent } from "../deposit/src/evm.ts";

declare global {
  interface Window {
    ethereum?: EIP1193Provider;
  }
}

export async function depositFromMetaMask(opts: {
  vault: Address;
  token: Address;
  /** Raw token units (USDC: 6 decimals). */
  amount: bigint;
  /** From `prepareIdentity` (account-browser-bind.ts). */
  idCom: string;
}) {
  if (!window.ethereum) throw new Error("MetaMask is not installed.");
  const wallet = createWalletClient({ chain: sepolia, transport: custom(window.ethereum) });
  const reader = createPublicClient({ chain: sepolia, transport: http() });
  const [from] = await wallet.requestAddresses();
  await wallet.switchChain({ id: sepolia.id });

  // The vault only accepts multiples of the token's scale; anything else is refunded as dust.
  const scale = await reader.readContract({ address: opts.vault, abi: aceEvmVaultAbi, functionName: "scaleOf", args: [opts.token] });
  if (scale === 0n) throw new Error("The vault does not accept this token.");

  const allowance = await reader.readContract({ address: opts.token, abi: erc20Abi, functionName: "allowance", args: [from!, opts.vault] });
  if (allowance < opts.amount) {
    const approve = await wallet.sendTransaction({
      account: from!,
      to: opts.token,
      data: encodeFunctionData({ abi: erc20Abi, functionName: "approve", args: [opts.vault, opts.amount] }),
    });
    await reader.waitForTransactionReceipt({ hash: approve });
  }

  const lock = await wallet.sendTransaction({
    account: from!,
    to: opts.vault,
    data: encodeFunctionData({
      abi: aceEvmVaultAbi,
      functionName: "depositErc20",
      args: [opts.token, opts.amount, randomIntent(), idComBytes32(opts.idCom)],
    }),
  });
  const receipt = await reader.waitForTransactionReceipt({ hash: lock });
  if (receipt.status !== "success") throw new Error(`The lock reverted: ${lock}`);
  return lock;
}
