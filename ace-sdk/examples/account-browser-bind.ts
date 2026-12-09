/**
 * Browser: connect the in-page ACE wallet to wagmi, and prepare the user's identity before the first deposit.
 *
 * `ensureIdentityBinding` opens the identity's ACE account through the application's sponsor endpoints (see
 * account-node-sponsor.ts) and binds the wallet's EVM address to the identity, so that contracts see that address for it
 * and bridges can mint to its `id_com`. It does nothing when both are already in place.
 */
import { createConfig, http } from "@wagmi/core";
import { defineChain } from "viem";
import { ensureIdentityBinding, type SponsoredRegistration } from "../account/src/browser/identityBinding.ts";
import { aceWalletConnector } from "../account/src/browser/wagmiConnector.ts";
import type { AceWalletApi, Eip1193Request } from "../account/src/browser/walletApi.ts";

declare global {
  interface Window {
    /** Set by ace-web-wallet once unlocked: `AceWebWallet.create()`. */
    aceWallet?: Eip1193Request;
    aceWalletApi?: AceWalletApi;
  }
}

const CHAIN_ID = 122766;
const RPC_URL = "https://testnet.acechain.io/rpc";
const ace = defineChain({
  id: CHAIN_ID,
  name: "ACE Testnet",
  nativeCurrency: { name: "ACE", symbol: "ACE", decimals: 9 },
  rpcUrls: { default: { http: [RPC_URL] } },
  testnet: true,
});

/** wagmi: transactions and EIP-712 signatures go through the in-page wallet, not a browser extension. */
export const wagmiConfig = createConfig({
  chains: [ace],
  transports: { [ace.id]: http(RPC_URL) },
  connectors: [
    aceWalletConnector({
      provider: () => window.aceWallet,
      signTypedDataHash: () => window.aceWalletApi?.signEvmTypedDataHash,
    }),
  ],
});

async function rpc<T>(method: string, params: unknown[] = []): Promise<T> {
  const response = await fetch(RPC_URL, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  const body = (await response.json()) as { result?: T; error?: { message?: string } };
  if (body.error) throw new Error(body.error.message ?? `${method} failed`);
  return body.result as T;
}

/** Returns the identity's `id_com`, the recipient every deposit names. */
export async function prepareIdentity(onStatus: (status: string) => void): Promise<string> {
  const wallet = window.aceWalletApi;
  if (!wallet?.isUnlocked()) throw new Error("Unlock the wallet first.");
  const { idCom } = await ensureIdentityBinding({
    wallet,
    chainId: CHAIN_ID,
    rpc,
    sponsor: {
      async info() {
        const response = await fetch("/api/faucet/sponsor");
        if (!response.ok) throw new Error("The account sponsor is unavailable.");
        return (await response.json()) as { id_com: string; nonce: number };
      },
      async open(registration: SponsoredRegistration) {
        const response = await fetch("/api/faucet", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(registration),
        });
        const result = (await response.json()) as { error?: string };
        if (response.status === 409) return { conflict: result.error ?? "Account creation failed." };
        if (!response.ok) throw new Error(result.error ?? "Account creation failed.");
        return "opened" as const;
      },
    },
    onStatus,
  });
  return idCom;
}
