import { createConnector } from "@wagmi/core";
import { getAddress, hashTypedData, numberToHex, type Address, type Hex } from "viem";
import type { Eip1193Request } from "./walletApi.js";

export type AceConnectorOptions = {
  /** The unlocked wallet's EIP-1193 provider, or undefined while it is locked. */
  provider: () => Eip1193Request | undefined;
  /** Signs an EIP-712 digest with the ACE-GF EVM key (`AceWalletApi.signEvmTypedDataHash`), or undefined if unavailable. */
  signTypedDataHash: () => ((digest: Hex) => Promise<Hex>) | undefined;
};

function typedDataFrom(params: unknown[]) {
  const value = params.find((item) => typeof item === "string" && item.trim().startsWith("{"))
    ?? params.find((item) => typeof item === "object" && item !== null);
  if (!value) throw new Error("eth_signTypedData_v4 requires EIP-712 typed data.");
  const parsed = typeof value === "string" ? JSON.parse(value) as Record<string, unknown> : value as Record<string, unknown>;
  if (typeof parsed.primaryType !== "string" || typeof parsed.types !== "object" || parsed.types === null || typeof parsed.message !== "object" || parsed.message === null) {
    throw new Error("Invalid EIP-712 typed data.");
  }
  const { EIP712Domain: _domainType, ...types } = parsed.types as Record<string, readonly { name: string; type: string }[]>;
  return {
    domain: (parsed.domain ?? {}) as Record<string, unknown>,
    types,
    primaryType: parsed.primaryType,
    message: parsed.message as Record<string, unknown>,
  };
}

/** Wagmi connector for the in-page ACE wallet. Transactions are signed by that wallet, not by a browser extension. */
export function aceWalletConnector(options: AceConnectorOptions) {
  function provider(): Eip1193Request {
    const current = options.provider();
    if (!current?.request) throw new Error("Unlock the trading wallet first.");
    return {
      request: async (args) => {
        if (args.method !== "eth_signTypedData_v4") return current.request(args);
        const sign = options.signTypedDataHash();
        if (!sign) throw new Error("ACE Wallet typed-data signing support is out of date. Hard-refresh and unlock again.");
        const typed = typedDataFrom(args.params ?? []);
        // The same EVM key is valid on every EVM chain: a page script could otherwise get a signature (a token permit, say)
        // that is valid elsewhere. Sign only for the chain the wallet is on.
        const walletChainId = BigInt(String(await current.request({ method: "eth_chainId" })));
        const chainId = typed.domain.chainId;
        if (
          (typeof chainId !== "number" && typeof chainId !== "bigint" && typeof chainId !== "string") ||
          BigInt(chainId) !== walletChainId
        ) {
          throw new Error(`ACE Wallet signs typed data only for its own chain (${walletChainId}).`);
        }
        return sign(hashTypedData(typed as Parameters<typeof hashTypedData>[0]));
      },
    };
  }

  return createConnector<Eip1193Request>((config) => ({
    id: "ace-embedded",
    name: "ACE Wallet",
    type: "aceWallet",
    async setup() {},
    async connect(parameters?: { withCapabilities?: boolean }) {
      const accounts = ((await provider().request({ method: "eth_requestAccounts" })) as string[]).map((account) => getAddress(account));
      const chainId = Number(await provider().request({ method: "eth_chainId" }));
      if (parameters?.withCapabilities) {
        return { accounts: accounts.map((address) => ({ address, capabilities: {} })), chainId } as never;
      }
      return { accounts, chainId } as never;
    },
    async disconnect() {},
    async getAccounts() {
      const accounts = (await provider().request({ method: "eth_accounts" })) as string[];
      return accounts.map((account) => getAddress(account));
    },
    async getChainId() {
      return Number(await provider().request({ method: "eth_chainId" }));
    },
    async getProvider() {
      return provider();
    },
    async isAuthorized() {
      try {
        return (await this.getAccounts()).length > 0;
      } catch {
        return false;
      }
    },
    async switchChain({ chainId }) {
      await provider().request({
        method: "wallet_switchEthereumChain",
        params: [{ chainId: numberToHex(chainId) }],
      });
      config.emitter.emit("change", { chainId });
      const match = config.chains.find((chain) => chain.id === chainId);
      if (!match) throw new Error(`Chain ${chainId} is not configured`);
      return match;
    },
    onAccountsChanged(accounts) {
      if (!accounts.length) {
        config.emitter.emit("disconnect");
        return;
      }
      config.emitter.emit("change", { accounts: accounts.map((account) => getAddress(account as Address)) });
    },
    onChainChanged(chain) {
      const chainId = Number(chain);
      config.emitter.emit("change", { chainId });
    },
    onDisconnect() {
      config.emitter.emit("disconnect");
    },
  }));
}
