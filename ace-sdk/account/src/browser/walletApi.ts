/**
 * The in-page ACE wallet (`ace-web-wallet`, built on ACE-GF): the object `AceWebWallet.create()` returns. Key material stays
 * inside the ACE-GF wasm; the methods below sign or prove with it.
 */
export type AceWalletApi = {
  provider: { request: (args: { method: string; params?: unknown[] }) => Promise<unknown> };
  generate: (passphrase: string) => Promise<{ address: string }>;
  unlock: (passphrase: string) => Promise<{ address: string }>;
  lock: () => void;
  hasStored: () => boolean;
  isUnlocked: () => boolean;
  /** Unlocks again from what this tab kept after a reload; resolves to whether the wallet is now unlocked. */
  restoreSession?: () => Promise<boolean>;
  setChainId: (id: number) => void;
  account?: () => { address: string; /** Every address of the identity, keyed by chain (evm_address, bitcoin_address, ...). */ addresses?: Record<string, unknown> } | null;
  /** Poseidon id_com for ACE chain id (hex, no 0x). REV stays inside WASM. */
  idCom?: (chainId: number) => Promise<string>;
  identityKeys?: (chainId: number) => Promise<{ idCom: string; evmAddress: string; mlDsaPubkey: string }>;
  signIdentityMessage?: (messageHex: string, algorithm: "secp256k1") => Promise<string>;
  /** EIP-191 personal_sign with the ACE-GF trading key. */
  evmSignPersonal?: (message: string) => Promise<string>;
  authorizeNative?: (chainId: number, slot: number, payloadHex: string, sponsorIdcomHex: string, nonce: number) => Promise<{ proof: string; target: string; rp_com: string }>;
  submitNativePayload?: (payloadHex: string, chainId?: number) => Promise<`0x${string}`>;
  /** Sign an already-computed EIP-712 digest; private key material remains inside ACE-GF WASM. */
  signEvmTypedDataHash?: (typedDataHash: `0x${string}`) => Promise<`0x${string}`>;
  exportKeystore?: () => { version: number; address?: string; data: string };
  importKeystore?: (json: string, passphrase: string) => Promise<{ address: string }>;
};

/** An EIP-1193 `request` function, such as `wallet.provider`. */
export type Eip1193Request = { request: (args: { method: string; params?: unknown[] }) => Promise<unknown> };
