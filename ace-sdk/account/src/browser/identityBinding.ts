/**
 * Prepare a browser user's native ACE identity for EVM use: open its account (sponsored by a funded account, since ACE
 * nodes have no faucet) and bind the ACE-GF EVM address to it, so contracts see that address for the identity and bridges
 * can mint to its `id_com`.
 *
 * The app supplies the RPC and the sponsor endpoints; the wallet supplies keys and proofs. Nothing here holds key material.
 */
import { concatHex, recoverPublicKey, type Address, type Hex } from "viem";
import { publicKeyToAddress } from "viem/accounts";
import type { AceWalletApi } from "./walletApi.js";

/** What the new key proves for a sponsored registration; the funded account signs and submits it (`node/sponsor.ts`). */
export type SponsoredRegistration = {
  id_com: string;
  /** Tagged ML-DSA-44 public key (`02 || len u16 LE || key`), hex. */
  auth_pubkey: string;
  zk_proof: string;
  zk_target: string;
  zk_rp_com: string;
  zk_nonce: number;
  /** The slot the proof binds; the funded account's attestation uses the same one. */
  zk_domain_slot: number;
  /** The funded account's nonce the proof binds. */
  zk_payload_nonce: number;
};

export type IdentityBindingOptions = {
  wallet: Pick<AceWalletApi, "identityKeys" | "signIdentityMessage" | "authorizeNative" | "submitNativePayload">;
  chainId: number;
  /** ACE JSON-RPC (`ace_*` methods). Throws on a JSON-RPC error. */
  rpc: <T>(method: string, params?: unknown[]) => Promise<T>;
  sponsor: {
    /** The funded account that opens new accounts: its `id_com` and the nonce its next transaction uses. */
    info(): Promise<{ id_com: string; nonce: number }>;
    /**
     * Has the funded account open the account. `{ conflict }`: its nonce was taken first (the server's message), so the
     * proof is made again once; a second conflict fails with that message.
     */
    open(registration: SponsoredRegistration): Promise<"opened" | { conflict: string }>;
  };
  /** Initial balance of the new account, in base units. */
  initialCredit?: bigint;
  onStatus: (status: string) => void;
};

type AceAccount = {
  nonce: number;
  pending_nonce?: number;
  evm_address?: string | null;
  auth_algorithms?: string[];
};
type NetworkStatus = { current_slot: number };

/** 1 ACE (9 decimals), what the funded account credits a new account by default. */
const DEFAULT_INITIAL_CREDIT = 1_000_000_000n;

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const strip0x = (value: string) => value.replace(/^0x/i, "").toLowerCase();
const bytes = (value: string) =>
  Uint8Array.from(strip0x(value).match(/.{2}/g) ?? [], (byte) => Number.parseInt(byte, 16));
const hex = (value: Uint8Array) =>
  [...value].map((byte) => byte.toString(16).padStart(2, "0")).join("");
const base64Bytes = (value: string) => Uint8Array.from(atob(value), (char) => char.charCodeAt(0));

function concat(...parts: Uint8Array[]) {
  const result = new Uint8Array(parts.reduce((length, part) => length + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

function tagged(tag: number, raw: Uint8Array) {
  const result = new Uint8Array(raw.length + 3);
  result[0] = tag;
  new DataView(result.buffer).setUint16(1, raw.length, true);
  result.set(raw, 3);
  return result;
}

function u64(value: number | bigint) {
  const result = new Uint8Array(8);
  new DataView(result.buffer).setBigUint64(0, BigInt(value), true);
  return result;
}

async function sha256(value: Uint8Array) {
  const copy = new Uint8Array(value);
  return new Uint8Array(await crypto.subtle.digest("SHA-256", copy.buffer));
}

async function waitAccount(
  o: IdentityBindingOptions,
  idCom: string,
  predicate: (value: AceAccount) => boolean,
  timeoutMs = 90_000,
) {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    const found = await o.rpc<AceAccount>("ace_getAccount", [idCom]).catch(() => null);
    if (found && predicate(found)) return found;
    await sleep(750);
  }
  throw new Error("ACE identity transaction did not finalize in time.");
}

async function createNativeAccount(o: IdentityBindingOptions, idCom: string, mlDsaPubkey: string) {
  const authPubkey = tagged(2, bytes(mlDsaPubkey));
  // The proof binds the funded account's nonce, so a registration that loses the race to another one is proven again at
  // the new nonce, once.
  for (let attempt = 0; ; attempt++) {
    const sponsor = await o.sponsor.info();
    const nonce = sponsor.nonce;
    const status = await o.rpc<NetworkStatus>("ace_getNetworkStatus");
    const domainSlot = Number(status.current_slot) + 80;
    const payload = concat(
      new Uint8Array([0x02]),
      u64(nonce),
      bytes(idCom),
      u64(o.initialCredit ?? DEFAULT_INITIAL_CREDIT),
      authPubkey,
    );
    const zkNonce = crypto.getRandomValues(new Uint32Array(1))[0]!;
    const proof = await o.wallet.authorizeNative!(o.chainId, domainSlot, hex(payload), sponsor.id_com, zkNonce);
    const outcome = await o.sponsor.open({
      id_com: idCom,
      auth_pubkey: hex(authPubkey),
      zk_proof: proof.proof,
      zk_target: proof.target,
      zk_rp_com: proof.rp_com,
      zk_nonce: zkNonce,
      zk_domain_slot: domainSlot,
      zk_payload_nonce: nonce,
    });
    if (outcome !== "opened" && attempt === 0) continue;
    if (outcome !== "opened") throw new Error(outcome.conflict);
    return waitAccount(o, idCom, (value) => value.auth_algorithms?.includes("ml-dsa-44") === true);
  }
}

async function recoverCompressedEvmPubkey(message: Uint8Array, signature: Uint8Array, address: Address) {
  if (signature.length !== 64) throw new Error("Unexpected secp256k1 ownership signature length.");
  // k256 Signer signs SHA-256(message), so recovery receives that digest.
  const digest = `0x${hex(await sha256(message))}` as Hex;
  const raw = `0x${hex(signature)}` as Hex;
  for (const recoveryByte of ["1b", "1c"] as const) {
    const publicKey = await recoverPublicKey({
      hash: digest,
      signature: concatHex([raw, `0x${recoveryByte}`]),
    }).catch(() => null);
    if (!publicKey || publicKeyToAddress(publicKey).toLowerCase() !== address.toLowerCase()) continue;
    const uncompressed = bytes(publicKey);
    if (uncompressed.length !== 65 || uncompressed[0] !== 4) continue;
    const compressed = new Uint8Array(33);
    compressed[0] = 2 + (uncompressed[64]! & 1);
    compressed.set(uncompressed.slice(1, 33), 1);
    return compressed;
  }
  throw new Error("Could not recover the ACE-GF EVM public key from its ownership signature.");
}

async function bindEvm(o: IdentityBindingOptions, idCom: string, evmAddress: Address) {
  const addressBytes = bytes(evmAddress);
  const ownershipMessage = await sha256(
    concat(
      new TextEncoder().encode("ace-register-address-v1"),
      bytes(idCom),
      new Uint8Array([1]),
      addressBytes,
    ),
  );
  const ownershipSignature = base64Bytes(
    await o.wallet.signIdentityMessage!(hex(ownershipMessage), "secp256k1"),
  );
  const publicKey = await recoverCompressedEvmPubkey(
    ownershipMessage,
    ownershipSignature,
    evmAddress,
  );
  const current = await o.rpc<AceAccount>("ace_getAccount", [idCom]);
  const nonce = current.pending_nonce ?? current.nonce;
  const binding = concat(
    new Uint8Array([1, addressBytes.length, 0]),
    addressBytes,
    new Uint8Array([1]),
    tagged(1, publicKey),
    tagged(1, ownershipSignature),
  );
  const payload = concat(new Uint8Array([0x64]), u64(nonce), new Uint8Array([1]), binding);
  const hash = await o.wallet.submitNativePayload!(hex(payload), o.chainId);
  await waitAccount(
    o,
    idCom,
    (value) => strip0x(value.evm_address || "") === strip0x(evmAddress),
  );
  return hash;
}

/** Open the identity's account if it has none, then bind its ACE-GF EVM address. Returns the `id_com`. */
export async function ensureIdentityBinding(o: IdentityBindingOptions) {
  const api = o.wallet;
  if (
    !api.identityKeys ||
    !api.signIdentityMessage ||
    !api.authorizeNative ||
    !api.submitNativePayload
  ) {
    throw new Error("Trading wallet identity support is out of date. Hard-refresh and unlock again.");
  }

  const keys = await api.identityKeys(o.chainId);
  let current = await o.rpc<AceAccount>("ace_getAccount", [keys.idCom]).catch(() => null);
  if (!current) {
    o.onStatus("Creating your ACE identity account…");
    current = await createNativeAccount(o, keys.idCom, keys.mlDsaPubkey);
  }
  if (!current.auth_algorithms?.includes("ml-dsa-44")) {
    throw new Error("This ACE identity exists without its ML-DSA authorization key; deposit was not started.");
  }
  if (strip0x(current.evm_address || "") === strip0x(keys.evmAddress)) {
    return { idCom: keys.idCom, boundNow: false };
  }
  if (current.evm_address) {
    throw new Error("This ACE identity is already bound to a different EVM address; deposit was not started.");
  }

  o.onStatus("Binding your ACE trading address to your identity…");
  await bindEvm(o, keys.idCom, keys.evmAddress as Address);
  return { idCom: keys.idCom, boundNow: true };
}
