/**
 * Send EVM calls from an ACE-GF identity.
 *
 * ACE has no plain secp256k1 accounts. A transaction comes from a native ACE account that signs with ML-DSA, and an
 * EVM call is a native payload (`0x10 || to || value || gas || calldata`) the account signs. The EVM address a
 * contract sees as `msg.sender` is derived from the account id: `SHA-256("evm:" || id_com)[12..32]`.
 *
 * This module has no dependencies besides Node and the ACE-GF wasm (see `defaultWasmDir`), so services and scripts can all
 * use it. It never prints or returns the mnemonic.
 *
 * The identity is `ACEGF_MNEMONIC` and `ACEGF_PASSPHRASE`, either in the environment or in the file named by
 * `ACEGF_ENV_FILE` (see `loadAcegfIdentity`).
 */
import { createHash } from "node:crypto";
import { readFile, stat } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { sponsoredCreateAccountTx, type Sponsorship } from "./sponsor.js";

export type { Sponsorship } from "./sponsor.js";

export type Hex = `0x${string}`;

/**
 * Gas limit written into an EVM call payload when the caller gives none. ACE charges the declared gas as the fee (1 base
 * unit per gas, block limit 60M), so this covers a heavy single contract call (a batched exchange call measured at about
 * 0.7M) with room for ACE's overhead, not a whole block. Callers that size batches by load pass an estimate instead.
 */
export const DEFAULT_EVM_GAS = 2_000_000n;
/** The smallest limit used when a caller passes a smaller estimate: estimates run before ACE's precompile overhead. */
export const MIN_EVM_GAS = 1_000_000n;
/** The network-status read before a send is retried twice, so its worst case is 3 x this plus the waits, not 3 x the 15 s RPC timeout. */
const NETWORK_STATUS_TIMEOUT_MS = 5_000;
/** Timeout of every other `ace_*` call, the submit included. */
const RPC_TIMEOUT_MS = 15_000;
/** How long a send takes at most before the chain has the transaction: the network-status read and the submit, one attempt each. */
export const MAX_SUBMIT_MS = NETWORK_STATUS_TIMEOUT_MS + RPC_TIMEOUT_MS;
/** A send that takes longer than this is logged with its phases. */
const SLOW_SEND_LOG_MS = 2_000;

const strip0x = (value: string) => value.replace(/^0x/i, "");

// ---------------------------------------------------------------------------------------------------------------
// Pure helpers (no I/O): the byte layouts the chain expects.

/** `0x10 || to(20) || value(u64 LE) || gas(u64 LE) || calldata`: the native payload for an EVM call. */
export function evmCallPayload(to: string, calldata: Uint8Array, gas: bigint = DEFAULT_EVM_GAS, value = 0n): Buffer {
  const target = Buffer.from(strip0x(to), "hex");
  if (target.length !== 20) throw new Error("EVM call target must be a 20-byte address");
  const payload = Buffer.alloc(37 + calldata.length);
  payload[0] = 0x10;
  target.copy(payload, 1);
  payload.writeBigUInt64LE(value, 21);
  payload.writeBigUInt64LE(gas, 29);
  Buffer.from(calldata).copy(payload, 37);
  return payload;
}

/** The 89-byte message the ML-DSA key signs: tag 2, payload hash, account, chain id, slot, and a zero context tag. */
export function signingMessage(payload: Uint8Array, idCom: Uint8Array, chainId: number, slot: number): Buffer {
  if (idCom.length !== 32) throw new Error("id_com must be 32 bytes");
  const message = Buffer.alloc(89);
  message[0] = 2;
  createHash("sha256").update(payload).digest().copy(message, 1);
  Buffer.from(idCom).copy(message, 33);
  message.writeUInt32LE(chainId, 65);
  message.writeUInt32LE(slot, 69);
  return message;
}

/** The address a contract sees for this account: `SHA-256("evm:" || id_com)[12..32]`, lower case. */
export function evmAddressOf(idComHex: string): Hex {
  const digest = createHash("sha256").update("evm:").update(Buffer.from(strip0x(idComHex), "hex")).digest();
  return `0x${digest.subarray(12).toString("hex")}`;
}

// ---------------------------------------------------------------------------------------------------------------
// Identity loading

export type AcegfIdentity = { mnemonic: string; passphrase: string };

/**
 * Read `ACEGF_MNEMONIC` and `ACEGF_PASSPHRASE` from the environment, or from the `KEY=value` file named by `ACEGF_ENV_FILE`
 * (comments and blank lines ignored, matching quotes stripped). The file must not be readable or writable by group or
 * others (chmod 600).
 */
export async function loadAcegfIdentity(env: NodeJS.ProcessEnv = process.env): Promise<AcegfIdentity> {
  let mnemonic = env.ACEGF_MNEMONIC?.trim() ?? "";
  let passphrase = env.ACEGF_PASSPHRASE ?? "";
  const file = env.ACEGF_ENV_FILE?.trim();
  if (file) {
    if (((await stat(file)).mode & 0o077) !== 0) throw new Error(`${file} is accessible to group or others; run chmod 600 on it`);
    for (const line of (await readFile(file, "utf8")).split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#") || !trimmed.includes("=")) continue;
      const key = trimmed.slice(0, trimmed.indexOf("="));
      let value = trimmed.slice(trimmed.indexOf("=") + 1);
      value = value.replace(/^(["'])(.*)\1$/, "$2");
      if (key === "ACEGF_MNEMONIC") mnemonic = value.trim();
      else if (key === "ACEGF_PASSPHRASE") passphrase = value;
    }
  }
  if (mnemonic.split(/\s+/).filter(Boolean).length < 12) {
    throw new Error("ACEGF_MNEMONIC is missing or too short (set it, or point ACEGF_ENV_FILE at an .acegf.env file)");
  }
  return { mnemonic, passphrase };
}

// ---------------------------------------------------------------------------------------------------------------
// The account

type AceGfModule = {
  default: (init: { module_or_path: Buffer }) => Promise<unknown>;
  native_identity: (mnemonic: string, passphrase: string, chainId: string) => unknown;
  ml_dsa_44_pubkey_hex: (mnemonic: string, passphrase: string) => string;
  ace_attestation_sign_wasm: (mnemonic: string, passphrase: string, message: Uint8Array) => string;
};

const wasmCache = new Map<string, Promise<AceGfModule>>();

/** The vendored wasm sits next to this file. `ACE_GF_WASM_DIR` is ignored in production to block env-injection RCE. */
export function defaultWasmDir(env: NodeJS.ProcessEnv = process.env): string {
  const vendored = join(dirname(fileURLToPath(import.meta.url)), "..", "vendor", "ace-gf");
  if (env.NODE_ENV === "production" || env.ACE_GF_PIN_WASM === "1") return vendored;
  return env.ACE_GF_WASM_DIR?.trim() || vendored;
}

export function loadAceGf(wasmDir: string): Promise<AceGfModule> {
  let loaded = wasmCache.get(wasmDir);
  if (!loaded) {
    loaded = (async () => {
      // a path known only at run time: a bundler (the web app's Next.js server) must leave this import to Node
      const module = (await import(/* webpackIgnore: true */ pathToFileURL(join(wasmDir, "acegf.js")).href)) as AceGfModule;
      await module.default({ module_or_path: await readFile(join(wasmDir, "acegf_bg.wasm")) });
      return module;
    })();
    wasmCache.set(wasmDir, loaded);
  }
  return loaded;
}

export type AceNativeConfig = AcegfIdentity & {
  /** ACE JSON-RPC endpoint (the same one that serves `eth_*`). */
  rpcUrl: string;
  chainId: number;
  wasmDir?: string;
  /** How long `send` waits for inclusion. Default 120 s. */
  receiptTimeoutMs?: number;
};

export type NativeReceipt = {
  /** Hash ACE assigned the native transaction. */
  hash: string;
  /** The `0x…` hash `eth_getTransactionReceipt` knows the EVM call by. */
  externalHash: Hex;
  blockSlot: number;
};

/** The node answered a JSON-RPC call with an error: it refused the request (a timeout or a dropped connection is not this). */
class AceRpcError extends Error {
  constructor(message: string, readonly code?: number) {
    super(message);
  }
}

/** A transaction that was included but did not succeed, with the chain's error text. */
export class AceTransactionFailed extends Error {
  constructor(readonly hash: string, readonly reason: string) {
    super(`ACE transaction ${hash} failed: ${reason}`);
  }
}

/** A submitted transaction that was not included while `send` waited; it may still be. `hash` is the 0x-prefixed native
 *  hash, which `eth_getTransactionReceipt` also finds it by, so a caller can keep waiting on it. */
export class AceInclusionTimeout extends Error {
  constructor(readonly hash: Hex) {
    super(`ACE transaction ${hash} was not included within the timeout`);
  }
}

export type NativeCall = { to: string; data: string; gas?: bigint; value?: bigint };

export class AceNativeAccount {
  private sending: Promise<unknown> = Promise.resolve();
  /** Holds the mnemonic: a `#` field, so logging or serializing the account does not print it. */
  readonly #cfg: AceNativeConfig;

  private constructor(
    cfg: AceNativeConfig,
    private readonly wasm: AceGfModule,
    /** 64 hex characters, no `0x`. */
    readonly idCom: string,
    /** ML-DSA-44 public key, hex. */
    readonly publicKey: string,
  ) {
    this.#cfg = cfg;
  }

  /** The address contracts see as `msg.sender`. */
  get address(): Hex {
    return evmAddressOf(this.idCom);
  }

  static async open(cfg: AceNativeConfig): Promise<AceNativeAccount> {
    const wasm = await loadAceGf(cfg.wasmDir ?? defaultWasmDir());
    const identity = wasm.native_identity(cfg.mnemonic, cfg.passphrase, String(cfg.chainId));
    const parsed = typeof identity === "string" && identity.trim().startsWith("{") ? JSON.parse(identity) : identity;
    const raw: Record<string, unknown> = typeof parsed === "object" && parsed !== null ? (parsed as Record<string, unknown>) : { id_com: parsed };
    const idCom = strip0x(String(raw.id_com ?? raw.idCom ?? raw.idcom ?? "")).toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(idCom)) throw new Error("could not derive the ACE identity from the mnemonic and passphrase");
    const publicKey = wasm.ml_dsa_44_pubkey_hex(cfg.mnemonic, cfg.passphrase);
    if (publicKey.startsWith("error:")) throw new Error(`ACE-GF could not derive the ML-DSA key: ${publicKey.slice(6)}`);
    return new AceNativeAccount(cfg, wasm, idCom, publicKey);
  }

  /** `ace_*` JSON-RPC call. Reads are retried; a submission must not be, or it could run twice. */
  private async rpc<T>(method: string, params: unknown[], retries = 0, timeoutMs = RPC_TIMEOUT_MS): Promise<T> {
    for (let attempt = 0; ; attempt++) {
      try {
        const response = await fetch(this.#cfg.rpcUrl, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
          signal: AbortSignal.timeout(timeoutMs),
        });
        const body = (await response.json()) as { result?: T; error?: { code?: number; message?: string } };
        if (body.error) throw new AceRpcError(`${method}: ${body.error.message ?? JSON.stringify(body.error)}`, body.error.code);
        return body.result as T;
      } catch (error) {
        if (attempt >= retries) throw error;
        await new Promise((resolve) => setTimeout(resolve, 500 * (attempt + 1)));
      }
    }
  }

  /** Balance in ACE base units (9 decimals): what pays the native transaction fee. */
  async balance(): Promise<bigint> {
    const account = await this.rpc<{ balance?: number | string }>("ace_getAccount", [this.idCom], 2);
    return BigInt(account.balance ?? 0);
  }

  /**
   * Sign and submit one EVM call, then wait until it is included. Calls from one account are sent one at a time.
   * Throws `AceTransactionFailed` when the chain included it but it did not succeed (a revert, or no fee balance).
   */
  send(call: NativeCall): Promise<NativeReceipt> {
    const gas = call.gas === undefined ? DEFAULT_EVM_GAS : call.gas < MIN_EVM_GAS ? MIN_EVM_GAS : call.gas;
    return this.sendPayload(evmCallPayload(call.to, Buffer.from(strip0x(call.data), "hex"), gas, call.value ?? 0n));
  }

  /**
   * Sign and submit one native payload that carries no account nonce (an EVM call, or a payload an `ace_build*` method
   * returned, such as an NFT mint), then wait until it is included. Same ordering and errors as `send`.
   */
  sendPayload(payload: Uint8Array): Promise<NativeReceipt> {
    const run = this.sending.then(() => this.sendNow(Buffer.from(payload)));
    this.sending = run.catch(() => undefined);
    return run;
  }

  private async sendNow(payload: Buffer): Promise<NativeReceipt> {
    const t0 = Date.now();
    let statusMs = 0;
    let submitMs = 0;
    let receiptMs = 0;
    // Until the submit call below starts, nothing has been sent: an error before that is marked `notSubmitted`, so the caller
    // knows the call did not run and can treat it as refused instead of as an unknown outcome. After it, the payload may
    // have been accepted whatever the answer, so such an error stays ambiguous.
    let submitting = false;
    try {
      const status = await this.rpc<{ current_slot: number }>("ace_getNetworkStatus", [], 2, NETWORK_STATUS_TIMEOUT_MS);
      statusMs = Date.now() - t0;
      const slot = Number(status.current_slot);
      const message = signingMessage(payload, Buffer.from(this.idCom, "hex"), this.#cfg.chainId, slot);
      const signature = this.wasm.ace_attestation_sign_wasm(this.#cfg.mnemonic, this.#cfg.passphrase, message);
      if (signature.startsWith("error:")) throw new Error(`ACE-GF signing failed: ${signature.slice(6)}`);
      submitting = true;
      const submitStart = Date.now();
      const hash = String(
        await this.rpc<string>("ace_submitSignedPayload", [
          this.idCom,
          payload.toString("hex"),
          Buffer.from(signature, "base64").toString("hex"),
          this.publicKey,
          this.#cfg.chainId,
          slot,
          null,
        ]),
      );
      submitMs = Date.now() - submitStart;
      const receiptStart = Date.now();
      const receipt = await this.waitReceipt(hash);
      receiptMs = Date.now() - receiptStart;
      this.logSend(t0, { statusMs, submitMs, receiptMs });
      return receipt;
    } catch (error) {
      if (!submitting && error && typeof error === "object") (error as { notSubmitted?: boolean }).notSubmitted = true;
      this.logSend(t0, { statusMs, submitMs, receiptMs, submitted: submitting, error: error instanceof Error ? error.message : String(error) });
      throw error;
    }
  }

  /** One line per slow or failed send, with where the time went (network status, submit, receipt). */
  private logSend(t0: number, parts: Record<string, unknown>) {
    const totalMs = Date.now() - t0;
    if (totalMs < SLOW_SEND_LOG_MS && !parts.error) return;
    console.log(JSON.stringify({ time: new Date().toISOString(), service: "ace-native", event: "ace_send", totalMs, ...parts }));
  }

  private async waitReceipt(hash: string): Promise<NativeReceipt> {
    const deadline = Date.now() + (this.#cfg.receiptTimeoutMs ?? 120_000);
    const id = strip0x(hash);
    while (Date.now() < deadline) {
      const receipt = await this.rpc<{
        status?: boolean;
        error?: string | null;
        external_transaction_hash?: string;
        block_slot?: number | string;
      } | null>("ace_getTransactionReceipt", [id]).catch(() => null);
      if (receipt) {
        if (receipt.status !== true) throw new AceTransactionFailed(hash, String(receipt.error ?? "reverted"));
        return {
          hash,
          externalHash: `0x${strip0x(String(receipt.external_transaction_hash ?? id))}`,
          blockSlot: Number(receipt.block_slot ?? 0),
        };
      }
      await new Promise((resolve) => setTimeout(resolve, 400));
    }
    throw new AceInclusionTimeout(`0x${id}`);
  }

  /** The nonce this account's next transaction uses (a sponsored registration's proof binds it). */
  async nextNonce(): Promise<number> {
    const account = await this.rpc<{ nonce: number; pending_nonce?: number }>("ace_getAccount", [this.idCom], 2);
    return Number(account.pending_nonce ?? account.nonce);
  }

  /** As the funded account, sign the browser's sponsored `CreateAccount` with `credit` base units (src/sponsor.ts); returns the transaction, hex. */
  signSponsoredCreateAccount(s: Sponsorship, credit: bigint): string {
    const signer = {
      idCom: this.idCom,
      chainId: this.#cfg.chainId,
      sign: (message: Uint8Array) => {
        const signature = this.wasm.ace_attestation_sign_wasm(this.#cfg.mnemonic, this.#cfg.passphrase, message);
        if (signature.startsWith("error:")) throw new Error(`ACE-GF signing failed: ${signature.slice(6)}`);
        return Buffer.from(signature, "base64");
      },
    };
    return sponsoredCreateAccountTx(s, credit, signer).toString("hex");
  }

  /**
   * Submit a signed sponsored `CreateAccount` with `ace_sendTransaction`. Returns the node's transaction hash, or the
   * node's message when it refused the transaction, with `nonceConflict` when another transaction already holds or has
   * used the funded account's nonce; throws when the node did not answer, so the transaction may still land.
   */
  async submitSponsoredCreateAccount(tx: string): Promise<{ hash: string } | { refused: string; nonceConflict: boolean }> {
    try {
      // the node verifies a zero-knowledge proof before it answers
      return { hash: await this.rpc<string>("ace_sendTransaction", [tx], 0, 90_000) };
    } catch (e) {
      if (!(e instanceof AceRpcError)) throw e;
      // The node reports SenderNonceConflict and StaleNonce as -32602 with no data, like any invalid parameter; only
      // their text (ace-mempool/src/error.rs) tells them apart.
      const nonceConflict = e.code === -32602 && /already has a pending transaction for nonce|stale nonce for sender/.test(e.message);
      return { refused: e.message, nonceConflict };
    }
  }
}

// ---------------------------------------------------------------------------------------------------------------
// viem adapter

/** The part of viem's `encodeFunctionData` this adapter needs; passed in so this package depends on nothing. */
export type EncodeFunctionData = (args: { abi: any; functionName: string; args?: readonly unknown[] }) => string;

export type WriteContractRequest = {
  address: string;
  abi: any;
  functionName: string;
  args?: readonly unknown[];
  gas?: bigint;
  /** Ignored: native transactions carry no account nonce. */
  nonce?: number;
  value?: bigint;
};

/**
 * Looks like the slice of a viem wallet client that services commonly use: `account` (for `simulateContract`) and
 * `writeContract`. It resolves with the EVM transaction hash once ACE has included the call, and rejects when the
 * call did not succeed.
 */
export function nativeWallet(account: AceNativeAccount, encodeFunctionData: EncodeFunctionData) {
  return {
    account: { address: account.address, type: "json-rpc" as const },
    async writeContract(request: WriteContractRequest): Promise<Hex> {
      const data = encodeFunctionData({ abi: request.abi, functionName: request.functionName, args: request.args });
      const receipt = await account.send({ to: request.address, data, gas: request.gas, value: request.value });
      return receipt.externalHash;
    },
  };
}
