/**
 * Client side of `ace-sol-vault` (ace-defi-contracts/solana): derive its accounts and build the `deposit`
 * transaction that locks SPL USDC for an ACE recipient.
 *
 * Pure functions, no wallet and no network, so they run the same in the browser, in Node tests and against the Rust
 * relayer's encoders (`ace-defi-relayer/tests/fixtures/solana_deposit.fixture.json`, which both sides must reproduce byte
 * for byte).
 *
 * No `@solana/web3.js`: the transaction is one legacy message with a single signer, which is shorter to write by
 * hand than to pull the library in for.
 */
import { concat, hexToBytes, keccak256, sha256, toBytes, type Hex } from "viem";

const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

export const TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
export const ASSOCIATED_TOKEN_PROGRAM = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";
export const SYSTEM_PROGRAM = "11111111111111111111111111111111";

const DEPOSIT_ID_DOMAIN = new TextEncoder().encode("ACE_DEFI_DEPOSIT_SOL_V1");

// ── base58 ──

export function base58Encode(bytes: Uint8Array): string {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  let out = "";
  while (n > 0n) {
    out = ALPHABET[Number(n % 58n)] + out;
    n /= 58n;
  }
  for (const b of bytes) {
    if (b !== 0) break;
    out = "1" + out;
  }
  return out;
}

export function base58Decode(text: string): Uint8Array {
  let n = 0n;
  for (const c of text) {
    const i = ALPHABET.indexOf(c);
    if (i < 0) throw new Error(`Invalid base58 character ${JSON.stringify(c)}.`);
    n = n * 58n + BigInt(i);
  }
  const bytes: number[] = [];
  while (n > 0n) {
    bytes.unshift(Number(n & 0xffn));
    n >>= 8n;
  }
  let zeros = 0;
  for (const c of text) {
    if (c !== "1") break;
    zeros++;
  }
  return Uint8Array.from([...new Array(zeros).fill(0), ...bytes]);
}

export function pubkeyBytes(text: string): Uint8Array {
  const bytes = base58Decode(text);
  if (bytes.length !== 32) throw new Error(`${text} is not a 32-byte Solana address.`);
  return bytes;
}

// ── helpers ──

const hexBytes = (h: Hex): Uint8Array => hexToBytes(h);
const sha = (...parts: Uint8Array[]): Uint8Array => hexBytes(sha256(concat(parts)));
const keccak = (...parts: Uint8Array[]): Uint8Array => hexBytes(keccak256(concat(parts)));

export function u64le(value: bigint): Uint8Array {
  if (value < 0n || value >= 1n << 64n) throw new Error("Amount does not fit in a u64.");
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, value, true);
  return out;
}

export function u256be(value: bigint): Uint8Array {
  if (value < 0n || value >= 1n << 256n) throw new Error("Value does not fit in a u256.");
  const out = new Uint8Array(32);
  for (let i = 31; i >= 0 && value > 0n; i--) {
    out[i] = Number(value & 0xffn);
    value >>= 8n;
  }
  return out;
}

// ── program derived addresses ──

const P = (1n << 255n) - 19n;
const D = (((P - 121665n) % P) * modPow(121666n, P - 2n, P)) % P; // -121665 / 121666

function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  let result = 1n;
  base %= mod;
  while (exp > 0n) {
    if (exp & 1n) result = (result * base) % mod;
    base = (base * base) % mod;
    exp >>= 1n;
  }
  return result;
}

/** Whether 32 bytes decompress to a point on edwards25519, i.e. could be a real public key (so not a PDA). */
export function isOnCurve(key: Uint8Array): boolean {
  if (key.length !== 32) return false;
  let y = 0n;
  for (let i = 31; i >= 0; i--) y = (y << 8n) | BigInt(i === 31 ? key[i]! & 0x7f : key[i]!);
  if (y >= P) return false;
  const y2 = (y * y) % P;
  const u = (y2 - 1n + P) % P;
  const v = (D * y2 + 1n) % P;
  const x2 = (u * modPow(v, P - 2n, P)) % P;
  return x2 === 0n || modPow(x2, (P - 1n) / 2n, P) === 1n;
}

export function findProgramAddress(seeds: Uint8Array[], programId: Uint8Array): { address: Uint8Array; bump: number } {
  const marker = new TextEncoder().encode("ProgramDerivedAddress");
  for (let bump = 255; bump >= 0; bump--) {
    const address = sha(...seeds, Uint8Array.of(bump), programId, marker);
    if (!isOnCurve(address)) return { address, bump };
  }
  throw new Error("No program address found.");
}

export function associatedTokenAddress(owner: Uint8Array, mint: Uint8Array): Uint8Array {
  return findProgramAddress([owner, pubkeyBytes(TOKEN_PROGRAM), mint], pubkeyBytes(ASSOCIATED_TOKEN_PROGRAM)).address;
}

export type VaultAccounts = {
  vault: Uint8Array;
  tokenConfig: Uint8Array;
  vaultToken: Uint8Array;
  depositorToken: Uint8Array;
  lock: Uint8Array;
  /** Anchor's `__event_authority` PDA, which signs the program's `emit_cpi!` event instructions. */
  eventAuthority: Uint8Array;
};

export function vaultAccounts(programId: Uint8Array, mint: Uint8Array, depositor: Uint8Array, depositId: Uint8Array): VaultAccounts {
  const vault = findProgramAddress([new TextEncoder().encode("vault")], programId).address;
  return {
    vault,
    tokenConfig: findProgramAddress([new TextEncoder().encode("token"), mint], programId).address,
    vaultToken: associatedTokenAddress(vault, mint),
    depositorToken: associatedTokenAddress(depositor, mint),
    lock: findProgramAddress([new TextEncoder().encode("deposit"), depositId], programId).address,
    eventAuthority: findProgramAddress([new TextEncoder().encode("__event_authority")], programId).address,
  };
}

/**
 * `keccak256("ACE_DEFI_DEPOSIT_SOL_V1" ‖ programId ‖ intent ‖ depositor ‖ mint ‖ amount(u256 BE) ‖ aceRecipient)`; the
 * program recomputes it and rejects any other id. Uniqueness comes from the random `intent`; the program id keeps a lock
 * made at one vault from being claimed at another (`ace_defi::phase_b_egress::word32_deposit_id`).
 */
export function depositId(
  programId: Uint8Array,
  intent: Uint8Array,
  depositor: Uint8Array,
  mint: Uint8Array,
  amount: bigint,
  aceRecipient: Uint8Array,
): Uint8Array {
  return keccak(DEPOSIT_ID_DOMAIN, programId, intent, depositor, mint, u256be(amount), aceRecipient);
}

// ── the deposit transaction ──

type Meta = { key: Uint8Array; signer: boolean; writable: boolean };

function shortvec(n: number): number[] {
  const out: number[] = [];
  do {
    let byte = n & 0x7f;
    n >>= 7;
    if (n > 0) byte |= 0x80;
    out.push(byte);
  } while (n > 0);
  return out;
}

const same = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((v, i) => v === b[i]);

export type DepositParams = {
  programId: Uint8Array;
  mint: Uint8Array;
  depositor: Uint8Array;
  /** Raw token units (USDC has 6 decimals). The program rejects amounts that are not a multiple of the token scale. */
  amount: bigint;
  /** 32 random bytes; makes the deposit id unique. */
  intent: Uint8Array;
  /** The ACE identity commitment (`id_com`) that the bridge mints oUSDC to. */
  aceRecipient: Uint8Array;
  recentBlockhash: Uint8Array;
};

/** The unsigned legacy message for `ace_sol_vault::deposit`, single signer = `depositor`. */
export function buildDepositMessage(p: DepositParams): { message: Uint8Array; depositId: Uint8Array; accounts: VaultAccounts } {
  if (p.intent.length !== 32 || p.aceRecipient.length !== 32 || p.recentBlockhash.length !== 32) {
    throw new Error("intent, aceRecipient and recentBlockhash must be 32 bytes.");
  }
  if (p.aceRecipient.every((b) => b === 0)) throw new Error("The ACE recipient is empty.");
  if (p.amount <= 0n) throw new Error("Deposit amount must be positive.");
  const id = depositId(p.programId, p.intent, p.depositor, p.mint, p.amount, p.aceRecipient);
  const accounts = vaultAccounts(p.programId, p.mint, p.depositor, id);
  const tokenProgram = pubkeyBytes(TOKEN_PROGRAM);
  const systemProgram = pubkeyBytes(SYSTEM_PROGRAM);

  // Same order as the program's `DepositLock` accounts struct; `#[event_cpi]` appends the event authority and the program.
  const metas: Meta[] = [
    { key: accounts.vault, signer: false, writable: true },
    { key: accounts.tokenConfig, signer: false, writable: false },
    { key: p.mint, signer: false, writable: false },
    { key: accounts.vaultToken, signer: false, writable: true },
    { key: accounts.depositorToken, signer: false, writable: true },
    { key: accounts.lock, signer: false, writable: true },
    { key: p.depositor, signer: true, writable: true },
    { key: tokenProgram, signer: false, writable: false },
    { key: systemProgram, signer: false, writable: false },
    { key: accounts.eventAuthority, signer: false, writable: false },
    { key: p.programId, signer: false, writable: false },
  ];
  const data = concat([
    sha(new TextEncoder().encode("global:deposit")).slice(0, 8),
    id,
    u64le(p.amount),
    p.intent,
    p.aceRecipient,
  ]);

  // Unique keys: fee payer first, then signer+writable, signer+readonly, writable, readonly.
  const keys: Meta[] = [];
  const add = (m: Meta) => {
    const hit = keys.find((k) => same(k.key, m.key));
    if (hit) {
      hit.signer ||= m.signer;
      hit.writable ||= m.writable;
    } else keys.push({ ...m });
  };
  add({ key: p.depositor, signer: true, writable: true });
  metas.forEach(add);
  add({ key: p.programId, signer: false, writable: false });
  const klass = (k: Meta) => (k.signer ? (k.writable ? 0 : 1) : k.writable ? 2 : 3);
  const payerFirst = (k: Meta) => (same(k.key, p.depositor) ? 0 : 1);
  keys.sort((a, b) => payerFirst(a) - payerFirst(b) || klass(a) - klass(b) || compare(a.key, b.key));

  const index = (key: Uint8Array) => keys.findIndex((k) => same(k.key, key));
  const header = [keys.filter((k) => k.signer).length, keys.filter((k) => klass(k) === 1).length, keys.filter((k) => klass(k) === 3).length];
  const message = Uint8Array.from([
    ...header,
    ...shortvec(keys.length),
    ...keys.flatMap((k) => [...k.key]),
    ...p.recentBlockhash,
    ...shortvec(1),
    index(p.programId),
    ...shortvec(metas.length),
    ...metas.map((m) => index(m.key)),
    ...shortvec(data.length),
    ...data,
  ]);
  return { message, depositId: id, accounts };
}

function compare(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return a[i]! - b[i]!;
  return 0;
}

/** A transaction with an all-zero signature slot, the form wallets accept to sign. */
export function unsignedTransaction(message: Uint8Array): Uint8Array {
  return Uint8Array.from([1, ...new Uint8Array(64), ...message]);
}

/**
 * `OP_OASSET_WITHDRAW` (0x13): burn oUSDC on ACE and release the mapped SPL token to a 32-byte Solana address.
 * Layout: opcode, nonce u64, intent, canonical asset id, amount u64, `ExternalAsset::SplToken` (tag 3 + mint),
 * destination length u16, destination. Matches `ace_defi::wire::build_oasset_withdraw_payload`.
 */
export function buildOassetWithdrawPayload(p: {
  nonce: bigint;
  intent: Uint8Array;
  canonical: Uint8Array;
  amount: bigint;
  mint: Uint8Array;
  recipient: Uint8Array;
}): Uint8Array {
  if (p.intent.length !== 32 || p.canonical.length !== 32 || p.mint.length !== 32 || p.recipient.length !== 32) {
    throw new Error("intent, canonical asset, mint and recipient must be 32 bytes.");
  }
  if (p.amount <= 0n) throw new Error("Withdrawal amount must be positive.");
  return concat([
    Uint8Array.of(0x13),
    u64le(p.nonce),
    p.intent,
    p.canonical,
    u64le(p.amount),
    Uint8Array.of(0x03),
    p.mint,
    Uint8Array.of(p.recipient.length, 0),
    p.recipient,
  ]);
}

// ── withdrawal release events ──

export type ReleasedEvent = { withdrawalId: Uint8Array; mint: string; recipient: string; amount: bigint };

/** Anchor's `EVENT_IX_TAG_LE`: the data prefix of an `emit_cpi!` self-invocation. */
const EVENT_IX_TAG = Uint8Array.of(0xe4, 0x45, 0xa5, 0x2e, 0x51, 0xcb, 0x9a, 0x1d);
const RELEASED_DISCRIMINATOR = hexToBytes(sha256(toBytes("event:ReleasedEvent"))).slice(0, 8);
const EVENT_LEN = 32 * 3 + 8 + 8 + 8 + 32; // id, mint, recipient, amount, epoch, height, root

/** The `meta.innerInstructions` of a `getTransaction` result in `jsonParsed` encoding; the vault's own instructions are not
 *  parsed by the node, so they carry their program id and base58 data. */
export type InnerInstructions = { instructions: { programId?: string; data?: string }[] }[];

/**
 * `ReleasedEvent`s of one transaction (`getTransaction`, `jsonParsed` encoding). The program emits events with `emit_cpi!`,
 * so each is an inner instruction of the vault program whose data is `EVENT_IX_TAG ‖ discriminator ‖ body`; Anchor makes
 * such an instruction succeed only when the program's `__event_authority` PDA signs it, so another program cannot forge
 * one. Logs are not read: the runtime truncates them and anyone can make them long. Matches the relayer's
 * `solana_vault::parse_events`, which also treats missing inner instructions as an error rather than as "no events".
 * A failed transaction released nothing: its inner instructions are recorded although none of them took effect, so
 * a forged event in a call the vault rejected would otherwise count.
 */
export function parseReleasedEvents(
  tx: { meta?: { err?: unknown; innerInstructions?: InnerInstructions | null } | null },
  programId: string,
): ReleasedEvent[] {
  if (tx.meta?.err) return [];
  const groups = tx.meta?.innerInstructions;
  if (!groups) throw new Error("The Solana transaction has no inner instructions recorded.");
  const events: ReleasedEvent[] = [];
  for (const ix of groups.flatMap((group) => group.instructions)) {
    if (ix.programId !== programId || !ix.data) continue;
    let data: Uint8Array;
    try {
      data = base58Decode(ix.data);
    } catch {
      continue;
    }
    if (data.length !== 16 + EVENT_LEN) continue;
    if (!EVENT_IX_TAG.every((b, i) => data[i] === b) || !RELEASED_DISCRIMINATOR.every((b, i) => data[8 + i] === b)) continue;
    const body = data.slice(16);
    events.push({
      withdrawalId: body.slice(0, 32),
      mint: base58Encode(body.slice(32, 64)),
      recipient: base58Encode(body.slice(64, 96)),
      amount: new DataView(body.buffer, body.byteOffset).getBigUint64(96, true),
    });
  }
  return events;
}
