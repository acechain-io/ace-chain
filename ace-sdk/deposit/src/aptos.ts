/**
 * Client side of `ace_aptos_vault` (ace-defi-contracts/aptos): the deposit id and the wallet payload that locks a
 * fungible asset for an ACE recipient, and the ACE withdrawal payload that releases it back to an Aptos address.
 *
 * Pure functions, so they run the same in the browser and in Node tests;
 * `ace-defi-relayer/tests/fixtures/aptos_deposit.fixture.json` is produced by ACE's own Rust code and both sides must
 * reproduce it byte for byte.
 */
import { concat, hexToBytes, keccak256, type Hex } from "viem";
import { u256be, u64le } from "./solana.js";

const DEPOSIT_ID_DOMAIN = new TextEncoder().encode("ACE_DEFI_DEPOSIT_APT_V1");

const toHex = (bytes: Uint8Array): Hex => `0x${[...bytes].map((b) => b.toString(16).padStart(2, "0")).join("")}`;

/** A 32-byte Aptos address (account or object) from its `0x…` text, left-padded as the REST API prints it. */
export function addressBytes(text: string): Uint8Array {
  const body = text.replace(/^0x/i, "");
  if (!/^[0-9a-fA-F]{1,64}$/.test(body)) throw new Error(`${text} is not an Aptos address.`);
  return hexToBytes(`0x${body.padStart(64, "0")}`);
}

export function addressHex(bytes: Uint8Array): Hex {
  return toHex(bytes);
}

/**
 * `keccak256("ACE_DEFI_DEPOSIT_APT_V1" ‖ vault ‖ intent ‖ depositor ‖ token ‖ u256(amount) ‖ aceRecipient)`, where `vault`
 * is the address the vault module is published at (`ace_defi::phase_b_egress::word32_deposit_id`).
 */
export function aptosDepositId(
  vault: Uint8Array,
  intent: Uint8Array,
  depositor: Uint8Array,
  token: Uint8Array,
  amount: bigint,
  aceRecipient: Uint8Array,
): Uint8Array {
  return hexToBytes(keccak256(concat([DEPOSIT_ID_DOMAIN, vault, intent, depositor, token, u256be(amount), aceRecipient])));
}

export type AptosDepositParams = {
  vault: string;
  metadata: string;
  depositor: string;
  amount: bigint;
  intent: Uint8Array;
  aceRecipient: Uint8Array;
};

/** The entry-function payload a wallet signs and submits for `ace_aptos_vault::deposit`. */
export function buildAptosDepositPayload(p: AptosDepositParams) {
  if (p.intent.length !== 32 || p.aceRecipient.length !== 32) throw new Error("intent and aceRecipient must be 32 bytes.");
  if (p.aceRecipient.every((b) => b === 0)) throw new Error("The ACE recipient is empty.");
  if (p.amount <= 0n) throw new Error("Deposit amount must be positive.");
  const depositId = aptosDepositId(addressBytes(p.vault), p.intent, addressBytes(p.depositor), addressBytes(p.metadata), p.amount, p.aceRecipient);
  return {
    depositId,
    // Wallet JSON form: u64 as a decimal string, vector<u8> as 0x-hex, Object<Metadata> as its address.
    payload: {
      type: "entry_function_payload" as const,
      function: `${p.vault}::ace_aptos_vault::deposit`,
      type_arguments: [] as string[],
      arguments: [p.metadata, toHex(depositId), p.amount.toString(), toHex(p.intent), toHex(p.aceRecipient)],
    },
  };
}

/**
 * `OP_OASSET_WITHDRAW` (0x13) naming an Aptos fungible asset (`ExternalAsset` tag 6 + metadata address) and a
 * 32-byte Aptos recipient. Matches `ace_defi::wire::build_oasset_withdraw_payload`.
 */
export function buildAptosOassetWithdrawPayload(p: {
  nonce: bigint;
  intent: Uint8Array;
  canonical: Uint8Array;
  amount: bigint;
  metadata: Uint8Array;
  recipient: Uint8Array;
}): Uint8Array {
  if ([p.intent, p.canonical, p.metadata, p.recipient].some((b) => b.length !== 32)) {
    throw new Error("intent, canonical asset, metadata and recipient must be 32 bytes.");
  }
  if (p.amount <= 0n) throw new Error("Withdrawal amount must be positive.");
  return concat([
    Uint8Array.of(0x13),
    u64le(p.nonce),
    p.intent,
    p.canonical,
    u64le(p.amount),
    Uint8Array.of(0x06),
    p.metadata,
    Uint8Array.of(p.recipient.length, 0),
    p.recipient,
  ]);
}

export type AptosReleasedEvent = { sequence: number; token: Uint8Array; recipient: Uint8Array; amount: bigint };

/** Rows of the `released_events` REST stream (`data` carries the `ReleasedEvent` fields as JSON strings). */
export function parseReleasedRows(rows: { sequence_number: string; data: Record<string, string> }[]): AptosReleasedEvent[] {
  const out: AptosReleasedEvent[] = [];
  for (const row of rows) {
    try {
      out.push({
        sequence: Number(row.sequence_number),
        token: addressBytes(row.data.token!),
        recipient: addressBytes(row.data.recipient!),
        amount: BigInt(row.data.amount!),
      });
    } catch {
      // A row this client cannot read is not a release for it.
    }
  }
  return out;
}
