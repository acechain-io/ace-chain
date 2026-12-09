/**
 * A sponsored `CreateAccount` signed by a funded ACE-GF account and sent with `ace_sendTransaction`: how a new user's
 * account is opened now that ACE nodes have no `ace_faucet`. The browser proves with the new key "create account `id_com`
 * with this public key, sponsored by the funded account at its nonce"; the funded account signs and pays the initial credit.
 *
 * The wire layout is the one in `ace-portal/lib/nativeTxWire.ts`; the tests of `ace-sdk/account` re-encode the
 * chain's golden fixture (`ace-identity/tests/fixtures/portal_native_tx.json`) byte for byte. Pure byte layout: no RPC, no key material.
 */
import { createHash } from "node:crypto";
import { signingMessage } from "./index.js";

/** What the browser's key produced for the sponsored registration (`ensureIdentityBinding` in `browser/identityBinding.ts`). */
export type Sponsorship = {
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

/** The funded account's key: its id_com and a raw 2,420-byte ML-DSA-44 signature over an attestation message. */
export type SponsorSigner = { idCom: string; chainId: number; sign(message: Uint8Array): Uint8Array };

const bytes = (hex: string) => Buffer.from(hex.replace(/^0x/i, ""), "hex");
const u64 = (n: number | bigint) => {
  const out = Buffer.alloc(8);
  out.writeBigUInt64LE(BigInt(n));
  return out;
};
const u32 = (n: number) => {
  const out = Buffer.alloc(4);
  out.writeUInt32LE(n);
  return out;
};

/** Sponsored `CreateAccount`: `0x02 || nonce(8 LE) || id_com(32) || credit(8 LE) || tagged_pubkey`. */
export function createAccountPayload(nonce: number, idCom: string, credit: bigint, authPubkeyWire: string): Buffer {
  const id = bytes(idCom);
  if (id.length !== 32) throw new Error("id_com must be 32 bytes");
  return Buffer.concat([Buffer.from([0x02]), u64(nonce), id, u64(credit), bytes(authPubkeyWire)]);
}

/**
 * `Transaction::to_bytes` of the sponsored `CreateAccount`: `payload_len(4 LE) || payload || obj_hash || idcom ||
 * chain_id(4 LE) || slot(4 LE) || context_tag(16 zero) || tagged ML-DSA-44 signature || 0xFF || zk_auth`.
 */
export function sponsoredCreateAccountTx(s: Sponsorship, credit: bigint, signer: SponsorSigner): Buffer {
  const payload = createAccountPayload(s.zk_payload_nonce, s.id_com, credit, s.auth_pubkey);
  const objHash = createHash("sha256").update(payload).digest();
  const idCom = bytes(signer.idCom);
  // the same 89-byte attestation message every native send signs (index.ts signingMessage), at the proof's slot
  const signature = signer.sign(signingMessage(payload, idCom, signer.chainId, s.zk_domain_slot));
  if (signature.length !== 2420) throw new Error(`ML-DSA-44 signature must be 2420 bytes, got ${signature.length}`);
  const proof = bytes(s.zk_proof);
  return Buffer.concat([
    u32(payload.length), payload, objHash, idCom, u32(signer.chainId), u32(s.zk_domain_slot), Buffer.alloc(16),
    Buffer.from([2, 2420 & 0xff, 2420 >> 8]), signature,
    Buffer.from([0xff]), u32(proof.length), proof, bytes(s.zk_target), bytes(s.zk_rp_com), u64(s.zk_nonce),
  ]);
}
