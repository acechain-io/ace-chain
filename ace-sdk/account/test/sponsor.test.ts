/**
 * The sponsored CreateAccount golden test: the fixture (`ace-identity/tests/fixtures/portal_native_tx.json`) is a sponsored
 * CreateAccount the Portal signed with the ACE-GF wasm and the chain's Rust decoder verified. src/node/sponsor.ts must
 * encode the same transaction byte for byte.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { signingMessage } from "../src/node/index.ts";
import { createAccountPayload, sponsoredCreateAccountTx } from "../src/node/sponsor.ts";

const g = JSON.parse(readFileSync(new URL("../../../ace-identity/tests/fixtures/portal_native_tx.json", import.meta.url), "utf8"));
const c = g.create_account;

test("a sponsored CreateAccount signed by the funded account re-encodes the fixture byte for byte", () => {
  const signed: Uint8Array[] = [];
  const tx = sponsoredCreateAccountTx(
    {
      id_com: c.id_com,
      auth_pubkey: c.auth_pubkey_wire_hex,
      zk_proof: c.zk.proof_hex,
      zk_target: c.zk.target_hex,
      zk_rp_com: c.zk.rp_com_hex,
      zk_nonce: c.zk.nonce,
      zk_domain_slot: c.slot,
      zk_payload_nonce: c.nonce,
    },
    BigInt(c.credit),
    { idCom: g.sponsor_id_com, chainId: Number(g.chain_id), sign: (m) => (signed.push(m), Buffer.from(c.signature_hex, "hex")) },
  );
  assert.equal(tx.toString("hex"), c.tx_hex);
  // The funded account signed the attestation message every native send signs (signingMessage, 89 bytes with the zero
  // context tag, accepted on chain for each EVM call) over this payload, its own id_com, the chain and the proof's slot.
  const payload = createAccountPayload(c.nonce, c.id_com, BigInt(c.credit), c.auth_pubkey_wire_hex);
  assert.equal(signed.length, 1);
  assert.equal(signed[0]!.length, 89);
  assert.deepEqual(Buffer.from(signed[0]!), signingMessage(payload, Buffer.from(g.sponsor_id_com, "hex"), Number(g.chain_id), c.slot));
});
