/**
 * Issue a verifiable credential from an institution's server (Node) and deliver it to the holder's ACE account.
 *
 * The institution's ACE-GF identity is the one whose issuer key was registered on the public RPC's issuer page
 * (`issuer.html`) and approved; the SDK derives the same key from it. The holder shares a contact card from their wallet;
 * the credential arrives in that wallet as an encrypted, soulbound NFT, which the wallet verifies and lists. Claim values
 * are salted and committed in the credential and travel only inside the encrypted NFT.
 *
 *   ACEGF_ENV_FILE=./.acegf.env RPC_URL=https://testnet.acechain.io/rpc CHAIN_ID=122766 \
 *   CONTACT_CARD=./holder-card.json npx tsx examples/vc-node-issue.ts
 *
 * `.acegf.env` holds ACEGF_MNEMONIC and ACEGF_PASSPHRASE and must be chmod 600. The institution's account pays the fees:
 * one transaction to create its mailbox collection the first time, then one per credential.
 */
import { readFileSync } from "node:fs";
import { AceTransactionFailed, loadAcegfIdentity } from "../account/src/node/index.ts";
import { AceVcIssuer, recipientFromContactCard } from "../vc/src/node/issuer.ts";

const issuer = await AceVcIssuer.open({
  ...(await loadAcegfIdentity()),
  rpcUrl: required("RPC_URL"),
  chainId: Number(required("CHAIN_ID")),
});
console.log("issuer DID:", issuer.did);
// Throws unless the key is an active trusted issuer: a holder's wallet rejects credentials from any other key.
console.log("registered as:", (await issuer.registration()).profile);

const recipient = recipientFromContactCard(readFileSync(required("CONTACT_CARD"), "utf8"));
try {
  const issued = await issuer.issue({
    recipient,
    claims: [
      { id: "given_name", value: "Anna" },
      { id: "family_name", value: "Müller" },
      { id: "age_over_18", value: true },
      { id: "kyc_tier", value: 2 },
    ],
    validUntil: "2031-12-01T23:59:59Z",
  });
  console.log("credential", issued.credentialId, "delivered in", issued.mintTx);
} catch (error) {
  if (error instanceof AceTransactionFailed) console.error(error.message);
  else throw error;
}

function required(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`set ${name}`);
  return value;
}
